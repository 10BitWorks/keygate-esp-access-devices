#!/usr/bin/env python3
"""OTA push: stream a firmware image to a keygate node over MQTT.

Usage: scripts/ota-push.py [image] [device] [broker] [--port N] [--prod] [--wait-secs N] [--expect-rollback --sha <hex>] [--user USER] [--pass PASS]

Positional arguments (backward-compatible):
  image        path to firmware .bin (default: /tmp/keygate-app.bin)
  device       device id prefix in access/<id>/... (default: keygate1)
  broker       MQTT broker hostname or IP (default: 10.7.1.106)

Options:
  --prod                  explicitly authorize OTA push to production device IDs
  --port N                broker port (default 1883). Behind the open-by-default
                          broker design the OTA topics are only publishable
                          from the authenticated listener, e.g. --port 1884
                          --user keygate-ops --pass <KEYGATE_OPS_MQTT_PASSWORD>
  --user USER             MQTT username (falls back to MQTT_USERNAME env var)
  --pass PASS             MQTT password (falls back to MQTT_PASSWORD env var)
  --pace-ms N             inter-chunk delay (default 20; raise for weak Wi-Fi)
  --wait-secs N           budget in seconds for the post-end boot confirmation (default: 90)
  --expect-rollback       wait for the device to come back on a build DIFFERENT from --sha
  --sha HEX               git sha of the pushed image. Also the success criterion:
                          taken from --sha, else from a `<...>-<sha>.bin` filename.

Protocol (matches src/ota.rs):
  access/<id>/ota/meta  {"size":N,"crc32":"XXXXXXXX"}   (CRC32 = zlib)
  access/<id>/ota/data  raw 512-byte chunks, in order, QoS 1
  access/<id}/ota/end   {}

Success detection. The device verifies size+CRC, writes the otadata entry
(seq+1, VALID, pending probation), reboots into the new slot, and publishes
`keygate/v2/{id}/hello` (QoS 1) carrying the build's `git_sha` as soon as it
is back on the broker. An attempt SUCCEEDS when a hello after `ota/end`
reports the expected sha. A `fw git:<sha>` line on `access/{id}/log` is
accepted as well, but it is no longer relied on: the reconnect flush carries
only the last 12 ring lines and the banner has fallen outside them, which is
how the 2026-12-15 front-door push flashed the same image three times (each
"retry" erases the other OTA slot and reboots the door).

An attempt FAILS cleanly when the device logs `ota: verify FAILED` (it keeps
the old build and does not reboot); the push is then retried at a slower
pace. A hello reporting a DIFFERENT sha after `ota/end` means the device
came back on another build (rollback): the push stops with exit code 4.

Exit codes: 0 success, 1 broker connect/subscribe failed, 2 no confirmation
after all paces, 3 device-side erase failure, 4 device came back on a
different build.
"""
import argparse
import json
import os
import re
import sys
import time
import zlib

# Progress must reach a redirected log file as it happens (a killed run
# must not take its last minutes of output with it).
try:
    sys.stdout.reconfigure(line_buffering=True)
except Exception:
    pass

parser = argparse.ArgumentParser(
    description="OTA push: stream a firmware image to a keygate node over MQTT."
)
parser.add_argument(
    "image",
    nargs="?",
    default="/tmp/keygate-app.bin",
    help="path to firmware .bin (default: /tmp/keygate-app.bin)",
)
parser.add_argument(
    "device",
    nargs="?",
    default="keygate1",
    help="device id prefix in access/<id>/... (default: keygate1)",
)
parser.add_argument(
    "broker",
    nargs="?",
    default="10.7.1.106",
    help="MQTT broker hostname or IP (default: 10.7.1.106)",
)
parser.add_argument(
    "--prod",
    action="store_true",
    help="explicitly authorize OTA push to production device IDs",
)
parser.add_argument(
    "--port",
    type=int,
    default=1883,
    help="broker port (default: 1883)",
)
parser.add_argument(
    "--user",
    type=str,
    default=None,
    help="MQTT username (falls back to MQTT_USERNAME env var)",
)
parser.add_argument(
    "--pass",
    dest="password",
    type=str,
    default=None,
    help="MQTT password (falls back to MQTT_PASSWORD env var)",
)
parser.add_argument(
    "--pace-ms",
    type=int,
    default=20,
    help="inter-chunk delay in ms (default: 20; raise for weak WiFi links, e.g. 60)",
)
parser.add_argument(
    "--wait-secs",
    type=int,
    default=90,
    help="budget in seconds for post-end boot confirmation (default: 90)",
)
parser.add_argument(
    "--expect-rollback",
    action="store_true",
    help="wait for the device to come back on a build different from --sha",
)
parser.add_argument(
    "--sha",
    type=str,
    default=None,
    help="git sha of the pushed image (required with --expect-rollback; otherwise "
    "also read from a <...>-<sha>.bin filename)",
)

PRODUCTION_IDS = ("keygate1", "keygate-frontdoor")

args = parser.parse_args()

if args.expect_rollback and not args.sha:
    parser.error("--expect-rollback requires --sha <hex>")

# Production push guard: reject production targets unless --prod passed explicitly
if args.device in PRODUCTION_IDS and not args.prod:
    parser.error(
        f"Push target '{args.device}' is a production device ID ({', '.join(PRODUCTION_IDS)}). "
        f"Pass --prod explicitly to authorize pushing to production."
    )

import paho.mqtt.client as mqtt

IMAGE = args.image
DEVICE = args.device
BROKER = args.broker
WAIT_SECS = args.wait_secs
EXPECT_ROLLBACK = args.expect_rollback


def normalize_sha(sha):
    """Lower-case hex without decoration; None when absent."""
    return sha.lower().strip().removeprefix("0x") if sha else None


TARGET_SHA = normalize_sha(args.sha)


def sha_from_filename(path):
    """`keygate-frontdoor-4917430.bin` -> `4917430` (7-12 hex digits)."""
    m = re.search(r"([0-9a-f]{7,12})\.bin$", os.path.basename(path), re.IGNORECASE)
    return m.group(1).lower() if m else None


EXPECTED_SHA = TARGET_SHA or sha_from_filename(IMAGE)


def same_sha(observed, expected):
    """Prefix comparison either way: the device stamps `git rev-parse --short`
    (7+) and operators may type more or fewer digits."""
    if not observed or not expected:
        return False
    return observed.startswith(expected) or expected.startswith(observed)


MQTT_USER = args.user if args.user is not None else os.environ.get("MQTT_USERNAME")
MQTT_PASS = args.password if args.password is not None else os.environ.get("MQTT_PASSWORD")

data = open(IMAGE, "rb").read()
while len(data) % 4:
    data += b"\xff"  # pad to word boundary
crc = zlib.crc32(data) & 0xFFFFFFFF
print(f"image: {len(data)} bytes, crc32 {crc:08x}")
if EXPECT_ROLLBACK:
    print(f"target sha (expect a rollback to something else): {TARGET_SHA}")
elif EXPECTED_SHA:
    print(f"expected git sha after reboot: {EXPECTED_SHA}")
else:
    print("expected git sha: unknown (no --sha, not encoded in the filename) — "
          "any hello after ota/end counts as confirmation")

meta_t = f"access/{DEVICE}/ota/meta"
data_t = f"access/{DEVICE}/ota/data"
end_t = f"access/{DEVICE}/ota/end"
log_t = "access/+/log"
status_t = f"access/{DEVICE}/ota/status"
hello_t = f"keygate/v2/{DEVICE}/hello"

state = {
    "logs": [],
    "statuses": [],
    "hellos": [],
    "connected": False,
    "subbed": False,
    "awaiting_offset": None,
}

FW_GIT_RE = re.compile(r"fw git:([0-9a-fA-F]+)")

ROLLBACK_KEYWORDS = ("probation", "rollback", "ota:", "attempt")


def on_connect(c, userdata, flags, rc, props=None):
    state["connected"] = True
    c.subscribe([(log_t, 1), (status_t, 1), (hello_t, 1)])


def on_subscribe(c, userdata, mid, reason_codes, props=None):
    state["subbed"] = True


def on_message(c, userdata, msg):
    raw_line = msg.payload.decode("utf-8", "replace")
    if msg.topic == hello_t:
        # `{"roster_gen":N,"key_versions":[..],"outbox_depth":N,"time_uncertain":bool,"git_sha":".."}`
        try:
            sha = normalize_sha(str(json.loads(raw_line).get("git_sha", "")))
        except (ValueError, AttributeError):
            sha = None
        state["hellos"].append(sha)
        print(f"[hello] git_sha={sha or '?'} (roster {raw_line[:60]}…)")
        return
    if msg.topic == status_t:
        state["statuses"].append(raw_line)
        print(f"[status] {raw_line}")
        if raw_line.startswith("awaiting "):
            parts = raw_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                state["awaiting_offset"] = int(parts[1])
        if EXPECT_ROLLBACK:
            lower_line = raw_line.lower()
            if any(k in lower_line for k in ROLLBACK_KEYWORDS):
                print(f"[drill] {raw_line}")
    else:
        line = f"[{msg.topic}] {raw_line}"
        state["logs"].append(line)
        print(f"[node] {line}")
        if EXPECT_ROLLBACK:
            lower_line = line.lower()
            if any(k in lower_line for k in ROLLBACK_KEYWORDS):
                print(f"[drill] {line}")


cli = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ota-push")
if MQTT_USER or MQTT_PASS:
    cli.username_pw_set(MQTT_USER, MQTT_PASS)
cli.on_connect = on_connect
cli.on_subscribe = on_subscribe
cli.on_message = on_message
cli.connect(BROKER, args.port, keepalive=30)
cli.loop_start()
for _ in range(50):
    if state["subbed"]:
        break
    time.sleep(0.1)
if not state["subbed"]:
    print("broker connect/subscribe failed")
    sys.exit(1)
time.sleep(1.0)


def pace_ladder(start):
    """Ascending pace rungs: weak links lose QoS1 chunks to broker queue
    drops at aggressive paces; 3x slower has proven sufficient. User's
    --pace-ms is always the first rung."""
    rungs = []
    for p in (start, 60, 120, 240):
        if not rungs or p > rungs[-1]:
            rungs.append(p)
    return rungs


def attempt(pace_ms):
    """One full meta->erase->stream->end->confirm cycle at the given pace.

    Returns "ok" when the device came back on the expected build (or, in the
    rollback drill, on a different one), "retry" when the device rejected the
    image and kept running (verify FAILED / no reboot evidence), and exits 3
    on an explicit device-side erase failure and 4 when the device came back
    on a build other than the one pushed."""
    last_log_idx = len(state["logs"])
    last_hello_idx = len(state["hellos"])
    # Only statuses sent after this attempt's meta count: scanning the whole
    # history made every retry "see" the previous attempt's `receiving` and
    # start streaming while the device was still erasing.
    status_idx = len(state["statuses"])

    print(f"meta -> {meta_t}")
    cli.publish(meta_t, json.dumps({"size": len(data), "crc32": f"{crc:08x}"}, separators=(',', ':')), qos=1).wait_for_publish()

    print("waiting for device to finish batched erase (status: receiving)...")
    t_wait = time.time()
    last_heartbeat = t_wait
    erased = False
    while time.time() - t_wait < 120:
        for s in state["statuses"][status_idx:]:
            if "receiving" in s:
                erased = True
                break
            if "failed" in s or "aborted" in s:
                print(f"erase failed: {s}")
                sys.exit(3)
        if erased:
            break
        now = time.time()
        if now - last_heartbeat >= 5.0:
            elapsed = int(now - t_wait)
            print(f"waiting for erase... {elapsed}s elapsed")
            last_heartbeat = now
        time.sleep(0.2)

    if not erased:
        print("timeout waiting for device erase completion — check node")
        sys.exit(3)

    print(f"device ready — streaming data chunks (pace {pace_ms} ms)...")
    CHUNK = 512
    t0 = time.time()
    state["awaiting_offset"] = None
    off = 0
    while off < len(data):
        # Check if device requested a rewind to an earlier offset
        req = state["awaiting_offset"]
        if req is not None:
            state["awaiting_offset"] = None
            if req < off:
                print(f"[rewind] rewinding send offset from {off} to {req}")
                off = req
            elif req > off:
                print(f"[rewind] device awaiting future offset {req} (current {off})")

        # wire format: [u32 LE offset][bytes] — idempotent under QoS1 dupes
        pkt = off.to_bytes(4, "little") + data[off:off + CHUNK]
        cli.publish(data_t, pkt, qos=1).wait_for_publish()
        time.sleep(pace_ms / 1000.0)  # pace: the device erases/writes flash per chunk
        if (off // CHUNK) % 40 == 0:
            print(f"data: {off}/{len(data)} bytes")
        off += CHUNK
    print(f"data: done in {time.time() - t0:.1f}s")

    # Anything the device logged from here on is about THIS image.
    last_log_idx = len(state["logs"])
    last_hello_idx = len(state["hellos"])

    print(f"end -> {end_t}")
    cli.publish(end_t, "{}", qos=1).wait_for_publish()

    print(f"waiting for reboot + confirmation (up to {WAIT_SECS}s)...")
    deadline = time.time() + WAIT_SECS

    # Track already inspected indices to avoid re-evaluating or missing lines
    while time.time() < deadline:
        logs_len = len(state["logs"])
        while last_log_idx < logs_len:
            line = state["logs"][last_log_idx]
            last_log_idx += 1

            if "ota: verify FAILED" in line and not EXPECT_ROLLBACK:
                # Device kept its current build: the image did not arrive
                # intact. Retry slower; do NOT wait for a hello that cannot come.
                print("device rejected the image (verify FAILED) — keeping its current build")
                return "retry"

            if "fw git:" in line:
                m = FW_GIT_RE.search(line)
                observed_sha = normalize_sha(m.group(1)) if m else None
                if EXPECT_ROLLBACK:
                    if TARGET_SHA and observed_sha and not same_sha(observed_sha, TARGET_SHA):
                        print(f"BOOT BANNER (previous build): {line}")
                        return "ok"
                elif EXPECTED_SHA is None or same_sha(observed_sha, EXPECTED_SHA):
                    print(f"BOOT BANNER: {line}")
                    return "ok"
                else:
                    print(f"BOOT BANNER (unexpected build {observed_sha}): {line}")
                    sys.exit(4)

        hellos_len = len(state["hellos"])
        while last_hello_idx < hellos_len:
            observed_sha = state["hellos"][last_hello_idx]
            last_hello_idx += 1
            if observed_sha is None:
                continue
            if EXPECT_ROLLBACK:
                if TARGET_SHA and not same_sha(observed_sha, TARGET_SHA):
                    print(f"HELLO on the previous build: git_sha={observed_sha}")
                    return "ok"
            elif same_sha(observed_sha, EXPECTED_SHA):
                print(f"HELLO from the new build: git_sha={observed_sha}")
                return "ok"
            elif EXPECTED_SHA is None:
                print(f"HELLO after ota/end: git_sha={observed_sha} (no expected sha to compare)")
                return "ok"
            else:
                print(
                    f"HELLO from a DIFFERENT build: git_sha={observed_sha} "
                    f"(expected {EXPECTED_SHA}) — the device rolled back or rebooted elsewhere; not retrying"
                )
                sys.exit(4)

        time.sleep(1)

    return "retry"


if EXPECT_ROLLBACK:
    if attempt(args.pace_ms) == "ok":
        print(f"ROLLBACK CONFIRMED (sha drift observed)")
        sys.exit(0)
    print("Rollback drill failed — expected rollback confirmation not observed within timeout.")
    sys.exit(2)

# Normal mode: auto-retry with pace backoff. An unconfirmed attempt means
# chunks were lost (broker queue drops on weak WiFi) and the node correctly
# refused to reboot on an incomplete image — slower pace fixes it.
ladder = pace_ladder(args.pace_ms)
for i, pace in enumerate(ladder):
    if attempt(pace) == "ok":
        print("OTA push complete.")
        sys.exit(0)
    if i + 1 < len(ladder):
        print(f"not confirmed at pace {pace} ms — retrying at {ladder[i + 1]} ms (settle 3 s)")
        time.sleep(3)

print(f"push sent — no confirmation after paces {ladder} (check the node's hello git_sha).")
sys.exit(2)
