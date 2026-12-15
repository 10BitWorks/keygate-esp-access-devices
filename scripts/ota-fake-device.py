#!/usr/bin/env python3
"""Fake keygate node for exercising scripts/ota-push.py without hardware.

Speaks the device side of the OTA protocol on a NON-production device id:
  subscribes access/<id>/ota/{meta,data,end}; publishes
  access/<id>/ota/status and, after a successful `end`, a hello on
  keygate/v2/<id>/hello carrying `git_sha`. No boot banner is ever published
  on access/<id>/log (mirrors the real reader since its reconnect flush
  dropped the banner).

Usage: scripts/ota-fake-device.py <device-id> <mode> <image-size>
  mode:
    ok                 accept every transfer; hello with EXPECTED_SHA
    verify-fail-once   first `end` -> "ota: verify FAILED" log line (no reboot);
                       second `end` accepted
    other-sha          accept, but hello reports a different git_sha
  env EXPECTED_SHA: the sha the fake build "runs" (default abc1234)
Run on the broker host (loopback is allowed every topic by the file ACL).
Prints a JSON summary on exit: transfers seen, whether data ever arrived
before the erase-complete status, and a protocol error list.
"""
import json
import os
import sys
import threading
import time

import paho.mqtt.client as mqtt

DEV, MODE, SIZE = sys.argv[1], sys.argv[2], int(sys.argv[3])
EXPECTED_SHA = os.environ.get("EXPECTED_SHA", "abc1234")
assert DEV not in ("keygate1", "keygate-frontdoor"), "never emulate a production id"

summary = {"transfers": [], "errors": []}
cur = None
lock = threading.Lock()
done = threading.Event()


def status(msg):
    cli.publish(f"access/{DEV}/ota/status", msg, qos=1)


def on_connect(c, u, f, rc, props=None):
    c.subscribe([(f"access/{DEV}/ota/meta", 1), (f"access/{DEV}/ota/data", 1), (f"access/{DEV}/ota/end", 1)])


def on_message(c, u, msg):
    global cur
    with lock:
        if msg.topic.endswith("/ota/meta"):
            if cur is not None and not cur.get("ended"):
                summary["errors"].append("meta while a transfer was open")
            cur = {"size": json.loads(msg.payload)["size"], "bytes": 0, "chunks": 0,
                   "erase_done_at": None, "data_before_erase_done": 0, "ended": False}
            summary["transfers"].append(cur)
            status("begin: erasing")
            t = threading.Timer(2.0, erase_complete)
            t.daemon = True
            t.start()
        elif msg.topic.endswith("/ota/data"):
            if cur is None:
                summary["errors"].append("data without meta")
                return
            if cur["erase_done_at"] is None:
                cur["data_before_erase_done"] += 1
            off = int.from_bytes(msg.payload[:4], "little")
            if off != cur["bytes"]:
                summary["errors"].append(f"out-of-order chunk: got {off}, expected {cur['bytes']}")
                return
            cur["bytes"] += len(msg.payload) - 4
            cur["chunks"] += 1
        elif msg.topic.endswith("/ota/end"):
            if cur is None or cur["ended"]:
                summary["errors"].append("end without open transfer")
                return
            cur["ended"] = True
            n = len(summary["transfers"])
            if MODE == "verify-fail-once" and n == 1:
                cli.publish(f"access/{DEV}/log", "500 ota: verify FAILED (120 of 65536 bytes, crc 00000000 != 12345678) — keeping old build", qos=0)
                cur["result"] = "verify FAILED"
                return
            if cur["bytes"] != cur["size"]:
                summary["errors"].append(f"end with {cur['bytes']} of {cur['size']} bytes")
                return
            sha = "deadbee" if MODE == "other-sha" else EXPECTED_SHA
            cur["result"] = f"reboot -> hello git_sha={sha}"
            threading.Timer(1.5, hello, [sha]).start()


def erase_complete():
    with lock:
        if cur is not None:
            cur["erase_done_at"] = time.time()
    status("receiving: erase complete — send data")


def hello(sha):
    cli.publish(f"keygate/v2/{DEV}/hello",
                json.dumps({"roster_gen": 1, "key_versions": [1], "outbox_depth": 0,
                            "time_uncertain": True, "git_sha": sha}), qos=1)
    if MODE in ("ok", "other-sha") or len(summary["transfers"]) >= 2:
        done.set()


cli = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"oc-fake-{DEV}")
cli.on_connect, cli.on_message = on_connect, on_message
cli.connect("127.0.0.1", 1883, keepalive=30)
cli.loop_start()
done.wait(120)
time.sleep(1.0)
cli.loop_stop()
cli.disconnect()
print("FAKE_SUMMARY " + json.dumps(summary))
