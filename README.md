# KeyGate ESP Access Devices

[![CI](https://github.com/10BitWorks/keygate-esp-access-devices/actions/workflows/ci.yml/badge.svg)](https://github.com/10BitWorks/keygate-esp-access-devices/actions/workflows/ci.yml)

Bare-metal Rust firmware for Seeed Studio XIAO ESP32-C6 nodes and classic ESP32 door prototype boards acting as "KeyGates".
Each node reads NFC tags (specifically NTAG 424 DNA with SUN) via a PN532 reader and communicates over Wi-Fi/MQTT with an EMQX broker and verifier service.

## Chip × Board Matrix

Firmware features select both the target SoC (`chip-*`) and the board wiring configuration (`board-*`).

| Chip Feature \ Board Feature | `board-xiao-c6` | `board-esp32-devkit-door` |
|---|---|---|
| `chip-esp32c6` (RISC-V) | **Valid** (Default) | *Invalid* |
| `chip-esp32` (Xtensa) | *Invalid* | **Valid** |

Default features in `Cargo.toml` are `["chip-esp32c6", "board-xiao-c6"]`.

### Adding a Third Board

Adding a new board target requires two additions:
1. Declare a new Cargo feature in `Cargo.toml` (e.g. `board-custom = []`).
2. Implement a `#[cfg(feature = "board-custom")]` configuration block in `src/board.rs` defining pin mappings, bus construction, and the returned `Setup<I>` struct.

## Hardware Wiring

### Seeed Studio XIAO ESP32-C6 (`board-xiao-c6`)

- **MCU:** Seeed Studio XIAO ESP32-C6 (ESP32-C6, RISC-V, 4 MB flash)
- **NFC:** PN532 module via I2C (100 kHz)
  - SDA → GPIO2
  - SCL → GPIO3
  - VCC → 3.3V
  - DIP switches: I2C mode
- **Relay Strike:** GPIO1 (active-low default)
- **Status LED:** GPIO15 (active-low default)
- **Hardware Reset:** None wired. Lockup recovery uses soft re-initialization.

### Classic ESP32 DevKit Door (`board-esp32-devkit-door`)

- **MCU:** Classic ESP32 DevKit (ESP32, Xtensa Dual Core, 4 MB flash)
- **NFC:** PN532 module via SPI (1 MHz, Mode 0)
  - SCK → GPIO18
  - MISO → GPIO19
  - MOSI → GPIO23
  - CS → GPIO5
  - IRQ → GPIO4 (pull-up enabled)
   - RSTO → GPIO21 (hardware reset line connected to PN532 RSTPDN)
   - DIP switches: SPI mode = **OFF,ON** (SEL0=OFF, SEL1=ON)
     - The PN532 latches its interface mode only at power-on or a RSTPDN rising edge. Pressing the devkit's EN button does **not** relatch it — after changing the DIPs, power-cycle the module (unplug USB and verify the module's power LED goes dark before replugging; the module can back-feed through signal lines and fake a power cycle).
     - Do not leave RSTPDN floating on this board: firmware drives RSTO high from boot to keep the reader out of reset.
- **Relay Strike:** GPIO13 (active-low default)
  - *Design note:* Relay uses GPIO13 rather than D12. GPIO12 is the ESP32 MTDI strapping pin controlling internal SPI flash voltage (VDD_SDIO 3.3V vs 1.8V) at boot. Connecting relay circuitry or pull-downs to GPIO12 risks boot failure and flash read errors.
- **Status LED:** GPIO2 (onboard LED, active-low default)
- **Piezo (passive, bridge-driven):** leg A → GPIO32, leg B → GPIO33 (either
  leg on either pin — the drive is differential and polarity-free). A passive
  2-terminal disc connects directly across the two GPIOs; a single-pin +
  GND wiring also works but is noticeably quieter (half the swing). An
  unwired board simply stays silent.

### XIAO ESP32-C6 Piezo

- **Piezo (passive, bridge-driven):** leg A → GPIO9, leg B → GPIO10. Same
  polarity-free differential drive as the door board.

### Piezo Feedback Reference

All events are advisory and never block the NFC/MQTT loop (drop-on-full
channel). Patterns (`freq Hz × ms`, gap-separated for multi-tone):

| Event | Pattern | Sounds like |
| --- | --- | --- |
| Tag detected | 2600 × 60 | single chirp |
| Auth published | 2600 × 40 | short tick |
| Access granted | 3200 × 120, 3200 × 120 | two mid beeps |
| Access denied | 1300 × 150, 1300 × 150 | two low buzzes |
| Relay pulse | 2600 × 400 | long beep |
| Provision armed | 3500 × 80 ×3 | three high chirps |
| Provision OK | 2600/3200/4000 × 120 | ascending triple |
| Provision failed | 3500/2600/2000 × 150 | descending triple |
| Boot complete | 2600 × 60 | single chirp |
| Doorbell card rung | 2637 × 100, 60, 60, 100, 100, 120, 240 | "shave and a haircut" knock |

### Doorbell Card (`bell`)

There is no doorbell button outside. A plain card whose text is the keyword
**BELL** (rings the house rhythm) or a **ring pattern of its own** rings the
shop doorbell when tapped on the reader:

- **Card:** a MIFARE Classic 1K/4K carrying the public default keys, or an
  Ultralight/NTAG21x, holding the text as an NDEF Text record (NFC Tools /
  NXP TagWriter) or as raw ASCII in a data block (MIFARE Classic Tool). No
  enrollment, no roster row: the text *is* the card. Two kinds of text:
  - `BELL` (any case) → the house pattern,
    `200,100,100,100,100,100,200,100,100,400,200,100,200`;
  - a **pattern**: comma-separated durations in milliseconds, e.g.
    `400,200,100,150` or `100,100,100,100,300,200,100,200`. Even index
    rings, odd pauses (the bell's contract), optional spaces around tokens,
    leading zeros dropped. Valid means 1..=32 positive tokens of at most
    5000 ms each, the whole sequence at most 20000 ms. The canonical CSV is
    what gets published.
  - Everything else (`DOORBELL`, `BEEP`, `BELL RING`, `200,,100`, `0`,
    `5001`, …) does not ring.
- **Why keys, and which:** Classic has no unauthenticated read — every
  sector must be opened with its key before anything in it can be read.
  The reader tries the three *public* defaults: `A0A1A2A3A4A5` (MAD, the
  directory a phone writes to sector 0), `D3F7D3F7D3F7` (NDEF application)
  and `FFFFFFFFFFFF` (factory blank). Sector 0 is probed MAD-key first;
  when that opens it the card is NDEF-formatted: the NDEF message starts
  in sector 1 and may run on into the next sectors' data areas (a long
  pattern does not fit one 1K sector), so those are read with the NDEF key
  and concatenated until the message TLV is complete. Other sectors try
  the factory key first, then the key that opened the previous sector. A
  card keyed by hand (none of the three) cannot be read; rewrite it with
  default keys.
- **Failed attempts are expensive:** the card goes deaf after a wrong key
  until it is re-activated (released, then `InListPassiveTarget`), and the
  attempt itself can cost up to a 500 ms exchange timeout. The reader
  re-activates before every retry and bounds the whole scan to 6 s,
  stopping the moment a pattern is found. Every attempt is logged:
  `mifare s<sector> <A|B>:<key> failed <error> +<ms>`.
- **Flow:** non-DNA tap → the reader scans the card (above) → on a match it
  publishes the pattern to MQTT topic `bell` (QoS 1). Once the broker
  acknowledges, the piezo plays the house knock so the visitor hears the
  acknowledgement; a ring that was dropped or failed plays the denied
  jingle instead. Nothing is sent to the verifier beyond the usual non-DNA
  tap record; the relay is never touched.
- **Bell side:** `10BitWorks/BELL` (ESP8266) subscribes to `bell` and plays
  the CSV of milliseconds as ring, pause, ring, pause … An odd token count
  is fine: when the list ends BELL resets its index to 0 (relay released).
- **Broker:** the reader's principal needs `publish` on `bell` (EMQX
  built-in-database rule). With `deny_action = ignore` a missing rule is a
  silent drop: the log says `bell: rang` but nothing sounds — check the ACL
  first. Gate-role readers get the rule from `emqx-device`.
- **Limits:** one ring per 5 s per reader; a ring request older than 3 s
  (broker was down) is dropped rather than played late. Logic lives in
  `src/bell.rs` (pure, host-tested); card I/O in `node.rs`.

MIFARE Classic note: authentication uses the **last four** UID bytes on
7-byte-UID cards (NXP AN10927 §3.2.5), which is what the common 7-byte
"Classic 1K" compat cards carry.

### Tap-to-Enroll Provisioning (writer-role nodes)

A blank NTAG 424 is provisioned on the reader itself:

1. **Arm:** admin UI (verifier `#provision` panel) or
   `POST /admin/api/jobs {member_key, device_id}` — see the verifier runbook's
   *Tag Provisioning (OTA tap-to-enroll)* section for the full MQTT contract.
2. **Tap:** hold the blank tag on the reader — three high chirps confirm the
   armed job, then the provisioning sequence runs (~2-8 s): authenticate with
   factory key 0, write the member's diversified key into key 1, write the SUN
   NDEF URL, lock the file, and verify the mirrors read back correctly.
3. **Result:** ascending triple = provisioned (done published, tag immediately
   active); descending triple = failed (error published, job closed).
4. The 90 s arm window lapses silently if no tag is tapped; a wildcard claim
   that is not answered within 15 s fails the job explicitly.

Firmware-side roles: a node only arms when the verifier has set its device
role to `writer` or `both`.

### PN532 Lockup Supervisor & RSTO Recovery

> **Debugging the door PN532 over SPI?** Read [`docs/PN532-SPI-NOTES.md`](docs/PN532-SPI-NOTES.md) first — it contains the full post-mortem of the 2026-10-10/11 session (four stacked root causes, symptom → diagnosis table, DIP switch mapping, timing measurements, and the failed experiments not to retry), plus the `nfc-spy` bench-diagnostic feature usage.

Field deployments under sustained heat can experience PN532 transport lockups where the reader stops acknowledging bus transactions.
- **Door board recovery:** The supervisor monitors tag poll results. When 8 consecutive poll failures occur (~200 ms of transport/protocol errors), the supervisor pulses RSTO (GPIO21) low for 10 ms, waits 100 ms for reader boot, and runs `soft_reinit()` to restore SAM configuration. A 5-second cooldown re-arms subsequent hardware reset cycles to prevent bus thrashing.
- **XIAO ESP32-C6 recovery:** The XIAO board lacks a dedicated hardware reset line (`reader_reset = None`). When 8 consecutive errors occur, it logs that no hardware reset line is wired and performs `soft_reinit()` on the active I2C interface.

## Build-time Environment Variables

Configuration is injected at compile-time via `env!` and `option_env!`.

| Variable | Requirement | Default | Description |
|---|---|---|---|
| `WIFI_SSID` | **Mandatory** | - | Wi-Fi network SSID (see local `.env` only, never commit) |
| `WIFI_PASS` | **Mandatory** | - | Wi-Fi network password (see local `.env` only, never commit) |
| `MQTT_USER` | **Mandatory** | - | MQTT authentication username |
| `MQTT_PASSWORD` | **Mandatory** | - | MQTT authentication password |
| `MQTT_HOST` | Optional | `10.7.1.106` | MQTT broker hostname or IP |
| `MQTT_PORT` | Optional | `1883` | MQTT broker port |
| `DEVICE_ID` | Optional | `keygate1` | Device identifier for MQTT topic paths (planned rename to `keygate-frontdoor` in progress; historical keygate1↔keygate2 flip is why identity discipline matters) |
| `RELAY_ACTIVE_LOW` | Optional | `true` | Toggle relay active-low polarity |

## Continuous Integration (CI)

Public CI runs on every push and pull request via GitHub Actions.
The workflow is strictly compile-only and carries no secrets or build artifacts:
- **`host-tests`:** Runs unit and protocol test suites (`cargo test --lib`).
- **`firmware-c6`:** Compiles the ESP32-C6 firmware binary for `riscv32imac-unknown-none-elf` with dummy build credentials.
- **`firmware-esp32`:** Compiles the classic ESP32 door binary for `xtensa-esp32-none-elf` using the `esp` toolchain and dummy build credentials.

## Pre-flight Checklist (before first deployment)

The firmware compiles and its pure-logic paths are unit-tested. Verify the hardware and network checklist before mounting a board on an active door:

- [ ] **Build secrets supplied.** `WIFI_SSID`, `WIFI_PASS`, `MQTT_USER`, `MQTT_PASSWORD` are compile-time `env!` values with **no defaults**. Export them or maintain a local `.env` file before building.
- [ ] **Broker address and VLAN routing confirmed.** `MQTT_HOST` defaults to `10.7.1.106:1883`. Verify that the fleet SSID's assigned VLAN can reach `10.7.1.106:1883` while the untrusted members VLAN remains blocked. Note that EMQX broker authentication is currently disabled; anonymous access from VLAN 7 will be removed in an upcoming network maintenance window.
- [ ] **Verifier deployed and configured.** The verifier service must be reachable with `MASTER_KEY`, `EMQX_SHARED_SECRET`, MQTT credentials, and `AUTHENTIK_API_TOKEN` configured.
- [ ] **EMQX tap rule wired to the verifier.** An EMQX rule on `access/+/auth` must POST to the verifier's `/v1/auth` endpoint (container port `8000`, header `x-emqx-secret`). See the verifier runbook.
- [ ] **Tags provisioned with SUN.** Each NTAG 424 DNA tag requires SUN/SDM mirroring enabled with AES keys registered in the verifier.
- [ ] **PN532 wiring verified against board pinouts.**
  - XIAO ESP32-C6: GPIO2 (SDA), GPIO3 (SCL).
  - ESP32 DevKit Door: SCK (GPIO18), MISO (GPIO19), MOSI (GPIO23), CS (GPIO5), IRQ (GPIO4), RSTO (GPIO21).
- [ ] **Relay polarity matches the hardware module.** Firmware defaults to active-low (`RELAY_ACTIVE_LOW=true`). Set `RELAY_ACTIVE_LOW=false` for active-high driver boards.
- [ ] **Bench smoke test.** Power the board on a bench, verify Wi-Fi and MQTT connectivity, tap a known SUN tag, and verify relay pulse before field installation.

## Building and Flashing

Build commands use the local container wrapper script `run-in-rust-container.sh`.

### Building for Seeed Studio XIAO ESP32-C6 (Default)

Target: `riscv32imac-unknown-none-elf`

```bash
# Debug build
./run-in-rust-container.sh cargo build

# Release build
./run-in-rust-container.sh cargo build --release

# Flash via espflash over USB serial
./run-in-rust-container.sh cargo run --release
```

### Building for Classic ESP32 Door Board

Target: `xtensa-esp32-none-elf`

```bash
# Debug build
KEYGATE_CHIP=esp32 ./run-in-rust-container.sh cargo build

# Release build
KEYGATE_CHIP=esp32 ./run-in-rust-container.sh cargo build --release
```

When `KEYGATE_CHIP=esp32` is set, `run-in-rust-container.sh` automatically:
- Sets `RUSTUP_TOOLCHAIN=esp`.
- Injects `--target xtensa-esp32-none-elf` and `-Zbuild-std=core,alloc`.
- Injects `--no-default-features --features chip-esp32,board-esp32-devkit-door`.
- Sources `.env` for the build-time variables.

Overriding `.env` for one build: `.env` is sourced *inside* the container,
after the outer environment, so an exported variable never wins over a line
in it. Set `KEYGATE_ENV=<file>` to name one more env file, sourced last:

```bash
# Production front-door reader (identity keygate-frontdoor from .env, plus
# the authenticated broker port and that principal's password):
KEYGATE_CHIP=esp32 KEYGATE_ENV=.env.frontdoor ./run-in-rust-container.sh cargo build --release
espflash save-image --chip esp32 \
    target/xtensa-esp32-none-elf/release/keygate-esp-access-devices \
    keygate-frontdoor-$(git rev-parse --short HEAD).bin
```

Build identity facts worth knowing before flashing anything:
- The MQTT **username is `DEVICE_ID`** (`.auth(config::DEVICE_ID, …)`); `MQTT_USER` in `.env` is not read by the firmware.
- `.env.<chip>` (e.g. `.env.esp32`) is **never sourced**: `$KEYGATE_CHIP` does not reach the `--pure` container. Do not rely on it.
- CI is compile-only with dummy credentials and publishes no artifacts; every flashable image is a local build like the one above.

### Interactive Bench Flash (classic ESP32 door board)

Flashing runs **host-side** (the build container has no `/dev` access) via `scripts/bench-flash.sh`:

```bash
KEYGATE_CHIP=esp32 ./run-in-rust-container.sh cargo build --release   # build in container
./scripts/bench-flash.sh                                              # flash + capture on host
```

The script is Zenity-gated: every step that needs hands on the board pops a dialog and waits, then runs a **20-second** serial window.

**Proven espflash recipe** (this devkit's CH340 adapter is flaky; these parameters are not optional):

```bash
espflash flash --chip esp32 --port /dev/ttyUSB0 \
    --before no-reset -B 57600 --no-verify \
    target/xtensa-esp32-none-elf/release/keygate-esp-access-devices
```

- `--before no-reset`: the auto-reset DTR/RTS path is unreliable on this board.
- `-B 57600` + stub mode (no `--no-stub`): 115200 ROM mode stalls in `FlashDeflData`; the RAM stub recovers from link hiccups that the ROM cannot.
- `--no-verify`: skipped read-back halves the time; a partial write from a killed attempt is completed by the next attempt (already-written segments print "not changed, skipping").

**BOOT dance timing** (the critical part — do it *after* clicking OK on the dialog):

1. Click OK in the dialog.
2. `Connecting...` appears.
3. **HOLD BOOT → TAP EN → KEEP HOLDING BOOT ~5 s → RELEASE.**

IO0 is sampled at reset release, so BOOT must already be held when EN is tapped; the 5-second hold covers the host's sync window, which this adapter misses if the dance is done too early. If an attempt fails to connect or dies mid-write, just repeat the dance for the next attempt — the script's retry loop gates each retry on a fresh dialog.

**Serial capture** (no espflash — raw read of the running app):

```bash
stty -F /dev/ttyUSB0 115200 cs8 -cstopb -parenb raw -echo
timeout 20 cat /dev/ttyUSB0
```

`espflash monitor` insists on bootloader sync and will hang on this board; a raw `cat` of the port after an EN press is the reliable way to watch the running firmware.

### F3 Live Drill (one-click)

`scripts/f3-drill.sh` runs the end-to-end bench drill. It gates on a Zenity dialog
(tag provisioning key + door power instructions — the per-tag key is read from
`$F3_TAG_KEY` or `/tmp/opencode/tagkey.txt`, never committed), then monitors the
broker's `access/<device>/presence|auth|cmd` topics for: the door coming online,
a SUN tap tuple, and the verifier's grant decision. Exit 0 = grant received
(confirm the relay clicked physically). Diagnostics for each failure mode are in
the result dialog; see `docs/PN532-SPI-NOTES.md` for the underlying context.

```bash
./scripts/f3-drill.sh    # env: EMQX_BROKER, DOOR_DEVICE_ID, DRILL_WINDOW, DRILL_LOG
```

### Identity Discipline & OTA Push Guard

Production device identity is `keygate-frontdoor` (currently undergoing a planned rename from `keygate1`; the historical keygate1↔keygate2 flip is why identity discipline matters).
Any future test or bench build (C6 or otherwise) **must not** reuse a production `DEVICE_ID`.

To enforce this, `scripts/ota-push.py` includes a pre-network push guard that rejects any push targeting a registered production ID (`keygate1`, `keygate-frontdoor`) unless `--prod` is explicitly supplied:

```bash
# Pushing to production target requires explicit authorization:
scripts/ota-push.py <image.bin> keygate1 10.7.1.106 --prod
scripts/ota-push.py <image.bin> keygate-frontdoor 10.7.1.106 --prod
```

**How a push is confirmed (2026-12-15):** an attempt succeeds when a
`keygate/v2/{id}/hello` published *after* `ota/end` reports the pushed
build's `git_sha` — taken from `--sha`, or from a `<device>-<sha>.bin`
filename. Name images that way (`keygate-frontdoor-4917430.bin`). The
`fw git:` boot banner on `access/{id}/log` is still accepted if seen, but
do not rely on it: the reconnect flush carries only the last 12 ring lines
and the banner has fallen outside them. The 2026-12-15 front-door push was
confirmed three times over by hellos the script never looked at, so it
"retried" at slower paces — each retry re-flashes the other OTA slot and
reboots the door, and leaves no rollback image. Now:

- `ota: verify FAILED` on the log topic → the device kept its build; retry
  at the next pace (and wait for that attempt's own erase-complete).
- A hello with a *different* sha after `ota/end` → the device came back on
  another build; stop with exit code 4, never retry.
- Output is line-buffered, so a killed run keeps its log.

Regression-test the script without hardware (needs a broker; run where the
fake device may publish on `access/<id>/ota/*`, i.e. the broker host):

```bash
scripts/ota-push-selftest.sh     # fake node "oc-test-dev", 11 checks
```

`scripts/ota-fake-device.py` is the device side of that test and refuses to
emulate a production id.

### One-Time Xtensa Toolchain Bootstrap

Classic ESP32 uses the Xtensa architecture (`xtensa-esp32-none-elf`), which requires the Espressif `esp` Rust fork installed via `espup`. To bootstrap the Xtensa toolchain for the container:

```bash
# 1. Install espup into the shared cargo/bin inside the container
./run-in-rust-container.sh cargo install espup

# 2. Install the Xtensa toolchain and GCC into the shared rustup/ directory
./run-in-rust-container.sh bash -c 'export PATH="$HOME/.cargo/bin:$PATH"; espup install --targets esp32'

# 3. Verify that the 'esp' toolchain is registered
./run-in-rust-container.sh rustup toolchain list
```
