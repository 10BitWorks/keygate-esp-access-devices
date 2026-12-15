# KeyGate ESP Access Devices — Constraints

## Toolchain
- **Target:** `riscv32imac-unknown-none-elf` — standard bare-metal RISC-V target for ESP32-C6. Classic ESP32 door board uses `xtensa-esp32-none-elf` with `esp` toolchain.
- **Flashing:** Use `espflash` (install via `cargo install espflash`).
- **Bench flashing is buttonless** via `scripts/bench-flash.sh` (auto DTR/RTS
  entry — atomic swap, see `scripts/force-download.py` for the circuit
  truth table; dance-watcher only as fallback). If stub-start failures
  cluster (`MemBegin timeout` in espflash, `Failed to start stub flasher`
  in esptool), the chip is browning out under load — power-cycle the whole
  bench; the script's retry loop absorbs transient stub deaths. esptool
  venv fallback: `/tmp/opencode/esp-venv/bin/python -m esptool` (no-stub
  ROM commands bypass a dead stub entirely).

## Hardware
- **PN532 Connection:**
  - `board-xiao-c6`: I2C mode. SDA=GPIO2, SCL=GPIO3. Soft re-init recovery only.
  - `board-esp32-devkit-door`: SPI mode (DIPs 1:OFF 2:ON). Documented pins: SCK=GPIO18, MISO=GPIO19, MOSI=GPIO23, CS=GPIO5, IRQ=GPIO4, RSTO=GPIO21 (hardware reset line). Relay on GPIO13. Current bench wiring: SCK=5, MOSI=22, MISO=18, CS=17, RSTO=19 (soft-SPI driver).
- **PN532 Power:** Door module (Elechouse V3 form factor) accepts 3.3–5 V via onboard regulator; bench runs it at VIN (5 V). C6's Waveshare module remains 3.3 V only.
- **Before debugging the door PN532, read `docs/PN532-SPI-NOTES.md`** — root-cause post-mortem, symptom table, and the list of failed experiments not to retry.

## Architecture
- **No LVGL/Display:** This is a headless NFC reader node.
- **No ESP-IDF:** Pure `no_std` with `esp-hal`. No FreeRTOS.
- **Crypto:** Use RustCrypto (`aes`, `cmac`) for NTAG 424 DNA auth. No PSA/mbedtls.

## Wi-Fi & MQTT
- **Wi-Fi Connection:** Connects to fleet SSID — see local `.env` only, never commit.
- **MQTT Broker:** Connect to `broker.10bit` port `1883` (default IP `10.7.1.106`) — the open maker listener. **Production keygate principals (verifier, readers, ops) use the authenticated listener `tcp:keygate` on port `1884`**: set `MQTT_PORT=1884` and the principal's password at build time (`KEYGATE_ENV=.env.frontdoor` for the front door), because on 1883 the file ACL denies all keygate control publishes/subscriptions regardless of username (open-by-default broker design, 2026-12-15; verifier runbook §6.7).
- **MQTT Topics:** taps travel over the v2 offline-first protocol: consults on `keygate/v2/{id}/tap`, final outcomes on `keygate/v2/{id}/report`, verdicts on `keygate/v2/{id}/ack`. The retired v1 auth topic (`access/<device_id>/auth`) was removed 2026-12-15 along with the verifier's `/v1/auth` endpoint. `access/<device_id>/cmd` is still live: the verifier's admin door-override publishes there.
- **MQTT Presence Topic:** Retained LWT offline and online on `access/<device_id>/presence`.
- **Logging:** Runtime diagnostics `blog!` lines stream LIVE to `access/<device_id>/log` (QoS0, drop-on-full) while MQTT is connected, and the 64-line diag ring re-flushes (up to 12 lines) at every (re)connect for pre-connect coverage. Serial keeps ALL `println!` output unchanged. Never convert loop-rate lines (>~1 Hz, e.g. `[mqtt-cycle]`, `[mqtt] rx`, APDU/spy hex traces) to `blog!`.
- **MQTT Bell Topic (2026-12-14, pattern cards 2026-12-15):** A doorbell card — any default-key MIFARE Classic 1K/4K or Ultralight/NTAG21x holding text as an NDEF Text record or raw block ASCII — makes the reader publish `bell` (QoS 1) with a ring pattern. The text is either the keyword `BELL` (any case → house pattern `bell::SHAVE_AND_A_HAIRCUT`, owner-provided 2026-12-15) or the pattern itself: comma-separated ms durations, 1..=32 positive tokens, each ≤ 5000 ms, total ≤ 20000 ms, even index rings / odd pauses (the bell contract), canonicalised before publishing (`bell::pattern_from_text`). `DOORBELL`, `BEEP`, `200,,100`, `0` etc. do not ring. Classic: sector 0 MAD-key first → NDEF-formatted → sector 1.. with the NDEF key, data areas concatenated until `bell::ndef_tlv` is Complete (a long pattern spans sectors); raw text checked per sector. The relay is never touched, no verifier round-trip. Constants and matching live in `src/bell.rs` (pure, host-tested). The reader principal needs `publish bell` in the broker ACL — with `deny_action: ignore` a missing rule is a silent drop (`bell: rang` still logs). MIFARE Classic authentication uses the **last four** UID bytes on 7-byte cards (NXP AN10927 §3.2.5); never "fix" it back to the first four.
- **Classic scan rules (learned on real hardware 2026-12-15, front door, NFC Tools card):** (1) after a FAILED MIFARE authentication the card ignores everything until it is re-activated with `InListPassiveTarget` — key attempts sent back-to-back are void, so only the first attempt per tap is ever a real test; (2) a failed attempt costs up to the full 500 ms exchange timeout. Hence: probe sector 0 MAD-key first (`bell::Target::Directory`), read the MAD and go to the NDEF sectors with the NDEF key first, re-activate before every retry (`reactivate_card`), and keep the scan budget (`bell::SCAN_BUDGET_MS`, 6 s) large enough for a few failures. Log every attempt (`mifare s<n> <A|B>:<key> failed <err> +<ms>`) — the ring line is the only way to learn a card's key profile.
- **Build identity:** the MQTT username is `DEVICE_ID` (not `MQTT_USER`); `.env.<chip>` is never sourced by `run-in-rust-container.sh`; override `.env` for a build only with `KEYGATE_ENV=<file>` (sourced last). The front-door image needs `KEYGATE_ENV=.env.frontdoor` (authenticated broker port + that principal's password). CI is compile-only with dummy credentials: flashable images are local builds.

# Resources

## Piezo Melodies
- Piezo Transducer music generation examples: https://github.com/MoriancumerSouza/arduino-buzzer-songs
- Library of (sound files) examples of nice beep-like notifying sounds: https://www.pond5.com/search?kw=chirp-beep&media=sfx
- Arduino examples: https://github.com/AbhishekGhosh/Arduino-Buzzer-Tone-Codes
- More melodies as beep code: https://github.com/SpaceinvaderOne/Beep-Music-Converter/tree/main/beep_music

## Firmware loop discipline (hard rules)

- **No line-rate loops, ever.** Every retry/connection loop carries an
  unconditional sleep at the loop top (see `mqtt_runner`'s 1 Hz floor). If a
  loop can outrun its intended cadence when every await returns early, it
  will — and it floods the UART, the broker, and starves sibling tasks.
- Every handshake has a timeout (MQTT connect: 10 s). Zombie sessions and
  CONNACK hangs are failures, not states to wait out.
- Liveness heartbeats (`[pump hb]`, `[mqtt-cycle]`) are load-bearing
  diagnostics: a missing heartbeat in a capture localizes starvation to the
  exact task.
- PN532 readiness is SPI STATREAD polling (`SPIInterface`), bounded by the
  driver's timeouts. A non-default `pn532-irq` feature (door board only)
  replaces every command ready-wait with a GPIO4 level-wait + one-STATREAD
  confirm, embassy-bounded — see docs/PN532-SPI-NOTES.md §6 and the E1-E4
  bench matrix before enabling it anywhere.
- **GPIO4 (PN532 P70_IRQ) — meter-verified 2026-10-22 (user at bench).**
  The 2026-10-14 "wire kills the reader" finding was the mislanded slot of
  the slid 8-pin harness, not the IRQ line itself; after re-seating, the
  wire ohms out to the genuine PN532 IRQ pad. The wire may stay connected
  in ALL builds: default builds never configure GPIO4 (an unconfigured
  input is harmless), and only the non-default `pn532-irq` feature drives
  it. **Never use an unbounded or edge-only wait** on it — level-wait
  (`wait_for_low`) with an absolute deadline plus the mandatory one-STATREAD
  confirm (a stale LOW after our own reads is the expected spurious source;
  the PN532 releases IRQ on SPI DW/DR detection).
- **PN532 `SAMConfig failed (TimeoutAck)` with the IRQ wire connected and
  `pn532-irq` ON:** first suspect the IRQ ack semantics on this clone (the
  30 ms ack budget and the IRQ-enable gate are the new variables — see
  PN532-SPI-NOTES.md §6/E1); fall back to a default build to isolate. With
  the wire OUT (or on default builds), the old guidance holds: `init_pn532`
  retries 3x (ACK-abort resync + 200 ms settle) to self-heal genuine
  transients. Persistent failure across retries with the wire OUT = module
  wedge (its interface mode latches at power-on and the 5 V rail never
  cycles across ESP32 reflashes): pull the module's VIN ~5 s, then reboot.
  Corroborate with the broker log: `pn532 init failed` in `access/<id>/log`,
  and the NfcDown alarm beeps while the reader is down.

## Expected timing (regression baselines — measured 2026-10-14)

**Bench boot logs are archived** under `bench-logs/<commit>-<UTC ts>.log`
(gitignored) by `scripts/bench-flash.sh` and `scripts/bench-capture.py
[duration_s] [--reset]` — every flash and follow-up capture for a build
lands in one attributable file. Consult the matching file before claiming
a regression or re-running an experiment.

Healthy cadences on the ESP32 door bench. A deviation in a capture is a
regression signal, not noise:

- **Boot → bugle: ~5.5 s.** Breakdown: Wi-Fi scan of ~12 APs ≈ 1.9 s → 1 Hz
  connect-loop floor 1.0 s → association ≈ 1.3 s → DHCP ≤ 1.0 s (poll
  granularity) → TCP+CONNACK+subscribes ≈ 0.15 s → bugle on the next ≤500 ms
  piezo tick. (Pre-scan builds booted in ~3 s; scan + floor buy a
  deterministic strongest-BSSID pick and cost ~2.5 s — accepted.)
- **`[pump hb]` every 60 s** (time-based, wall-clock gated; reduced 30 s → 60 s in unified diagnostics D6). Heartbeats
  stopping while the broker logs `keepalive_timeout` = executor starvation
  or the pump is not being polled — that is a bug, not Wi-Fi.
- **Stable session: zero drops.** Pinned to the strongest AP (~-51 dBm at
  the bench), 5+ minutes showed zero `session poll error`. Drops within
  minutes mean association quality degraded — check the boot line
  `wifi: best xblight AP ... rssi N dBm`.
- **RSSI expectations at the bench:** strongest xblight ≈ -51 dBm (laptop
  survey ≈ -40; PCB antenna difference is normal). Distant cisco units
  measure -73..-86 dBm and produce `AuthenticationExpired` associations —
  the scan-and-pin exists to never pick them. Best-pick below -70 dBm at
  boot = RF problem; investigate placement before firmware.
- **Broker-side truth:** EMQX trace reason `keepalive_timeout` = the device
  went silent on a live TCP socket (starvation). `discarded` = a newer
  connect took the session over (reconnect churn). `tcp_closed` = real link
  loss. Trace lives at `/var/log/emqx/trace_keygate1.log` on 10.7.1.106
  (`emqx ctl trace list`).
- **OTA pushes are confirmed by `keygate/v2/{id}/hello` `git_sha`**, never by the `fw git:` boot banner: the reconnect flush is the last 12 ring lines and the banner is outside it (2026-12-15: the front door was flashed three times because `ota-push.py` waited for a banner that never reached MQTT; every blind retry erases the other OTA slot, i.e. the rollback image, and reboots the door). Name images `<device>-<sha>.bin` so the script knows the expected sha; `scripts/ota-push-selftest.sh` covers the script against `scripts/ota-fake-device.py`.
- **An aborted OTA stream self-heals**: with no chunks for `RX_TIMEOUT_MS` the device logs `ota: RX timeout — aborting` and resumes heartbeat-gated work (probation confirm, presence refresh, outbox flush). While a transfer is active those are paused — a device left mid-transfer after a probation-pending boot cannot confirm until the transfer ends.
