# OTA Stability — Learnings

## LEDC sticky `use_ref_tick` corruption (esp-hal 1.1.1) — 2026-10-22

**Symptom (bench, live door):** after one Denied verdict, every later
melody plays as "low grumbles, almost inaudible" — a 1047 Hz note comes
out at ~13 Hz. Persists until reboot.

**Root cause (verified in esp-hal-1.1.1/src/ledc/timer.rs, register
level):**

- `Timer::configure()` computes `divisor = src_freq / frequency` for
  8-bit duty (precision 256). With APB = 80 MHz the valid range is
  305.18 Hz .. 312.5 kHz (`256..=LEDC_TIMER_DIV_NUM_MAX`, 2^18-1).
- When the divisor overflows below range, line ~259 sets
  `self.use_ref_tick = true` and recomputes for the 1 MHz REF_TICK
  source. **The flag is NEVER reset** — only references: `false` at init
  (line ~306), `true` at the overflow (line ~259), consumed in
  `configure_hw` (~328/~352).
- `freq_hw()` returns 80 MHz from `self.clock_source` regardless of the
  flag; esp32 `configure_hw` writes `tick_sel = !use_ref_tick`.
- Net: after ONE tone < 305.18 Hz (our Mario-death final C4 = 262 Hz),
  every later `configure(f >= 305)` writes an 80 MHz divisor while
  `tick_sel` stays REF_TICK → actual output = f/80. Permanent until
  reboot (a reboot resets tick_sel; the OTA reboot after the fix heals
  the live door).
- **Chip scope:** `use_ref_tick` is `#[cfg(soc_has_clock_node_ref_tick)]`
  — classic ESP32 and ESP32-S2 ONLY. The ESP32-C6 has no REF_TICK path;
  a sub-floor request there just returns `Err(Error::Divisor)`. C6 APB
  is also 80 MHz (PLL 240/3 AHB, APB div 0) in both esp-hal clock
  presets, so the floor 80e6/262143 = 305.18 Hz is exact for both
  boards.

**Remediation (this firmware, not esp-hal):**

1. `piezo::LEDC_APB_MIN_HZ = 306` + pure `piezo::clamp_freq()` —
   `LedcTone::start` clamps before `timer.configure`; no request can
   reach the overflow. Host test pins the clamp.
2. Death-jingle tail lifted one octave (E4,E4,C4 → E5,E5,C5 held) — all
   notes ≥ 523 Hz, comfortably above the floor; no in-tree pattern can
   trigger the clamp anymore (it remains as a guard).

**Lesson:** an 8-bit-duty LEDC tone from an 80 MHz APB cannot go below
~305 Hz; any melody that wants lower must transpose, not request. And a
HAL `.ok()` swallow hides this class of bug — configure errors are now
checked, println'd, and blogged (once-latched).

## Piezo instant-stop / verdict-on-arrival — 2026-10-22

User requirement: "playing must stop IMMEDIATELY when the tap is
removed; no lingering tone after a pause." Two lags removed from
`piezo::run`:

- Beat-boundary checking (up to ~320 ms tail) → every note/rest now
  `select`s its `Timer::after` against a field-change wait built on
  `FIELD_WAKER` (embassy_sync AtomicWaker) — removal cuts the sounding
  note within one scheduler tick.
- Deferred verdicts (held until field clear → played after removal =
  the "pause then lingering tone") → verdicts now play immediately on
  arrival and the measure is abandoned.

**embassy-sync 0.8 AtomicWaker subtleties (keeper):**

- There is NO `wait()` method — only `register(&Waker)` / `wake()`. An
  event-driven wait must be built with `core::future::poll_fn`
  (register, then check a state flag).
- A `wake()` with no registered waker is **dropped** (not latched).
  Closing the lost-wake window needs a two-sided handshake: writer does
  [update state] → [bump revision counter] → [wake]; waiter polls
  [register waker] → [compare revision]. Any interleaving is observed
  via counter or wake.
- `wake()` keeps the waker registered after firing (it re-stores it) —
  a stale registration only costs a spurious re-poll, never a miss.
- Put the revision compare INSIDE the poll_fn after register — that is
  what makes the handshake airtight; comparing before register re-opens
  the window.

**blog!/diag ring timing:** the 64-line drop-oldest ring flushes on
EVERY MQTT (re)connect (node.rs mqtt_runner publishes up to 12 lines,
drains overflow) — not boot-only. A `blog!` line is live at the next
connect/reconnect, max ~160 chars per line.

## Live MQTT log streaming (LOG_OUTBOUND) — 2026-10-22

User requirement: "all logging available through MQTT, no USB needed."
`blog!` now feeds TWO sinks from the ONE formatted line built in
`diag::imp::log_fmt`: the 64-line ring (pre-connect coverage, flushed at
every (re)connect) AND `diag::LOG_OUTBOUND` (16 slots,
`heapless::String<LOG_LINE_MAX>`, drop-on-full `try_send`), drained by
mqtt_runner's pump step 1 → QoS0 publish to `access/<id>/log`.

Keepers:

- **De-dup at connect:** a pre-connect line lands in ring AND channel.
  The connect path drain-DISCARDS LOG_OUTBOUND right before the ring
  flush (the ring owns pre-connect publishing) — otherwise every boot
  line double-publishes. The channel serves the connected pump only.
- **Send the ring's exact String.** LOG_OUTBOUND carries
  `String<LOG_LINE_MAX>` (160), not a wider type — `s.clone()` into the
  channel, zero re-formatting, one width const.
- **embassy-sync 0.8 channel API:** `try_receive()` returns
  `Result<T, TryReceiveError>` (use `.is_ok()`, NOT `.is_some()`), and
  `TrySendError` has ONLY the `Full` variant — a trailing `Err(_) => {}`
  arm in the existing drop-oldest match is unreachable (pre-existing
  warning, left as-is).
- **Host gate is `cargo test --lib`, not `cargo check --lib`:**
  embassy-sync is a dev-dep + target-dep only, so plain host check fails
  at piezo.rs (pre-existing) — tests pull dev-deps and pass.
- **blog! never printed to serial.** Call sites pair `println!` + `blog!`
  (macro is ring+channel only); serial behavior is untouched by
  conversions.
- **Conversion triage rule (event-rate only, ≤~1 Hz):** converted
  verdicts/GRANT/DENY, prov transitions, [prov-step] write steps, piezo
  play events, relay pulses, connectivity transitions, [pump hb] (30 s
  liveness — the remote starvation signal). Deliberately SKIPPED:
  `[mqtt-cycle]` (1 Hz churn), `[mqtt] rx` (OTA line-rate), APDU/spy hex
  traces, `[panic]` (CriticalSectionRawMutex try_send could deadlock if
  the panic holds the lock), ota `status()` lines (already live via
  STATUS_OUTBOUND → `access/<id>/ota/status`; blogging would
  double-publish).
