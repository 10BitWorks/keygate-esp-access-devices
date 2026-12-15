# Learnings: KeyGate Offline-First Reader

## Task 7: flash_dev.rs Shared Ownership (B2 — No Behavior Change)
- Extracted `FLASH` static mutex from `src/ota.rs` into `src/flash_dev.rs`.
- `flash_dev` owns the single `static FLASH: Mutex<CriticalSectionRawMutex, Option<FlashStorage<'static>>>` peripheral handle.
- Exposes paced flash primitives:
  - `erase_sector_paced(addr: u32)`: Erases exactly one 4 KiB sector under the mutex (upholds `ERASE_BATCH = 1` anti-WDT-starvation invariant).
  - `write_paced(addr: u32, data: &[u8])`: Chunks writes in <=1 KiB segments under the mutex with a 10 ms `Timer::after` yield between chunks.
  - `read(addr: u32, buf: &mut [u8])`: Unpaced reads under the mutex.
- `ota.rs` refactored to delegate to `flash_dev::*`:
  - `ota::init_flash` delegates to `flash_dev::init(flash)`.
  - `ota::current_seq` uses `flash_dev::read`.
  - `ota::on_data` uses `flash_dev::write_paced`.
  - `ota::erase_tick` uses `flash_dev::erase_sector_paced`.
  - `ota::on_end` uses `flash_dev::erase_sector_paced` and `flash_dev::write_paced`.
  - `ota::confirm_locked` locks `flash_dev::FLASH`.
  - Early boot-time probation operations (`boot_check`, `record_attempt`, `write_rollback`, and raw `confirm`) in `ota.rs` take `&mut FlashStorage<'static>` directly because early boot runs synchronously before board/RTOS init, avoiding timer dependency.
- Verification:
  - `cargo test --lib`: 101 tests passed (both baseline and post-refactor).
  - Binary sizes:
    - ESP32 release: text 749967 -> 751183 (+1216 bytes due to shared helper functions with alignment / out-of-bounds guards), data 17460 -> 17460 (0 delta), bss 179144 -> 179144 (0 delta).
    - ESP32-C6 release: builds cleanly (`Finished release profile in 10.74s`).

## Final S0 Git Commits (Atomic Sequence)
- `f1bfad7` refactor(ota): extract flash_dev driver with paced operations
- `f55ef5b` feat(store): keygate offline database partition and engine
- `3c04ef2` feat(diag): 64KB static ring buffer and non-destructive drain
- `aa75955` feat(tap): classification, tap decision engine, and exchange protocol
- `2c0a94e` feat(node): offline-first autonomous supervisor and connectivity alarms
- `ef9a05d` feat(scripts): add production push guard and update docs
- 2026-11-04 WAL flush unwedge: outbox head with tap_seq=0 or payload_len<18 skips via ack_up_to(rec.tap_seq.max(1)) rate-limited 1/60s, idle flush scan backs off to 1Hz, and ack watermark clamps to min(next_tap_seq).
- 2026-11-04 tag_debounce decoupling: `TagObservation::from_tag_info` accepts raw slices/scalars instead of bin-only `nfc::TagInfo`, allowing dual compilation in lib and bin crates without feature gating.
- 2026-11-11 tap debounce commit unwedge: debounce exhaustion branches preserve evaluated context and fall through to single shared post-loop commit point, guaranteeing WAL record append, seq consumption, and audit reporting.
- 2026-11-13 outbox consult ack watermark unwedge: consult-verdict acks (matched == true) skip store.ack_up_to, ensuring online tap consults do not orphan preceding un-flushed offline WAL records.



