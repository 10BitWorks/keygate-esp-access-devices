//! Buffered diagnostic log.
//!
//! Important node events (session deaths, supervisor recoveries, WiFi state,
//! NFC health) are mirrored into a bounded ring. Draining over MQTT is
//! non-destructive (snapshot cursor) to `keygate/v2/{device_id}/diag` (QoS0)
//! via the `keygate/v2/{device_id}/diag/drain` trigger or the reconnect flush,
//! so the broker-side observer sees logs from *before* and *during* disconnects —
//! no serial required. The queue is drop-oldest: a diagnostic must never
//! block or grow unbounded.
//!
//! While connected, the same lines ALSO stream live: `log_fmt` pushes the
//! formatted line into [`LOG_OUTBOUND`] and the MQTT pump publishes lines
//! to `access/{device_id}/log` (see node.rs). The live channel is
//! drop-on-full — the ring still holds every line for the next drain,
//! so a dropped live copy only costs immediacy, never the log.

use core::sync::atomic::AtomicU32;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;

/// Routing tier for diagnostic log calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTier {
    /// Serial UART ONLY. For loop-rate lines (>~1 Hz, e.g. [mqtt-cycle], [pump hb],
    /// [mqtt] rx, APDU/spy hex traces). Never touches the ring or live MQTT channel.
    SerialOnly,
    /// Default tier: Serial UART + Ring buffer + Live MQTT stream.
    Ring,
}

/// Max characters per buffered line (silently truncated past that).
/// 192 B on xtensa-esp32 (contingency R2), 256 B on all other targets.
#[cfg(target_arch = "xtensa")]
pub const LOG_LINE_MAX: usize = 192;
#[cfg(not(target_arch = "xtensa"))]
pub const LOG_LINE_MAX: usize = 256;
/// Ring capacity in lines.
///
/// 128 × ~204 B ≈ 26 KiB static on xtensa-esp32; 256 × ~260 B ≈ 65 KiB on
/// all other targets (C6 has DRAM to spare).
///
/// INCIDENT ef9a05d (2026-10-29, production door, first boot): with 256
/// lines the xtensa `.bss` grew so large that the linker-residual main
/// stack (esp-hal's `stack.x` pins `_stack_start` at dram_seg end; the
/// stack is whatever remains after `.data`+`.bss` = 188.3 KiB of the
/// 192 KiB dram_seg) collapsed to 3,756 B. esp-rtos runs the ENTIRE app
/// on that stack, and the early-boot probation flash op overflowed it
/// onto the DBREAK stack-guard watchpoint → "Detected a write to the
/// stack guard value on ProCpu" boot-panic loop. 128 lines frees 26 KiB
/// (stack ≈ 29.9 KiB). Do NOT raise this on xtensa without re-checking
/// the linked stack size — the boot banner logs it (`main stack: N B`).
#[cfg(target_arch = "xtensa")]
pub const QUEUE_CAP: usize = 128;
#[cfg(not(target_arch = "xtensa"))]
pub const QUEUE_CAP: usize = 256;
/// Live-stream channel capacity in lines (drained every MQTT pump pass,
/// which is bounded to ≥100 ms — bursts self-limit).
pub const LOG_OUTBOUND_CAPACITY: usize = 16;

/// Entry stored inside the static ring buffer.
#[derive(Clone)]
pub struct RingEntry {
    pub seq: u32,
    pub text: heapless::String<LOG_LINE_MAX>,
}

/// Fixed-capacity static ring buffer with drop-oldest overwrite on full.
pub struct LogRing {
    entries: [Option<RingEntry>; QUEUE_CAP],
    head: usize,
    count: usize,
}

/// Compile-time budget: the static ring must never again squeeze the
/// xtensa main stack (incident ef9a05d — see [`QUEUE_CAP`]). 32 KiB ceiling.
#[cfg(target_arch = "xtensa")]
const _: () = assert!(core::mem::size_of::<LogRing>() <= 32 * 1024);

impl LogRing {
    pub const fn new() -> Self {
        const NONE_ENTRY: Option<RingEntry> = None;
        Self {
            entries: [NONE_ENTRY; QUEUE_CAP],
            head: 0,
            count: 0,
        }
    }

    /// Push a line into the ring. Drops the oldest entry on full (advances head).
    pub fn push(&mut self, seq: u32, text: heapless::String<LOG_LINE_MAX>) {
        let entry = RingEntry { seq, text };
        if self.count < QUEUE_CAP {
            let idx = (self.head + self.count) % QUEUE_CAP;
            self.entries[idx] = Some(entry);
            self.count += 1;
        } else {
            // Full: displace oldest at self.head and advance head
            self.entries[self.head] = Some(entry);
            self.head = (self.head + 1) % QUEUE_CAP;
        }
    }

    /// Number of active lines stored in the ring.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns true if empty.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Read entry at logical offset (0 = oldest).
    pub fn get(&self, offset: usize) -> Option<&RingEntry> {
        if offset >= self.count {
            None
        } else {
            let idx = (self.head + offset) % QUEUE_CAP;
            self.entries[idx].as_ref()
        }
    }
}

/// Cursor for non-destructive snapshot drain over the whole ring.
#[derive(Clone, Copy, Debug)]
pub struct DrainCursor {
    /// Next logical line offset (0..snap_count) to send.
    pub next_offset: usize,
    /// Total count captured when snapshot was initiated.
    pub snap_count: usize,
    /// Starting sequence number of the snapshot.
    pub start_seq: u32,
}

impl DrainCursor {
    pub const fn idle() -> Self {
        Self {
            next_offset: 0,
            snap_count: 0,
            start_seq: 0,
        }
    }

    pub fn is_active(&self) -> bool {
        self.next_offset < self.snap_count
    }
}

/// Global monotonic sequence counter for ring entries.
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

/// The static 64 KiB ring buffer protected by CriticalSection mutex.
pub static RING: Mutex<CriticalSectionRawMutex, LogRing> = Mutex::new(LogRing::new());

/// Live diagnostic stream to the broker, drained by the MQTT pump loop.
pub static LOG_OUTBOUND: Channel<CriticalSectionRawMutex, heapless::String<LOG_LINE_MAX>, LOG_OUTBOUND_CAPACITY> =
    Channel::new();

#[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
pub(crate) mod imp {
    use super::{DrainCursor, LogTier, LOG_LINE_MAX, LOG_OUTBOUND, NEXT_SEQ, QUEUE_CAP, RING};
    use core::fmt::Write as _;
    use core::sync::atomic::Ordering;
    use embassy_time::Instant;
    use esp_println::println;

    pub fn log_fmt(tier: LogTier, args: core::fmt::Arguments<'_>) {
        // 1. Serial UART output for ALL tiers (preserves serial fidelity)
        println!("{}", args);

        if tier == LogTier::SerialOnly {
            return;
        }

        // 2. Format string with timestamp prefix for Ring & Outbound
        let mut s = heapless::String::<LOG_LINE_MAX>::new();
        let _ = core::write!(s, "{} ", Instant::now().as_millis());
        let _ = core::write!(s, "{}", args);

        // 3. Live stream: try_send only, drop silently on full
        let _ = LOG_OUTBOUND.try_send(s.clone());

        // 4. Bounded static ring (drop-oldest, replaces bug with genuine push)
        let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return, // In interrupt or contention; drop safely
        };
        ring.push(seq, s);
    }

    /// Snapshot the ring state for a non-destructive drain.
    pub fn snapshot_drain() -> DrainCursor {
        let ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return DrainCursor::idle(),
        };
        let count = ring.len();
        let start_seq = if count > 0 {
            ring.get(0).map_or(0, |e| e.seq)
        } else {
            0
        };
        DrainCursor {
            next_offset: 0,
            snap_count: count,
            start_seq,
        }
    }

    /// Fetch next seq-tagged line from the snapshot without mutating the ring.
    pub fn get_drain_line(cursor: &mut DrainCursor) -> Option<heapless::String<LOG_LINE_MAX>> {
        if cursor.next_offset >= cursor.snap_count {
            return None;
        }
        let ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return None,
        };
        let entry = ring.get(cursor.next_offset)?;
        cursor.next_offset += 1;

        let mut out = heapless::String::<LOG_LINE_MAX>::new();
        // Seq-tagged format: "[seq] text"
        let _ = core::write!(out, "[{}] {}", entry.seq, entry.text.as_str());
        Some(out)
    }

    /// Fetch up to `limit` entries non-destructively for reconnect flush without pop/discard.
    pub fn get_recent_lines<const N: usize>(limit: usize) -> heapless::Vec<heapless::String<LOG_LINE_MAX>, N> {
        let mut vec = heapless::Vec::new();
        let ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return vec,
        };
        let count = ring.len();
        let take = count.min(limit).min(N);
        let start = count.saturating_sub(take);
        for i in start..count {
            if let Some(e) = ring.get(i) {
                let _ = vec.push(e.text.clone());
            }
        }
        vec
    }

    /// Take the oldest buffered line, if any (retained for backward compatibility).
    pub fn pop() -> Option<heapless::String<LOG_LINE_MAX>> {
        let mut ring = RING.try_lock().ok()?;
        if ring.is_empty() {
            None
        } else {
            let head = ring.head;
            let entry = ring.entries[head].take()?;
            ring.head = (head + 1) % QUEUE_CAP;
            ring.count -= 1;
            Some(entry.text)
        }
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "xtensa")))]
pub(crate) mod imp {
    use super::{DrainCursor, LogTier, LOG_LINE_MAX, LOG_OUTBOUND, NEXT_SEQ, QUEUE_CAP, RING};
    use core::fmt::Write as _;

    pub fn log_fmt(tier: LogTier, args: core::fmt::Arguments<'_>) {
        if tier == LogTier::SerialOnly {
            return;
        }

        let mut s = heapless::String::<LOG_LINE_MAX>::new();
        let _ = core::write!(s, "0 ");
        let _ = core::write!(s, "{}", args);

        let _ = LOG_OUTBOUND.try_send(s.clone());

        let seq = NEXT_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        ring.push(seq, s);
    }

    pub fn snapshot_drain() -> DrainCursor {
        let ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return DrainCursor::idle(),
        };
        let count = ring.len();
        let start_seq = if count > 0 {
            ring.get(0).map_or(0, |e| e.seq)
        } else {
            0
        };
        DrainCursor {
            next_offset: 0,
            snap_count: count,
            start_seq,
        }
    }

    pub fn get_drain_line(cursor: &mut DrainCursor) -> Option<heapless::String<LOG_LINE_MAX>> {
        if cursor.next_offset >= cursor.snap_count {
            return None;
        }
        let ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return None,
        };
        let entry = ring.get(cursor.next_offset)?;
        cursor.next_offset += 1;

        let mut out = heapless::String::<LOG_LINE_MAX>::new();
        let _ = core::write!(out, "[{}] {}", entry.seq, entry.text.as_str());
        Some(out)
    }

    pub fn get_recent_lines<const N: usize>(limit: usize) -> heapless::Vec<heapless::String<LOG_LINE_MAX>, N> {
        let mut vec = heapless::Vec::new();
        let ring = match RING.try_lock() {
            Ok(guard) => guard,
            Err(_) => return vec,
        };
        let count = ring.len();
        let take = count.min(limit).min(N);
        let start = count.saturating_sub(take);
        for i in start..count {
            if let Some(e) = ring.get(i) {
                let _ = vec.push(e.text.clone());
            }
        }
        vec
    }

    pub fn pop() -> Option<heapless::String<LOG_LINE_MAX>> {
        let mut ring = RING.try_lock().ok()?;
        if ring.is_empty() {
            None
        } else {
            let head = ring.head;
            let entry = ring.entries[head].take()?;
            ring.head = (head + 1) % QUEUE_CAP;
            ring.count -= 1;
            Some(entry.text)
        }
    }
}

/// Unified diagnostic logging macro.
/// Defaults to LogTier::Ring (Serial + Ring + Live MQTT).
#[macro_export]
macro_rules! blog {
    ($($arg:tt)*) => {
        $crate::diag::imp::log_fmt($crate::diag::LogTier::Ring, format_args!($($arg)*))
    };
}

/// Log to Serial UART only (no ring, no MQTT).
/// Use for loop-rate lines (>~1 Hz, e.g. [mqtt-cycle], [pump hb], APDU/spy hex traces).
#[macro_export]
macro_rules! blog_serial {
    ($($arg:tt)*) => {
        $crate::diag::imp::log_fmt($crate::diag::LogTier::SerialOnly, format_args!($($arg)*))
    };
}

/// Snapshot the ring state for a non-destructive drain.
pub fn snapshot_drain() -> DrainCursor {
    imp::snapshot_drain()
}

/// Read next seq-tagged line from the drain cursor.
pub fn get_drain_line(cursor: &mut DrainCursor) -> Option<heapless::String<LOG_LINE_MAX>> {
    imp::get_drain_line(cursor)
}

/// Get up to `limit` recent lines without mutating or popping the ring.
pub fn get_recent_lines<const N: usize>(limit: usize) -> heapless::Vec<heapless::String<LOG_LINE_MAX>, N> {
    imp::get_recent_lines::<N>(limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write as _;
    use embassy_sync::channel::TrySendError;

    #[test]
    fn log_outbound_drops_on_full_and_drains_fifo() {
        // Drain any leftover messages in LOG_OUTBOUND from parallel tests
        while LOG_OUTBOUND.try_receive().is_ok() {}

        for slot in 0..LOG_OUTBOUND_CAPACITY {
            let mut s = heapless::String::<LOG_LINE_MAX>::new();
            let _ = write!(s, "line {slot}");
            LOG_OUTBOUND
                .try_send(s)
                .unwrap_or_else(|_| panic!("slot {slot} should accept"));
        }

        let mut extra = heapless::String::<LOG_LINE_MAX>::new();
        let _ = write!(extra, "overflow");
        let overflow = LOG_OUTBOUND.try_send(extra);
        assert!(
            matches!(&overflow, Err(TrySendError::Full(s)) if s.as_str() == "overflow"),
            "try_send past capacity must drop with Full, got {overflow:?}"
        );

        for slot in 0..LOG_OUTBOUND_CAPACITY {
            let line = LOG_OUTBOUND.try_receive().expect("fifo drain");
            let mut expect = heapless::String::<LOG_LINE_MAX>::new();
            let _ = write!(expect, "line {slot}");
            assert_eq!(line.as_str(), expect.as_str());
        }
        assert!(
            LOG_OUTBOUND.try_receive().is_err(),
            "channel must be empty after the drain"
        );
    }

    #[test]
    fn ring_overflow_pushes_displaced_line_and_preserves_newest() {
        let mut ring = LogRing::new();

        // Fill ring to capacity (256 lines)
        for i in 0..QUEUE_CAP {
            let mut s = heapless::String::<LOG_LINE_MAX>::new();
            let _ = write!(s, "line-{i}");
            ring.push(i as u32, s);
        }
        assert_eq!(ring.len(), QUEUE_CAP);
        assert_eq!(ring.get(0).unwrap().text.as_str(), "line-0");
        assert_eq!(ring.get(QUEUE_CAP - 1).unwrap().text.as_str(), "line-255");

        // Push 10 more lines to trigger overflow/wrap
        for i in QUEUE_CAP..(QUEUE_CAP + 10) {
            let mut s = heapless::String::<LOG_LINE_MAX>::new();
            let _ = write!(s, "line-{i}");
            ring.push(i as u32, s);
        }

        // Capacity remains exactly QUEUE_CAP
        assert_eq!(ring.len(), QUEUE_CAP);

        // Oldest 10 lines (0..9) were dropped, line-10 is now at offset 0
        assert_eq!(ring.get(0).unwrap().text.as_str(), "line-10");
        assert_eq!(ring.get(0).unwrap().seq, 10);

        // The newest line (line-265) is at index 255 and NOT an empty string (fixes the bug!)
        assert_eq!(ring.get(QUEUE_CAP - 1).unwrap().text.as_str(), "line-265");
        assert_eq!(ring.get(QUEUE_CAP - 1).unwrap().seq, 265);

        // Check no empty strings anywhere in the ring
        for i in 0..QUEUE_CAP {
            let entry = ring.get(i).expect("entry must exist");
            assert!(!entry.text.is_empty(), "entry {i} must not be empty string");
        }
    }

    #[test]
    fn non_destructive_drain_snapshot_preserves_ring_and_yields_seq_tagged() {
        let mut ring = LogRing::new();
        for i in 1..=5 {
            let mut s = heapless::String::<LOG_LINE_MAX>::new();
            let _ = write!(s, "event-{i}");
            ring.push(i, s);
        }

        // Test non-mutation by simulating cursor walk over ring
        let count = ring.len();
        assert_eq!(count, 5);

        let mut cursor = DrainCursor {
            next_offset: 0,
            snap_count: count,
            start_seq: ring.get(0).unwrap().seq,
        };

        let mut drained_lines = heapless::Vec::<heapless::String<LOG_LINE_MAX>, 8>::new();
        while cursor.next_offset < cursor.snap_count {
            let entry = ring.get(cursor.next_offset).unwrap();
            cursor.next_offset += 1;
            let mut line = heapless::String::<LOG_LINE_MAX>::new();
            let _ = write!(line, "[{}] {}", entry.seq, entry.text.as_str());
            let _ = drained_lines.push(line);
        }

        assert_eq!(drained_lines.len(), 5);
        assert_eq!(drained_lines[0].as_str(), "[1] event-1");
        assert_eq!(drained_lines[4].as_str(), "[5] event-5");

        // The ring still has 5 entries (NOT emptied or popped!)
        assert_eq!(ring.len(), 5);
        assert_eq!(ring.get(0).unwrap().text.as_str(), "event-1");
    }

    #[test]
    fn line_truncation_at_256_bytes() {
        let mut s = heapless::String::<LOG_LINE_MAX>::new();
        for _ in 0..300 {
            let _ = s.push('a');
        }
        assert_eq!(s.len(), 256);
        assert_eq!(LOG_LINE_MAX, 256);
    }

    #[test]
    fn tier_routing_serial_only_never_enters_ring() {
        // Reset or check ring count via imp::log_fmt
        let initial_len = RING.try_lock().map(|r| r.len()).unwrap_or(0);

        imp::log_fmt(LogTier::SerialOnly, format_args!("serial-only loop line"));
        let after_serial = RING.try_lock().map(|r| r.len()).unwrap_or(0);
        assert_eq!(initial_len, after_serial, "SerialOnly must not enter ring");

        imp::log_fmt(LogTier::Ring, format_args!("ring line"));
        let after_ring = RING.try_lock().map(|r| r.len()).unwrap_or(0);
        assert_eq!(after_ring, initial_len + 1, "Ring tier must enter ring");
    }
}
