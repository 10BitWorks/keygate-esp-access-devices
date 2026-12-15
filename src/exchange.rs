//! Chip-agnostic v2 MQTT exchange protocol & codec client (Plan D2, D3, D4, D8).
//!
//! Provides pure, host-testable primitives for:
//! 1. Tap payload building (`keygate/v2/{id}/tap` consult or outcome, `keygate/v2/{id}/report` final outcome).
//! 2. Ack parsing + correlation (`keygate/v2/{id}/ack`):
//!    - `tap_id` correlation matching pending consult.
//!    - Counter floor adoption: `max(cached, counter_floor)`.
//!    - Entry parsing and time update for `TimeAnchor`.
//! 3. Chunked binary sync assembler (`keygate/v2/{id}/sync`):
//!    - Magic `0x4B47`, `chunk` / `of` u16s, 20-byte entries, CRC-32 trailer.
//!    - Apply ONLY when final chunk CRC validates AND `roster_gen` matches expected.
//!    - 30-second timeout discards partial sync sequence.
//! 4. Commissioning payload parser (`keygate/v2/{id}/commission`):
//!    - `{key_version, master_hex}` -> dual-master rotation persistence.
//! 5. Hello builder (`keygate/v2/{id}/hello`):
//!    - `{roster_gen, key_versions[], outbox_depth, time_uncertain, git_sha}`.
//! 6. Authoritative flip handler:
//!    - `{"authoritative": true}` -> flips store header flag.
//! 7. Divergence formatter for ring log.

#![allow(dead_code)]

use core::fmt::Write;
use heapless::{String, Vec};
use crate::keygate_store::{crc32, MasterKey, RosterEntry, ROSTER_ENTRY_SIZE};
use crate::tap_decision::{Decision, FLAG_EXPIRY_ABSENT, FLAG_REVOKED};

/// Wire format magic for sync chunks: "KG" = 0x4B47
pub const SYNC_MAGIC: u16 = 0x4B47;
pub const SYNC_HEADER_SIZE: usize = 14;
pub const SYNC_TRAILER_SIZE: usize = 4;
pub const MIN_CHUNK_SIZE: usize = SYNC_HEADER_SIZE + SYNC_TRAILER_SIZE;
pub const MAX_ENTRIES_PER_CHUNK: usize = 36;
pub const MAX_CHUNK_PAYLOAD_SIZE: usize = SYNC_HEADER_SIZE + (MAX_ENTRIES_PER_CHUNK * ROSTER_ENTRY_SIZE) + SYNC_TRAILER_SIZE; // 738 bytes
pub const SYNC_TIMEOUT_MS: u64 = 30_000;

/// Errors in exchange encoding/decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    BufferOverflow,
    InvalidJson,
    InvalidHex,
    MissingField,
    InvalidChunk(&'static str),
}

/// Helper to write bytes as lowercase hex.
fn write_hex_lower<W: Write>(w: &mut W, bytes: &[u8]) -> Result<(), core::fmt::Error> {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let hi = HEX_CHARS[(b >> 4) as usize] as char;
        let lo = HEX_CHARS[(b & 0x0f) as usize] as char;
        w.write_char(hi)?;
        w.write_char(lo)?;
    }
    Ok(())
}

/// Decode lowercase/uppercase hex string to byte array.
pub fn hex_decode(hex: &str, out: &mut [u8]) -> Result<(), ExchangeError> {
    let b = hex.as_bytes();
    if b.len() != out.len() * 2 {
        return Err(ExchangeError::InvalidHex);
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = nib(b[2 * i]).ok_or(ExchangeError::InvalidHex)?;
        let lo = nib(b[2 * i + 1]).ok_or(ExchangeError::InvalidHex)?;
        *byte = (hi << 4) | lo;
    }
    Ok(())
}

// ============================================================================
// 1. Hello Payload Builder
// ============================================================================

/// Build `keygate/v2/{id}/hello` JSON payload:
/// `{"roster_gen":<u64>,"key_versions":[...],"outbox_depth":<u64>,"time_uncertain":<bool>,"git_sha":"<str>"}`
pub fn build_hello_json(
    roster_gen: u64,
    key_versions: &[u32],
    outbox_depth: u64,
    time_uncertain: bool,
    git_sha: &str,
    out: &mut String<256>,
) -> Result<(), ExchangeError> {
    out.clear();
    write!(
        out,
        "{{\"roster_gen\":{},\"key_versions\":[",
        roster_gen
    )
    .map_err(|_| ExchangeError::BufferOverflow)?;

    for (i, &v) in key_versions.iter().enumerate() {
        if i > 0 {
            out.push(',').map_err(|_| ExchangeError::BufferOverflow)?;
        }
        write!(out, "{}", v).map_err(|_| ExchangeError::BufferOverflow)?;
    }

    write!(
        out,
        "],\"outbox_depth\":{},\"time_uncertain\":{},\"git_sha\":\"",
        outbox_depth,
        if time_uncertain { "true" } else { "false" }
    )
    .map_err(|_| ExchangeError::BufferOverflow)?;

    out.push_str(git_sha)
        .map_err(|_| ExchangeError::BufferOverflow)?;
    out.push_str("\"}")
        .map_err(|_| ExchangeError::BufferOverflow)?;

    Ok(())
}

// ============================================================================
// 2. Tap / Report Payload Builder
// ============================================================================

/// Build `keygate/v2/{id}/tap` or `report` JSON payload.
/// Format (D2):
/// `{"tap_id":"<id>","uid":"<uid>","counter":<ctr>,"cmac":"<cmac>","decision":<null|"granted"|"denied">,"reason":<null|"string">,"key_version":<null|num>}`
pub fn build_tap_payload(
    tap_id: &str,
    uid: &[u8; 7],
    counter: u32,
    cmac: &[u8; 8],
    decision: Option<Decision>,
    reason: Option<&str>,
    key_version: Option<u32>,
    out: &mut String<256>,
) -> Result<(), ExchangeError> {
    out.clear();
    write!(
        out,
        "{{\"tap_id\":\"{}\",\"uid\":\"",
        tap_id
    )
    .map_err(|_| ExchangeError::BufferOverflow)?;

    write_hex_lower(out, uid).map_err(|_| ExchangeError::BufferOverflow)?;

    write!(out, "\",\"counter\":{},\"cmac\":\"", counter)
        .map_err(|_| ExchangeError::BufferOverflow)?;

    write_hex_lower(out, cmac).map_err(|_| ExchangeError::BufferOverflow)?;
    out.push_str("\",\"decision\":")
        .map_err(|_| ExchangeError::BufferOverflow)?;

    match decision {
        Some(Decision::Grant) => out.push_str("\"granted\"").map_err(|_| ExchangeError::BufferOverflow)?,
        Some(Decision::Deny) => out.push_str("\"denied\"").map_err(|_| ExchangeError::BufferOverflow)?,
        None => out.push_str("null").map_err(|_| ExchangeError::BufferOverflow)?,
    }

    out.push_str(",\"reason\":")
        .map_err(|_| ExchangeError::BufferOverflow)?;
    match reason {
        Some(r) => {
            write!(out, "\"{}\"", r).map_err(|_| ExchangeError::BufferOverflow)?;
        }
        None => out.push_str("null").map_err(|_| ExchangeError::BufferOverflow)?,
    }

    out.push_str(",\"key_version\":")
        .map_err(|_| ExchangeError::BufferOverflow)?;
    match key_version {
        Some(kv) => write!(out, "{}", kv).map_err(|_| ExchangeError::BufferOverflow)?,
        None => out.push_str("null").map_err(|_| ExchangeError::BufferOverflow)?,
    }

    out.push('}').map_err(|_| ExchangeError::BufferOverflow)?;
    Ok(())
}

// ============================================================================
// 3. Ack Parser & Correlator
// ============================================================================

/// Parsed Ack payload matching verifier's `V2AckPayload`:
/// `{tap_id, entry, counter_floor, time_s, seq_floor?}`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckPayload {
    pub tap_id: String<32>,
    pub entry: Option<RosterEntry>,
    pub counter_floor: u64,
    pub time_s: u32,
    /// Highest tap sequence the verifier has recorded for this device
    /// (0.6.3+). `None` on older verifiers.
    pub seq_floor: Option<u64>,
}

/// Parse `keygate/v2/{id}/ack` JSON payload.
pub fn parse_ack_json(payload: &[u8]) -> Result<AckPayload, ExchangeError> {
    #[derive(serde::Deserialize)]
    struct WireAck<'a> {
        tap_id: &'a str,
        entry: Option<WireAckEntry<'a>>,
        counter_floor: u64,
        time_s: u32,
        #[serde(default)]
        seq_floor: Option<u64>,
    }

    #[derive(serde::Deserialize)]
    struct WireAckEntry<'a> {
        uid: &'a str,
        status: &'a str,
        active_until: Option<&'a str>,
        key_version: i64,
        entry_gen: i64,
        global_counter: i64,
    }

    let (wire, _) = serde_json_core::from_slice::<WireAck>(payload)
        .map_err(|_| ExchangeError::InvalidJson)?;

    let mut tap_id_str = String::<32>::new();
    tap_id_str.push_str(wire.tap_id).map_err(|_| ExchangeError::BufferOverflow)?;

    let entry = if let Some(e) = wire.entry {
        let mut uid = [0u8; 7];
        hex_decode(e.uid, &mut uid)?;

        // Map status and active_until into flags & expiry_epoch
        let mut flags: u8 = 0;
        if e.status != "active" {
            flags |= FLAG_REVOKED;
        }

        let expiry_epoch = if let Some(ts) = e.active_until {
            parse_rfc3339_epoch(ts).unwrap_or(0)
        } else {
            flags |= FLAG_EXPIRY_ABSENT;
            0
        };

        Some(RosterEntry {
            uid,
            counter: (e.global_counter.max(0) as u32) & 0x00FF_FFFF,
            expiry_epoch,
            key_version: e.key_version as u8,
            entry_gen: e.entry_gen as u32,
            flags,
        })
    } else {
        None
    };

    Ok(AckPayload {
        tap_id: tap_id_str,
        entry,
        counter_floor: wire.counter_floor,
        time_s: wire.time_s,
        seq_floor: wire.seq_floor,
    })
}

/// Simple RFC3339 timestamp parser (`YYYY-MM-DDTHH:MM:SSZ`) to epoch seconds.
pub fn parse_rfc3339_epoch(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    // "2026-11-01T00:00:00Z"
    let parse4 = |o: usize| -> Option<u32> {
        let mut n = 0u32;
        for i in 0..4 {
            let c = b[o + i];
            if !c.is_ascii_digit() {
                return None;
            }
            n = n * 10 + (c - b'0') as u32;
        }
        Some(n)
    };
    let parse2 = |o: usize| -> Option<u32> {
        let c1 = b[o];
        let c2 = b[o + 1];
        if !c1.is_ascii_digit() || !c2.is_ascii_digit() {
            return None;
        }
        Some(((c1 - b'0') as u32) * 10 + (c2 - b'0') as u32)
    };

    let year = parse4(0)?;
    let month = parse2(5)?;
    let day = parse2(8)?;
    let hour = parse2(11)?;
    let min = parse2(14)?;
    let sec = parse2(17)?;

    if year < 1970 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59 {
        return None;
    }

    // Cumulative days before each month in a non-leap year
    const DAYS_BEFORE_MONTH: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

    let is_leap = |y: u32| (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);

    let mut days = (year - 1970) * 365;
    // Add leap days between 1970 and year
    for y in 1970..year {
        if is_leap(y) {
            days += 1;
        }
    }

    days += DAYS_BEFORE_MONTH[(month - 1) as usize];
    if month > 2 && is_leap(year) {
        days += 1;
    }
    days += day - 1;

    let total_secs = days * 86400 + hour * 3600 + min * 60 + sec;
    Some(total_secs)
}

/// Adopt ack counter floor: returns `max(cached, floor)`.
pub fn adopt_counter_floor(cached: u32, floor: u64) -> u32 {
    let floor_u32 = (floor as u32) & 0x00FF_FFFF;
    cached.max(floor_u32)
}

// ============================================================================
// 4. Commission Payload Parser
// ============================================================================

/// Commissioning message payload from verifier:
/// `{"key_version": 1, "master_hex": "..."}`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommissionPayload {
    pub key_version: u32,
    pub master_key: [u8; 16],
}

/// Parse commission JSON message.
pub fn parse_commission_json(payload: &[u8]) -> Result<CommissionPayload, ExchangeError> {
    #[derive(serde::Deserialize)]
    struct WireCommission<'a> {
        key_version: u32,
        master_hex: &'a str,
    }

    let (wire, _) = serde_json_core::from_slice::<WireCommission>(payload)
        .map_err(|_| ExchangeError::InvalidJson)?;

    let mut master_key = [0u8; 16];
    hex_decode(wire.master_hex, &mut master_key)?;

    Ok(CommissionPayload {
        key_version: wire.key_version,
        master_key,
    })
}

/// Apply received commission key to existing dual-master cache.
/// Cache has 2 slots: masters[0] (active/primary) and masters[1] (fallback).
pub fn apply_commission_key(
    masters: &mut [MasterKey; 2],
    comm: &CommissionPayload,
) -> bool {
    // If version is already present, update key if needed
    for m in masters.iter_mut() {
        if m.version == comm.key_version {
            m.key = comm.master_key;
            return true;
        }
    }

    // New version: shift current primary to fallback (masters[1]), set masters[0] = new
    masters[1] = masters[0];
    masters[0] = MasterKey {
        key: comm.master_key,
        version: comm.key_version,
    };
    true
}

// ============================================================================
// 5. Authoritative Flip Handler
// ============================================================================

/// Parse authoritative flip payload: `{"authoritative": true}`
pub fn parse_authoritative_flip(payload: &[u8]) -> Option<bool> {
    #[derive(serde::Deserialize)]
    struct Flip {
        authoritative: bool,
    }
    serde_json_core::from_slice::<Flip>(payload).ok().map(|(f, _)| f.authoritative)
}

// ============================================================================
// 6. Chunked Sync Assembler
// ============================================================================

/// Chunk header:
/// `[magic u16][roster_gen u64][chunk u16][of u16]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncChunkHeader {
    pub magic: u16,
    pub roster_gen: u64,
    pub chunk: u16,
    pub of: u16,
}

/// Sync chunk parsed view.
pub struct ParsedSyncChunk<'a> {
    pub header: SyncChunkHeader,
    pub entries_bytes: &'a [u8],
    pub stored_crc: u32,
    pub calculated_crc: u32,
}

/// Parse a raw sync chunk.
pub fn parse_sync_chunk(bytes: &[u8]) -> Result<ParsedSyncChunk<'_>, ExchangeError> {
    if bytes.len() < MIN_CHUNK_SIZE {
        return Err(ExchangeError::InvalidChunk("truncated"));
    }
    let magic = u16::from_le_bytes(bytes[0..2].try_into().unwrap());
    if magic != SYNC_MAGIC {
        return Err(ExchangeError::InvalidChunk("bad magic"));
    }
    let roster_gen = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
    let chunk = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    let of = u16::from_le_bytes(bytes[12..14].try_into().unwrap());

    if of == 0 || chunk >= of {
        return Err(ExchangeError::InvalidChunk("invalid chunk/of"));
    }

    let payload_len = bytes.len() - SYNC_HEADER_SIZE - SYNC_TRAILER_SIZE;
    if payload_len % ROSTER_ENTRY_SIZE != 0 {
        return Err(ExchangeError::InvalidChunk("misaligned entries"));
    }

    let entries_bytes = &bytes[SYNC_HEADER_SIZE..SYNC_HEADER_SIZE + payload_len];
    let crc_offset = bytes.len() - SYNC_TRAILER_SIZE;
    let stored_crc = u32::from_le_bytes(bytes[crc_offset..bytes.len()].try_into().unwrap());
    let calculated_crc = crc32(&bytes[0..crc_offset]);

    if stored_crc != calculated_crc {
        return Err(ExchangeError::InvalidChunk("crc mismatch"));
    }

    Ok(ParsedSyncChunk {
        header: SyncChunkHeader {
            magic,
            roster_gen,
            chunk,
            of,
        },
        entries_bytes,
        stored_crc,
        calculated_crc,
    })
}

/// Sync chunk assembly state machine (Plan D8).
///
/// Rules:
/// - Chunks arrive 0..of-1.
/// - Apply ONLY when final chunk's CRC validates AND roster_gen matches expected.
/// - 30-second timeout discards partial sequence.
/// - Buffers up to MAX_SYNC_ENTRIES (default 256 entries in memory or streamed).
pub struct SyncAssembler<const MAX_ENTRIES: usize = 256> {
    expected_gen: u64,
    current_gen: u64,
    total_chunks: u16,
    received_chunks: u16,
    last_chunk_ts_ms: u64,
    entries: Vec<RosterEntry, MAX_ENTRIES>,
    is_active: bool,
}

impl<const MAX_ENTRIES: usize> SyncAssembler<MAX_ENTRIES> {
    pub fn new() -> Self {
        Self {
            expected_gen: 0,
            current_gen: 0,
            total_chunks: 0,
            received_chunks: 0,
            last_chunk_ts_ms: 0,
            entries: Vec::new(),
            is_active: false,
        }
    }

    pub fn set_expected_gen(&mut self, expected_gen: u64) {
        self.expected_gen = expected_gen;
    }

    pub fn is_active(&self) -> bool {
        self.is_active
    }

    pub fn current_gen(&self) -> u64 {
        self.current_gen
    }

    pub fn reset(&mut self) {
        self.is_active = false;
        self.current_gen = 0;
        self.total_chunks = 0;
        self.received_chunks = 0;
        self.last_chunk_ts_ms = 0;
        self.entries.clear();
    }

    /// Ingest a chunk at `now_ms`.
    /// Returns `Ok(Some((roster_gen, &[RosterEntry])))` when the entire snapshot is complete and verified!
    pub fn ingest_chunk(
        &mut self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Option<(u64, &[RosterEntry])>, ExchangeError> {
        // Check 30s timeout on partial accumulation
        if self.is_active && now_ms.saturating_sub(self.last_chunk_ts_ms) > SYNC_TIMEOUT_MS {
            self.reset();
        }

        let parsed = parse_sync_chunk(bytes)?;

        // Roster gen match check: if expected_gen is set (>0), it must match
        if self.expected_gen > 0 && parsed.header.roster_gen != self.expected_gen {
            self.reset();
            return Err(ExchangeError::InvalidChunk("gen mismatch with hello echo"));
        }

        if !self.is_active {
            // First chunk must be chunk 0
            if parsed.header.chunk != 0 {
                return Err(ExchangeError::InvalidChunk("first chunk not 0"));
            }
            self.is_active = true;
            self.current_gen = parsed.header.roster_gen;
            self.total_chunks = parsed.header.of;
            self.received_chunks = 0;
            self.entries.clear();
        } else {
            // Check consistency with current active sequence
            if parsed.header.roster_gen != self.current_gen || parsed.header.of != self.total_chunks {
                self.reset();
                return Err(ExchangeError::InvalidChunk("inconsistent chunk sequence"));
            }
            if parsed.header.chunk != self.received_chunks {
                self.reset();
                return Err(ExchangeError::InvalidChunk("out of order chunk"));
            }
        }

        self.last_chunk_ts_ms = now_ms;

        // Decode entries
        let count = parsed.entries_bytes.len() / ROSTER_ENTRY_SIZE;
        for i in 0..count {
            let slice = &parsed.entries_bytes[i * ROSTER_ENTRY_SIZE..(i + 1) * ROSTER_ENTRY_SIZE];
            let entry = RosterEntry::decode(slice.try_into().unwrap());
            self.entries.push(entry).map_err(|_| ExchangeError::BufferOverflow)?;
        }

        self.received_chunks += 1;

        if self.received_chunks == self.total_chunks {
            // Completed!
            self.is_active = false;
            Ok(Some((self.current_gen, &self.entries)))
        } else {
            Ok(None)
        }
    }
}

// ============================================================================
// 7. Divergence Log Formatting
// ============================================================================

/// Format shadow divergence line (Plan D4):
/// `divergence local=<X>/<r> verifier=<Y>/<r> uid=<hex>`
pub fn format_divergence_line(
    local_dec: Decision,
    local_reason: &str,
    verifier_dec: Decision,
    verifier_reason: &str,
    uid: &[u8; 7],
    out: &mut String<128>,
) -> Result<(), ExchangeError> {
    out.clear();
    write!(
        out,
        "divergence local={}/{} verifier={}/{} uid=",
        local_dec.as_str(),
        local_reason,
        verifier_dec.as_str(),
        verifier_reason
    )
    .map_err(|_| ExchangeError::BufferOverflow)?;

    write_hex_lower(out, uid).map_err(|_| ExchangeError::BufferOverflow)?;
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hello_payload_golden() {
        let mut buf = String::<256>::new();
        build_hello_json(42, &[1, 2], 5, false, "abc1234", &mut buf).unwrap();
        assert_eq!(
            buf.as_str(),
            r#"{"roster_gen":42,"key_versions":[1,2],"outbox_depth":5,"time_uncertain":false,"git_sha":"abc1234"}"#
        );

        build_hello_json(0, &[], 0, true, "", &mut buf).unwrap();
        assert_eq!(
            buf.as_str(),
            r#"{"roster_gen":0,"key_versions":[],"outbox_depth":0,"time_uncertain":true,"git_sha":""}"#
        );
    }

    #[test]
    fn test_tap_payload_consult_golden() {
        let mut buf = String::<256>::new();
        let uid = [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let cmac = [0x8a, 0x4e, 0x1b, 0x1a, 0x46, 0x97, 0x9f, 0x04];
        build_tap_payload("keygate1:101", &uid, 250, &cmac, None, None, None, &mut buf).unwrap();

        assert_eq!(
            buf.as_str(),
            r#"{"tap_id":"keygate1:101","uid":"04123456789abc","counter":250,"cmac":"8a4e1b1a46979f04","decision":null,"reason":null,"key_version":null}"#
        );
    }

    #[test]
    fn test_tap_payload_outcome_golden() {
        let mut buf = String::<256>::new();
        let uid = [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let cmac = [0x8a, 0x4e, 0x1b, 0x1a, 0x46, 0x97, 0x9f, 0x04];
        build_tap_payload(
            "keygate1:101",
            &uid,
            250,
            &cmac,
            Some(Decision::Grant),
            Some("granted"),
            Some(1),
            &mut buf,
        )
        .unwrap();

        assert_eq!(
            buf.as_str(),
            r#"{"tap_id":"keygate1:101","uid":"04123456789abc","counter":250,"cmac":"8a4e1b1a46979f04","decision":"granted","reason":"granted","key_version":1}"#
        );
    }

    #[test]
    fn test_parse_ack_with_entry() {
        let json = r#"{"tap_id":"keygate1:101","entry":{"uid":"04123456789abc","status":"active","active_until":"2026-11-01T00:00:00Z","key_version":1,"entry_gen":5,"global_counter":250},"counter_floor":250,"time_s":1700000001}"#;
        let ack = parse_ack_json(json.as_bytes()).unwrap();

        assert_eq!(ack.tap_id.as_str(), "keygate1:101");
        assert_eq!(ack.counter_floor, 250);
        assert_eq!(ack.time_s, 1700000001);

        let entry = ack.entry.expect("entry present");
        assert_eq!(entry.uid, [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        assert_eq!(entry.counter, 250);
        assert_eq!(entry.key_version, 1);
        assert_eq!(entry.entry_gen, 5);
        assert_eq!(entry.flags & FLAG_REVOKED, 0);
        assert!(entry.expiry_epoch > 0);
    }

    #[test]
    fn test_parse_ack_null_entry() {
        let json = r#"{"tap_id":"keygate1:102","entry":null,"counter_floor":10,"time_s":1700000002}"#;
        let ack = parse_ack_json(json.as_bytes()).unwrap();

        assert_eq!(ack.tap_id.as_str(), "keygate1:102");
        assert!(ack.entry.is_none());
        assert_eq!(ack.counter_floor, 10);
        assert_eq!(ack.time_s, 1700000002);
        // Verifiers before 0.6.3 never send the field.
        assert_eq!(ack.seq_floor, None);
    }

    #[test]
    fn test_parse_ack_with_seq_floor() {
        // Verifier 0.6.3+: the ack carries the highest tap sequence it has
        // recorded for this device, so a reader whose numbering restarted can
        // jump past ids already in the history.
        let json = r#"{"tap_id":"keygate1:28","entry":null,"counter_floor":273,"time_s":1700000003,"seq_floor":1110}"#;
        let ack = parse_ack_json(json.as_bytes()).unwrap();

        assert_eq!(ack.seq_floor, Some(1110));
        assert_eq!(ack.counter_floor, 273);
    }

    #[test]
    fn test_adopt_counter_floor_max() {
        assert_eq!(adopt_counter_floor(100, 150), 150);
        assert_eq!(adopt_counter_floor(200, 150), 200);
        assert_eq!(adopt_counter_floor(100, 100), 100);
    }

    #[test]
    fn test_commission_parse_and_dual_master() {
        let json = r#"{"key_version":2,"master_hex":"000102030405060708090a0b0c0d0e0f"}"#;
        let comm = parse_commission_json(json.as_bytes()).unwrap();

        assert_eq!(comm.key_version, 2);
        assert_eq!(comm.master_key[0], 0x00);
        assert_eq!(comm.master_key[15], 0x0f);

        let mut masters = [
            MasterKey {
                key: [0xaa; 16],
                version: 1,
            },
            MasterKey {
                key: [0xbb; 16],
                version: 0,
            },
        ];

        let changed = apply_commission_key(&mut masters, &comm);
        assert!(changed);
        assert_eq!(masters[0].version, 2);
        assert_eq!(masters[0].key, comm.master_key);
        assert_eq!(masters[1].version, 1);
        assert_eq!(masters[1].key, [0xaa; 16]);
    }

    #[test]
    fn test_authoritative_flip_parse() {
        assert_eq!(
            parse_authoritative_flip(br#"{"authoritative":true}"#),
            Some(true)
        );
        assert_eq!(
            parse_authoritative_flip(br#"{"authoritative":false}"#),
            Some(false)
        );
        assert_eq!(parse_authoritative_flip(br#"{"other":123}"#), None);
    }

    #[test]
    fn test_sync_chunk_assembler_happy_and_vector() {
        // Golden 20-byte entry from Task 5 / 11:
        // 04123456789abc05010080ec366b010100000000
        let golden_entry_bytes = [
            0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x05, 0x01, 0x00, 0x80, 0xec, 0x36, 0x6b,
            0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];

        let roster_gen = 100u64;
        let mut chunk_buf = [0u8; SYNC_HEADER_SIZE + ROSTER_ENTRY_SIZE + SYNC_TRAILER_SIZE];
        chunk_buf[0..2].copy_from_slice(&SYNC_MAGIC.to_le_bytes());
        chunk_buf[2..10].copy_from_slice(&roster_gen.to_le_bytes());
        chunk_buf[10..12].copy_from_slice(&0u16.to_le_bytes()); // chunk 0
        chunk_buf[12..14].copy_from_slice(&1u16.to_le_bytes()); // of 1
        chunk_buf[14..14 + ROSTER_ENTRY_SIZE].copy_from_slice(&golden_entry_bytes);

        let crc = crc32(&chunk_buf[0..14 + ROSTER_ENTRY_SIZE]);
        chunk_buf[14 + ROSTER_ENTRY_SIZE..].copy_from_slice(&crc.to_le_bytes());

        let mut assembler = SyncAssembler::<16>::new();
        assembler.set_expected_gen(roster_gen);

        let res = assembler.ingest_chunk(&chunk_buf, 1000).unwrap();
        assert!(res.is_some());
        let (out_gen, entries) = res.unwrap();
        assert_eq!(out_gen, roster_gen);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].uid, [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        assert_eq!(entries[0].counter, 0x000105);
        assert_eq!(entries[0].expiry_epoch, 1798761600);
        assert_eq!(entries[0].key_version, 1);
        assert_eq!(entries[0].entry_gen, 1);
        assert_eq!(entries[0].flags, 0);
    }

    #[test]
    fn test_sync_chunk_assembler_crc_corrupt_rejected() {
        let roster_gen = 100u64;
        let mut chunk_buf = [0u8; SYNC_HEADER_SIZE + SYNC_TRAILER_SIZE];
        chunk_buf[0..2].copy_from_slice(&SYNC_MAGIC.to_le_bytes());
        chunk_buf[2..10].copy_from_slice(&roster_gen.to_le_bytes());
        chunk_buf[10..12].copy_from_slice(&0u16.to_le_bytes());
        chunk_buf[12..14].copy_from_slice(&1u16.to_le_bytes());
        chunk_buf[14..18].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());

        let mut assembler = SyncAssembler::<16>::new();
        assembler.set_expected_gen(roster_gen);

        let res = assembler.ingest_chunk(&chunk_buf, 1000);
        assert_eq!(res, Err(ExchangeError::InvalidChunk("crc mismatch")));
    }

    #[test]
    fn test_sync_chunk_assembler_gen_mismatch_rejected() {
        let mut chunk_buf = [0u8; SYNC_HEADER_SIZE + SYNC_TRAILER_SIZE];
        chunk_buf[0..2].copy_from_slice(&SYNC_MAGIC.to_le_bytes());
        chunk_buf[2..10].copy_from_slice(&100u64.to_le_bytes());
        chunk_buf[10..12].copy_from_slice(&0u16.to_le_bytes());
        chunk_buf[12..14].copy_from_slice(&1u16.to_le_bytes());
        let crc = crc32(&chunk_buf[0..14]);
        chunk_buf[14..18].copy_from_slice(&crc.to_le_bytes());

        let mut assembler = SyncAssembler::<16>::new();
        assembler.set_expected_gen(105); // expecting 105, chunk has 100

        let res = assembler.ingest_chunk(&chunk_buf, 1000);
        assert_eq!(
            res,
            Err(ExchangeError::InvalidChunk("gen mismatch with hello echo"))
        );
    }

    #[test]
    fn test_sync_chunk_assembler_timeout_discards_partial() {
        let roster_gen = 100u64;
        // Chunk 0 of 2
        let mut chunk0 = [0u8; SYNC_HEADER_SIZE + SYNC_TRAILER_SIZE];
        chunk0[0..2].copy_from_slice(&SYNC_MAGIC.to_le_bytes());
        chunk0[2..10].copy_from_slice(&roster_gen.to_le_bytes());
        chunk0[10..12].copy_from_slice(&0u16.to_le_bytes());
        chunk0[12..14].copy_from_slice(&2u16.to_le_bytes());
        let crc0 = crc32(&chunk0[0..14]);
        chunk0[14..18].copy_from_slice(&crc0.to_le_bytes());

        let mut assembler = SyncAssembler::<16>::new();
        assembler.set_expected_gen(roster_gen);

        assert!(assembler.ingest_chunk(&chunk0, 1000).unwrap().is_none());
        assert!(assembler.is_active());

        // Chunk 1 arrives at 32,000 ms later (> 30s timeout)
        let mut chunk1 = [0u8; SYNC_HEADER_SIZE + SYNC_TRAILER_SIZE];
        chunk1[0..2].copy_from_slice(&SYNC_MAGIC.to_le_bytes());
        chunk1[2..10].copy_from_slice(&roster_gen.to_le_bytes());
        chunk1[10..12].copy_from_slice(&1u16.to_le_bytes());
        chunk1[12..14].copy_from_slice(&2u16.to_le_bytes());
        let crc1 = crc32(&chunk1[0..14]);
        chunk1[14..18].copy_from_slice(&crc1.to_le_bytes());

        // Ingesting chunk 1 after 32s causes timeout reset, so chunk 1 is rejected because it expects chunk 0
        let res = assembler.ingest_chunk(&chunk1, 33_000);
        assert_eq!(res, Err(ExchangeError::InvalidChunk("first chunk not 0")));
    }

    #[test]
    fn test_format_divergence_line() {
        let mut buf = String::<128>::new();
        let uid = [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        format_divergence_line(
            Decision::Deny,
            "expired",
            Decision::Grant,
            "granted",
            &uid,
            &mut buf,
        )
        .unwrap();

        assert_eq!(
            buf.as_str(),
            "divergence local=deny/expired verifier=grant/granted uid=04123456789abc"
        );
    }
}
