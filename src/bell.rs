//! Doorbell card: a plain, non-DNA card whose text rings the shop doorbell
//! with a pattern of its own (or the house pattern with the keyword).
//!
//! The front-door reader is already on the broker, so it publishes the ring
//! itself — no verifier round-trip, and the bell works whatever the verifier
//! or Authentik are doing. The bell (github.com/10BitWorks/BELL, ESP8266 +
//! PubSubClient) subscribes to [`TOPIC`] and plays a CSV of milliseconds as
//! ring, pause, ring, pause …; [`SHAVE_AND_A_HAIRCUT`] is the house pattern.
//!
//! # Card side
//!
//! The text may be stored either as an NDEF Text record (phone apps: NFC
//! Tools / TagWriter) or as raw ASCII in a data block (MIFARE Classic Tool).
//! Both are accepted on MIFARE Classic (1K/4K) carrying the public default
//! keys and on Ultralight/NTAG21x tags:
//!
//! - the keyword `BELL` (any case) → the house pattern;
//! - a pattern: comma-separated durations in milliseconds, e.g.
//!   `200,100,100,100,100,100,200,100,100,400,200,100,200` (even index
//!   rings, odd pauses). Valid means 1..=[`MAX_PATTERN_TOKENS`] positive
//!   tokens of at most [`MAX_TOKEN_MS`] ms each, the whole sequence at most
//!   [`MAX_PATTERN_TOTAL_MS`] ms ([`pattern_from_text`] is the judge).
//!   The canonical CSV (no spaces, no leading zeros) is what gets published.
//!
//! A longer word containing the keyword (`DOORBELL`) is neither.
//!
//! MIFARE Classic has no unauthenticated read — every sector must first be
//! opened with its key, whatever is stored in it. The keys tried are the
//! three public defaults ([`DefaultKey`]); which one opens a sector tells
//! how the card was formatted, and that decides the order for the next
//! sector ([`probe_order`]), so the common cases cost no failed attempts:
//!
//! | Card | sector 0 | NDEF sector(s) | first attempt |
//! | :--- | :--- | :--- | :--- |
//! | written with a phone (NDEF-formatted) | MAD key | NDEF key, found via the MAD | right |
//! | blank / Classic Tool, factory keys | factory | — | one miss (MAD tried first), then right |
//!
//! A failed authentication costs a whole exchange timeout AND leaves the
//! card deaf until it is re-activated, so the reader re-activates it before
//! every retry (see `node.rs`).
//!
//! Everything here is pure so it is unit-tested on the host; the card I/O
//! lives in `node.rs`.

use crate::tag_classify::{self, MifareKeyType, TagKind};
use core::fmt::Write as _;

/// MQTT topic the bell subscribes to (QoS 0 subscriber; the reader
/// publishes QoS 1).
pub const TOPIC: &str = "bell";

/// Text a card must hold to ring the doorbell (matched case-insensitively).
pub const KEYWORD: &[u8] = b"BELL";

/// The house doorbell rhythm, in the bell firmware's CSV contract:
/// milliseconds alternating ring, pause, ring, pause … (even index = ring,
/// odd = pause — BELL `update_my_mqtt`). The list has an odd number of
/// tokens and ends on a ring: when the list is exhausted the bell resets
/// its index to 0 (even → relay low), so the final ring is released
/// cleanly. Owner-provided 2026-12-15 (replaces the 14-token melody from
/// the BELL repo's notes.txt, which rang wrong on the real bell).
pub const SHAVE_AND_A_HAIRCUT: &str = "200,100,100,100,100,100,200,100,100,400,200,100,200";

/// Minimum spacing between two rings from the same reader. A tap is already
/// debounced to one event per physical tap; this absorbs RF flicker and a
/// card being waved at the reader.
pub const COOLDOWN_MS: u32 = 5_000;

/// A ring request older than this is dropped instead of published: nobody
/// is waiting at the door any more, and a late "ding" inside is confusing.
pub const MAX_RING_AGE_MS: u32 = 3_000;

/// Total wall-clock budget for scanning one card (`Instant` milliseconds).
///
/// The scan blocks the NFC loop, so it must stay short — but a failed
/// authentication costs up to a full exchange timeout (500 ms) plus the
/// re-activation, so the budget has to cover several of them: a factory-key
/// card misses once with the MAD key before the factory key opens it, and
/// a card keyed by hand misses on every sector. The common cards (phone
/// NDEF, factory blank) finish in a few exchanges; the scan stops the moment
/// the keyword is found.
pub const SCAN_BUDGET_MS: u64 = 6_000;

/// Longest canonical pattern accepted (bytes of the CSV published to the bell).
pub const MAX_PATTERN_LEN: usize = 95;
/// Most tokens (ring/pause entries) a card pattern may have.
pub const MAX_PATTERN_TOKENS: usize = 32;
/// Longest single ring or pause in a card pattern, ms.
pub const MAX_TOKEN_MS: u32 = 5_000;
/// Longest whole card pattern, ms (sum of all tokens).
pub const MAX_PATTERN_TOTAL_MS: u32 = 20_000;

/// Does `text` say the keyword? Trims ASCII whitespace, case-insensitive.
pub fn is_keyword(text: &[u8]) -> bool {
    let text = trim_ascii(text);
    text.len() == KEYWORD.len() && text.eq_ignore_ascii_case(KEYWORD)
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
    let start = bytes.iter().position(|&b| !is_ws(b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !is_ws(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn is_printable(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

/// The ring a piece of card text asks for, written canonically into `out`
/// (the CSV published to the bell):
///
/// - the keyword `BELL` (any case, surrounding whitespace ignored) →
///   [`SHAVE_AND_A_HAIRCUT`], the house pattern;
/// - a pattern: comma-separated durations in milliseconds with optional
///   spaces around tokens, 1..=[`MAX_PATTERN_TOKENS`] positive tokens of at
///   most [`MAX_TOKEN_MS`] each, the whole sequence at most
///   [`MAX_PATTERN_TOTAL_MS`]. Even index rings, odd pauses — the bell's
///   contract. Leading zeros are dropped ("0200" → "200").
pub fn pattern_from_text(text: &[u8], out: &mut heapless::String<MAX_PATTERN_LEN>) -> bool {
    let text = trim_ascii(text);
    if is_keyword(text) {
        out.clear();
        return out.push_str(SHAVE_AND_A_HAIRCUT).is_ok();
    }
    parse_pattern(text, out)
}

fn parse_pattern(text: &[u8], out: &mut heapless::String<MAX_PATTERN_LEN>) -> bool {
    if text.is_empty() {
        return false;
    }
    let mut buf = heapless::String::<MAX_PATTERN_LEN>::new();
    let mut tokens = 0usize;
    let mut total = 0u32;
    for part in text.split(|&b| b == b',') {
        let token = trim_ascii(part);
        if token.is_empty() || token.len() > 9 || !token.iter().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let mut value = 0u32;
        for &b in token {
            value = value * 10 + u32::from(b - b'0');
        }
        if value == 0 || value > MAX_TOKEN_MS {
            return false;
        }
        tokens += 1;
        if tokens > MAX_PATTERN_TOKENS {
            return false;
        }
        total = match total.checked_add(value) {
            Some(t) if t <= MAX_PATTERN_TOTAL_MS => t,
            _ => return false,
        };
        if tokens > 1 && buf.push(',').is_err() {
            return false;
        }
        if write!(&mut buf, "{}", value).is_err() {
            return false;
        }
    }
    if tokens == 0 {
        return false;
    }
    out.clear();
    out.push_str(&buf).is_ok()
}

/// Raw-storage form: the first whole printable run in `data` (block padding
/// is non-printable) that is the keyword or a valid pattern.
pub fn pattern_from_raw(data: &[u8], out: &mut heapless::String<MAX_PATTERN_LEN>) -> bool {
    let mut start = None;
    for i in 0..=data.len() {
        let printable = i < data.len() && is_printable(data[i]);
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if pattern_from_text(&data[s..i], out) {
                return true;
            }
        }
    }
    false
}

/// NDEF form: the first Text record (`RTD-Text`, well-known type `T`),
/// UTF-8 only, whose text is the keyword or a valid pattern. Walks every
/// record; chunked records and UTF-16 text are skipped rather than misread.
pub fn pattern_from_ndef(ndef: &[u8], out: &mut heapless::String<MAX_PATTERN_LEN>) -> bool {
    let mut i = 0usize;
    while i < ndef.len() {
        let header = ndef[i];
        let tnf = header & 0x07;
        let short_record = header & 0x10 != 0;
        let has_id = header & 0x08 != 0;
        let is_chunk = header & 0x20 != 0;
        let is_last = header & 0x40 != 0;

        let Some(&type_len) = ndef.get(i + 1) else {
            return false;
        };
        let mut j = i + 2;
        let payload_len = if short_record {
            let Some(&len) = ndef.get(j) else {
                return false;
            };
            j += 1;
            len as usize
        } else {
            let Some(len) = ndef.get(j..j + 4) else {
                return false;
            };
            j += 4;
            u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize
        };
        let id_len = if has_id {
            let Some(&len) = ndef.get(j) else {
                return false;
            };
            j += 1;
            len as usize
        } else {
            0
        };

        let type_start = j;
        let id_start = type_start.saturating_add(type_len as usize);
        let payload_start = id_start.saturating_add(id_len);
        let payload_end = payload_start.saturating_add(payload_len);
        if payload_end > ndef.len() {
            return false;
        }
        let record_type = &ndef[type_start..id_start];
        let payload = &ndef[payload_start..payload_end];

        if tnf == 0x01 && !is_chunk && record_type == b"T" {
            // Text record payload: status byte (bit 7 = UTF-16, bits 0-5 =
            // language code length), language code, then the text.
            if let Some(&status) = payload.first() {
                if status & 0x80 == 0 {
                    let text_start = 1 + (status & 0x3F) as usize;
                    if let Some(text) = payload.get(text_start..) {
                        if pattern_from_text(text, out) {
                            return true;
                        }
                    }
                }
            }
        }

        if is_last {
            return false;
        }
        i = payload_end;
    }
    false
}

/// Where the NDEF message TLV sits in a (possibly incomplete) data area.
///
/// `data` is the data area of an NDEF sector (or several, concatenated):
/// NULL TLVs are skipped, the first `0x03` message TLV decides the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NdefTlv {
    /// A complete NDEF message: `len` bytes at `start`.
    Complete { start: usize, len: usize },
    /// The `0x03` TLV header is there but the message runs past `data`.
    /// (An NDEF message on MIFARE Classic may continue in the next sector.)
    Incomplete,
    /// No NDEF message TLV (terminator, another TLV, or nothing).
    None,
}

/// Locate the NDEF message TLV in `data` (see [`NdefTlv`]).
pub fn ndef_tlv(data: &[u8]) -> NdefTlv {
    let mut i = 0usize;
    while i < data.len() {
        match data[i] {
            0x00 => i += 1,
            0xFE => return NdefTlv::None,
            0x03 => {
                if i + 1 >= data.len() {
                    return NdefTlv::Incomplete;
                }
                let (start, len) = if data[i + 1] == 0xFF {
                    if i + 3 >= data.len() {
                        return NdefTlv::Incomplete;
                    }
                    (
                        i + 4,
                        ((data[i + 2] as usize) << 8) | (data[i + 3] as usize),
                    )
                } else {
                    (i + 2, data[i + 1] as usize)
                };
                return match start.checked_add(len) {
                    Some(end) if end <= data.len() => NdefTlv::Complete { start, len },
                    _ => NdefTlv::Incomplete,
                };
            }
            _ => {
                // Another TLV: skip its length + payload.
                if i + 1 >= data.len() {
                    return NdefTlv::Incomplete;
                }
                i = match i.checked_add(2 + data[i + 1] as usize) {
                    Some(next) => next,
                    None => return NdefTlv::None,
                };
            }
        }
    }
    NdefTlv::None
}

/// Either form: a keyword or pattern anywhere in `data` as raw text, or an
/// NDEF message TLV holding a Text record with one.
pub fn pattern_from_data(data: &[u8], out: &mut heapless::String<MAX_PATTERN_LEN>) -> bool {
    if pattern_from_raw(data, out) {
        return true;
    }
    match ndef_tlv(data) {
        NdefTlv::Complete { start, len } => pattern_from_ndef(&data[start..start + len], out),
        _ => false,
    }
}

/// Block layout of one MIFARE Classic sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sector {
    /// First block carrying user data (sector 0 skips the manufacturer block).
    pub first_data: u8,
    /// Number of readable data blocks (everything before the trailer).
    pub data_blocks: u8,
    /// Sector trailer: the block that must be authenticated.
    pub trailer: u8,
}

/// Sectors on the card: 16 for Classic 1K, 40 for Classic 4K.
pub fn sector_count(kind: TagKind) -> usize {
    match kind {
        TagKind::MifareClassic1K => 16,
        TagKind::MifareClassic4K => 40,
        _ => 0,
    }
}

/// Layout of sector `index` (0-based).
///
/// The first 32 sectors are 4 blocks each (3 data + trailer; sector 0 has
/// 2 data blocks after its manufacturer block). Classic 4K adds sectors
/// 32–39 with 16 blocks each (15 data + trailer), starting at block 128.
pub fn sector(kind: TagKind, index: usize) -> Option<Sector> {
    if index >= sector_count(kind) {
        return None;
    }
    if kind == TagKind::MifareClassic4K && index >= 32 {
        let start = 128 + (index - 32) * 16;
        Some(Sector {
            first_data: start as u8,
            data_blocks: 15,
            trailer: (start + 15) as u8,
        })
    } else {
        let start = index * 4;
        Some(Sector {
            first_data: (start + usize::from(index == 0)) as u8,
            data_blocks: if index == 0 { 2 } else { 3 },
            trailer: (start + 3) as u8,
        })
    }
}

/// Largest `data_blocks * 16` across all sectors: the buffer size a scan
/// needs (Classic 4K big sectors).
pub const SECTOR_DATA_MAX: usize = 15 * 16;

/// Bytes of sector 0 logged when it opens with the MAD key (diagnostic).
pub const MAD_BYTES: usize = 32;

/// Largest NDEF message assembled across Classic sectors (5 × 48 bytes) or
/// Ultralight pages. A card pattern of up to [`MAX_PATTERN_LEN`] bytes plus
/// record/TLV overhead fits comfortably.
pub const MAX_NDEF_LEN: usize = 240;

/// Most sectors on any Classic card (4K): the size of a visit-order array.
pub const MAX_SECTORS: usize = 40;

/// One of the three public default keys, as an index into
/// [`tag_classify::DEFAULT_KEYS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultKey {
    /// MIFARE Application Directory: sector 0 of an NDEF-formatted card.
    Mad,
    /// NDEF application: the sectors the MAD lists as NDEF.
    Ndef,
    /// Factory-blank transport key.
    Factory,
}

impl DefaultKey {
    pub const fn bytes(self) -> [u8; 6] {
        tag_classify::DEFAULT_KEYS[self as usize]
    }

    /// Short name for the scan log.
    pub const fn name(self) -> &'static str {
        match self {
            DefaultKey::Mad => "mad",
            DefaultKey::Ndef => "ndef",
            DefaultKey::Factory => "factory",
        }
    }
}

/// One authentication try: a key type with a key.
pub type Attempt = (MifareKeyType, DefaultKey);

/// Number of attempts in a full probe: 2 key types × 3 keys.
pub const ATTEMPTS: usize = 6;

/// Where a sector sits on the card. Sets the key order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Sector 0 — the MAD on an NDEF-formatted card. The MAD key is tried
    /// first: when it opens, the scan reads the directory and knows exactly
    /// which key the NDEF sectors take.
    Directory,
    /// A sector the MAD lists as the NDEF application: the NDEF key first.
    Ndef,
    /// Anything else: factory key first (the blank-card case), then the
    /// key that opened the previous sector when the caller passes it as
    /// the hint.
    Other,
}

/// Key order for one sector: `hint` first when given, then the order for
/// `target`. Every (key type, key) pair appears exactly once.
pub fn probe_order(target: Target, hint: Option<Attempt>) -> [Attempt; ATTEMPTS] {
    let keys: [DefaultKey; 3] = match target {
        Target::Directory => [DefaultKey::Mad, DefaultKey::Ndef, DefaultKey::Factory],
        Target::Ndef => [DefaultKey::Ndef, DefaultKey::Factory, DefaultKey::Mad],
        Target::Other => [DefaultKey::Factory, DefaultKey::Ndef, DefaultKey::Mad],
    };
    let mut out = [(MifareKeyType::KeyA, DefaultKey::Mad); ATTEMPTS];
    let mut n = 0usize;
    if let Some(h) = hint {
        out[n] = h;
        n += 1;
    }
    'fill: for key_type in [MifareKeyType::KeyA, MifareKeyType::KeyB] {
        for key in keys {
            let attempt = (key_type, key);
            if out[..n].contains(&attempt) {
                continue;
            }
            out[n] = attempt;
            n += 1;
            if n == ATTEMPTS {
                break 'fill;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NDEF Text record as phone apps write it (short record, well-known
    /// type `T`, UTF-8, language "en").
    fn text_record(text: &str, lang: &str) -> heapless::Vec<u8, 64> {
        let payload_len = 1 + lang.len() + text.len();
        let mut v = heapless::Vec::new();
        v.push(0xD1).unwrap(); // MB|ME|SR, TNF=1 (well-known)
        v.push(1).unwrap(); // type length
        v.push(payload_len as u8).unwrap();
        v.push(b'T').unwrap();
        v.push(lang.len() as u8).unwrap(); // status: UTF-8, language length
        v.extend_from_slice(lang.as_bytes()).unwrap();
        v.extend_from_slice(text.as_bytes()).unwrap();
        v
    }

    fn tlv(ndef: &[u8]) -> heapless::Vec<u8, 96> {
        let mut v = heapless::Vec::new();
        v.push(0x03).unwrap();
        v.push(ndef.len() as u8).unwrap();
        v.extend_from_slice(ndef).unwrap();
        v.push(0xFE).unwrap();
        v
    }

    fn pattern_from_text_of(text: &str) -> Option<heapless::String<MAX_PATTERN_LEN>> {
        let mut out = heapless::String::new();
        if pattern_from_text(text.as_bytes(), &mut out) {
            Some(out)
        } else {
            None
        }
    }

    fn pattern_of_ndef(ndef: &[u8]) -> Option<heapless::String<MAX_PATTERN_LEN>> {
        let mut out = heapless::String::new();
        if pattern_from_ndef(ndef, &mut out) {
            Some(out)
        } else {
            None
        }
    }

    fn pattern_of_raw(data: &[u8]) -> Option<heapless::String<MAX_PATTERN_LEN>> {
        let mut out = heapless::String::new();
        if pattern_from_raw(data, &mut out) {
            Some(out)
        } else {
            None
        }
    }

    fn pattern_of_data(data: &[u8]) -> Option<heapless::String<MAX_PATTERN_LEN>> {
        let mut out = heapless::String::new();
        if pattern_from_data(data, &mut out) {
            Some(out)
        } else {
            None
        }
    }

    #[test]
    fn text_is_the_keyword_or_a_valid_pattern() {
        // Keyword → the house pattern, case-insensitive, trimmed.
        for text in ["BELL", "bell", "  Bell \t"] {
            assert_eq!(
                pattern_from_text_of(text).unwrap().as_str(),
                SHAVE_AND_A_HAIRCUT,
                "{text:?}"
            );
        }
        // Not the keyword and not a pattern.
        for text in [
            "",
            "BEL",
            "BELLS",
            "DOORBELL",
            "BELL RING",
            "abc",
            "200,,100",
            ",200",
            "200,",
            "0",
            "200,0",
            "200, 100, x",
            "-5,100",
            "200.5,100",
        ] {
            assert!(
                pattern_from_text_of(text).is_none(),
                "{text:?} must not ring"
            );
        }
    }

    #[test]
    fn patterns_are_canonicalised() {
        let cases = [
            ("200,100", "200,100"),
            (" 200 , 100 ", "200,100"),
            ("0200,0100", "200,100"),
            ("500", "500"),
            (
                "200,100,100,100,100,100,200,100,100,400,200,100,200",
                SHAVE_AND_A_HAIRCUT,
            ),
        ];
        for (input, want) in cases {
            assert_eq!(
                pattern_from_text_of(input).unwrap().as_str(),
                want,
                "{input:?}"
            );
        }
    }

    #[test]
    fn pattern_limits() {
        assert!(
            pattern_from_text_of("5000").is_some(),
            "MAX_TOKEN_MS boundary"
        );
        assert!(pattern_from_text_of("5001").is_none(), "token too long");
        // Whole pattern capped at 20 s.
        assert!(pattern_from_text_of("5000,5000,5000,5000").is_some());
        assert!(pattern_from_text_of("5000,5000,5000,5000,1").is_none());
        // Token count capped at 32 (33 one-ms tokens = 33 ms would otherwise
        // pass every other limit).
        let mut thirty_two = heapless::String::<MAX_PATTERN_LEN>::new();
        let mut thirty_three = heapless::String::<MAX_PATTERN_LEN>::new();
        for _ in 0..32 {
            let _ = thirty_two.push_str("1,");
        }
        thirty_two.pop();
        let _ = thirty_three.push_str(thirty_two.as_str());
        let _ = thirty_three.push_str(",1");
        assert_eq!(thirty_two.matches(',').count() + 1, 32);
        assert_eq!(thirty_three.matches(',').count() + 1, 33);
        assert!(pattern_from_text_of(thirty_two.as_str()).is_some());
        assert!(pattern_from_text_of(thirty_three.as_str()).is_none());
    }

    #[test]
    fn ndef_text_record_is_recognised() {
        assert_eq!(
            pattern_of_ndef(&text_record("BELL", "en"))
                .unwrap()
                .as_str(),
            SHAVE_AND_A_HAIRCUT
        );
        assert_eq!(
            pattern_of_ndef(&text_record(" bell ", "en-US"))
                .unwrap()
                .as_str(),
            SHAVE_AND_A_HAIRCUT
        );
        // A card carrying its own rhythm.
        assert_eq!(
            pattern_of_ndef(&text_record("200,300,200,300", "en"))
                .unwrap()
                .as_str(),
            "200,300,200,300"
        );
        assert!(pattern_of_ndef(&text_record("Doorbell", "en")).is_none());
        assert!(pattern_of_ndef(&text_record("", "en")).is_none());
    }

    #[test]
    fn ndef_walks_past_earlier_records_and_flags() {
        // A URI record first (as the SUN cards carry), then the text record.
        let uri: &[u8] = &[0xD1, 0x01, 0x04, b'U', 0x04, b'1', b'0', b'b'];
        let mut msg = heapless::Vec::<u8, 96>::new();
        msg.extend_from_slice(uri).unwrap();
        // First record is no longer the message end: clear ME on it.
        msg[0] &= !0x40;
        msg.extend_from_slice(&text_record("BELL", "en")).unwrap();
        assert_eq!(pattern_of_ndef(&msg).unwrap().as_str(), SHAVE_AND_A_HAIRCUT);

        // A long (non-short) record before the text record: 4-byte length.
        let mut long = heapless::Vec::<u8, 96>::new();
        long.extend_from_slice(&[0x80, 0x01, 0x00, 0x00, 0x00, 0x03, b'U', 0x00, 0x01, 0x02])
            .unwrap(); // MB only (no ME, no SR), type U, 3-byte payload
        long.extend_from_slice(&text_record("200,300,200", "en"))
            .unwrap();
        assert_eq!(pattern_of_ndef(&long).unwrap().as_str(), "200,300,200");

        // A record with an ID length byte (IL set) before the text record.
        let mut with_id = heapless::Vec::<u8, 96>::new();
        with_id
            .extend_from_slice(&[0x98, 0x01, 0x02, 0x01, b'U', 0x2A, 0x00, 0x01])
            .unwrap(); // MB|SR|IL, id len 1, type U, id 0x2A, payload 2
        with_id
            .extend_from_slice(&text_record("BELL", "en"))
            .unwrap();
        assert_eq!(
            pattern_of_ndef(&with_id).unwrap().as_str(),
            SHAVE_AND_A_HAIRCUT
        );
    }

    #[test]
    fn ndef_ignores_non_text_malformed_and_utf16() {
        // URI record carrying the keyword is not a text record.
        let uri = [0xD1, 0x01, 0x05, b'U', 0x04, b'B', b'E', b'L', b'L'];
        assert!(pattern_of_ndef(&uri).is_none());
        // External (MIME) type "T" is not RTD-Text.
        assert!(pattern_of_ndef(&[0xD4, 0x01, 0x05, b'T', 0x02, b'e', b'n', b'B', b'E']).is_none());
        // Chunked text record (CF set): not assembled, never matched.
        assert!(pattern_of_ndef(&[0xF5, 0x01, 0x05, b'T', 0x02, b'e', b'n', b'B', b'E']).is_none());
        // UTF-16 text record (status bit 7): skipped.
        assert!(
            pattern_of_ndef(&[
                0xD1, 0x01, 0x0A, b'T', 0x82, b'e', b'n', 0, b'B', 0, b'E', 0, b'L', 0, b'L'
            ])
            .is_none()
        );
        // Truncated frames never panic and never match.
        for cut in 0..text_record("BELL", "en").len() {
            assert!(pattern_of_ndef(&text_record("BELL", "en")[..cut]).is_none());
        }
        assert!(pattern_of_ndef(&[]).is_none());
        assert!(pattern_of_ndef(&[0xD1]).is_none());
        assert!(pattern_of_ndef(&[0xD1, 0x01]).is_none());
        // Language length larger than the payload.
        assert!(pattern_of_ndef(&[0xD1, 0x01, 0x02, b'T', 0x3F, b'e']).is_none());
    }

    #[test]
    fn raw_block_text_is_recognised_as_a_whole_word() {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(b"BELL");
        assert_eq!(
            pattern_of_raw(&block).unwrap().as_str(),
            SHAVE_AND_A_HAIRCUT
        );

        let mut padded = [0xFFu8; 16];
        padded[..8].copy_from_slice(b"  bell  ");
        padded[8..].fill(0x00);
        assert_eq!(
            pattern_of_raw(&padded).unwrap().as_str(),
            SHAVE_AND_A_HAIRCUT
        );

        // Raw pattern text in a block.
        let mut rhythm = [0u8; 16];
        rhythm[..9].copy_from_slice(b"200,300,2");
        assert_eq!(pattern_of_raw(&rhythm).unwrap().as_str(), "200,300,2");

        let mut not_bell = [0u8; 16];
        not_bell[..8].copy_from_slice(b"DOORBELL");
        assert!(pattern_of_raw(&not_bell).is_none());

        // Keyword split across a non-printable byte is two runs.
        let mut split = [0u8; 16];
        split[..3].copy_from_slice(b"BEL");
        split[3] = 0x00;
        split[4] = b'L';
        assert!(pattern_of_raw(&split).is_none());

        // A printable run that runs to the end of the buffer.
        assert_eq!(
            pattern_of_raw(b"\x00\x00BELL").unwrap().as_str(),
            SHAVE_AND_A_HAIRCUT
        );
        assert!(pattern_of_raw(&[0u8; 16]).is_none());
        assert!(pattern_of_raw(&[]).is_none());
    }

    #[test]
    fn raw_pattern_may_span_data_blocks_of_one_sector() {
        // Sector data is read as one contiguous buffer, so the 51-char house
        // pattern crosses the 16-byte block boundaries without trouble. A
        // Classic 1K small sector only has 48 data bytes, so this needs a 4K
        // big-sector buffer (240); a 1K card writes it as NDEF instead (see
        // ndef_message_may_span_two_sectors).
        let mut sector = [0u8; 240];
        let p = "200,100,100,100,100,100,200,100,100,400,200,100,200";
        sector[..p.len()].copy_from_slice(p.as_bytes());
        assert_eq!(pattern_of_raw(&sector).unwrap().as_str(), p);
        // 48 bytes (1K sector) are not enough for 51 characters.
        assert!(pattern_of_raw(&sector[..48]).is_none());
    }

    #[test]
    fn ndef_message_may_span_two_sectors() {
        // The house pattern as NDEF Text text: 51 chars + record/TLV overhead
        // is ~64 bytes, more than one 1K sector's 48-byte data area. The
        // NDEF application continues in the next sector (data areas
        // concatenate, trailers skipped).
        let p = "200,100,100,100,100,100,200,100,100,400,200,100,200";
        let mut ndef = heapless::Vec::<u8, 96>::new();
        let rec = text_record(p, "en");
        ndef.extend_from_slice(&rec).unwrap();
        let mut msg = heapless::Vec::<u8, 128>::new();
        msg.push(0x03).unwrap();
        msg.push(ndef.len() as u8).unwrap();
        msg.extend_from_slice(&ndef).unwrap();
        msg.push(0xFE).unwrap();
        assert!(msg.len() > 48, "must need a second sector");
        assert!(msg.len() <= 96, "and fit in two");

        // Sector 1's data area alone: header seen, message incomplete.
        assert_eq!(ndef_tlv(&msg[..48]), NdefTlv::Incomplete);
        assert!(!pattern_of_data(&msg[..48]).is_some_and(|x| x.as_str() == p));
        // Concatenated with sector 2's data area: complete and extractable.
        let joined = &msg[..];
        assert_eq!(
            ndef_tlv(joined),
            NdefTlv::Complete {
                start: 2,
                len: ndef.len()
            }
        );
        assert_eq!(pattern_of_data(joined).unwrap().as_str(), p);
    }

    #[test]
    fn data_accepts_raw_or_tlv_wrapped() {
        // MCT-style: text sits directly in the sector's first block.
        let mut raw = [0u8; 48];
        raw[..4].copy_from_slice(b"BELL");
        assert_eq!(pattern_of_data(&raw).unwrap().as_str(), SHAVE_AND_A_HAIRCUT);

        // TagWriter-style: NDEF TLV then the message.
        let mut wrapped = [0u8; 48];
        let t = tlv(&text_record("BELL", "en"));
        wrapped[..t.len()].copy_from_slice(&t);
        // The raw scan alone must NOT see it: the language code glues to
        // the text ("enBELL"), so only the NDEF parse can match.
        assert!(pattern_of_raw(&wrapped).is_none());
        assert_eq!(
            pattern_of_data(&wrapped).unwrap().as_str(),
            SHAVE_AND_A_HAIRCUT
        );

        // TLV-wrapped custom pattern (longer than 16 bytes, spans blocks).
        let mut wrapped_rhythm = [0u8; 48];
        let t = tlv(&text_record("200,100,100,100,100,100", "en"));
        wrapped_rhythm[..t.len()].copy_from_slice(&t);
        assert_eq!(
            pattern_of_data(&wrapped_rhythm).unwrap().as_str(),
            "200,100,100,100,100,100"
        );

        let other = tlv(&text_record("BEEP", "en"));
        let mut buf = [0u8; 48];
        buf[..other.len()].copy_from_slice(&other);
        assert!(pattern_of_data(&buf).is_none());
    }

    #[test]
    fn classic_sector_layouts() {
        assert_eq!(sector_count(TagKind::MifareClassic1K), 16);
        assert_eq!(sector_count(TagKind::MifareClassic4K), 40);
        assert_eq!(sector_count(TagKind::UltralightFamily), 0);
        assert_eq!(sector_count(TagKind::Iso14443_4), 0);

        let s0 = sector(TagKind::MifareClassic1K, 0).unwrap();
        assert_eq!(
            s0,
            Sector {
                first_data: 1,
                data_blocks: 2,
                trailer: 3
            }
        );
        let s1 = sector(TagKind::MifareClassic1K, 1).unwrap();
        assert_eq!((s1.first_data, s1.data_blocks, s1.trailer), (4, 3, 7));
        let s15 = sector(TagKind::MifareClassic1K, 15).unwrap();
        assert_eq!((s15.first_data, s15.data_blocks, s15.trailer), (60, 3, 63));
        assert!(sector(TagKind::MifareClassic1K, 16).is_none());

        // 4K: first 32 sectors identical to 1K, then 16-block sectors.
        for s in 0..16 {
            assert_eq!(
                sector(TagKind::MifareClassic4K, s),
                sector(TagKind::MifareClassic1K, s)
            );
        }
        let s31 = sector(TagKind::MifareClassic4K, 31).unwrap();
        assert_eq!(
            (s31.first_data, s31.data_blocks, s31.trailer),
            (124, 3, 127)
        );
        let s32 = sector(TagKind::MifareClassic4K, 32).unwrap();
        assert_eq!(
            (s32.first_data, s32.data_blocks, s32.trailer),
            (128, 15, 143)
        );
        let s39 = sector(TagKind::MifareClassic4K, 39).unwrap();
        assert_eq!(
            (s39.first_data, s39.data_blocks, s39.trailer),
            (240, 15, 255)
        );
        assert!(sector(TagKind::MifareClassic4K, 40).is_none());

        // Every block of a 1K (64) and a 4K (256) is accounted for exactly once.
        for (kind, total) in [
            (TagKind::MifareClassic1K, 64u16),
            (TagKind::MifareClassic4K, 256u16),
        ] {
            let mut covered = 0u16;
            for s in 0..sector_count(kind) {
                let sec = sector(kind, s).unwrap();
                let first = if s == 0 { 0 } else { sec.first_data };
                covered += u16::from(sec.first_data - first) + u16::from(sec.data_blocks) + 1;
                assert!(u16::from(sec.trailer) < total);
                assert!(u16::from(sec.first_data + sec.data_blocks) <= u16::from(sec.trailer));
            }
            assert_eq!(covered, total, "sectors must tile the card");
        }
        assert!(SECTOR_DATA_MAX >= 15 * 16);
    }

    #[test]
    fn bell_payload_matches_the_bell_firmware_contract() {
        // The BELL firmware alternates ring (even index) / pause (odd
        // index), in milliseconds, comma-separated, digits only. An odd
        // token count is valid: when the list ends BELL resets its index
        // to 0, which is even, so the relay is released.
        let tokens: heapless::Vec<u32, 32> = SHAVE_AND_A_HAIRCUT
            .split(',')
            .map(|t| t.parse::<u32>().expect("digits only"))
            .collect();
        assert_eq!(tokens.len(), 13, "seven rings, six pauses — ends on a ring");
        assert!(tokens.iter().all(|&t| t > 0 && t <= 1000));
        let rings: heapless::Vec<u32, 16> = tokens.iter().step_by(2).copied().collect();
        let pauses: heapless::Vec<u32, 16> = tokens.iter().skip(1).step_by(2).copied().collect();
        // The owner's rhythm (2026-12-15), verbatim.
        assert_eq!(rings, [200, 100, 100, 200, 100, 200, 200]);
        assert_eq!(pauses, [100, 100, 100, 100, 400, 100]);
        assert_eq!(
            pauses[..5]
                .iter()
                .enumerate()
                .max_by_key(|&(_, p)| *p)
                .unwrap()
                .0,
            4,
            "the long breath (400 ms) falls before the last two rings"
        );
        assert_eq!(TOPIC, "bell");
    }

    use DefaultKey::{Factory, Mad, Ndef};
    use MifareKeyType::{KeyA, KeyB};

    #[test]
    fn default_keys_are_the_public_spec_values() {
        assert_eq!(Mad.bytes(), [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5]);
        assert_eq!(Ndef.bytes(), [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7]);
        assert_eq!(Factory.bytes(), [0xFF; 6]);
        assert_eq!(Mad.name(), "mad");
        assert_eq!(Ndef.name(), "ndef");
        assert_eq!(Factory.name(), "factory");
    }

    fn assert_full_probe(order: &[Attempt; ATTEMPTS]) {
        for (i, attempt) in order.iter().enumerate() {
            assert!(
                !order[..i].contains(attempt),
                "repeated attempt {attempt:?} in {order:?}"
            );
        }
        // Every (key type, key) pair exactly once.
        for key_type in [KeyA, KeyB] {
            for key in [Mad, Ndef, Factory] {
                assert_eq!(
                    order.iter().filter(|a| **a == (key_type, key)).count(),
                    1,
                    "{key_type:?}/{key:?} must appear exactly once in {order:?}"
                );
            }
        }
    }

    #[test]
    fn probe_order_puts_the_likely_key_first() {
        // Sector 0 of a phone-formatted card: the MAD key, key A, first try.
        let dir = probe_order(Target::Directory, None);
        assert_eq!(dir[0], (KeyA, Mad));
        assert_eq!(dir[3], (KeyB, Mad), "all of key A before key B");
        assert_full_probe(&dir);

        // The NDEF sector: NDEF key first.
        let ndef = probe_order(Target::Ndef, None);
        assert_eq!(ndef[0], (KeyA, Ndef));
        assert_full_probe(&ndef);

        // Any other sector on a blank card: factory key first.
        let other = probe_order(Target::Other, None);
        assert_eq!(other[0], (KeyA, Factory));
        assert_full_probe(&other);
    }

    #[test]
    fn probe_order_tries_the_hint_first_without_duplicates() {
        // Factory opened the previous sector: try it first on the next one.
        let hinted = probe_order(Target::Other, Some((KeyA, Factory)));
        assert_eq!(hinted[0], (KeyA, Factory));
        assert_full_probe(&hinted);

        // A hint that is not the natural first choice moves to the front …
        let moved = probe_order(Target::Other, Some((KeyB, Ndef)));
        assert_eq!(moved[0], (KeyB, Ndef));
        assert_full_probe(&moved);

        // … and is never repeated where it would otherwise have come.
        assert_eq!(moved.iter().filter(|a| **a == (KeyB, Ndef)).count(), 1);
    }
}
