//! Doorbell card: a plain, non-DNA card whose text says `BELL` rings the
//! shop doorbell.
//!
//! The front-door reader is already on the broker, so it publishes the ring
//! itself — no verifier round-trip, and the bell works whatever the verifier
//! or Authentik are doing. The bell (github.com/10BitWorks/BELL, ESP8266 +
//! PubSubClient) subscribes to [`TOPIC`] and plays a CSV of milliseconds as
//! ring, pause, ring, pause …; [`SHAVE_AND_A_HAIRCUT`] is the sequence from
//! that repo's `notes.txt`.
//!
//! # Card side
//!
//! The keyword may be stored either as an NDEF Text record (phone apps:
//! NFC Tools / TagWriter) or as raw ASCII in a data block (MIFARE Classic
//! Tool). Both are accepted, case-insensitively and ignoring surrounding
//! whitespace, on MIFARE Classic (1K/4K) carrying the public default keys
//! and on Ultralight/NTAG21x tags. A longer word containing the keyword
//! (`DOORBELL`) does not match.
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

/// MQTT topic the bell subscribes to (QoS 0 subscriber; the reader
/// publishes QoS 1).
pub const TOPIC: &str = "bell";

/// Text a card must hold to ring the doorbell (matched case-insensitively).
pub const KEYWORD: &[u8] = b"BELL";

/// "Shave and a haircut — two bits", in the bell firmware's CSV contract:
/// milliseconds alternating ring, pause, ring, pause …
/// (10BitWorks/BELL `notes.txt`, "Arduino tone shave and a haircut").
pub const SHAVE_AND_A_HAIRCUT: &str = "200,250,100,150,100,150,200,500,200,300,250,350,400,500";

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

/// Raw-storage form: some whole printable run in `data` (block padding is
/// non-printable) is the keyword.
pub fn raw_has_keyword(data: &[u8]) -> bool {
    let mut start = None;
    for i in 0..=data.len() {
        let printable = i < data.len() && is_printable(data[i]);
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if is_keyword(&data[s..i]) {
                return true;
            }
        }
    }
    false
}

/// NDEF form: any Text record (`RTD-Text`, well-known type `T`) in the
/// message holds the keyword. Walks every record; chunked records and
/// UTF-16 text are skipped rather than misread.
pub fn ndef_has_keyword(ndef: &[u8]) -> bool {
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
                        if is_keyword(text) {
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

/// Either form: raw keyword anywhere in `data`, or an NDEF message TLV
/// (`0x03 len …`, as laid out from the first data block of a sector / page
/// 4 of a Type 2 tag) holding it.
pub fn data_has_keyword(data: &[u8]) -> bool {
    raw_has_keyword(data) || tag_classify::find_ndef_tlv(data).is_some_and(ndef_has_keyword)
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

/// Most sectors on any Classic card (4K): the size of a visit-order array.
pub const MAX_SECTORS: usize = 40;

/// Bytes of sector 0 that make up the MIFARE Application Directory: data
/// block 1 followed by data block 2 (zeroes on a 4K card, whose second MAD
/// lives in sector 16).
pub const MAD_BYTES: usize = 32;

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

/// Sectors whose MIFARE Application Directory entry is the NDEF application
/// (AID [`tag_classify::MAD_AID_NDEF`]), as a bitmask (bit `s` = sector
/// `s`). `mad` is sector 0's data blocks (block 1, then block 2).
///
/// MAD1 layout: block 1 = 2-byte CRC, the info byte, then one AID byte each
/// for sectors 1..=13; block 2 = the AIDs for sectors 14 and 15. Zero means
/// "no NDEF application here" (not NDEF-formatted, or the card is 4K and
/// only its second MAD, in sector 16, lists one — left to the sequential
/// scan).
pub fn mad_ndef_sectors(mad: &[u8]) -> u64 {
    let mut mask = 0u64;
    for sector in 1u64..=15 {
        let offset = if sector <= 13 {
            2 + sector as usize
        } else {
            16 + (sector as usize - 14)
        };
        if mad.get(offset) == Some(&tag_classify::MAD_AID_NDEF) {
            mask |= 1 << sector;
        }
    }
    mask
}

/// Sectors to treat as the NDEF application once sector 0 has opened with
/// the MAD key: the MAD's own list ([`mad_ndef_sectors`]) **plus sector 1,
/// unconditionally**. Every NDEF-on-Classic formatter (Android, NXP
/// TagWriter, NFC Tools) starts the NDEF message in sector 1, right after
/// the directory — and not every formatter writes an AID byte the table
/// above knows, so the directory alone must not decide this.
pub fn ndef_sectors(mad: &[u8]) -> u64 {
    mad_ndef_sectors(mad) | (1 << 1)
}

/// Bit `s` set in a sector mask from [`mad_ndef_sectors`] / [`ndef_sectors`].
pub fn mask_has(mask: u64, sector: usize) -> bool {
    sector < 64 && mask & (1u64 << sector) != 0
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

    #[test]
    fn keyword_is_case_insensitive_and_trimmed() {
        assert!(is_keyword(b"BELL"));
        assert!(is_keyword(b"bell"));
        assert!(is_keyword(b"  Bell \t"));
        assert!(!is_keyword(b"BEL"));
        assert!(!is_keyword(b"BELLS"));
        assert!(!is_keyword(b"DOORBELL"));
        assert!(!is_keyword(b"BELL RING"));
        assert!(!is_keyword(b""));
    }

    #[test]
    fn ndef_text_record_is_recognised() {
        assert!(ndef_has_keyword(&text_record("BELL", "en")));
        assert!(ndef_has_keyword(&text_record(" bell ", "en-US")));
        assert!(!ndef_has_keyword(&text_record("Doorbell", "en")));
        assert!(!ndef_has_keyword(&text_record("", "en")));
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
        assert!(ndef_has_keyword(&msg));

        // A long (non-short) record before the text record: 4-byte length.
        let mut long = heapless::Vec::<u8, 96>::new();
        long.extend_from_slice(&[0x80, 0x01, 0x00, 0x00, 0x00, 0x03, b'U', 0x00, 0x01, 0x02])
            .unwrap(); // MB only (no ME, no SR), type U, 3-byte payload
        long.extend_from_slice(&text_record("BELL", "en")).unwrap();
        assert!(ndef_has_keyword(&long));

        // A record with an ID length byte (IL set) before the text record.
        let mut with_id = heapless::Vec::<u8, 96>::new();
        with_id
            .extend_from_slice(&[0x98, 0x01, 0x02, 0x01, b'U', 0x2A, 0x00, 0x01])
            .unwrap(); // MB|SR|IL, id len 1, type U, id 0x2A, payload 2
        with_id
            .extend_from_slice(&text_record("BELL", "en"))
            .unwrap();
        assert!(ndef_has_keyword(&with_id));
    }

    #[test]
    fn ndef_ignores_non_text_malformed_and_utf16() {
        // URI record carrying the keyword is not a text record.
        let uri = [0xD1, 0x01, 0x05, b'U', 0x04, b'B', b'E', b'L', b'L'];
        assert!(!ndef_has_keyword(&uri));
        // External (MIME) type "T" is not RTD-Text.
        assert!(!ndef_has_keyword(&[
            0xD4, 0x01, 0x05, b'T', 0x02, b'e', b'n', b'B', b'E'
        ]));
        // Chunked text record (CF set): not assembled, never matched.
        assert!(!ndef_has_keyword(&[
            0xF5, 0x01, 0x05, b'T', 0x02, b'e', b'n', b'B', b'E'
        ]));
        // UTF-16 text record (status bit 7): skipped.
        assert!(!ndef_has_keyword(&[
            0xD1, 0x01, 0x0A, b'T', 0x82, b'e', b'n', 0, b'B', 0, b'E', 0, b'L', 0, b'L'
        ]));
        // Truncated frames never panic and never match.
        for cut in 0..text_record("BELL", "en").len() {
            assert!(!ndef_has_keyword(&text_record("BELL", "en")[..cut]));
        }
        assert!(!ndef_has_keyword(&[]));
        assert!(!ndef_has_keyword(&[0xD1]));
        assert!(!ndef_has_keyword(&[0xD1, 0x01]));
        // Language length larger than the payload.
        assert!(!ndef_has_keyword(&[0xD1, 0x01, 0x02, b'T', 0x3F, b'e']));
    }

    #[test]
    fn raw_block_text_is_recognised_as_a_whole_word() {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(b"BELL");
        assert!(raw_has_keyword(&block));

        let mut padded = [0xFFu8; 16];
        padded[..8].copy_from_slice(b"  bell  ");
        padded[8..].fill(0x00);
        assert!(raw_has_keyword(&padded));

        let mut not_bell = [0u8; 16];
        not_bell[..8].copy_from_slice(b"DOORBELL");
        assert!(!raw_has_keyword(&not_bell));

        // Keyword split across a non-printable byte is two runs.
        let mut split = [0u8; 16];
        split[..3].copy_from_slice(b"BEL");
        split[3] = 0x00;
        split[4] = b'L';
        assert!(!raw_has_keyword(&split));

        // A printable run that runs to the end of the buffer.
        assert!(raw_has_keyword(b"\x00\x00BELL"));
        assert!(!raw_has_keyword(&[0u8; 16]));
        assert!(!raw_has_keyword(&[]));
    }

    #[test]
    fn data_accepts_raw_or_tlv_wrapped() {
        // MCT-style: text sits directly in the sector's first block.
        let mut raw = [0u8; 48];
        raw[..4].copy_from_slice(b"BELL");
        assert!(data_has_keyword(&raw));

        // TagWriter-style: NDEF TLV then the message.
        let mut wrapped = [0u8; 48];
        let t = tlv(&text_record("BELL", "en"));
        wrapped[..t.len()].copy_from_slice(&t);
        // The raw scan alone must NOT see it: the language code glues to
        // the text ("enBELL"), so only the NDEF parse can match.
        assert!(!raw_has_keyword(&wrapped));
        assert!(data_has_keyword(&wrapped));

        let other = tlv(&text_record("BEEP", "en"));
        let mut buf = [0u8; 48];
        buf[..other.len()].copy_from_slice(&other);
        assert!(!data_has_keyword(&buf));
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
        // index), in milliseconds, comma-separated, digits only.
        let tokens: heapless::Vec<u32, 32> = SHAVE_AND_A_HAIRCUT
            .split(',')
            .map(|t| t.parse::<u32>().expect("digits only"))
            .collect();
        assert_eq!(tokens.len(), 14, "seven rings, seven pauses");
        assert!(tokens.iter().all(|&t| t > 0 && t <= 1000));
        assert!(
            tokens.len() % 2 == 0,
            "ends on a pause so the relay releases"
        );
        // Even index = ring, odd = pause (BELL `update_my_mqtt`). Rhythm per
        // notes.txt: "shave and a haircut" then the "two bits" answer, with
        // the long breath (500 ms) before the answer and the held last note.
        let rings: heapless::Vec<u32, 16> = tokens.iter().step_by(2).copied().collect();
        let pauses: heapless::Vec<u32, 16> = tokens.iter().skip(1).step_by(2).copied().collect();
        assert_eq!(rings, [200, 100, 100, 200, 200, 250, 400]);
        assert_eq!(pauses, [250, 150, 150, 500, 300, 350, 500]);
        assert_eq!(
            pauses[..6]
                .iter()
                .enumerate()
                .max_by_key(|&(_, p)| *p)
                .unwrap()
                .0,
            3,
            "the long breath falls after the fourth ring"
        );
        assert_eq!(
            *rings.iter().max().unwrap(),
            rings[6],
            "the held final note"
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

    /// MAD1 as a phone leaves it on a 1K card: CRC, info byte, one AID per
    /// sector starting at sector 1, NDEF (`0x11`) where the app went.
    fn mad(ndef_sectors: &[usize]) -> heapless::Vec<u8, 32> {
        let mut m = heapless::Vec::new();
        m.extend_from_slice(&[0x04, 0x11, 0x03]).unwrap(); // CRC, info
        m.resize(MAD_BYTES, 0x00).unwrap();
        for &s in ndef_sectors {
            let offset = if s <= 13 { 2 + s } else { 16 + (s - 14) };
            m[offset] = tag_classify::MAD_AID_NDEF;
        }
        m
    }

    #[test]
    fn mad_lists_the_ndef_sectors() {
        // NFC Tools default: NDEF application in sector 1.
        assert_eq!(mad_ndef_sectors(&mad(&[1])), 0b0000_0000_0000_0010);
        // A card with the message continued over sectors 1..=4.
        assert_eq!(mad_ndef_sectors(&mad(&[1, 2, 3, 4])), 0b0000_0000_0001_1110);
        // The last three AIDs live in block 2.
        assert_eq!(mad_ndef_sectors(&mad(&[13])), 1 << 13);
        assert_eq!(mad_ndef_sectors(&mad(&[14])), 1 << 14);
        assert_eq!(mad_ndef_sectors(&mad(&[15])), 1 << 15);

        // Nothing listed, factory-formatted, empty or truncated: no NDEF.
        assert_eq!(mad_ndef_sectors(&mad(&[])), 0);
        assert_eq!(mad_ndef_sectors(&[0u8; 32]), 0);
        assert_eq!(mad_ndef_sectors(&[]), 0);
        // Truncated to CRC + info (no AID bytes yet).
        assert_eq!(mad_ndef_sectors(&mad(&[1])[..3]), 0);
        // Only block 1 read: sectors 1..=13 still resolve, 14 and 15 cannot.
        assert_eq!(mad_ndef_sectors(&mad(&[1, 15])[..16]), 0b10);
        // Sector 0 is never listed (the MAD itself lives there).
        assert_eq!(mad_ndef_sectors(&mad(&[1])) & 1, 0);
    }

    #[test]
    fn ndef_sectors_always_includes_sector_one_once_the_mad_key_opened_sector_zero() {
        // An NDEF-formatted card whose MAD byte the table does not know
        // (seen on a real NFC Tools card: sector 0 opened with the MAD key,
        // the parse found nothing): sector 1 is still the NDEF sector.
        let unknown_layout = {
            let mut m = heapless::Vec::<u8, 32>::new();
            m.extend_from_slice(&[0x0F, 0x00, 0x00, 0x00, 0xE1])
                .unwrap();
            m.resize(32, 0x00).unwrap();
            m
        };
        assert_eq!(mad_ndef_sectors(&unknown_layout), 0);
        assert_eq!(ndef_sectors(&unknown_layout), 1 << 1);

        // A known layout keeps its extra sectors and gains nothing new.
        assert_eq!(ndef_sectors(&mad(&[1, 2])), 0b110);
        assert_eq!(ndef_sectors(&mad(&[3])), (1 << 3) | (1 << 1));
        assert_eq!(ndef_sectors(&[]), 1 << 1);
    }

    #[test]
    fn mask_has_bounds() {
        let mask = ndef_sectors(&mad(&[15]));
        assert!(mask_has(mask, 1));
        assert!(mask_has(mask, 15));
        assert!(!mask_has(mask, 2));
        assert!(!mask_has(mask, 0));
        // Out of the mask's range never indexes out of bounds.
        assert!(!mask_has(mask, 64));
        assert!(!mask_has(u64::MAX, 64));
        assert!(mask_has(u64::MAX, 63));
    }
}
