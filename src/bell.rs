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
//! whitespace, on default-key MIFARE Classic (1K/4K) and on
//! Ultralight/NTAG21x tags. A longer word containing the keyword
//! (`DOORBELL`) does not match.
//!
//! Everything here is pure so it is unit-tested on the host; the card I/O
//! lives in `node.rs`.

use crate::tag_classify::{self, TagKind};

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
/// The scan blocks the NFC loop, so it must stay short; a default-key 1K
/// card completes in well under a second.
pub const SCAN_BUDGET_MS: u64 = 1_500;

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
}
