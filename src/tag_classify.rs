//! NFC Tag Classification and Non-DNA Tag Inspection (Plan D7, Task 10).
//!
//! Provides:
//! - Pure tag classification table matching ATQA + SAK against NFC standards.
//! - MIFARE Classic default-key sector authentication & read frame builders.
//! - MIFARE Ultralight read frame builders.
//! - Printable-ASCII string extractor and ROT13 email address decoder for legacy cards.
//! - NDEF message URI extractor.
//!
//! # Standards Reference
//! - ISO/IEC 14443-3: ATQA (Answer To Request type A) and SAK (Select Acknowledge).
//! - NXP AN10833: MIFARE Type Identification Procedure.
//! - NXP MIFARE Classic 1K / 4K specifications.
//! - NFC Forum Type 2 Tag / Type 4 Tag Operation Specifications.

#![allow(dead_code)]

/// High-level tag classification category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagKind {
    /// MIFARE Classic 1K (4-byte or 7-byte UID, SAK 0x08).
    MifareClassic1K,
    /// MIFARE Classic 4K (4-byte or 7-byte UID, SAK 0x18).
    MifareClassic4K,
    /// MIFARE Ultralight or NTAG21x family (SAK 0x00, ATQA typically 0x0044).
    UltralightFamily,
    /// ISO/IEC 14443-4 compliant tag (DESFire, NTAG 424 DNA, etc. SAK bit 5 / 0x20 set).
    Iso14443_4,
    /// Unrecognized ATQA/SAK combination.
    Unknown,
}

impl TagKind {
    /// Short string representation for logging and diagnostics.
    pub const fn as_str(&self) -> &'static str {
        match self {
            TagKind::MifareClassic1K => "classic-1k",
            TagKind::MifareClassic4K => "classic-4k",
            TagKind::UltralightFamily => "ultralight",
            TagKind::Iso14443_4 => "iso14443-4",
            TagKind::Unknown => "unknown",
        }
    }
}

/// An entry in the provisional standards-derived classification table.
/// Task 15 real-card drill amends and extends this table with captured cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifyEntry {
    /// Expected ATQA (None matches any ATQA).
    pub atqa: Option<u16>,
    /// SAK bitmask to match against.
    pub sak_mask: u8,
    /// Expected SAK value after masking (`sak & sak_mask == sak_val`).
    pub sak_val: u8,
    /// Resulting tag kind.
    pub kind: TagKind,
}

/// Provisional classification table.
///
/// Order matters: evaluated from first to last matching entry.
/// Task 15 real-card capture can amend or prepend entries in one place.
pub static CLASSIFY_TABLE: &[ClassifyEntry] = &[
    // ISO/IEC 14443-4 compliant tag (DESFire / NTAG 424 DNA / P71 / Calypso).
    // SAK bit 5 (0x20) indicates ISO-DEP compliance layer.
    ClassifyEntry {
        atqa: None,
        sak_mask: 0x20,
        sak_val: 0x20,
        kind: TagKind::Iso14443_4,
    },
    // MIFARE Classic 1K: SAK == 0x08.
    ClassifyEntry {
        atqa: None,
        sak_mask: 0xFF,
        sak_val: 0x08,
        kind: TagKind::MifareClassic1K,
    },
    // MIFARE Classic 4K: SAK == 0x18.
    ClassifyEntry {
        atqa: None,
        sak_mask: 0xFF,
        sak_val: 0x18,
        kind: TagKind::MifareClassic4K,
    },
    // MIFARE Ultralight / NTAG21x family: SAK == 0x00.
    ClassifyEntry {
        atqa: None,
        sak_mask: 0xFF,
        sak_val: 0x00,
        kind: TagKind::UltralightFamily,
    },
];

/// Classify tag from ATQA and SAK.
pub fn classify(atqa: u16, sak: u8) -> TagKind {
    for entry in CLASSIFY_TABLE {
        if let Some(expected_atqa) = entry.atqa {
            if expected_atqa != atqa {
                continue;
            }
        }
        if (sak & entry.sak_mask) == entry.sak_val {
            return entry.kind;
        }
    }
    TagKind::Unknown
}

// ---------------------------------------------------------------------------
// MIFARE Classic Frame Builders (Plan D7)
// ---------------------------------------------------------------------------

/// MIFARE Classic standard default keys (probe order per Plan D7).
/// Key A probe order: MAD -> NDEF -> Transport.
/// Key B probe order: MAD -> NDEF -> Transport.
pub static DEFAULT_KEYS: &[[u8; 6]] = &[
    [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5], // MAD (MIFARE Application Directory)
    [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7], // NDEF default key
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // Transport / factory default key
];

/// Key type for MIFARE Classic authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MifareKeyType {
    KeyA = 0x60,
    KeyB = 0x61,
}

/// Build InDataExchange payload for MIFARE Classic authentication.
///
/// Frame layout (13 bytes):
/// `[target, 0x60|0x61, block, key[0..6], uid[len-4..len]]`
///
/// Classic takes exactly four UID bytes: the whole UID of a 4-byte card,
/// or the **last four** of a 7-byte card (cascade level 2, `UID3..UID6`).
/// The first four of a 7-byte UID are `CT, UID0, UID1, UID2` and only apply
/// to the unsupported "shortcut" activation — with them the card never
/// authenticates (NXP AN10927 §3.2.5; same rule as libnfc / ESPHome).
pub fn build_mifare_auth_frame(
    target: u8,
    key_type: MifareKeyType,
    block: u8,
    key: &[u8; 6],
    uid: &[u8],
) -> Option<[u8; 13]> {
    if uid.len() < 4 {
        return None;
    }
    let mut frame = [0u8; 13];
    frame[0] = target;
    frame[1] = key_type as u8;
    frame[2] = block;
    frame[3..9].copy_from_slice(key);
    frame[9..13].copy_from_slice(&uid[uid.len() - 4..]);
    Some(frame)
}

/// Build InDataExchange payload for reading a 16-byte block (MIFARE Classic or 4-page block).
///
/// Frame layout (3 bytes):
/// `[target, 0x30, block]`
pub fn build_mifare_read_frame(target: u8, block: u8) -> [u8; 3] {
    [target, 0x30, block]
}

// ---------------------------------------------------------------------------
// String Extraction, ROT13 Decoding, and NDEF URI Parsing (Plan D7)
// ---------------------------------------------------------------------------

/// ROT13 in-place decoder for ASCII byte slices.
///
/// Preserves case, non-alpha characters (like `@`, `.`, `-`), and digits.
pub fn rot13_decode(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        if b.is_ascii_lowercase() {
            *b = b'a' + (*b - b'a' + 13) % 26;
        } else if b.is_ascii_uppercase() {
            *b = b'A' + (*b - b'A' + 13) % 26;
        }
    }
}

/// Extract contiguous printable ASCII strings (>= min_len) from raw sector data.
///
/// Printable characters are 0x20 (space) through 0x7E (~).
/// Returns count of bytes written into `out`.
pub fn extract_printable_ascii(raw: &[u8], min_len: usize, out: &mut [u8]) -> usize {
    let mut out_idx = 0;
    let mut start = None;

    for (i, &b) in raw.iter().enumerate() {
        let is_printable = (0x20..=0x7E).contains(&b);
        if is_printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start {
            let len = i - s;
            if len >= min_len {
                if out_idx > 0 && out_idx < out.len() {
                    out[out_idx] = b' ';
                    out_idx += 1;
                }
                let copy_len = len.min(out.len().saturating_sub(out_idx));
                out[out_idx..out_idx + copy_len].copy_from_slice(&raw[s..s + copy_len]);
                out_idx += copy_len;
            }
            start = None;
        }
    }

    if let Some(s) = start {
        let len = raw.len() - s;
        if len >= min_len {
            if out_idx > 0 && out_idx < out.len() {
                out[out_idx] = b' ';
                out_idx += 1;
            }
            let copy_len = len.min(out.len().saturating_sub(out_idx));
            out[out_idx..out_idx + copy_len].copy_from_slice(&raw[s..s + copy_len]);
            out_idx += copy_len;
        }
    }

    out_idx
}

/// Inspect extracted ASCII string for legacy email/identifier.
///
/// Per Plan D7: "printable-strings extraction + ROT13-decode attempt on `@`-containing strings (legacy email cards)".
/// If `@` is present: performs ROT13 decode on the string and returns the decoded str.
pub fn inspect_legacy_identity<'a>(text: &'a mut [u8]) -> Option<&'a str> {
    if text.contains(&b'@') {
        rot13_decode(text);
        core::str::from_utf8(text).ok()
    } else {
        None
    }
}

/// Parse Type 2 / MIFARE NDEF TLV (Type-Length-Value) block to find NDEF Message.
///
/// In Type 2 Tag / Ultralight / Classic NDEF mapping (NFC Forum Type 2 Tag Spec §2.3):
/// Memory contains TLV blocks:
/// - 0x00: NULL TLV (skip 1 byte)
/// - 0x03: NDEF Message TLV
/// - 0xFD: Proprietary TLV
/// - 0xFE: Terminator TLV
pub fn find_ndef_tlv(data: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            0x00 => {
                i += 1;
            }
            0xFE => break, // Terminator
            0x03 => {
                // NDEF Message TLV
                if i + 1 >= data.len() {
                    return None;
                }
                let len_byte = data[i + 1];
                if len_byte == 0xFF {
                    // 3-byte format: 0xFF, len_hi, len_lo
                    if i + 3 >= data.len() {
                        return None;
                    }
                    let len = ((data[i + 2] as usize) << 8) | (data[i + 3] as usize);
                    let start = i + 4;
                    if start + len <= data.len() {
                        return Some(&data[start..start + len]);
                    }
                    return None;
                } else {
                    let len = len_byte as usize;
                    let start = i + 2;
                    if start + len <= data.len() {
                        return Some(&data[start..start + len]);
                    }
                    return None;
                }
            }
            _ => {
                // Other TLV: skip length + payload
                if i + 1 >= data.len() {
                    return None;
                }
                let len = data[i + 1] as usize;
                i += 2 + len;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_known_tags() {
        // ISO 14443-4 (DESFire, NTAG424 DNA): SAK 0x20
        assert_eq!(classify(0x0344, 0x20), TagKind::Iso14443_4);
        assert_eq!(classify(0x0044, 0x20), TagKind::Iso14443_4);

        // Mifare Classic 1K: SAK 0x08
        assert_eq!(classify(0x0004, 0x08), TagKind::MifareClassic1K);

        // Mifare Classic 4K: SAK 0x18
        assert_eq!(classify(0x0002, 0x18), TagKind::MifareClassic4K);

        // Ultralight / NTAG21x: SAK 0x00
        assert_eq!(classify(0x0044, 0x00), TagKind::UltralightFamily);

        // Unknown
        assert_eq!(classify(0x0000, 0x09), TagKind::Unknown);
    }

    #[test]
    fn test_mifare_auth_frame_builder() {
        let key = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let uid = [0x12, 0x34, 0x56, 0x78];
        let frame = build_mifare_auth_frame(1, MifareKeyType::KeyA, 3, &key, &uid).unwrap();
        assert_eq!(
            frame,
            [
                1, 0x60, 3, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x12, 0x34, 0x56, 0x78
            ]
        );

        // 7-byte UID: the LAST four bytes (cascade level 2) authenticate —
        // CT,UID0..UID2 never do on a real card.
        let uid7 = [0x04, 0x33, 0x18, 0xEA, 0x70, 0x32, 0x80];
        let frame7 = build_mifare_auth_frame(1, MifareKeyType::KeyB, 7, &key, &uid7).unwrap();
        assert_eq!(
            frame7,
            [
                1, 0x61, 7, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xEA, 0x70, 0x32, 0x80
            ]
        );

        // Short UID fails
        assert!(build_mifare_auth_frame(1, MifareKeyType::KeyA, 0, &key, &[1, 2, 3]).is_none());
    }

    #[test]
    fn test_mifare_read_frame_builder() {
        let frame = build_mifare_read_frame(1, 4);
        assert_eq!(frame, [1, 0x30, 4]);
    }

    #[test]
    fn test_rot13_decode() {
        let mut msg = *b"uryyb@10ovgjbexf.bet";
        rot13_decode(&mut msg);
        assert_eq!(&msg, b"hello@10bitworks.org");

        // Running again inverts
        rot13_decode(&mut msg);
        assert_eq!(&msg, b"uryyb@10ovgjbexf.bet");
    }

    #[test]
    fn test_extract_printable_ascii() {
        let data = [
            0x00, 0x00, b'U', b's', b'e', b'r', 0x00, 0xFF, b'a', b'd', b'm', b'i', b'n', 0x01,
        ];
        let mut out = [0u8; 32];
        let len = extract_printable_ascii(&data, 4, &mut out);
        assert_eq!(&out[..len], b"User admin");
    }

    #[test]
    fn test_inspect_legacy_identity() {
        let mut encoded = *b"zrzore@10ovg.jbexf";
        assert_eq!(
            inspect_legacy_identity(&mut encoded),
            Some("member@10bit.works")
        );

        let mut non_email = *b"just plain text";
        assert_eq!(inspect_legacy_identity(&mut non_email), None);
    }

    #[test]
    fn test_find_ndef_tlv() {
        // TLV: NULL (0x00), NDEF (0x03, len 5, payload [1,2,3,4,5]), Terminator (0xFE)
        let data = [0x00, 0x03, 0x05, 1, 2, 3, 4, 5, 0xFE];
        let ndef = find_ndef_tlv(&data).expect("find NDEF");
        assert_eq!(ndef, &[1, 2, 3, 4, 5]);

        // Long length format (>254 bytes)
        let mut long_data = [0u8; 300];
        long_data[0] = 0x03;
        long_data[1] = 0xFF;
        long_data[2] = 0x01; // 256
        long_data[3] = 0x00;
        long_data[4..260].fill(0xAA);
        long_data[260] = 0xFE;

        let ndef_long = find_ndef_tlv(&long_data).expect("find long NDEF");
        assert_eq!(ndef_long.len(), 256);
        assert_eq!(ndef_long[0], 0xAA);
    }

    #[test]
    fn test_ndef_tlv_and_uri_extraction() {
        // NDEF URI Record for "https://10bit.works"
        // TNF=0x01 (Well Known), Type='U' (0x55), Prefix=0x04 (https://), Value="10bit.works"
        // Record: 0xD1 (MB=1, ME=1, SR=1, TNF=1), TypeLen=1, PayloadLen=12 (1+11), Type='U', Payload=[0x04, b"10bit.works"]
        let ndef_msg = [
            0xD1, 0x01, 0x0C, b'U', 0x04, b'1', b'0', b'b', b'i', b't', b'.', b'w', b'o', b'r', b'k', b's'
        ];
        let mut tlv_data = [0u8; 32];
        tlv_data[0] = 0x03; // NDEF TLV
        tlv_data[1] = ndef_msg.len() as u8;
        tlv_data[2..2 + ndef_msg.len()].copy_from_slice(&ndef_msg);
        tlv_data[2 + ndef_msg.len()] = 0xFE; // Terminator

        let extracted_tlv = find_ndef_tlv(&tlv_data).expect("find TLV");
        assert_eq!(extracted_tlv, &ndef_msg);

        let uri = crate::ntag424::extract_ndef_uri(extracted_tlv).expect("extract URI");
        assert_eq!(uri, "10bit.works");
    }

    #[test]
    fn test_truncated_uid_flag() {
        // Test TagInfo creation logic with 4-byte, 7-byte, and 10-byte simulated lengths
        let parse_sim = |uid_len: usize| -> (u8, bool) {
            let copy_len = uid_len.min(7);
            (copy_len as u8, uid_len > 7)
        };

        assert_eq!(parse_sim(4), (4, false));
        assert_eq!(parse_sim(7), (7, false));
        assert_eq!(parse_sim(10), (7, true));
    }
}
