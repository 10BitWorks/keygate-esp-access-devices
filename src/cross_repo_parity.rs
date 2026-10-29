//! Cross-repo parity test suite (Plan S0 / Checkbox 13).
//!
//! Validates:
//! 1. SUN crypto parity against access-control-verifier (SV1 diversification, SV2 session MAC,
//!    uppercase ASCII mirror input, truncated 8-byte CMAC).
//! 2. 20-byte RosterEntry binary layout parity.
//! 3. Reason vocabulary parity (Plan D2 10 normative strings).
//! 4. Full chunk-level sync wire codec vectors (unified 0-based).

#![cfg(test)]

use crate::exchange::{parse_sync_chunk, SyncAssembler, SYNC_HEADER_SIZE, SYNC_TRAILER_SIZE};
use crate::keygate_store::{crc32, RosterEntry, ROSTER_ENTRY_SIZE};
use crate::tap_decision::{
    compute_sun_cmac, ct_eq_8, diversify_key, reasons, session_mac_key, verify_sun_cmac,
};

/// Master key shared across both repos for golden vector testing.
pub const TEST_MASTER_BYTES: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f,
];

/// Tuple: (uid_bytes, counter, session_bytes, cmac_bytes)
pub const SHARED_SUN_CRYPTO_VECTORS: &[([u8; 7], u32, [u8; 16], [u8; 8])] = &[
    // Vector set 1: existing golden UID 046522cabc5d80
    (
        [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80],
        1,
        [
            0xc3, 0x03, 0x19, 0xac, 0x9b, 0x92, 0x4d, 0x5d, 0x42, 0xf1, 0xdb, 0x87, 0x18, 0x21,
            0xe6, 0x5b,
        ],
        [0x4b, 0xe4, 0x03, 0xba, 0x3e, 0x9b, 0x7b, 0xd0],
    ),
    (
        [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80],
        8,
        [
            0x08, 0xd4, 0x38, 0x0c, 0x34, 0xf4, 0x1e, 0xd6, 0x50, 0x6c, 0x63, 0x62, 0xaa, 0x43,
            0xb2, 0x87,
        ],
        [0xc8, 0x94, 0xc3, 0x66, 0xc5, 0x80, 0x2e, 0x34],
    ),
    (
        [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80],
        255,
        [
            0x30, 0x48, 0xe9, 0x17, 0xd8, 0x55, 0x46, 0x61, 0x60, 0xe7, 0x3e, 0x37, 0xe4, 0x62,
            0x2c, 0x94,
        ],
        [0x30, 0xa0, 0x8b, 0x95, 0xba, 0xad, 0x09, 0xa4],
    ),
    (
        [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80],
        0x000105,
        [
            0xfe, 0x33, 0x94, 0x96, 0x93, 0x15, 0xba, 0x9c, 0x77, 0xeb, 0x7b, 0xa5, 0x93, 0xaa,
            0xae, 0x49,
        ],
        [0x0e, 0x96, 0xdf, 0x7a, 0x90, 0x77, 0x22, 0xea],
    ),
    (
        [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80],
        0x123456,
        [
            0x1d, 0xcf, 0x65, 0xfe, 0x6b, 0x2e, 0xee, 0xdb, 0x45, 0x63, 0xe5, 0x93, 0x4e, 0x7f,
            0x9f, 0xda,
        ],
        [0x51, 0xd6, 0x2d, 0x0c, 0x55, 0x50, 0xd6, 0x3b],
    ),
    (
        [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80],
        0xffffff,
        [
            0x68, 0xe2, 0x1b, 0xb8, 0xaa, 0x8e, 0xfc, 0x9e, 0x0d, 0x20, 0x87, 0xdf, 0xc1, 0xb7,
            0xbe, 0x72,
        ],
        [0x9d, 0x03, 0xd0, 0x77, 0x33, 0x27, 0x93, 0x47],
    ),
    // Vector set 2: production-format UID 04123456789abc (from 20B golden roster entry)
    (
        [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        1,
        [
            0x49, 0x61, 0xdc, 0xbf, 0x96, 0x4f, 0x74, 0x21, 0xbf, 0xb2, 0x52, 0x5f, 0x0e, 0x51,
            0xad, 0x6c,
        ],
        [0x61, 0x19, 0x14, 0x6c, 0x15, 0x70, 0xfc, 0x19],
    ),
    (
        [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        8,
        [
            0xba, 0xec, 0xf0, 0xbb, 0x61, 0xea, 0x27, 0x6e, 0x97, 0x64, 0x43, 0x19, 0x15, 0xe4,
            0x0a, 0x4f,
        ],
        [0x3e, 0x2f, 0x66, 0x93, 0xbe, 0xee, 0xb4, 0xfc],
    ),
    (
        [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        255,
        [
            0x0a, 0xa6, 0xf4, 0x3e, 0xd6, 0xc7, 0xa1, 0xab, 0xf4, 0x71, 0x33, 0x7b, 0xb0, 0xe8,
            0x67, 0x92,
        ],
        [0x18, 0xd5, 0x17, 0xfe, 0xa2, 0x17, 0xff, 0xc2],
    ),
    (
        [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        0x000105,
        [
            0x50, 0x98, 0x1e, 0xa5, 0xa8, 0x95, 0x39, 0x5e, 0xcf, 0x33, 0x03, 0xfb, 0x35, 0x51,
            0xe7, 0xa2,
        ],
        [0xa7, 0xdf, 0xac, 0x41, 0xe8, 0x8e, 0x7e, 0xcc],
    ),
    (
        [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        0x123456,
        [
            0xa7, 0x57, 0x85, 0x9b, 0xbb, 0x11, 0x16, 0x38, 0x4c, 0x50, 0x19, 0xfd, 0x53, 0x03,
            0xeb, 0xc5,
        ],
        [0x53, 0x94, 0x25, 0xae, 0xf9, 0x6d, 0x03, 0x85],
    ),
    (
        [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        0xffffff,
        [
            0x52, 0x0b, 0xd5, 0xb9, 0xc9, 0x6d, 0x16, 0x7a, 0x49, 0x2a, 0xcc, 0xd0, 0x25, 0xa3,
            0x1f, 0xf7,
        ],
        [0x18, 0x6c, 0x9f, 0xec, 0xc2, 0x85, 0x04, 0x11],
    ),
];

/// Shared golden 20-byte roster entry:
/// UID: 04123456789abc
/// Counter: 0x000105
/// Expiry: 1798761600 (0x6B36EC80)
/// Key Version: 1
/// Entry Gen: 1
/// Flags: 0
pub const GOLDEN_ROSTER_ENTRY_BYTES: [u8; 20] = [
    0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x05, 0x01, 0x00, 0x80, 0xec, 0x36, 0x6b, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Shared chunk payload for 1 chunk of 1 (roster_gen = 100):
/// Unified wire format (0-based: chunk = 0, of = 1):
/// Header (14B) + Entry (20B) + CRC-32 (4B) = 38 bytes.
pub const GOLDEN_CHUNK_0BASED: [u8; 38] = [
    0x47, 0x4b, // magic: 0x4B47 "KG"
    0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // roster_gen: 100 u64
    0x00, 0x00, // chunk: 0 u16
    0x01, 0x00, // of: 1 u16
    // 20B entry:
    0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x05, 0x01, 0x00, 0x80, 0xec, 0x36, 0x6b, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x00,
    // CRC-32 IEEE 802.3: 0x1877018E
    0x8e, 0x01, 0x77, 0x18,
];

pub const GOLDEN_CHUNK_FIRMWARE_0BASED: [u8; 38] = GOLDEN_CHUNK_0BASED;

/// Normative 10-reason vocabulary (Plan D2).
pub const EXPECTED_REASONS: &[&str] = &[
    reasons::UNKNOWN_TAG,
    reasons::COUNTER_REPLAY,
    reasons::COUNTER_SATURATED,
    reasons::EXPIRED,
    reasons::INACTIVE,
    reasons::OVERRIDDEN,
    reasons::CMAC_FAIL,
    reasons::UNCOMMISSIONED,
    reasons::POLICY_DENIED,
    reasons::GRANTED,
];

#[test]
fn test_sun_crypto_parity_vectors() {
    for &(uid, ctr, session_expected, cmac_expected) in SHARED_SUN_CRYPTO_VECTORS {
        // 1. Diversification: tag_key = aes_cmac(master, [0x01 || uid])
        let tag_key = diversify_key(&TEST_MASTER_BYTES, &uid);

        // 2. Session key: SV2 = 3CC300010080 || uid || counter_le
        let session = session_mac_key(&tag_key, &uid, ctr);
        assert_eq!(
            session, session_expected,
            "Session key mismatch for uid={:?} ctr={}",
            uid, ctr
        );

        // 3. CMAC computation
        let cmac = compute_sun_cmac(&tag_key, &uid, ctr);
        assert_eq!(
            cmac, cmac_expected,
            "CMAC mismatch for uid={:?} ctr={}",
            uid, ctr
        );

        // 4. Verification
        assert!(
            verify_sun_cmac(&TEST_MASTER_BYTES, &uid, ctr, &cmac),
            "verify_sun_cmac failed for uid={:?} ctr={}",
            uid, ctr
        );
        assert!(ct_eq_8(&cmac, &cmac_expected));
    }
}

#[test]
fn test_20b_roster_entry_layout_parity() {
    let entry = RosterEntry {
        uid: [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        counter: 0x000105,
        expiry_epoch: 1798761600,
        key_version: 1,
        entry_gen: 1,
        flags: 0,
    };

    let mut encoded = [0u8; 20];
    entry.encode(&mut encoded);
    assert_eq!(
        encoded, GOLDEN_ROSTER_ENTRY_BYTES,
        "20B RosterEntry wire layout mismatch"
    );

    let decoded = RosterEntry::decode(&encoded);
    assert_eq!(decoded, entry, "RosterEntry decode mismatch");
}

#[test]
fn test_reason_vocabulary_parity() {
    assert_eq!(
        EXPECTED_REASONS.len(),
        10,
        "Reason count must be exactly 10"
    );
    assert_eq!(reasons::UNKNOWN_TAG, "unknown_tag");
    assert_eq!(reasons::COUNTER_REPLAY, "counter_replay");
    assert_eq!(reasons::COUNTER_SATURATED, "counter_saturated");
    assert_eq!(reasons::EXPIRED, "expired");
    assert_eq!(reasons::INACTIVE, "inactive");
    assert_eq!(reasons::OVERRIDDEN, "overridden");
    assert_eq!(reasons::CMAC_FAIL, "cmac_fail");
    assert_eq!(reasons::UNCOMMISSIONED, "uncommissioned");
    assert_eq!(reasons::POLICY_DENIED, "policy_denied");
    assert_eq!(reasons::GRANTED, "granted");
}

#[test]
fn test_full_chunk_sync_codec_vectors() {
    // 1. Firmware decodes unified 0-based chunk
    let mut assembler = SyncAssembler::<16>::new();
    assembler.set_expected_gen(100);
    let res = assembler
        .ingest_chunk(&GOLDEN_CHUNK_0BASED, 1000)
        .expect("ingest 0-based chunk");
    assert!(res.is_some());
    let unwrapped = res.unwrap();
    let gen_val = unwrapped.0;
    let entries_slice = unwrapped.1;
    assert_eq!(gen_val, 100);
    assert_eq!(entries_slice.len(), 1);
    assert_eq!(entries_slice[0].uid, [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
    assert_eq!(entries_slice[0].counter, 0x000105);

    // 2. Validate CRC on unified 0-based chunk format
    let data_len = SYNC_HEADER_SIZE + ROSTER_ENTRY_SIZE;
    let computed_crc = crc32(&GOLDEN_CHUNK_0BASED[..data_len]);
    let stored_crc = u32::from_le_bytes(
        GOLDEN_CHUNK_0BASED[data_len..data_len + SYNC_TRAILER_SIZE]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        computed_crc, stored_crc,
        "CRC32 mismatch on 0-based chunk literal"
    );
    assert_eq!(computed_crc, 0x1877018E);

    // 3. Parser accepts 0-based chunk directly
    let parsed = parse_sync_chunk(&GOLDEN_CHUNK_0BASED).expect("0-based chunk must parse");
    assert_eq!(parsed.header.chunk, 0);
    assert_eq!(parsed.header.of, 1);
    assert_eq!(parsed.header.roster_gen, 100);
}
