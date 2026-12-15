//! Chip-agnostic, host-testable tap decision engine (Plan D2, D3, D4, R12).
//!
//! Evaluates incoming NFC tag SUN parameters (UID, counter, CMAC) against
//! local cryptographic trust roots (master keys) and policy state (roster snapshot,
//! local counter book, wall-time estimate).
//!
//! # Decisions & Reasons (D2 vocabulary)
//! - `Decision`: `Grant`, `Deny`.
//! - `Reason`:
//!   - `unknown_tag`
//!   - `counter_replay`
//!   - `counter_saturated`
//!   - `expired`
//!   - `inactive`
//!   - `overridden`
//!   - `cmac_fail`
//!   - `uncommissioned`
//!   - `policy_denied`
//!   - `granted`
//!
//! # Invariants (D2, D3, D4)
//! 1. CMAC verification runs FIRST (try entry's key_version master, fall back to other cached master).
//!    Invalid CMAC => deny `cmac_fail`.
//! 2. Counter == 0xFFFFFF => terminal `counter_saturated` (no advance).
//! 3. Counter <= local max => `counter_replay` (no advance).
//! 4. Crypto-valid counter > local max => advance local max EVEN on policy deny (replay protection).
//! 5. Unknown UID (no roster entry) => deny `unknown_tag`.
//! 6. Roster status/expiry flags:
//!    - `FLAG_REVOKED` => `inactive`
//!    - `FLAG_OVERRIDDEN_BAN` => `overridden`
//!    - `FLAG_OVERRIDDEN_ALLOW` => bypass expiry check => `granted`
//!    - `FLAG_EXPIRY_ABSENT` => `expired`: the verifier holds no `members` row
//!      for this tag's member, so the membership lapsed (sync pruned it) or
//!      never existed. Absence means lapsed, and lapsed means denied.
//!    - Active until check: if now_epoch > expiry_epoch => `expired`.
//!    - If time is uncertain (`time_uncertain == true`): fail-open on cached
//!      policy (grant if not revoked/banned and the membership is established).
//! 7. Uncommissioned reader (no valid master key) => `uncommissioned`.
// allow: SIZE_OK — Pure cryptographic verification, state machine, WAL serialization, and extensive host tests for all decision paths

#![allow(dead_code)]

use crate::keygate_store::{MasterKey, RosterEntry, ROSTER_ENTRY_SIZE};

/// Reason vocabulary matching access-control-verifier / Plan D2 exactly.
pub mod reasons {
    pub const UNKNOWN_TAG: &str = "unknown_tag";
    pub const COUNTER_REPLAY: &str = "counter_replay";
    pub const COUNTER_SATURATED: &str = "counter_saturated";
    pub const EXPIRED: &str = "expired";
    pub const INACTIVE: &str = "inactive";
    pub const OVERRIDDEN: &str = "overridden";
    pub const CMAC_FAIL: &str = "cmac_fail";
    pub const UNCOMMISSIONED: &str = "uncommissioned";
    pub const POLICY_DENIED: &str = "policy_denied";
    pub const GRANTED: &str = "granted";
}

/// Flags matching access_control_verifier::sync_projection
pub const FLAG_REVOKED: u8 = 1 << 0;
pub const FLAG_OVERRIDDEN_BAN: u8 = 1 << 1;
pub const FLAG_OVERRIDDEN_ALLOW: u8 = 1 << 2;
pub const FLAG_EXPIRY_ABSENT: u8 = 1 << 3;

/// Decision outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Grant,
    Deny,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Grant => "grant",
            Decision::Deny => "deny",
        }
    }
}

/// Tap decision result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapDecision {
    pub decision: Decision,
    pub reason: &'static str,
    /// Whether local max counter should be updated to tag counter.
    pub advance_counter: bool,
    /// Resolved key_version that authenticated the CMAC (if valid).
    pub key_version: Option<u32>,
}

/// Time anchor tracking wall-clock time estimate across a single boot (R12 / D4).
///
/// Rule: `wall_now = max(all received times this boot) + uptime delta`, never regresses within a boot.
/// `time_uncertain = true` until first valid verifier time received.
#[derive(Debug, Clone, Copy)]
pub struct TimeAnchor {
    base_wall_s: u32,
    base_uptime_ms: u64,
    time_uncertain: bool,
}

impl Default for TimeAnchor {
    fn default() -> Self {
        Self {
            base_wall_s: 0,
            base_uptime_ms: 0,
            time_uncertain: true,
        }
    }
}

impl TimeAnchor {
    pub const fn new() -> Self {
        Self {
            base_wall_s: 0,
            base_uptime_ms: 0,
            time_uncertain: true,
        }
    }

    /// Whether time is uncertain (no verifier sync received this boot).
    pub fn is_time_uncertain(&self) -> bool {
        self.time_uncertain
    }

    /// Update anchor with a verified time from verifier ack/sync/hello.
    pub fn update(&mut self, verifier_time_s: u32, uptime_ms: u64) {
        let current_est = self.estimate_now(uptime_ms);
        let new_base = if self.time_uncertain {
            verifier_time_s
        } else {
            verifier_time_s.max(current_est)
        };
        self.base_wall_s = new_base;
        self.base_uptime_ms = uptime_ms;
        self.time_uncertain = false;
    }

    /// Estimate current epoch time in seconds. Never regresses.
    pub fn estimate_now(&self, uptime_ms: u64) -> u32 {
        if self.time_uncertain {
            return 0;
        }
        let elapsed_s = (uptime_ms.saturating_sub(self.base_uptime_ms) / 1000) as u32;
        self.base_wall_s.saturating_add(elapsed_s)
    }
}

// ---------------------------------------------------------------------------
// Crypto helpers (AN12196 NTAG 424 DNA SUN verification)
// ---------------------------------------------------------------------------

const SV2_PREFIX: [u8; 6] = [0x3c, 0xc3, 0x00, 0x01, 0x00, 0x80];

fn write_hex_upper(dst: &mut [u8], src: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (i, b) in src.iter().enumerate() {
        dst[2 * i] = HEX[(b >> 4) as usize];
        dst[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
}

/// Diversify master key with UID per AN12196 SV1:
/// `tag_key = aes_cmac(master, [0x01 || uid[7]])`
pub fn diversify_key(master_key: &[u8; 16], uid: &[u8; 7]) -> [u8; 16] {
    let mut sv1 = [0u8; 8];
    sv1[0] = 0x01;
    sv1[1..8].copy_from_slice(uid);
    crate::ntag424::aes_cmac(master_key, &sv1)
}

/// Derive per-tap session MAC key:
/// `SV2 = 3CC3 0001 0080 || uid[7] || counter[3] (LSB first)`
pub fn session_mac_key(tag_key: &[u8; 16], uid: &[u8; 7], counter: u32) -> [u8; 16] {
    let mut sv2 = [0u8; 16];
    sv2[..6].copy_from_slice(&SV2_PREFIX);
    sv2[6..13].copy_from_slice(uid);
    let ctr_bytes = counter.to_le_bytes();
    sv2[13] = ctr_bytes[0];
    sv2[14] = ctr_bytes[1];
    sv2[15] = ctr_bytes[2];
    crate::ntag424::aes_cmac(tag_key, &sv2)
}

/// Truncate 16-byte CMAC to 8-byte SUN MAC: odd-index bytes `[1, 3, 5, 7, 9, 11, 13, 15]`.
pub fn truncate_sun_mac(full_cmac: &[u8; 16]) -> [u8; 8] {
    [
        full_cmac[1],
        full_cmac[3],
        full_cmac[5],
        full_cmac[7],
        full_cmac[9],
        full_cmac[11],
        full_cmac[13],
        full_cmac[15],
    ]
}

/// Compute 8-byte SUN CMAC over standard URL mirror parameter format:
/// `mac_input = "{UID:14 UPPERCASE hex}&c={CTR:06 UPPERCASE hex}&cmac="` (29 bytes).
pub fn compute_sun_cmac(tag_key: &[u8; 16], uid: &[u8; 7], counter: u32) -> [u8; 8] {
    let session_key = session_mac_key(tag_key, uid, counter);
    let mut mac_input = [0u8; 29];
    write_hex_upper(&mut mac_input[..14], uid);
    mac_input[14..17].copy_from_slice(b"&c=");
    let ctr_be = [(counter >> 16) as u8, (counter >> 8) as u8, counter as u8];
    write_hex_upper(&mut mac_input[17..23], &ctr_be);
    mac_input[23..29].copy_from_slice(b"&cmac=");

    let full_mac = crate::ntag424::aes_cmac(&session_key, &mac_input);
    truncate_sun_mac(&full_mac)
}

/// Constant-time 8-byte array comparison to avoid timing side channels.
#[inline(never)]
pub fn ct_eq_8(a: &[u8; 8], b: &[u8; 8]) -> bool {
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Verify SUN CMAC against a specific master key.
pub fn verify_sun_cmac(
    master_key: &[u8; 16],
    uid: &[u8; 7],
    counter: u32,
    cmac: &[u8; 8],
) -> bool {
    let tag_key = diversify_key(master_key, uid);
    let expected = compute_sun_cmac(&tag_key, uid, counter);
    ct_eq_8(&expected, cmac)
}

// ---------------------------------------------------------------------------
// Tap Decision State Machine
// ---------------------------------------------------------------------------

/// Evaluate local access decision for a DNA tap.
///
/// # Arguments
/// - `uid`: 7-byte tag UID
/// - `counter`: 24-bit counter value extracted from SUN URL
/// - `cmac`: 8-byte SUN CMAC from URL
/// - `roster_entry`: cached policy entry from local roster (if found)
/// - `local_max_counter`: maximum counter recorded locally for this UID (if any)
/// - `masters`: cached master keys from store header
/// - `now_epoch_s`: current wall-clock epoch estimate in seconds
/// - `time_uncertain`: whether the reader has not yet synchronized wall time
pub fn evaluate_tap(
    uid: &[u8; 7],
    counter: u32,
    cmac: &[u8; 8],
    roster_entry: Option<&RosterEntry>,
    local_max_counter: Option<u32>,
    masters: &[MasterKey; 2],
    now_epoch_s: u32,
    time_uncertain: bool,
) -> TapDecision {
    // 0. Check commissioning (D3)
    let has_master0 = masters[0].version > 0;
    let has_master1 = masters[1].version > 0;
    if !has_master0 && !has_master1 {
        return TapDecision {
            decision: Decision::Deny,
            reason: reasons::UNCOMMISSIONED,
            advance_counter: false,
            key_version: None,
        };
    }

    // 1. Dual-master CMAC verification (D3)
    // Try the entry's preferred key_version first if available, else try master 0 then master 1.
    let preferred_version = roster_entry.map(|e| e.key_version as u32);
    let mut verified_key_version: Option<u32> = None;

    let try_order = match preferred_version {
        Some(v) if has_master1 && masters[1].version == v => [1, 0],
        _ => [0, 1],
    };

    for &idx in &try_order {
        let m = &masters[idx];
        if m.version > 0 && verify_sun_cmac(&m.key, uid, counter, cmac) {
            verified_key_version = Some(m.version);
            break;
        }
    }

    let key_version = match verified_key_version {
        Some(kv) => kv,
        None => {
            // Cryptographic verification failed!
            return TapDecision {
                decision: Decision::Deny,
                reason: reasons::CMAC_FAIL,
                advance_counter: false,
                key_version: None,
            };
        }
    };

    // 2. Counter saturation check (D4)
    // Counter == 0xFFFFFF is terminal; denies with no counter advance
    if counter == 0x00FF_FFFF {
        return TapDecision {
            decision: Decision::Deny,
            reason: reasons::COUNTER_SATURATED,
            advance_counter: false,
            key_version: Some(key_version),
        };
    }

    // 3. Counter replay check (D2, D4)
    // Counter must be strictly greater than local max seen (and roster cached counter)
    let baseline_counter = match (roster_entry, local_max_counter) {
        (Some(e), Some(local)) => e.counter.max(local),
        (Some(e), None) => e.counter,
        (None, Some(local)) => local,
        (None, None) => 0,
    };

    // If counter <= baseline, this is a counter replay.
    // Note: if counter == 0, and baseline == 0, counter is not strictly greater than baseline.
    if counter <= baseline_counter {
        return TapDecision {
            decision: Decision::Deny,
            reason: reasons::COUNTER_REPLAY,
            advance_counter: false,
            key_version: Some(key_version),
        };
    }

    // From here onwards, crypto is valid and counter is strictly forward.
    // D2 / D4 rule: CRYPTO-VALID COUNTER ADVANCES LOCAL MAX EVEN ON POLICY DENY!
    let advance_counter = true;

    // 4. Policy evaluation from roster entry (D4)
    let entry = match roster_entry {
        Some(e) => e,
        None => {
            // Unknown tag to local cache
            return TapDecision {
                decision: Decision::Deny,
                reason: reasons::UNKNOWN_TAG,
                advance_counter,
                key_version: Some(key_version),
            };
        }
    };

    // 5./6. Policy flags and expiry. Shared with the consult-ack path so both
    // agree on what an entry means (see `entry_denial`).
    if let Some(reason) = entry_denial(&entry, now_epoch_s, time_uncertain) {
        return TapDecision {
            decision: Decision::Deny,
            reason,
            advance_counter,
            key_version: Some(key_version),
        };
    }

    TapDecision {
        decision: Decision::Grant,
        reason: reasons::GRANTED,
        advance_counter,
        key_version: Some(key_version),
    }
}

/// Policy evaluation from a roster entry.
///
/// `Some(reason)` denies, `None` grants. Shared by the local tap path and the
/// consult-ack path in `node.rs`: the two used to carry duplicate copies of this
/// logic, and they disagreed about [`FLAG_EXPIRY_ABSENT`]. The verifier sends
/// that flag when it has no `members` row for the tag's member (the roster sync
/// pruned it after the person left the Authentik membership group), which is
/// exactly the state a device must deny. The ack path read it as "no expiry to
/// check" and opened the door, while the verifier logged the same tap as
/// `denied/expired` (2026-12-15, front door, tag 042c35ba851b90).
///
/// Time uncertainty still fails open on a cached policy, but only for a
/// membership that is established: not knowing the clock is a reason to trust
/// the cached expiry date, not a reason to overlook a missing membership row.
pub fn entry_denial(
    entry: &RosterEntry,
    now_epoch_s: u32,
    time_uncertain: bool,
) -> Option<&'static str> {
    if (entry.flags & FLAG_REVOKED) != 0 {
        return Some(reasons::INACTIVE);
    }

    if (entry.flags & FLAG_OVERRIDDEN_BAN) != 0 {
        return Some(reasons::OVERRIDDEN);
    }

    // An explicit allow override bypasses the expiry check, including a lapsed
    // membership.
    if (entry.flags & FLAG_OVERRIDDEN_ALLOW) != 0 {
        return None;
    }

    if (entry.flags & FLAG_EXPIRY_ABSENT) != 0 {
        return Some(reasons::EXPIRED);
    }

    if entry.expiry_epoch > 0 && !time_uncertain && now_epoch_s > entry.expiry_epoch {
        return Some(reasons::EXPIRED);
    }

    None
}

/// Payload format for tap outbox record stored in WAL (rec_type = REC_TYPE_TAP = 0x01).
/// Padded to ≤ 27 bytes to fit `OutboxRecord::PAYLOAD_MAX`.
///
/// Layout (25 bytes):
/// `uid[7] | counter u24 (3B LE) | decision u8 (1=grant, 0=deny) | reason_code u8 | key_version u8 | time_uncertain u8 | now_epoch u32 (4B LE) | reserved[7]`
pub const REC_TYPE_TAP: u8 = 0x01;
/// Non-DNA tap record stored in WAL (rec_type = REC_TYPE_NON_DNA = 0x02).
pub const REC_TYPE_NON_DNA: u8 = 0x02;

/// Encode non-DNA tap payload for WAL (rec_type = REC_TYPE_NON_DNA).
/// Layout:
/// `uid[7] | uid_len u8 | sak u8 | atqa u16 (LE) | uid_truncated u8 | now_epoch u32 (LE) | kind u8 | reserved[13]`
pub fn encode_non_dna_payload(
    uid: &[u8; 7],
    uid_len: u8,
    sak: u8,
    atqa: u16,
    uid_truncated: bool,
    now_epoch: u32,
    kind_code: u8,
    buf: &mut [u8; 30],
) {
    buf.fill(0);
    buf[0..7].copy_from_slice(uid);
    buf[7] = uid_len;
    buf[8] = sak;
    buf[9..11].copy_from_slice(&atqa.to_le_bytes());
    buf[11] = if uid_truncated { 1 } else { 0 };
    buf[12..16].copy_from_slice(&now_epoch.to_le_bytes());
    buf[16] = kind_code;
}

pub fn encode_tap_payload(
    uid: &[u8; 7],
    counter: u32,
    decision: Decision,
    reason: &'static str,
    key_version: u8,
    time_uncertain: bool,
    now_epoch: u32,
    buf: &mut [u8; 30],
) {
    buf.fill(0);
    buf[0..7].copy_from_slice(uid);
    let ctr_bytes = counter.to_le_bytes();
    buf[7..10].copy_from_slice(&ctr_bytes[0..3]);
    buf[10] = match decision {
        Decision::Grant => 1,
        Decision::Deny => 0,
    };
    buf[11] = match reason {
        reasons::GRANTED => 0,
        reasons::UNKNOWN_TAG => 1,
        reasons::COUNTER_REPLAY => 2,
        reasons::COUNTER_SATURATED => 3,
        reasons::EXPIRED => 4,
        reasons::INACTIVE => 5,
        reasons::OVERRIDDEN => 6,
        reasons::CMAC_FAIL => 7,
        reasons::UNCOMMISSIONED => 8,
        _ => 9, // policy_denied or other
    };
    buf[12] = key_version;
    buf[13] = if time_uncertain { 1 } else { 0 };
    buf[14..18].copy_from_slice(&now_epoch.to_le_bytes());
}

/// Decode 20-byte roster entry (byte-exact mirror of verifier layout).
pub fn decode_roster_entry(buf: &[u8; ROSTER_ENTRY_SIZE]) -> RosterEntry {
    RosterEntry::decode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MASTER: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    #[test]
    fn test_20b_golden_vector_exact_layout() {
        // Contract vector from Plan D2 / Task 5 / Task 11:
        // uid: 04 12 34 56 78 9A BC
        // counter: 0x000105
        // expiry_epoch: 1798761600 (2027-01-01T00:00:00Z)
        // key_version: 1
        // entry_gen: 1
        // flags: 0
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

        let expected_golden: [u8; 20] = [
            0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, // uid[7]
            0x05, 0x01, 0x00, // counter u24 little-endian (0x000105)
            0x80, 0xec, 0x36, 0x6b, // expiry_epoch 1798761600 (0x6B36EC80)
            0x01, // key_version u8
            0x01, 0x00, 0x00, 0x00, // entry_gen 1 u32
            0x00, // flags u8
        ];

        assert_eq!(encoded, expected_golden, "20-byte golden vector must match verifier layout byte-for-byte");

        let decoded = decode_roster_entry(&encoded);
        assert_eq!(decoded, entry);
    }

    #[test]
    fn test_sun_crypto_parity_vectors() {
        // Master key from verifier tests/crypto_vectors.rs:
        // 000102030405060708090a0b0c0d0e0f
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);

        // Expected tag key: 71A4EC87107F7FC71B2220E23D8CE93A
        let expected_tag_key = [
            0x71, 0xa4, 0xec, 0x87, 0x10, 0x7f, 0x7f, 0xc7, 0x1b, 0x22, 0x20, 0xe2, 0x3d, 0x8c,
            0xe9, 0x3a,
        ];
        assert_eq!(tag_key, expected_tag_key);

        // Vector 1: counter 1 -> cmac 4BE403BA3E9B7BD0
        let cmac1 = compute_sun_cmac(&tag_key, &uid, 1);
        let expected_cmac1 = [0x4b, 0xe4, 0x03, 0xba, 0x3e, 0x9b, 0x7b, 0xd0];
        assert_eq!(cmac1, expected_cmac1);
        assert!(verify_sun_cmac(&TEST_MASTER, &uid, 1, &cmac1));

        // Vector 2: counter 8 -> cmac C894C366C5802E34
        let cmac8 = compute_sun_cmac(&tag_key, &uid, 8);
        let expected_cmac8 = [0xc8, 0x94, 0xc3, 0x66, 0xc5, 0x80, 0x2e, 0x34];
        assert_eq!(cmac8, expected_cmac8);
        assert!(verify_sun_cmac(&TEST_MASTER, &uid, 8, &cmac8));
    }

    #[test]
    fn test_uncommissioned_decision() {
        let masters = [MasterKey::default(), MasterKey::default()];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let cmac = [0u8; 8];

        let res = evaluate_tap(&uid, 10, &cmac, None, None, &masters, 1700000000, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::UNCOMMISSIONED);
        assert!(!res.advance_counter);
        assert_eq!(res.key_version, None);
    }

    #[test]
    fn test_cmac_fail_decision() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let bogus_cmac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33];

        let res = evaluate_tap(&uid, 10, &bogus_cmac, None, None, &masters, 1700000000, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::CMAC_FAIL);
        assert!(!res.advance_counter);
    }

    #[test]
    fn test_counter_saturation_decision() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let sat_counter = 0x00FF_FFFF;
        let cmac = compute_sun_cmac(&tag_key, &uid, sat_counter);

        let res = evaluate_tap(&uid, sat_counter, &cmac, None, None, &masters, 1700000000, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::COUNTER_SATURATED);
        assert!(!res.advance_counter, "Saturated tag must not advance counter");
        assert_eq!(res.key_version, Some(1));
    }

    #[test]
    fn test_counter_replay_decision() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let cmac = compute_sun_cmac(&tag_key, &uid, 50);

        let entry = RosterEntry {
            uid,
            counter: 100, // already at 100
            expiry_epoch: 2000000000,
            key_version: 1,
            entry_gen: 1,
            flags: 0,
        };

        // Tap with counter 50 <= baseline 100
        let res = evaluate_tap(&uid, 50, &cmac, Some(&entry), None, &masters, 1700000000, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::COUNTER_REPLAY);
        assert!(!res.advance_counter);

        // Tap with counter 100 <= baseline 100
        let cmac100 = compute_sun_cmac(&tag_key, &uid, 100);
        let res100 = evaluate_tap(&uid, 100, &cmac100, Some(&entry), None, &masters, 1700000000, false);
        assert_eq!(res100.decision, Decision::Deny);
        assert_eq!(res100.reason, reasons::COUNTER_REPLAY);
        assert!(!res100.advance_counter);

        // Tap with counter 105 but local_max_counter is 110
        let cmac105 = compute_sun_cmac(&tag_key, &uid, 105);
        let res_local = evaluate_tap(&uid, 105, &cmac105, Some(&entry), Some(110), &masters, 1700000000, false);
        assert_eq!(res_local.decision, Decision::Deny);
        assert_eq!(res_local.reason, reasons::COUNTER_REPLAY);
        assert!(!res_local.advance_counter);
    }

    #[test]
    fn test_unknown_tag_advance_counter() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let cmac = compute_sun_cmac(&tag_key, &uid, 10);

        // Unknown tag: no roster entry, local max = 0
        let res = evaluate_tap(&uid, 10, &cmac, None, Some(0), &masters, 1700000000, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::UNKNOWN_TAG);
        assert!(res.advance_counter, "Crypto-valid counter > local max must advance even on unknown tag");
    }

    #[test]
    fn test_inactive_and_overridden_advance_counter() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let cmac = compute_sun_cmac(&tag_key, &uid, 15);

        // 1. Inactive (FLAG_REVOKED)
        let revoked_entry = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 2000000000,
            key_version: 1,
            entry_gen: 1,
            flags: FLAG_REVOKED,
        };
        let res1 = evaluate_tap(&uid, 15, &cmac, Some(&revoked_entry), None, &masters, 1700000000, false);
        assert_eq!(res1.decision, Decision::Deny);
        assert_eq!(res1.reason, reasons::INACTIVE);
        assert!(res1.advance_counter, "Must advance on policy deny");

        // 2. Overridden ban (FLAG_OVERRIDDEN_BAN)
        let ban_entry = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 2000000000,
            key_version: 1,
            entry_gen: 1,
            flags: FLAG_OVERRIDDEN_BAN,
        };
        let res2 = evaluate_tap(&uid, 15, &cmac, Some(&ban_entry), None, &masters, 1700000000, false);
        assert_eq!(res2.decision, Decision::Deny);
        assert_eq!(res2.reason, reasons::OVERRIDDEN);
        assert!(res2.advance_counter, "Must advance on policy deny");
    }

    #[test]
    fn test_expired_tag_advance_counter() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let cmac = compute_sun_cmac(&tag_key, &uid, 20);

        let expired_entry = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 1700000000, // expired in past
            key_version: 1,
            entry_gen: 1,
            flags: 0,
        };

        // Time is known: now is 1700000500 > 1700000000
        let res = evaluate_tap(&uid, 20, &cmac, Some(&expired_entry), None, &masters, 1700000500, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::EXPIRED);
        assert!(res.advance_counter);

        // Time is uncertain: fail-open policy applies!
        let res_unc = evaluate_tap(&uid, 20, &cmac, Some(&expired_entry), None, &masters, 1700000500, true);
        assert_eq!(res_unc.decision, Decision::Grant);
        assert_eq!(res_unc.reason, reasons::GRANTED);
        assert!(res_unc.advance_counter);
    }

    /// The verifier sets `FLAG_EXPIRY_ABSENT` when it holds no `members` row for
    /// the tag's member: the membership lapsed and the roster sync pruned it.
    /// The ack and local paths used to read that as "no expiry to check" and
    /// grant, opening the front door for a cancelled member (2026-12-15).
    /// Lapsed must deny, and time uncertainty must not turn it into a grant.
    #[test]
    fn test_expiry_absent_denies_membership_lapse() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let cmac = compute_sun_cmac(&tag_key, &uid, 20);

        let lapsed_entry = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 0,
            key_version: 1,
            entry_gen: 1,
            flags: FLAG_EXPIRY_ABSENT,
        };

        let res = evaluate_tap(&uid, 20, &cmac, Some(&lapsed_entry), None, &masters, 1700000500, false);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, reasons::EXPIRED);
        assert!(res.advance_counter);

        // Not knowing the clock trusts the cached expiry date; it does not
        // make a missing membership row acceptable.
        let res_unc = evaluate_tap(&uid, 20, &cmac, Some(&lapsed_entry), None, &masters, 1700000500, true);
        assert_eq!(res_unc.decision, Decision::Deny);
        assert_eq!(res_unc.reason, reasons::EXPIRED);
        assert!(res_unc.advance_counter);
    }

    #[test]
    fn test_entry_denial_precedence_over_lapse() {
        let mut entry = RosterEntry {
            uid: [0; 7],
            counter: 0,
            expiry_epoch: 0,
            key_version: 1,
            entry_gen: 1,
            flags: FLAG_EXPIRY_ABSENT,
        };
        assert_eq!(entry_denial(&entry, 1_700_000_500, false), Some(reasons::EXPIRED));

        // An explicit allow override is an operator decision and outranks a
        // lapsed membership.
        entry.flags |= FLAG_OVERRIDDEN_ALLOW;
        assert_eq!(entry_denial(&entry, 1_700_000_500, false), None);

        entry.flags |= FLAG_OVERRIDDEN_BAN;
        assert_eq!(entry_denial(&entry, 1_700_000_500, false), Some(reasons::OVERRIDDEN));

        entry.flags |= FLAG_REVOKED;
        assert_eq!(entry_denial(&entry, 1_700_000_500, false), Some(reasons::INACTIVE));
    }

    #[test]
    fn test_overridden_allow_bypasses_expiry() {
        let masters = [
            MasterKey { key: TEST_MASTER, version: 1 },
            MasterKey::default(),
        ];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];
        let tag_key = diversify_key(&TEST_MASTER, &uid);
        let cmac = compute_sun_cmac(&tag_key, &uid, 25);

        let allow_entry = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 1700000000, // expired in past
            key_version: 1,
            entry_gen: 1,
            flags: FLAG_OVERRIDDEN_ALLOW,
        };

        let res = evaluate_tap(&uid, 25, &cmac, Some(&allow_entry), None, &masters, 1700000500, false);
        assert_eq!(res.decision, Decision::Grant);
        assert_eq!(res.reason, reasons::GRANTED);
        assert!(res.advance_counter);
    }

    #[test]
    fn test_dual_master_fallback() {
        let master1 = MasterKey { key: TEST_MASTER, version: 1 };
        let mut key2_bytes = TEST_MASTER;
        key2_bytes[0] ^= 0xFF; // different key
        let master2 = MasterKey { key: key2_bytes, version: 2 };

        let masters = [master1, master2];
        let uid = [0x04, 0x65, 0x22, 0xca, 0xbc, 0x5d, 0x80];

        // Tag enrolled with master 2
        let tag_key2 = diversify_key(&master2.key, &uid);
        let cmac = compute_sun_cmac(&tag_key2, &uid, 30);

        // Roster entry specifies key_version: 2
        let entry_v2 = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 2000000000,
            key_version: 2,
            entry_gen: 1,
            flags: 0,
        };
        let res = evaluate_tap(&uid, 30, &cmac, Some(&entry_v2), None, &masters, 1700000000, false);
        assert_eq!(res.decision, Decision::Grant);
        assert_eq!(res.reason, reasons::GRANTED);
        assert_eq!(res.key_version, Some(2));

        // Roster entry mistakenly says key_version: 1, but tag was provisioned on v2:
        // Dual-master fallback tries master 1 (fails), then tries master 2 (succeeds)!
        let entry_v1 = RosterEntry {
            uid,
            counter: 10,
            expiry_epoch: 2000000000,
            key_version: 1,
            entry_gen: 1,
            flags: 0,
        };
        let res_fallback = evaluate_tap(&uid, 30, &cmac, Some(&entry_v1), None, &masters, 1700000000, false);
        assert_eq!(res_fallback.decision, Decision::Grant);
        assert_eq!(res_fallback.reason, reasons::GRANTED);
        assert_eq!(res_fallback.key_version, Some(2));
    }

    #[test]
    fn test_time_anchor_progression() {
        let mut anchor = TimeAnchor::new();
        assert!(anchor.is_time_uncertain());
        assert_eq!(anchor.estimate_now(10_000), 0);

        // Verifier gives 1,700,000,000 at uptime 10_000 ms (10s)
        anchor.update(1_700_000_000, 10_000);
        assert!(!anchor.is_time_uncertain());
        assert_eq!(anchor.estimate_now(10_000), 1_700_000_000);
        // 5 seconds later
        assert_eq!(anchor.estimate_now(15_000), 1_700_000_005);

        // Regression test: verifier sends an earlier time (e.g. clock drift or stale packet)
        anchor.update(1_699_999_990, 15_000);
        assert_eq!(anchor.estimate_now(15_000), 1_700_000_005, "Time anchor must never regress");

        // First ack clears uncertainty; subsequent calls keep uncertainty cleared
        assert!(!anchor.is_time_uncertain());
    }

    #[test]
    fn test_time_anchor_zero_time_ignored() {
        let anchor = TimeAnchor::new();
        assert!(anchor.is_time_uncertain());
        // If ack has time_s == 0, node ignores it; verify anchor remains uncertain if not updated
        assert_eq!(anchor.estimate_now(5_000), 0);
    }
}
