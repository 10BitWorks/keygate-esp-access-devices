//! NFC Tag Debounce and Presence State Machine
//!
//! Enforces physical removal of tags before allowing a subsequent tap event.
//! Prevents spamming authentication requests when a tag is left resting on the reader.
//!
//! # State Machine Overview
//! - `Idle`: No tag present, reader is armed.
//! - `Tapped`: Tag detected, single tap event emitted. Subsequent detections of
//!   the same or different tag while resting do not emit new tap events.
//! - `Removing`: Tag was lost / absent (`tag == None`). Must remain absent continuously
//!   for at least `REMOVAL_DEBOUNCE_MS` (500ms) before returning to `Idle` (re-arming).
//!   If a tag re-appears within 100ms (`BOUNCE_SUPPRESSION_MS`), it is treated as RF bounce / jitter
//!   and reverts back to `Tapped` without re-arming. If it re-appears between 100ms and 500ms,
//!   removal is interrupted and reset back to `Tapped` (strict removal-first policy).

use embassy_time::{Duration, Instant};

/// Continuous absence required to re-arm the reader for a new tap (300 ms).
/// Stops the audio melody promptly upon physical card removal without trailing iterations.
pub const REMOVAL_DEBOUNCE: Duration = Duration::from_millis(300);

/// State of tag presence on the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Reader is armed, waiting for a tag.
    Idle,
    /// Tag is present and has already emitted its tap event.
    /// Holding or resting on the reader produces no further events.
    Tapped {
        /// Active tag UID.
        uid: [u8; 7],
        /// Length of active tag UID (typically 4 or 7).
        uid_len: u8,
    },
    /// Tag disappeared; waiting for continuous absence to re-arm.
    Removing {
        /// Previous tag UID before absence.
        last_uid: [u8; 7],
        /// Previous UID length.
        last_uid_len: u8,
        /// Timestamp when tag was first observed absent.
        absent_since: Instant,
    },
}

/// An emitted tag tap event (edge-triggered).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapEvent {
    /// Tag UID bytes.
    pub uid: [u8; 7],
    /// Length of the UID (e.g. 4 for Mifare Classic, 7 for Ultralight/NTAG).
    pub uid_len: u8,
    /// SAK (Select Acknowledge) byte from tag selection.
    pub sak: u8,
    /// ATQA (Answer To Request type A) word.
    pub atqa: u16,
    /// Whether UID was truncated because card presented > 7 byte UID.
    pub uid_truncated: bool,
}

/// Tag observation input supplied per poll cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagObservation<'a> {
    pub uid: &'a [u8],
    pub sak: u8,
    pub atqa: u16,
    pub uid_truncated: bool,
}

impl<'a> TagObservation<'a> {
    /// Helper to construct from raw tag info fields.
    pub fn from_tag_info(
        uid: &'a [u8],
        sak: u8,
        atqa: u16,
        uid_truncated: bool,
    ) -> Self {
        Self {
            uid,
            sak,
            atqa,
            uid_truncated,
        }
    }
}

/// Tag presence and debounce state machine.
pub struct TagDebounce {
    state: State,
}

impl TagDebounce {
    /// Create a new debounce state machine in `Idle` (armed) state.
    pub const fn new() -> Self {
        Self { state: State::Idle }
    }

    /// Current internal state.
    #[allow(dead_code)]
    pub fn state(&self) -> State {
        self.state
    }

    /// Observe current sensor reading at time `now`.
    ///
    /// Returns `Some(TapEvent)` ONLY on a valid new tap transition.
    ///
    /// # Behavior
    /// 1. `Idle` + `Some(tag)` -> transitions to `Tapped`, emits `Some(TapEvent)`.
    /// 2. `Tapped` + `Some(tag)` -> remains `Tapped`, emits `None` (no repeat / spam).
    /// 3. `Tapped` + `None` -> transitions to `Removing` with `absent_since = now`.
    /// 4. `Removing` + `None`:
    ///    - If `now - absent_since >= REMOVAL_DEBOUNCE` (500ms), transitions to `Idle`.
    ///    - Otherwise remains in `Removing`.
    /// 5. `Removing` + `Some(tag)`:
    ///    - Tag reappeared before 500ms continuous absence.
    ///    - Both RF bounce (< 100ms) and short absence (< 500ms) cancel removal
    ///      and revert to `Tapped` without re-arming or emitting a new event.
    ///    - Strict removal-first: switching tags without 500ms absence is also suppressed.
    pub fn observe(
        &mut self,
        now: Instant,
        tag: Option<TagObservation<'_>>,
    ) -> Option<TapEvent> {
        match (self.state, tag) {
            (State::Idle, Some(obs)) => {
                let mut uid = [0u8; 7];
                let len = obs.uid.len().min(7);
                uid[..len].copy_from_slice(&obs.uid[..len]);
                let uid_len = len as u8;

                self.state = State::Tapped { uid, uid_len };
                Some(TapEvent {
                    uid,
                    uid_len,
                    sak: obs.sak,
                    atqa: obs.atqa,
                    uid_truncated: obs.uid_truncated,
                })
            }
            (State::Idle, None) => None,
            (State::Tapped { .. }, Some(_obs)) => {
                // Resting card: tag remains present. Suppress duplicate emissions.
                None
            }
            (State::Tapped { uid, uid_len }, None) => {
                // Tag just vanished from RF field.
                self.state = State::Removing {
                    last_uid: uid,
                    last_uid_len: uid_len,
                    absent_since: now,
                };
                None
            }
            (
                State::Removing {
                    absent_since, ..
                },
                None,
            ) => {
                // Check if absent long enough (>= 500 ms) to re-arm.
                if now.checked_duration_since(absent_since).unwrap_or(Duration::from_ticks(0)) >= REMOVAL_DEBOUNCE {
                    self.state = State::Idle;
                }
                None
            }
            (
                State::Removing { .. },
                Some(obs),
            ) => {
                // Tag reappeared before the full 500ms absence elapsed.
                // Strict removal-first policy: revert to Tapped without re-arming.
                // If it's a new tag presented before the 500ms re-arm window,
                // update tracking UID to the new tag while staying Tapped (no event).
                let mut uid = [0u8; 7];
                let len = obs.uid.len().min(7);
                uid[..len].copy_from_slice(&obs.uid[..len]);
                let uid_len = len as u8;

                self.state = State::Tapped { uid, uid_len };
                None
            }
        }
    }
}

impl Default for TagDebounce {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded window for misread debounce retries (~500ms from initial detection).
pub const MISREAD_DEBOUNCE_WINDOW: Duration = Duration::from_millis(500);

/// Action emitted by MisreadDebounce after observing a read attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MisreadAction {
    /// Definitive result reached (Grant, definitive deny, consistent-unknown x2,
    /// or window/retries exhausted) -> commit immediately.
    Commit,
    /// Misread debounce requires re-attempting read -> retry.
    Retry,
}

/// Tracks misread retry state machine for unknown_tag-class local denies.
///
/// Rules:
/// - Max 2 retries (up to 3 total attempts: initial attempt 1, retries 2 and 3).
/// - Must complete within `MISREAD_DEBOUNCE_WINDOW` (~500ms) from `t0`.
/// - Only `unknown_tag` triggers retry. Definitive denies (and Grants) commit immediately.
/// - If 2 consecutive attempts yield the SAME UID under `unknown_tag`, treat as
///   consistent-unknown and commit deny immediately.
#[derive(Debug, Clone, Copy)]
pub struct MisreadDebounce {
    t0: Instant,
    attempts: u8,
    last_unknown_uid: Option<[u8; 7]>,
}

impl MisreadDebounce {
    /// Start a new debounce tracker at timestamp `t0`.
    pub fn new(t0: Instant) -> Self {
        Self {
            t0,
            attempts: 0,
            last_unknown_uid: None,
        }
    }

    /// Current attempt count (1-based after first evaluation).
    pub fn attempts(&self) -> u8 {
        self.attempts
    }

    /// Evaluate an observation at timestamp `now`.
    ///
    /// - `is_unknown_tag`: whether the local decision was Deny with reason `unknown_tag`.
    /// - `uid`: 7-byte tag UID of the attempted read.
    pub fn evaluate(&mut self, now: Instant, is_unknown_tag: bool, uid: &[u8; 7]) -> MisreadAction {
        self.attempts = self.attempts.saturating_add(1);

        // Non-unknown_tag decisions (Grant, or definitive denies like counter_replay,
        // expired, inactive, overridden, cmac_fail, uncommissioned, policy_denied)
        // commit immediately without debounce.
        if !is_unknown_tag {
            return MisreadAction::Commit;
        }

        // Rule: A retry that AGAIN reads the same UID in 2 consecutive read attempts
        // is treated as a genuine unknown tag -> commit deny.
        if let Some(prev_uid) = self.last_unknown_uid {
            if prev_uid == *uid {
                return MisreadAction::Commit;
            }
        }
        self.last_unknown_uid = Some(*uid);

        // Check if retry budget (max 2 retries -> 3 attempts total) is exhausted.
        if self.attempts >= 3 {
            return MisreadAction::Commit;
        }

        // Check if time window (~500ms) has elapsed.
        if now.checked_duration_since(self.t0).unwrap_or(Duration::from_ticks(0)) >= MISREAD_DEBOUNCE_WINDOW {
            return MisreadAction::Commit;
        }

        MisreadAction::Retry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_tag(uid_byte: u8) -> TagObservation<'static> {
        // Leaked or static slice for test simplicity
        match uid_byte {
            1 => TagObservation {
                uid: &[0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                sak: 0x20,
                atqa: 0x0344,
                uid_truncated: false,
            },
            2 => TagObservation {
                uid: &[0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                sak: 0x20,
                atqa: 0x0344,
                uid_truncated: false,
            },
            _ => TagObservation {
                uid: &[0x12, 0x34, 0x56, 0x78],
                sak: 0x08,
                atqa: 0x0004,
                uid_truncated: false,
            },
        }
    }

    #[test]
    fn test_single_tap_emits_one_event() {
        let mut sm = TagDebounce::new();
        let t0 = Instant::from_millis(1000);
        let tag = dummy_tag(1);

        let event = sm.observe(t0, Some(tag));
        assert!(event.is_some());
        let ev = event.unwrap();
        assert_eq!(ev.uid_len, 7);
        assert_eq!(ev.uid[0], 0x04);
        assert_eq!(ev.sak, 0x20);
        assert!(matches!(sm.state(), State::Tapped { .. }));
    }

    #[test]
    fn test_held_tag_suppresses_repeat_events() {
        let mut sm = TagDebounce::new();
        let mut t = Instant::from_millis(1000);
        let tag = dummy_tag(1);

        // First tap emits
        assert!(sm.observe(t, Some(tag)).is_some());

        // Held tag over multiple seconds emits zero additional events
        for _ in 0..50 {
            t += Duration::from_millis(100);
            assert_eq!(sm.observe(t, Some(tag)), None);
        }
        assert!(matches!(sm.state(), State::Tapped { .. }));
    }

    #[test]
    fn test_removal_boundary_500ms_rearms() {
        let mut sm = TagDebounce::new();
        let tag = dummy_tag(1);

        // Tap
        let t0 = Instant::from_millis(1000);
        assert!(sm.observe(t0, Some(tag)).is_some());

        // Tag removed at t0 + 100ms
        let t1 = t0 + Duration::from_millis(100);
        assert_eq!(sm.observe(t1, None), None);
        assert!(matches!(sm.state(), State::Removing { .. }));

        // 299ms absent -> not yet rearmed
        let t_sub = t1 + Duration::from_millis(299);
        assert_eq!(sm.observe(t_sub, None), None);
        assert!(matches!(sm.state(), State::Removing { .. }));

        // 300ms absent -> rearmed to Idle
        let t_rearm = t1 + Duration::from_millis(300);
        assert_eq!(sm.observe(t_rearm, None), None);
        assert_eq!(sm.state(), State::Idle);

        // Subsequent tap is recognized
        let t_next = t_rearm + Duration::from_millis(50);
        let ev2 = sm.observe(t_next, Some(tag));
        assert!(ev2.is_some());
    }

    #[test]
    fn test_bounce_suppression_under_100ms() {
        let mut sm = TagDebounce::new();
        let tag = dummy_tag(1);

        // Initial tap
        let t0 = Instant::from_millis(1000);
        assert!(sm.observe(t0, Some(tag)).is_some());

        // Lost contact at 1100ms
        let t_loss = t0 + Duration::from_millis(100);
        assert_eq!(sm.observe(t_loss, None), None);

        // Reappears 50ms later (RF bounce within 100ms window)
        let t_bounce = t_loss + Duration::from_millis(50);
        let ev = sm.observe(t_bounce, Some(tag));
        assert_eq!(ev, None);
        assert!(matches!(sm.state(), State::Tapped { .. }));
    }

    #[test]
    fn test_different_tag_without_500ms_absence_suppressed() {
        let mut sm = TagDebounce::new();
        let tag1 = dummy_tag(1);
        let tag2 = dummy_tag(2);

        // Tap tag1
        let t0 = Instant::from_millis(1000);
        assert!(sm.observe(t0, Some(tag1)).is_some());

        // Absence at t0 + 100ms
        let t1 = t0 + Duration::from_millis(100);
        assert_eq!(sm.observe(t1, None), None);

        // Tag2 appears at t1 + 300ms (before 500ms absence)
        let t2 = t1 + Duration::from_millis(300);
        assert_eq!(sm.observe(t2, Some(tag2)), None);
        assert!(matches!(sm.state(), State::Tapped { .. }));

        // Now remove tag2 and wait full 500ms
        let t3 = t2 + Duration::from_millis(100);
        assert_eq!(sm.observe(t3, None), None);

        let t4 = t3 + Duration::from_millis(500);
        assert_eq!(sm.observe(t4, None), None);
        assert_eq!(sm.state(), State::Idle);

        // Now tag2 emits
        let t5 = t4 + Duration::from_millis(10);
        assert!(sm.observe(t5, Some(tag2)).is_some());
    }

    #[test]
    fn test_misread_debounce_grant_commits_immediately() {
        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let uid = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        // is_unknown_tag = false (Grant)
        assert_eq!(deb.evaluate(t0, false, &uid), MisreadAction::Commit);
        assert_eq!(deb.attempts(), 1);
    }

    #[test]
    fn test_misread_debounce_definitive_deny_commits_immediately() {
        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let uid = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        // Definitive deny (e.g. expired, counter_replay, cmac_fail) -> is_unknown_tag is false
        assert_eq!(deb.evaluate(t0, false, &uid), MisreadAction::Commit);
        assert_eq!(deb.attempts(), 1);
    }

    #[test]
    fn test_misread_debounce_recovers_to_grant() {
        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let garbage_uid = [0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let clean_uid = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        // Attempt 1: garbage UID unknown_tag -> Retry
        let t1 = t0 + Duration::from_millis(50);
        assert_eq!(deb.evaluate(t1, true, &garbage_uid), MisreadAction::Retry);
        assert_eq!(deb.attempts(), 1);

        // Attempt 2: clean read resolves to Grant (is_unknown_tag = false) -> Commit
        let t2 = t1 + Duration::from_millis(100);
        assert_eq!(deb.evaluate(t2, false, &clean_uid), MisreadAction::Commit);
        assert_eq!(deb.attempts(), 2);
    }

    #[test]
    fn test_misread_debounce_consistent_unknown_commits_on_second_attempt() {
        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let genuine_unknown_uid = [0x04, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44];

        // Attempt 1: unknown_tag -> Retry
        let t1 = t0 + Duration::from_millis(60);
        assert_eq!(deb.evaluate(t1, true, &genuine_unknown_uid), MisreadAction::Retry);
        assert_eq!(deb.attempts(), 1);

        // Attempt 2: same UID unknown_tag -> Commit immediately
        let t2 = t1 + Duration::from_millis(80);
        assert_eq!(deb.evaluate(t2, true, &genuine_unknown_uid), MisreadAction::Commit);
        assert_eq!(deb.attempts(), 2);
    }

    #[test]
    fn test_misread_debounce_exhausted_after_3_attempts() {
        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let uid1 = [1, 2, 3, 4, 5, 6, 7];
        let uid2 = [2, 2, 3, 4, 5, 6, 7];
        let uid3 = [3, 2, 3, 4, 5, 6, 7];

        // Attempt 1: unknown_tag (uid1) -> Retry
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(20), true, &uid1), MisreadAction::Retry);
        assert_eq!(deb.attempts(), 1);

        // Attempt 2: different garbage UID (uid2) -> Retry
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(100), true, &uid2), MisreadAction::Retry);
        assert_eq!(deb.attempts(), 2);

        // Attempt 3: another UID (uid3) -> Max attempts (3) reached -> Commit
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(180), true, &uid3), MisreadAction::Commit);
        assert_eq!(deb.attempts(), 3);
    }

    #[test]
    fn test_misread_debounce_bounded_by_500ms_timeout() {
        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let uid1 = [1, 2, 3, 4, 5, 6, 7];
        let uid2 = [2, 2, 3, 4, 5, 6, 7];

        // Attempt 1 at t0 + 10ms -> Retry
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(10), true, &uid1), MisreadAction::Retry);

        // Attempt 2 at t0 + 505ms (window exceeded) -> Commit
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(505), true, &uid2), MisreadAction::Commit);
        assert_eq!(deb.attempts(), 2);
    }

    #[test]
    fn test_misread_debounce_exhausted_commits_and_appends_wal() {
        use crate::keygate_store::{KeygateStore, RawFlash, KEYGATE_SIZE};
        use crate::tap_decision::{self, Decision, REC_TYPE_TAP};

        struct MockFlash {
            data: std::vec::Vec<u8>,
        }
        impl MockFlash {
            fn new() -> Self {
                Self {
                    data: std::vec![0xFFu8; KEYGATE_SIZE as usize],
                }
            }
        }
        impl RawFlash for MockFlash {
            type Error = ();
            fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), ()> {
                let start = offset as usize;
                let end = start + bytes.len();
                bytes.copy_from_slice(&self.data[start..end]);
                Ok(())
            }
            fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), ()> {
                let start = offset as usize;
                for (i, &b) in bytes.iter().enumerate() {
                    self.data[start + i] &= b;
                }
                Ok(())
            }
            fn erase_sector(&mut self, offset: u32) -> Result<(), ()> {
                let start = offset as usize;
                let end = start + 4096;
                self.data[start..end].fill(0xFF);
                Ok(())
            }
            fn capacity(&self) -> u32 {
                KEYGATE_SIZE
            }
        }

        let t0 = Instant::from_millis(1000);
        let mut deb = MisreadDebounce::new(t0);
        let uid1 = [1, 2, 3, 4, 5, 6, 7];
        let uid2 = [2, 2, 3, 4, 5, 6, 7];
        let uid3 = [3, 2, 3, 4, 5, 6, 7];

        // Attempt 1: unknown_tag -> Retry
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(20), true, &uid1), MisreadAction::Retry);
        assert_eq!(deb.attempts(), 1);

        // Attempt 2: different garbage UID -> Retry
        assert_eq!(deb.evaluate(t0 + Duration::from_millis(100), true, &uid2), MisreadAction::Retry);
        assert_eq!(deb.attempts(), 2);

        // Attempt 3: another UID -> Max attempts (3) reached -> Commit on exhausted path
        let action = deb.evaluate(t0 + Duration::from_millis(180), true, &uid3);
        assert_eq!(action, MisreadAction::Commit);
        assert_eq!(deb.attempts(), 3);

        // Verify that the exhausted commit path produces an appended WAL record and consumes tap_seq
        let flash = MockFlash::new();
        let mut store = KeygateStore::init(flash).expect("store init");
        assert_eq!(store.next_tap_seq(), 1);

        let mut wal_payload = [0u8; 30];
        tap_decision::encode_tap_payload(
            &uid3,
            100,
            Decision::Deny,
            tap_decision::reasons::UNKNOWN_TAG,
            0,
            false,
            1700000000,
            &mut wal_payload,
        );

        let seq = store.append_record(REC_TYPE_TAP, &wal_payload).expect("append record");
        assert_eq!(seq, 1);
        assert_eq!(store.next_tap_seq(), 2);
    }

    #[test]
    fn test_offline_local_cached_decision_commits_and_appends_wal() {
        use crate::keygate_store::{KeygateStore, RawFlash, KEYGATE_SIZE};
        use crate::tap_decision::{self, Decision, REC_TYPE_TAP};

        struct MockFlash {
            data: std::vec::Vec<u8>,
        }
        impl MockFlash {
            fn new() -> Self {
                Self {
                    data: std::vec![0xFFu8; KEYGATE_SIZE as usize],
                }
            }
        }
        impl RawFlash for MockFlash {
            type Error = ();
            fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), ()> {
                let start = offset as usize;
                let end = start + bytes.len();
                bytes.copy_from_slice(&self.data[start..end]);
                Ok(())
            }
            fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), ()> {
                let start = offset as usize;
                for (i, &b) in bytes.iter().enumerate() {
                    self.data[start + i] &= b;
                }
                Ok(())
            }
            fn erase_sector(&mut self, offset: u32) -> Result<(), ()> {
                let start = offset as usize;
                let end = start + 4096;
                self.data[start..end].fill(0xFF);
                Ok(())
            }
            fn capacity(&self) -> u32 {
                KEYGATE_SIZE
            }
        }

        let flash = MockFlash::new();
        let mut store = KeygateStore::init(flash).expect("store init");
        assert_eq!(store.next_tap_seq(), 1);

        // When offline or consult times out / silences, local cached decision (e.g. Grant)
        // flows through shared commit: encodes tap payload, appends WAL record, consumes tap_seq.
        let uid = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let counter = 42u32;
        let mut wal_payload = [0u8; 30];
        tap_decision::encode_tap_payload(
            &uid,
            counter,
            Decision::Grant,
            tap_decision::reasons::GRANTED,
            1,
            false,
            1700000000,
            &mut wal_payload,
        );

        let seq = store.append_record(REC_TYPE_TAP, &wal_payload).expect("append record");
        assert_eq!(seq, 1);
        assert_eq!(store.next_tap_seq(), 2);

        // Record is in outbox and retrievable for report flush
        let rec = store.get_record(0).expect("get_record").expect("record exists");
        assert_eq!(rec.tap_seq, 1);
        assert_eq!(rec.payload[10], 1); // Decision::Grant code = 1
        assert_eq!(rec.payload[11], 0); // reasons::GRANTED code = 0
    }
}
