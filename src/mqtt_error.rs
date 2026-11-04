//! MQTT Error Classification and Rate-Limited Broker Policy Logging.
//!
//! A negative PUBACK (ReasonCode::NotAuthorized) or subscription rejection is a
//! broker policy answer, not a transport or socket failure. This module classifies
//! publish and poll errors into either `Continue` (policy rejection, log loudly and continue session)
//! or `Teardown` (transport failure, timeout, malformed packet -> drop session & reconnect).

use heapless::String;

/// Action to take on an MQTT operation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAction {
    /// Non-fatal broker policy answer (e.g. authz denied). Continue session.
    Continue,
    /// Transport or session error. Tear down session and back off.
    Teardown,
}

/// Check if an MQTT reason code is an authorization denial.
#[inline]
pub fn is_authz_denied_code(code: u8) -> bool {
    // 0x87 = NotAuthorized in MQTTv5 (matches minimq::ReasonCode::NotAuthorized)
    code == 0x87
}

/// Classify minimq error code or ReasonCode value.
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa", test))]
pub fn is_minimq_authz_denied<E>(err: &minimq::Error<E>) -> bool {
    match err {
        minimq::Error::Peer(minimq::PeerError::Rejected(minimq::ReasonCode::NotAuthorized)) => true,
        _ => false,
    }
}

/// Classify a publication error from minimq.
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa", test))]
pub fn is_minimq_pub_authz_denied<P, E>(err: &minimq::PubError<P, E>) -> bool {
    match err {
        minimq::PubError::Session(err) => is_minimq_authz_denied(err),
        minimq::PubError::Payload(_) => false,
    }
}

/// Classify a publish error into either `Continue` (broker authorization denial) or `Teardown`.
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa", test))]
pub fn classify_publish_error<P, E>(err: &minimq::PubError<P, E>) -> SessionAction {
    if is_minimq_pub_authz_denied(err) {
        SessionAction::Continue
    } else {
        SessionAction::Teardown
    }
}

/// Classify a poll error into either `Continue` (broker authorization denial) or `Teardown`.
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa", test))]
pub fn classify_poll_error<E>(err: &minimq::Error<E>) -> SessionAction {
    if is_minimq_authz_denied(err) {
        SessionAction::Continue
    } else {
        SessionAction::Teardown
    }
}

/// Log a denied publication if rate limit allows.
pub fn log_publish_denied<const N: usize>(
    limiter: &mut DenyRateLimiter<N>,
    topic_context: &str,
    now_ms: u32,
) {
    if limiter.check_and_record(topic_context, now_ms) {
        crate::blog!("[v2] publish DENIED on {} — broker policy; continuing session. CHECK DEVICE ACL RULES (protocol-contract.md)", topic_context);
    }
}

/// Helper to classify and log publish errors.
///
/// Returns `SessionAction::Continue` if the error was an authorization rejection,
/// logging the loud warning rate-limited by `limiter`.
/// Otherwise returns `SessionAction::Teardown`.
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa", test))]
pub fn handle_publish_error<P, E, const N: usize>(
    err: &minimq::PubError<P, E>,
    topic_context: &str,
    limiter: &mut DenyRateLimiter<N>,
    now_ms: u32,
) -> SessionAction {
    if is_minimq_pub_authz_denied(err) {
        log_publish_denied(limiter, topic_context, now_ms);
        SessionAction::Continue
    } else {
        SessionAction::Teardown
    }
}

/// Helper to classify and log poll errors.
///
/// Returns `SessionAction::Continue` if the error was an authorization rejection,
/// logging the loud warning rate-limited by `limiter`.
/// Otherwise returns `SessionAction::Teardown`.
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa", test))]
pub fn handle_poll_error<E, const N: usize>(
    err: &minimq::Error<E>,
    limiter: &mut DenyRateLimiter<N>,
    now_ms: u32,
) -> SessionAction {
    if is_minimq_authz_denied(err) {
        log_publish_denied(limiter, "poll", now_ms);
        SessionAction::Continue
    } else {
        SessionAction::Teardown
    }
}

/// Rate-limiter for broker policy denial ring logs.
///
/// Ensures the loud warning fires on the FIRST denial for visibility,
/// and is then rate-limited to at most once per topic context per interval (e.g. 60 seconds).
pub struct DenyRateLimiter<const N: usize = 8> {
    entries: [Option<(String<48>, u32)>; N],
    interval_ms: u32,
}

impl<const N: usize> DenyRateLimiter<N> {
    pub const fn new(interval_ms: u32) -> Self {
        const NONE_ENTRY: Option<(String<48>, u32)> = None;
        Self {
            entries: [NONE_ENTRY; N],
            interval_ms,
        }
    }

    /// Check if a log for `topic_context` is allowed at `now_ms`.
    ///
    /// If allowed, records `now_ms` and returns `true`.
    /// If within `interval_ms` since the last log for this topic, returns `false`.
    pub fn check_and_record(&mut self, topic_context: &str, now_ms: u32) -> bool {
        // Look for existing entry for this topic
        for slot in self.entries.iter_mut() {
            if let Some((existing_topic, last_ms)) = slot {
                if existing_topic.as_str() == topic_context {
                    if now_ms.saturating_sub(*last_ms) >= self.interval_ms || *last_ms == 0 {
                        *last_ms = now_ms;
                        return true;
                    } else {
                        return false;
                    }
                }
            }
        }

        // Topic not found: find an empty slot or reuse the oldest slot
        let mut oldest_idx = 0;
        let mut oldest_ms = u32::MAX;

        for (idx, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                None => {
                    let mut s = String::new();
                    let _ = s.push_str(topic_context);
                    *slot = Some((s, now_ms));
                    return true;
                }
                Some((_, last_ms)) => {
                    if *last_ms < oldest_ms {
                        oldest_ms = *last_ms;
                        oldest_idx = idx;
                    }
                }
            }
        }

        // Evict oldest slot
        let mut s = String::new();
        let _ = s.push_str(topic_context);
        self.entries[oldest_idx] = Some((s, now_ms));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authz_denied_code() {
        assert!(is_authz_denied_code(0x87));
        assert!(!is_authz_denied_code(0x00)); // Success
        assert!(!is_authz_denied_code(0x80)); // UnspecifiedError
        assert!(!is_authz_denied_code(0x88)); // ServerUnavailable
    }

    #[test]
    fn test_rate_limiter_first_fire_and_cooldown() {
        let mut limiter = DenyRateLimiter::<4>::new(60_000);

        // First call on topic A fires immediately
        assert!(limiter.check_and_record("writer/keygate1/claim", 1000));

        // Immediate subsequent call within 60s is suppressed
        assert!(!limiter.check_and_record("writer/keygate1/claim", 1005));
        assert!(!limiter.check_and_record("writer/keygate1/claim", 60_999));

        // After 60s window (1000 + 60000 = 61000), it fires again
        assert!(limiter.check_and_record("writer/keygate1/claim", 61_000));
        assert!(!limiter.check_and_record("writer/keygate1/claim", 61_001));
    }

    #[test]
    fn test_rate_limiter_per_topic_isolation() {
        let mut limiter = DenyRateLimiter::<4>::new(60_000);

        // Topic A fires
        assert!(limiter.check_and_record("writer/claim", 1000));
        // Topic B fires independently
        assert!(limiter.check_and_record("writer/done", 1005));

        // Both are suppressed within window
        assert!(!limiter.check_and_record("writer/claim", 2000));
        assert!(!limiter.check_and_record("writer/done", 2000));

        // Topic C fires independently
        assert!(limiter.check_and_record("access/log", 3000));
    }

    #[test]
    fn test_rate_limiter_slot_eviction() {
        let mut limiter = DenyRateLimiter::<2>::new(60_000);

        assert!(limiter.check_and_record("topic1", 1000));
        assert!(limiter.check_and_record("topic2", 2000));

        // Overwrite oldest (topic1 at 1000)
        assert!(limiter.check_and_record("topic3", 3000));

        // topic3 is now recorded at 3000 -> suppressed
        assert!(!limiter.check_and_record("topic3", 4000));

        // topic2 was at 2000 -> suppressed
        assert!(!limiter.check_and_record("topic2", 4000));
    }

    #[test]
    fn test_error_classification_minimq_types() {
        use minimq::{Error, PeerError, PubError, ReasonCode, ResourceError};

        // 1. Rejected(NotAuthorized) -> Continue
        let denied_err: Error<()> = Error::Peer(PeerError::Rejected(ReasonCode::NotAuthorized));
        assert_eq!(classify_poll_error(&denied_err), SessionAction::Continue);

        let denied_pub_err: PubError<(), ()> = PubError::Session(Error::Peer(PeerError::Rejected(ReasonCode::NotAuthorized)));
        assert_eq!(classify_publish_error(&denied_pub_err), SessionAction::Continue);

        // 2. Rejected(UnspecifiedError or other reasons) -> Teardown
        let other_rejected: Error<()> = Error::Peer(PeerError::Rejected(ReasonCode::UnspecifiedError));
        assert_eq!(classify_poll_error(&other_rejected), SessionAction::Teardown);

        let other_pub_rejected: PubError<(), ()> = PubError::Session(Error::Peer(PeerError::Rejected(ReasonCode::QuotaExceeded)));
        assert_eq!(classify_publish_error(&other_pub_rejected), SessionAction::Teardown);

        // 3. PeerError::InvalidPacket -> Teardown
        let invalid_pkt: Error<()> = Error::Peer(PeerError::InvalidPacket);
        assert_eq!(classify_poll_error(&invalid_pkt), SessionAction::Teardown);

        // 4. Transport error -> Teardown
        let transport_err: Error<u32> = Error::Transport(42);
        assert_eq!(classify_poll_error(&transport_err), SessionAction::Teardown);

        // 5. Disconnected -> Teardown
        let disconn_err: Error<()> = Error::Disconnected;
        assert_eq!(classify_poll_error(&disconn_err), SessionAction::Teardown);

        // 6. Resource errors -> Teardown
        let res_err: Error<()> = Error::Resource(ResourceError::BufferTooSmall);
        assert_eq!(classify_poll_error(&res_err), SessionAction::Teardown);
    }
}
