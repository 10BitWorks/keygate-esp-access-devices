//! Decoupled NFC and MQTT Node Lifecycle.
//!
//! Separates NFC tag reading from Wi-Fi and MQTT connectivity:
//! - `nfc_runner`: Runs continuously and independently. Polls PN532, handles
//!   tag debouncing, SUN extraction, blank tag resilience, provisioning, and beeps.
//!   Works completely offline without Wi-Fi or broker connectivity.
//! - `mqtt_runner`: Manages Wi-Fi association, DHCP, MQTT session lifecycle,
//!   incoming door commands (`cmd_topic`), provisioning job routing, and drains
//!   the outgoing auth, bell, claim, and done queues.

use core::fmt::Write;
use embassy_net::tcp::TcpSocket;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use minimq::{
    Buffers, ConfigBuilder, ConnectEvent, Publication, Session, TopicFilter, Will,
};
use pn532::Pn532;

use crate::{
    auth_msg, bell, cmd, config,
    conn_alarm::{self, Chirp, ConnAlarm, CONTINUOUS_BROKER_DOWN_SECS, LAST_ONLINE_MS},
    exchange::{self, AckPayload, SyncAssembler},
    keygate_store::{KeygateStore, PacedFlashAdapter},
    nfc::{self, Pn532Delay},
    ntag424,
    ota_probation,
    provision,
    provision_flow::{self, ProvAction, ProvMachine, ProvState},
    relay, status_led, tag_classify::{self, TagKind}, tag_debounce,
    tap_decision::{self, Decision, TimeAnchor},
};
use crate::ota;
use crate::piezo::{self, BeepEvent};
use crate::piezo::PIEZO_CHANNEL as PZ;
use crate::mqtt_error::{self, DenyRateLimiter, SessionAction};

/// Outbound authentication requests from the independent NFC reader to MQTT.
/// Capacity 8 buffers taps during brief network disconnects or broker retries.
pub static AUTH_OUTBOUND: Channel<CriticalSectionRawMutex, heapless::String<256>, 8> = Channel::new();

/// Outbound provisioning claim requests from NFC to MQTT.
pub static PROV_CLAIM_OUTBOUND: Channel<CriticalSectionRawMutex, heapless::String<128>, 2> = Channel::new();

/// Outbound provisioning done reports from NFC to MQTT: `(job_id, ok, counter, error_str)`.
pub static PROV_DONE_OUTBOUND: Channel<
    CriticalSectionRawMutex,
    (heapless::String<32>, bool, u32, &'static str),
    2,
> = Channel::new();

#[cfg(feature = "bench-wedge")]
static ASYNC_WEDGE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Shared provisioning state machine coordinating the 2-step enrollment protocol between runners.
pub static PROV_MACHINE: Mutex<CriticalSectionRawMutex, ProvMachine> = Mutex::new(ProvMachine::new());

/// Global time anchor (R12 / D4). Tracks wall-clock time estimate across boot.
pub static TIME_ANCHOR: Mutex<CriticalSectionRawMutex, TimeAnchor> = Mutex::new(TimeAnchor::new());

/// Global keygate partition store engine (Task 8 / Task 11).
#[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
pub static STORE: Mutex<CriticalSectionRawMutex, Option<KeygateStore<PacedFlashAdapter>>> =
    Mutex::new(None);

/// Pending consult slot waiting for an ack from the verifier (bounded <= 500 ms wait, Plan D4).
pub struct PendingConsult {
    pub tap_id: heapless::String<32>,
    pub local_decision: tap_decision::TapDecision,
    pub uid: [u8; 7],
    pub counter: u32,
    pub cmac: [u8; 8],
    pub t0_ms: u32,
}

pub static PENDING_CONSULT: Mutex<CriticalSectionRawMutex, Option<PendingConsult>> =
    Mutex::new(None);

/// Channel to deliver correlated acks from the MQTT subscription handler to the tap loop.
pub static CONSULT_ACK_CHANNEL: Channel<CriticalSectionRawMutex, AckPayload, 2> = Channel::new();

/// Outbound consult requests on `keygate/v2/{id}/tap` QoS1.
pub static V2_TAP_OUTBOUND: Channel<CriticalSectionRawMutex, heapless::String<256>, 4> =
    Channel::new();

/// Outbound reports (final outcomes) to be published on `keygate/v2/{id}/report` QoS1.
pub static V2_REPORT_OUTBOUND: Channel<CriticalSectionRawMutex, heapless::String<256>, 8> =
    Channel::new();

/// Millis-since-boot at the last physical tag detection: t0 for the
/// tap→verdict latency measurement printed on every GRANT/DENY. u32 wraps at
/// ~49 days — harmless for a delta measured within seconds of a tap.
pub static TAP_T0_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Doorbell ring request from the NFC loop to the MQTT pump: the pattern to
/// ring (a card's own CSV, or `bell::SHAVE_AND_A_HAIRCUT` for the keyword).
/// One slot, not a buffer: a full channel just means a ring is already
/// queued.
pub static BELL_OUTBOUND: Channel<CriticalSectionRawMutex, heapless::String<{ bell::MAX_PATTERN_LEN }>, 1> =
    Channel::new();

/// Millis-since-boot when the pending ring was requested. The pump drops a
/// request older than [`bell::MAX_RING_AGE_MS`] instead of ringing late.
pub static BELL_REQUESTED_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Millis-since-boot of the last ring (0 = none yet): enforces
/// [`bell::COOLDOWN_MS`].
static LAST_BELL_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Ask the pump to ring the doorbell with `pattern` (a card's keyword or
/// pattern, already validated and canonicalised by `bell`). Rate-limited by
/// [`bell::COOLDOWN_MS`]. Audible feedback is left to the pump, which only
/// knows once the ring is actually on the wire — so a dropped or failed ring
/// never sounds like success to the visitor outside.
fn request_bell_ring(uid_hex: &str, pattern: &str) {
    use core::sync::atomic::Ordering;
    let now = uptime_ms();
    let last = LAST_BELL_MS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < bell::COOLDOWN_MS {
        blog!(
            "bell card uid={} — rang {} ms ago, cooldown ({} ms)",
            uid_hex,
            now.saturating_sub(last),
            bell::COOLDOWN_MS
        );
        return;
    }
    let mut queued = heapless::String::<{ bell::MAX_PATTERN_LEN }>::new();
    if queued.push_str(pattern).is_err() {
        blog!("bell: pattern does not fit the queue ({})", bell::MAX_PATTERN_LEN);
        return;
    }
    if BELL_OUTBOUND.try_send(queued).is_err() {
        blog!("bell card uid={} — a ring is already queued, dropped", uid_hex);
        return;
    }
    LAST_BELL_MS.store(now, Ordering::Relaxed);
    BELL_REQUESTED_MS.store(now, Ordering::Relaxed);
    blog!(
        "bell card uid={} — ringing (\"{}\" on \"{}\")",
        uid_hex,
        pattern,
        bell::TOPIC
    );
}

fn uptime_ms() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}

/// Independent connectivity supervisor (F-fix-b).
/// Checks whether the node has been offline > OFFLINE_RESET_MS (180s) every 5s.
/// Cannot be stalled by the MQTT pump because it only reads LAST_ONLINE_MS.
pub async fn connectivity_supervisor() -> ! {
    blog!("[supervisor] connectivity supervisor started");
    loop {
        Timer::after(Duration::from_secs(5)).await;
        if ota::transfer_active() {
            continue;
        }
        let last = LAST_ONLINE_MS.load(core::sync::atomic::Ordering::Relaxed);
        let now = uptime_ms();
        if now.saturating_sub(last) > ota_probation::OFFLINE_RESET_MS as u32 {
            blog!("[supervisor] offline >180s — reset");
            esp_hal::system::software_reset();
        }
    }
}

/// Main node entry point running decoupled runners and supervisor concurrently.
pub async fn run<I: pn532::Interface>(
    pn532: Option<Pn532<I, Pn532Delay, 300>>,
    reader_reset: Option<esp_hal::gpio::Output<'static>>,
    stack: embassy_net::Stack<'static>,
    wifi_controller: esp_radio::wifi::WifiController<'static>,
) -> ! {
    embassy_futures::join::join3(
        nfc_runner(pn532, reader_reset),
        mqtt_runner(stack, wifi_controller),
        connectivity_supervisor(),
    )
    .await;

    loop {
        Timer::after(Duration::from_secs(60)).await;
    }
}

/// Helper to decode 32-hex ASCII characters into a 16-byte raw key.
fn decode_key16(hex: &str, out: &mut [u8; 16]) -> bool {
    let b = hex.as_bytes();
    if b.len() != 32 {
        return false;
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
        let hi = match nib(b[2 * i]) {
            Some(v) => v,
            None => return false,
        };
        let lo = match nib(b[2 * i + 1]) {
            Some(v) => v,
            None => return false,
        };
        *byte = (hi << 4) | lo;
    }
    true
}

// ---------------------------------------------------------------------------
// NFC Reader Runner (Completely Offline Capable)
// ---------------------------------------------------------------------------

async fn nfc_runner<I: pn532::Interface>(
    mut pn532: Option<Pn532<I, Pn532Delay, 300>>,
    mut reader_reset: Option<esp_hal::gpio::Output<'static>>,
) -> ! {
    let mut debounce = tag_debounce::TagDebounce::new();
    let mut ndef_buf = [0u8; 256];
    let mut no_nfc_logged = false;
    let mut nfc_down_ticks: u32 = 0;
    let mut is_dna_active = false;
    let mut last_dna_tag: Option<nfc::TagInfo> = None;

    blog!("[nfc] reader task started");

    loop {
        if let Some(ref mut pn) = pn532 {
            no_nfc_logged = false;
            let now = Instant::now();
            let now_ms = now.as_millis() as u64;

            // Periodic liveness check: verify SPI bus integrity via GetFirmwareVersion.
            {
                use core::sync::atomic::{AtomicU32, Ordering};
                static HEALTH_N: AtomicU32 = AtomicU32::new(0);
                let it = HEALTH_N.fetch_add(1, Ordering::Relaxed);
                if it % 50 == 0 {
                    if let Err(e) = nfc::health_check(pn).await {
                        blog!("[nfc] bus health check FAILED ({:?}) — pulsing RSTO", e);
                        if let Some(pin) = reader_reset.as_mut() {
                            pin.set_low();
                            Timer::after(Duration::from_millis(10)).await;
                            pin.set_high();
                            Timer::after(Duration::from_millis(100)).await;
                        }
                        let _ = nfc::soft_reinit(pn, 2500).await;
                    }
                }
            }

            // If in ClaimWait state, wait for the keyed claim reply without polling or cycling RF!
            let (is_claim_wait, prov_ready) = {
                let m = PROV_MACHINE.lock().await;
                (matches!(m.state, ProvState::ClaimWait(..)), m.pending_context())
            };

            if let Some((job_id, key_hex)) = prov_ready {
                blog!("[prov] keyed claim reply active — writing card now (job {})", job_id);
                execute_tag_provisioning(pn, &job_id, &key_hex).await;
                continue;
            } else if is_claim_wait {
                // Keep target 1 intact while verifier computes diversified key!
                // No polling in this state: clear the field UID so the melody
                // cannot outlive the tap that armed the window.
                piezo::set_field_uid(&[]).await;

                // Enforce deadlines via on_tick (P-fix-a)
                let prov_action = {
                    let mut m = PROV_MACHINE.lock().await;
                    m.on_tick(now_ms)
                };
                match prov_action {
                    ProvAction::LapseSilent => {
                        blog!("[prov] window lapsed");
                        piezo::set_conn_state(piezo::conn::ONLINE);
                    }
                    ProvAction::Fail(j_id, reason) => {
                        blog!("[prov] job failed in claim wait: {}", reason);
                        piezo::set_conn_state(piezo::conn::ONLINE);
                        let _ = PROV_DONE_OUTBOUND.try_send((j_id, false, 0, reason));
                        let _ = PZ.try_send(BeepEvent::Denied);
                    }
                    _ => {}
                }

                Timer::after(Duration::from_millis(15)).await;
                continue;
            }

            // Enforce deadlines in normal poll loop via on_tick (P-fix-a)
            {
                let prov_action = {
                    let mut m = PROV_MACHINE.lock().await;
                    m.on_tick(now_ms)
                };
                match prov_action {
                    ProvAction::LapseSilent => {
                        blog!("[prov] window lapsed");
                        piezo::set_conn_state(piezo::conn::ONLINE);
                    }
                    ProvAction::Fail(j_id, reason) => {
                        blog!("[prov] job failed: {}", reason);
                        piezo::set_conn_state(piezo::conn::ONLINE);
                        let _ = PROV_DONE_OUTBOUND.try_send((j_id, false, 0, reason));
                        let _ = PZ.try_send(BeepEvent::Denied);
                    }
                    _ => {}
                }
            }

            // Poll for tags or check presence of resting ISO-DEP target:
            // For DNA tags in ISO-DEP mode, re-polling fails because Target 1 is active.
            // is_target_present pings Target 1 with a 4-byte frame in <10ms, detecting
            // resting presence seamlessly and physical removal instantly.
            let tag_opt = if is_dna_active {
                if nfc::is_target_present(pn, 1).await {
                    last_dna_tag.clone()
                } else {
                    is_dna_active = false;
                    last_dna_tag = None;
                    nfc::release_target(pn, 0).await;
                    None
                }
            } else {
                let opt = nfc::poll_tag(pn).await;
                if let Some(ref tag) = opt {
                    if matches!(tag_classify::classify(tag.atqa, tag.sak), TagKind::Iso14443_4) {
                        is_dna_active = true;
                        last_dna_tag = Some(tag.clone());
                    }
                }
                opt
            };
            let obs = tag_opt.as_ref().map(|tag| {
                let len = (tag.uid_len as usize).min(tag.uid.len());
                tag_debounce::TagObservation::from_tag_info(
                    &tag.uid[..len],
                    tag.sak,
                    tag.atqa,
                    tag.uid_truncated,
                )
            });

            // Update debounce state machine FIRST, so presence tracking
            // filters out PN532 RF polling flicker while a tag rests on the reader.
            let tap_event = debounce.observe(now, obs);

            // In-field identity melody is TAP-SCOPED: populated only on a
            // fresh tap event, cleared only when removal fully completes
            // (Idle). Two flicker sources must NOT restart the measure:
            // (a) raw `poll_tag` flicker to None while an activated target
            // rests in slot 1 — `debounce.state()` holds `Tapped` through
            // it; (b) post-removal re-detections inside the 300 ms debounce
            // window (`is_target_present` has shorter range than
            // `poll_tag`, so a card being pulled away can re-trigger
            // `Tapped`) — that restart was the audible "straggler tone"
            // after card pull. Tapped/Removing deliberately hold the last
            // value so the melody runs through hold flicker and at most
            // through the removal debounce, then stops for good.
            if let Some(ev) = tap_event {
                piezo::set_field_uid(&ev.uid[..ev.uid_len as usize]).await;
            } else if matches!(debounce.state(), tag_debounce::State::Idle) {
                piezo::set_field_uid(&[]).await;
            }

            if let Some(ev) = tap_event {
                // Audible feedback: immediate wake on every physical tag detection.
                let _ = PZ.try_send(BeepEvent::TagDetected);
                TAP_T0_MS.store(uptime_ms(), core::sync::atomic::Ordering::Relaxed);

                let tag_kind = tag_classify::classify(ev.atqa, ev.sak);

                if matches!(tag_kind, TagKind::Iso14443_4) {
                    status_led::set_state(status_led::LedState::TagReading);

                    // Check provisioning state machine:
                    let prov_action = {
                        let mut m = PROV_MACHINE.lock().await;
                        if !m.state.is_idle() {
                            m.on_tap(ev.uid, now_ms, config::CLAIM_WAIT_SECS)
                        } else {
                            ProvAction::None
                        }
                    };

                    match prov_action {
                        ProvAction::PublishClaim(claim) => {
                            blog!("[prov] wildcard tap: publishing claim");
                            let _ = PROV_CLAIM_OUTBOUND.try_send(claim);
                        }
                        ProvAction::TapRejected => {
                            blog!("[prov] tap rejected (uid mismatch)");
                            let _ = PZ.try_send(BeepEvent::Denied);
                        }
                        ProvAction::ProvisionStart => {
                            // Fixed-uid job with pre-provided key
                            let prov_ctx = {
                                let m = PROV_MACHINE.lock().await;
                                m.pending_context()
                            };
                            if let Some((job_id, key_hex)) = prov_ctx {
                                execute_tag_provisioning(pn, &job_id, &key_hex).await;
                                is_dna_active = false;
                                last_dna_tag = None;
                                nfc::release_target(pn, 0).await;
                            }
                        }
                        action => {
                            if matches!(action, ProvAction::LapseSilent) {
                                blog!("[prov] window lapsed on tap — auth fallthrough");
                                piezo::set_conn_state(piezo::conn::ONLINE);
                            } else if let ProvAction::Fail(j_id, reason) = action {
                                blog!("[prov] job failed on tap: {}", reason);
                                piezo::set_conn_state(piezo::conn::ONLINE);
                                let _ = PROV_DONE_OUTBOUND.try_send((j_id, false, 0, reason));
                                let _ = PZ.try_send(BeepEvent::Denied);
                            }
                            // Standard authentication path: read NDEF message with misread debounce retry.
                            // Loop: bounded ops (500 ms in_data_exchange / 100 ms IRQ path), <=15 ms backoff
                            // yield between attempts.
                            // Debounce ONLY the misread-class deny: when local decision is Deny with reason
                            // unknown_tag AND the tag is still in the field, re-attempt read+decode up to 2
                            // more times within ~500ms of first detection BEFORE committing deny (jingle, WAL, report).
                            let t0_instant = Instant::now();
                            let mut misread_deb = tag_debounce::MisreadDebounce::new(t0_instant);

                            let mut resolved_sun = None;
                            let mut resolved_local_decision = None;
                            let mut resolved_is_uncommissioned = true;
                            let mut resolved_is_authoritative = false;
                            let mut resolved_time_now = 0u32;
                            let mut resolved_time_uncertain = true;
                            let mut committed = false;

                            let mut last_unknown_sun: Option<ntag424::SunParams> = None;
                            let mut last_unknown_decision: Option<tap_decision::TapDecision> = None;
                            let mut last_unknown_uncommissioned = true;
                            let mut last_unknown_authoritative = false;
                            let mut last_unknown_time_now = 0u32;
                            let mut last_unknown_time_uncertain = true;

                            while !committed {
                                let mut read_res = Err(ntag424::NdefError::Transport);
                                loop {
                                    {
                                        let pn_ref: &mut _ = &mut *pn;
                                        let mut exchange = async move |apdu: &[u8], out: &mut [u8]| -> Result<usize, ntag424::NdefError> {
                                            let resp = nfc::in_data_exchange(pn_ref, 1, apdu)
                                                .await
                                                .map_err(|_| ntag424::NdefError::Transport)?;
                                            if out.len() < resp.len() {
                                                return Err(ntag424::NdefError::BufferTooSmall);
                                            }
                                            out[..resp.len()].copy_from_slice(resp);
                                            Ok(resp.len())
                                        };
                                        read_res = ntag424::read_ndef_message(&mut exchange, &mut ndef_buf).await;
                                    }

                                    if read_res.is_ok() {
                                        break;
                                    }

                                    // Read failed: check if target is still physically present in the RF field.
                                    if !nfc::is_target_present(pn, 1).await {
                                        break;
                                    }

                                    // Yield with <= 15 ms backoff before retry attempt
                                    Timer::after(Duration::from_millis(15)).await;
                                }

                                match read_res {
                                    Ok(n) => {
                                        blog!(
                                            "[latency] ndef read done +{} ms",
                                            uptime_ms().saturating_sub(
                                                TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed)
                                            )
                                        );
                                        match ntag424::extract_ndef_uri(&ndef_buf[..n]) {
                                            Ok(uri) => match ntag424::parse_sun_url(uri) {
                                                Ok(sun) => {
                                                    // 1. Compute local access decision (D2, D3, D4, R12)
                                                    let (time_now, time_uncertain) = {
                                                        let anchor = TIME_ANCHOR.lock().await;
                                                        (anchor.estimate_now(uptime_ms() as u64), anchor.is_time_uncertain())
                                                    };

                                                    let mut local_decision = tap_decision::TapDecision {
                                                        decision: Decision::Deny,
                                                        reason: tap_decision::reasons::UNCOMMISSIONED,
                                                        advance_counter: false,
                                                        key_version: None,
                                                    };

                                                    let mut is_uncommissioned = true;
                                                    let mut is_authoritative = false;

                                                    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                                    {
                                                        let mut store_guard = STORE.lock().await;
                                                        if let Some(store) = store_guard.as_mut() {
                                                            is_uncommissioned = store.is_uncommissioned();
                                                            is_authoritative = store.header().authoritative != 0;
                                                            let masters = store.header().masters;
                                                            let roster_entry = store.find_roster_entry(&sun.uid).ok().flatten();

                                                            local_decision = tap_decision::evaluate_tap(
                                                                &sun.uid,
                                                                sun.counter,
                                                                &sun.cmac,
                                                                roster_entry.as_ref(),
                                                                None,
                                                                &masters,
                                                                time_now,
                                                                time_uncertain,
                                                            );
                                                        }
                                                    }

                                                    let is_unknown_tag = local_decision.decision == Decision::Deny
                                                        && local_decision.reason == tap_decision::reasons::UNKNOWN_TAG;

                                                    let action = misread_deb.evaluate(Instant::now(), is_unknown_tag, &sun.uid);

                                                    match action {
                                                        tag_debounce::MisreadAction::Retry => {
                                                            last_unknown_sun = Some(sun);
                                                            last_unknown_decision = Some(local_decision);
                                                            last_unknown_uncommissioned = is_uncommissioned;
                                                            last_unknown_authoritative = is_authoritative;
                                                            last_unknown_time_now = time_now;
                                                            last_unknown_time_uncertain = time_uncertain;

                                                            // Check if tag is still in field before retrying
                                                            if nfc::is_target_present(pn, 1).await {
                                                                // Yield briefly with bounded wait before next read
                                                                Timer::after(Duration::from_millis(15)).await;
                                                                continue;
                                                            } else {
                                                                // Tag left field during debounce: exhaust and commit current deny
                                                                blog!("[tap] misread debounce exhausted — committing unknown_tag deny");
                                                                resolved_sun = last_unknown_sun.take();
                                                                resolved_local_decision = last_unknown_decision.take();
                                                                resolved_is_uncommissioned = last_unknown_uncommissioned;
                                                                resolved_is_authoritative = last_unknown_authoritative;
                                                                resolved_time_now = last_unknown_time_now;
                                                                resolved_time_uncertain = last_unknown_time_uncertain;
                                                                committed = true;
                                                            }
                                                        }
                                                        tag_debounce::MisreadAction::Commit => {
                                                            if misread_deb.attempts() > 1 {
                                                                if !is_unknown_tag {
                                                                    blog!(
                                                                        "[tap] misread debounce: attempt {} recovered (uid stable)",
                                                                        misread_deb.attempts()
                                                                    );
                                                                } else {
                                                                    blog!("[tap] misread debounce exhausted — committing unknown_tag deny");
                                                                }
                                                            }
                                                            resolved_sun = Some(sun);
                                                            resolved_local_decision = Some(local_decision);
                                                            resolved_is_uncommissioned = is_uncommissioned;
                                                            resolved_is_authoritative = is_authoritative;
                                                            resolved_time_now = time_now;
                                                            resolved_time_uncertain = time_uncertain;
                                                            committed = true;
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    if let (Some(sun), Some(dec)) = (last_unknown_sun.take(), last_unknown_decision.take()) {
                                                        blog!("[tap] misread debounce exhausted — committing unknown_tag deny");
                                                        resolved_sun = Some(sun);
                                                        resolved_local_decision = Some(dec);
                                                        resolved_is_uncommissioned = last_unknown_uncommissioned;
                                                        resolved_is_authoritative = last_unknown_authoritative;
                                                        resolved_time_now = last_unknown_time_now;
                                                        resolved_time_uncertain = last_unknown_time_uncertain;
                                                    } else {
                                                        blog!("SUN parse error: {:?}", e);
                                                    }
                                                    committed = true;
                                                }
                                            },
                                            Err(e) => {
                                                if let (Some(sun), Some(dec)) = (last_unknown_sun.take(), last_unknown_decision.take()) {
                                                    blog!("[tap] misread debounce exhausted — committing unknown_tag deny");
                                                    resolved_sun = Some(sun);
                                                    resolved_local_decision = Some(dec);
                                                    resolved_is_uncommissioned = last_unknown_uncommissioned;
                                                    resolved_is_authoritative = last_unknown_authoritative;
                                                    resolved_time_now = last_unknown_time_now;
                                                    resolved_time_uncertain = last_unknown_time_uncertain;
                                                } else {
                                                    blog!("NDEF URI error: {:?}", e);
                                                }
                                                committed = true;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        if let (Some(sun), Some(dec)) = (last_unknown_sun.take(), last_unknown_decision.take()) {
                                            blog!("[tap] misread debounce exhausted — committing unknown_tag deny");
                                            resolved_sun = Some(sun);
                                            resolved_local_decision = Some(dec);
                                            resolved_is_uncommissioned = last_unknown_uncommissioned;
                                            resolved_is_authoritative = last_unknown_authoritative;
                                            resolved_time_now = last_unknown_time_now;
                                            resolved_time_uncertain = last_unknown_time_uncertain;
                                        } else {
                                            // Blank / unwritten tag — perfectly normal.
                                            blog!("NDEF read: unwritten/blank tag ({:?})", e);
                                        }
                                        committed = true;
                                    }
                                }
                            }

                            if let (Some(sun), Some(local_decision)) = (resolved_sun, resolved_local_decision) {
                                let is_uncommissioned = resolved_is_uncommissioned;
                                let is_authoritative = resolved_is_authoritative;
                                let time_now = resolved_time_now;
                                let time_uncertain = resolved_time_uncertain;

                                // Commit point reached: append WAL record BEFORE any publish or actuation
                                let mut tap_seq: u64 = 0;
                                #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                {
                                    let mut store_guard = STORE.lock().await;
                                    if let Some(store) = store_guard.as_mut() {
                                        let mut wal_payload = [0u8; 30];
                                        tap_decision::encode_tap_payload(
                                            &sun.uid,
                                            sun.counter,
                                            local_decision.decision,
                                            local_decision.reason,
                                            local_decision.key_version.unwrap_or(0) as u8,
                                            time_uncertain,
                                            time_now,
                                            &mut wal_payload,
                                        );
                                        match store.append_record(tap_decision::REC_TYPE_TAP, &wal_payload) {
                                            Ok(seq) => {
                                                tap_seq = seq;
                                                blog!("[wal] append tap_seq:{}", seq);
                                            }
                                            Err(_) => {
                                                blog!("[wal] append error");
                                            }
                                        }
                                    }
                                }

                                // 3. Ring-log tap local decision at default Ring tier
                                blog!("tap local={}/{}", local_decision.decision.as_str(), local_decision.reason);

                                // 4. D4 Consult-First Tap Flow
                                // If uncommissioned => skip v2 consult, legacy passthrough unchanged (D3).
                                if is_uncommissioned {
                                    blog!("uncommissioned reader: falling back to legacy auth");
                                    let mut payload = heapless::String::<256>::new();
                                    if auth_msg::build_auth_json(config::DEVICE_ID, &sun, &mut payload).is_ok() {
                                        let _ = AUTH_OUTBOUND.try_send(payload);
                                        let _ = PZ.try_send(BeepEvent::AuthSent);
                                    }
                                } else {
                                    // Prepare tap_id: <device_id>:<seq-decimal>
                                    let mut tap_id_str = heapless::String::<32>::new();
                                    let _ = write!(&mut tap_id_str, "{}:{}", config::DEVICE_ID, tap_seq);

                                    // Drain any stale ack in channel
                                    while CONSULT_ACK_CHANNEL.try_receive().is_ok() {}

                                    // Register pending consult slot
                                    {
                                        let mut pc_guard = PENDING_CONSULT.lock().await;
                                        *pc_guard = Some(PendingConsult {
                                            tap_id: tap_id_str.clone(),
                                            local_decision,
                                            uid: sun.uid,
                                            counter: sun.counter,
                                            cmac: sun.cmac,
                                            t0_ms: uptime_ms(),
                                        });
                                    }

                                    // Publish v2 consult to keygate/v2/{id}/tap QoS1
                                    let mut v2_consult_buf = heapless::String::<256>::new();
                                    if exchange::build_tap_payload(
                                        tap_id_str.as_str(),
                                        &sun.uid,
                                        sun.counter,
                                        &sun.cmac,
                                        None, // consult: decision = null
                                        None,
                                        local_decision.key_version,
                                        &mut v2_consult_buf,
                                    ).is_ok() {
                                        let _ = V2_TAP_OUTBOUND.try_send(v2_consult_buf);
                                    }

                                    // Also publish legacy auth in shadow mode for verifier shadow actuation
                                    if !is_authoritative {
                                        let mut legacy_payload = heapless::String::<256>::new();
                                        if auth_msg::build_auth_json(config::DEVICE_ID, &sun, &mut legacy_payload).is_ok() {
                                            let _ = AUTH_OUTBOUND.try_send(legacy_payload);
                                            let _ = PZ.try_send(BeepEvent::AuthSent);
                                        }
                                    }

                                    // Wait bounded <= 500 ms for correlated ack
                                    let ack_res = embassy_time::with_timeout(
                                        Duration::from_millis(500),
                                        CONSULT_ACK_CHANNEL.receive(),
                                    ).await;

                                    // Clear pending consult slot
                                    {
                                        let mut pc_guard = PENDING_CONSULT.lock().await;
                                        *pc_guard = None;
                                    }

                                    match ack_res {
                                        Ok(ack) => {
                                            // Ack received in time!
                                            // Apply verifier epoch timestamp to TIME_ANCHOR and re-read time (R12 / A15)
                                            let (time_now, time_uncertain) = {
                                                let mut anchor = TIME_ANCHOR.lock().await;
                                                if ack.time_s > 0 {
                                                    anchor.update(ack.time_s, uptime_ms() as u64);
                                                }
                                                (anchor.estimate_now(uptime_ms() as u64), anchor.is_time_uncertain())
                                            };

                                            // Derive ack decision from the entry. Same policy
                                            // function the local path uses, so a lapsed
                                            // membership (FLAG_EXPIRY_ABSENT) denies here too.
                                            let (ack_dec, ack_reason) = if let Some(ref e) = ack.entry {
                                                match tap_decision::entry_denial(e, time_now, time_uncertain) {
                                                    Some(reason) => (Decision::Deny, reason),
                                                    None => (Decision::Grant, tap_decision::reasons::GRANTED),
                                                }
                                            } else {
                                                (Decision::Deny, tap_decision::reasons::UNKNOWN_TAG)
                                            };

                                            if is_authoritative {
                                                // AUTHORITATIVE mode: actuate locally on the ack decision
                                                if ack_dec == Decision::Grant {
                                                    let _ = relay::RELAY_CHANNEL.try_send(config::RELAY_HOLD_MS);
                                                    let _ = PZ.try_send(BeepEvent::Granted);
                                                    status_led::set_state(status_led::LedState::Grant);
                                                    let dt = uptime_ms().saturating_sub(TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed));
                                                    blog!("GRANT (+{} ms since tap): {}", dt, ack_reason);
                                                } else {
                                                    let _ = PZ.try_send(BeepEvent::Denied);
                                                    status_led::set_state(status_led::LedState::DeniedOrOffline);
                                                    let dt = uptime_ms().saturating_sub(TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed));
                                                    blog!("DENY (+{} ms since tap): {}", dt, ack_reason);
                                                }
                                            } else {
                                                // SHADOW mode: actuation stays on legacy cmd! Ring-log divergence if different.
                                                if local_decision.decision != ack_dec || local_decision.reason != ack_reason {
                                                    let mut div_line = heapless::String::<128>::new();
                                                    if exchange::format_divergence_line(
                                                        local_decision.decision,
                                                        local_decision.reason,
                                                        ack_dec,
                                                        ack_reason,
                                                        &sun.uid,
                                                        &mut div_line,
                                                    ).is_ok() {
                                                        blog!("{}", div_line.as_str());
                                                    }
                                                }
                                            }

                                            // Publish final report
                                            let mut report_buf = heapless::String::<256>::new();
                                            if exchange::build_tap_payload(
                                                tap_id_str.as_str(),
                                                &sun.uid,
                                                sun.counter,
                                                &sun.cmac,
                                                Some(ack_dec),
                                                Some(ack_reason),
                                                local_decision.key_version,
                                                &mut report_buf,
                                            ).is_ok() {
                                                let _ = V2_REPORT_OUTBOUND.try_send(report_buf);
                                            }
                                        }
                                        Err(_) => {
                                            // Silence / timeout: cached decision governs in authoritative mode
                                            blog!("[v2] consult timeout/silence — using local cached decision");
                                            if is_authoritative {
                                                if local_decision.decision == Decision::Grant {
                                                    let _ = relay::RELAY_CHANNEL.try_send(config::RELAY_HOLD_MS);
                                                    let _ = PZ.try_send(BeepEvent::Granted);
                                                    status_led::set_state(status_led::LedState::Grant);
                                                    let dt = uptime_ms().saturating_sub(TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed));
                                                    blog!("GRANT (+{} ms since tap): {}", dt, local_decision.reason);
                                                } else {
                                                    let _ = PZ.try_send(BeepEvent::Denied);
                                                    status_led::set_state(status_led::LedState::DeniedOrOffline);
                                                    let dt = uptime_ms().saturating_sub(TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed));
                                                    blog!("DENY (+{} ms since tap): {}", dt, local_decision.reason);
                                                }
                                            }

                                            // Publish final outcome report (or queue to outbox report outbound)
                                            let mut report_buf = heapless::String::<256>::new();
                                            if exchange::build_tap_payload(
                                                tap_id_str.as_str(),
                                                &sun.uid,
                                                sun.counter,
                                                &sun.cmac,
                                                Some(local_decision.decision),
                                                Some(local_decision.reason),
                                                local_decision.key_version,
                                                &mut report_buf,
                                            ).is_ok() {
                                                let _ = V2_REPORT_OUTBOUND.try_send(report_buf);
                                            }
                                        }
                                    }
                                }
                            }
                            status_led::set_state(status_led::LedState::MqttConnected);
                        }
                    }
                } else {
                    // Non-DNA tag inspection path (Plan D7).
                    // Single pass, <= 2s budget, partial results still logged, NEVER retries.
                    inspect_non_dna_tag(pn, &ev, tag_kind).await;
                }
            }
        } else {
            if !no_nfc_logged {
                blog!("pn532 absent — reader down alarm active");
                no_nfc_logged = true;
                nfc_down_ticks = 0;
            }
            // Persistent failure tone: the node must not sit silent when it
            // is not guarding the door. One NfcDown pattern every ~15 s.
            nfc_down_ticks += 1;
            if nfc_down_ticks % 15 == 0 {
                let _ = PZ.try_send(BeepEvent::NfcDown);
            }
            Timer::after(Duration::from_secs(1)).await;
        }

        // Cooperative yield to executor tasks (matches xiao-c6 adaptive yield).
        Timer::after(Duration::from_millis(150)).await;
    }
}

/// Non-DNA tag inspection routine (Plan D7).
///
/// One bounded pass per tap event. Its only job today is the doorbell card:
/// a MIFARE Classic / Ultralight card holding the keyword (`BELL`, house
/// pattern) or a valid ring pattern of its own rings the bell (`bell`) with
/// it. Nothing here touches door access — only DNA tags do that.
async fn inspect_non_dna_tag<I: pn532::Interface>(
    pn: &mut Pn532<I, Pn532Delay, 300>,
    ev: &tag_debounce::TapEvent,
    kind: TagKind,
) {
    status_led::set_state(status_led::LedState::TagReading);

    let ring_pattern = match kind {
        TagKind::MifareClassic1K | TagKind::MifareClassic4K => {
            scan_mifare_classic(pn, ev, kind).await
        }
        TagKind::UltralightFamily => inspect_ultralight(pn).await,
        _ => None,
    };

    // Append WAL record for non-DNA tap (Plan D6/D7/Task 11)
    let now_epoch = {
        let anchor = TIME_ANCHOR.lock().await;
        anchor.estimate_now(uptime_ms() as u64)
    };

    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
    {
        let mut store_guard = STORE.lock().await;
        if let Some(store) = store_guard.as_mut() {
            let mut wal_payload = [0u8; 30];
            let kind_code = match kind {
                TagKind::MifareClassic1K => 1,
                TagKind::MifareClassic4K => 2,
                TagKind::UltralightFamily => 3,
                TagKind::Iso14443_4 => 4,
                TagKind::Unknown => 0,
            };
            tap_decision::encode_non_dna_payload(
                &ev.uid,
                ev.uid_len,
                ev.sak,
                ev.atqa,
                ev.uid_truncated,
                now_epoch,
                kind_code,
                &mut wal_payload,
            );
            let _ = store.append_record(tap_decision::REC_TYPE_NON_DNA, &wal_payload);
        }
    }

    // Format hex UID:
    let mut uid_hex_str = heapless::String::<24>::new();
    for i in 0..ev.uid_len as usize {
        let _ = write!(&mut uid_hex_str, "{:02X}", ev.uid[i]);
    }

    // Log record at Ring tier: `tag uid=<hex> type=<kind> uid_truncated=<b>`
    blog!(
        "tag uid={} type={} uid_truncated={}",
        uid_hex_str.as_str(),
        kind.as_str(),
        ev.uid_truncated
    );

    // Doorbell card: ring now that the inspection log line is out.
    if let Some(pattern) = ring_pattern.as_deref() {
        request_bell_ring(uid_hex_str.as_str(), pattern);
    }

    status_led::set_state(status_led::LedState::MqttConnected);
}

/// One MIFARE Classic authentication exchange. `in_data_exchange` returns
/// `Ok` only when the PN532 status byte is 0x00. A wrong key comes back as
/// `Err` — a card/RF error status, or the exchange timing out because the
/// card simply never answers a key it does not hold — so `Ok` means the
/// sector is open.
async fn authenticate_mifare_sector<I: pn532::Interface>(
    pn: &mut Pn532<I, Pn532Delay, 300>,
    uid: &[u8],
    block: u8,
    key_type: tag_classify::MifareKeyType,
    key: &[u8; 6],
) -> Result<(), nfc::NfcError> {
    match tag_classify::build_mifare_auth_frame(1, key_type, block, key, uid) {
        Some(frame) => nfc::in_data_exchange(pn, 1, &frame[1..]).await.map(|_| ()),
        // Unreachable: Classic UIDs are 4 or 7 bytes.
        None => Err(nfc::NfcError::ApduTooLarge),
    }
}

/// Bring a MIFARE Classic card back after a failed authentication. Until it
/// is re-activated the card ignores every command, so the next key would
/// never actually be tested. The PN532 target is released first so both
/// ends start from a clean state — re-listing alone worked once and then
/// failed on the next retry (front door, 2026-12-15) — and the card is
/// listed again with the same `InListPassiveTarget` the tap itself used.
/// `false` when the card is gone or another card answered.
async fn reactivate_card<I: pn532::Interface>(pn: &mut Pn532<I, Pn532Delay, 300>, uid: &[u8]) -> bool {
    nfc::release_target(pn, 0).await;
    for attempt in 0..3u32 {
        if attempt > 0 {
            Timer::after(Duration::from_millis(40)).await;
        }
        match nfc::poll_tag_result(pn).await {
            Ok(Some(tag)) => {
                let len = (tag.uid_len as usize).min(tag.uid.len());
                if &tag.uid[..len] == uid {
                    if attempt > 0 {
                        blog!("mifare: card back on re-activation try {}", attempt + 1);
                    }
                    return true;
                }
                blog!("mifare: a different card answered during re-activation — stopping");
                return false;
            }
            // No answer yet: settle and ask again.
            Ok(None) => {}
            Err(e) => blog!("mifare: re-activation poll error {:?}", e),
        }
    }
    false
}

/// What became of one sector during the Classic scan.
enum SectorOutcome {
    /// A ring pattern (or the keyword → house pattern) was found in this
    /// sector's raw text.
    Ring(heapless::String<{ bell::MAX_PATTERN_LEN }>),
    /// Opened with this attempt; `len` data bytes are in the caller's buffer.
    Opened(bell::Attempt, usize),
    /// No public default key opened it.
    Locked,
    /// Stop the scan: budget spent, or the card did not come back.
    Stop,
}

#[derive(Default)]
struct ScanStats {
    attempts: u32,
    opened: u32,
}

/// Open one sector and read its data blocks; check the raw text for the
/// keyword or a pattern. NDEF Text records are assembled across sectors by
/// the caller, because a message may run on into the next sector.
#[allow(clippy::too_many_arguments)]
async fn read_mifare_sector<I: pn532::Interface>(
    pn: &mut Pn532<I, Pn532Delay, 300>,
    uid: &[u8],
    index: usize,
    sector: bell::Sector,
    target: bell::Target,
    hint: Option<bell::Attempt>,
    t0: Instant,
    budget: Duration,
    data: &mut [u8],
    stats: &mut ScanStats,
) -> SectorOutcome {
    // The tap itself left the card activated, so the first attempt goes out
    // right away; every attempt after a FAILED one follows a re-activation
    // (see `reactivate_card`).
    let mut needs_reactivation = false;
    let mut opened = None;
    for &(key_type, key) in bell::probe_order(target, hint).iter() {
        if t0.elapsed() > budget {
            return SectorOutcome::Stop;
        }
        if needs_reactivation {
            if !reactivate_card(pn, uid).await {
                blog!("mifare: card did not come back after a failed auth — stopping");
                return SectorOutcome::Stop;
            }
        }
        let started = Instant::now();
        stats.attempts += 1;
        match authenticate_mifare_sector(pn, uid, sector.trailer, key_type, &key.bytes()).await {
            Ok(()) => {
                opened = Some((key_type, key));
                break;
            }
            Err(e) => {
                needs_reactivation = true;
                blog!(
                    "mifare s{} {}:{} failed {:?} +{} ms",
                    index,
                    key_type.label(),
                    key.name(),
                    e,
                    started.elapsed().as_millis()
                );
            }
        }
    }
    let Some(opened) = opened else {
        return SectorOutcome::Locked;
    };
    stats.opened += 1;

    let mut len = 0usize;
    for block in sector.first_data..sector.first_data + sector.data_blocks {
        if t0.elapsed() > budget {
            return SectorOutcome::Stop;
        }
        let read_frame = tag_classify::build_mifare_read_frame(1, block);
        match nfc::in_data_exchange(pn, 1, &read_frame[1..]).await {
            Ok(block_data) => {
                let n = block_data.len().min(16).min(data.len() - len);
                data[len..len + n].copy_from_slice(&block_data[..n]);
                len += n;
            }
            Err(e) => {
                blog!("mifare s{} read blk{} err: {:?}", index, block, e);
                break;
            }
        }
    }
    if len == 0 {
        return SectorOutcome::Locked;
    }
    let mut pattern = heapless::String::<{ bell::MAX_PATTERN_LEN }>::new();
    if bell::pattern_from_raw(&data[..len], &mut pattern) {
        return SectorOutcome::Ring(pattern);
    }
    SectorOutcome::Opened(opened, len)
}

/// Read a MIFARE Classic looking for a doorbell ring. Returns the pattern to
/// publish (the card's own CSV, or the house pattern for the keyword).
///
/// Classic has no unauthenticated read, so every sector is first opened
/// with one of the public default keys (`bell::DefaultKey`). Sector 0 is
/// probed MAD-key first; when that key opens it the card is NDEF-formatted:
/// the NDEF message starts in sector 1 and may run on into the following
/// sectors' data areas (a long pattern does not fit one sector), so those
/// sectors are read with the NDEF key first and their data areas
/// concatenated until the message TLV is complete. Everything after that
/// follows in order, factory key first (previous key as a hint), checking
/// each sector's raw text.
///
/// A failed authentication is expensive: the card stays deaf until it is
/// re-activated, and that is another exchange. One pass, bounded by
/// [`bell::SCAN_BUDGET_MS`] in total, never retries a sector that opened.
async fn scan_mifare_classic<I: pn532::Interface>(
    pn: &mut Pn532<I, Pn532Delay, 300>,
    ev: &tag_debounce::TapEvent,
    kind: TagKind,
) -> Option<heapless::String<{ bell::MAX_PATTERN_LEN }>> {
    let t0 = Instant::now();
    let budget = Duration::from_millis(bell::SCAN_BUDGET_MS);
    let uid = &ev.uid[..ev.uid_len as usize];
    let sector_count = bell::sector_count(kind);
    let mut data = [0u8; bell::SECTOR_DATA_MAX];
    let mut stats = ScanStats::default();
    let mut hint: Option<bell::Attempt> = None;
    // NDEF-formatted card: collect the data areas from sector 1 on until the
    // NDEF message TLV is complete.
    let mut ndef_scan = false;
    let mut ndef_buf = [0u8; bell::MAX_NDEF_LEN];
    let mut ndef_len = 0usize;
    let mut stopped = false;

    for index in 0..sector_count {
        let Some(sector) = bell::sector(kind, index) else {
            break;
        };
        let target = if index == 0 {
            bell::Target::Directory
        } else if ndef_scan && ndef_len < bell::MAX_NDEF_LEN {
            bell::Target::Ndef
        } else {
            bell::Target::Other
        };
        let hint_for = if target == bell::Target::Other { hint } else { None };
        match read_mifare_sector(
            pn, uid, index, sector, target, hint_for, t0, budget, &mut data, &mut stats,
        )
        .await
        {
            SectorOutcome::Ring(pattern) => {
                nfc::release_target(pn, 0).await;
                blog!("ring pattern found in sector {}", index);
                return Some(pattern);
            }
            SectorOutcome::Opened(attempt, len) => {
                hint = Some(attempt);
                if index == 0 && attempt.1 == bell::DefaultKey::Mad {
                    // NDEF-formatted (phone-written) card. The directory's
                    // bytes are logged because formatters disagree on its
                    // exact layout; the NDEF message always starts in
                    // sector 1.
                    ndef_scan = true;
                    let mut mad_hex = heapless::String::<64>::new();
                    for b in &data[..len.min(bell::MAD_BYTES)] {
                        let _ = write!(&mut mad_hex, "{:02X}", b);
                    }
                    blog!(
                        "mifare: NDEF-formatted card, sector 0 data={}",
                        mad_hex.as_str()
                    );
                } else if target == bell::Target::Ndef && ndef_scan {
                    let room = bell::MAX_NDEF_LEN - ndef_len;
                    let n = len.min(room);
                    ndef_buf[ndef_len..ndef_len + n].copy_from_slice(&data[..n]);
                    ndef_len += n;
                    match bell::ndef_tlv(&ndef_buf[..ndef_len]) {
                        bell::NdefTlv::Complete {
                            start,
                            len: msg_len,
                        } => {
                            let mut pattern =
                                heapless::String::<{ bell::MAX_PATTERN_LEN }>::new();
                            if bell::pattern_from_ndef(
                                &ndef_buf[start..start + msg_len],
                                &mut pattern,
                            ) {
                                nfc::release_target(pn, 0).await;
                                blog!("ring pattern found in NDEF message (sector {})", index);
                                return Some(pattern);
                            }
                            blog!(
                                "mifare: NDEF message without a ring text ({} bytes)",
                                msg_len
                            );
                            ndef_scan = false;
                        }
                        // The message continues in the next sector.
                        bell::NdefTlv::Incomplete => {}
                        bell::NdefTlv::None => {
                            ndef_scan = false;
                        }
                    }
                }
            }
            SectorOutcome::Locked => {}
            SectorOutcome::Stop => {
                stopped = true;
                break;
            }
        }
    }

    // Leave both ends in a clean state: the next tap (or member key) starts
    // from a fresh activation instead of a stale, half-authenticated target.
    nfc::release_target(pn, 0).await;

    if stopped {
        blog!(
            "mifare classic: scan stopped early (budget {} ms reached or card gone)",
            bell::SCAN_BUDGET_MS
        );
    }
    blog!(
        "mifare classic: no ring pattern (sectors read {} of {}, attempts {}, +{} ms)",
        stats.opened,
        sector_count,
        stats.attempts,
        t0.elapsed().as_millis()
    );
    None
}

/// Inspect MIFARE Ultralight / NTAG21x. A Type 2 Tag needs no key: pages
/// from 4 on are read straight out (16 bytes per READ) and the NDEF message
/// assembled the same way as on Classic. `Some(pattern)` for a doorbell
/// card (keyword or pattern, raw text or NDEF Text record).
async fn inspect_ultralight<I: pn532::Interface>(
    pn: &mut Pn532<I, Pn532Delay, 300>,
) -> Option<heapless::String<{ bell::MAX_PATTERN_LEN }>> {
    let mut buf = [0u8; bell::MAX_NDEF_LEN];
    let mut len = 0usize;
    let mut page: u8 = 4;
    while len < bell::MAX_NDEF_LEN {
        // Frame: [target, 0x30, start_page] — 4 pages (16 bytes) per read.
        let read_cmd = tag_classify::build_mifare_read_frame(1, page);
        let chunk = match nfc::in_data_exchange(pn, 1, &read_cmd[1..]).await {
            Ok(d) => d,
            Err(e) => {
                blog!("ultralight read page {} err: {:?}", page, e);
                break;
            }
        };
        let n = chunk.len().min(buf.len() - len);
        buf[len..len + n].copy_from_slice(&chunk[..n]);
        len += n;

        let mut pattern = heapless::String::<{ bell::MAX_PATTERN_LEN }>::new();
        if bell::pattern_from_raw(&buf[..len], &mut pattern) {
            blog!("ring pattern found (ultralight raw)");
            return Some(pattern);
        }
        match bell::ndef_tlv(&buf[..len]) {
            bell::NdefTlv::Complete {
                start,
                len: msg_len,
            } => {
                if bell::pattern_from_ndef(&buf[start..start + msg_len], &mut pattern) {
                    blog!("ring pattern found (ultralight NDEF)");
                    return Some(pattern);
                }
                blog!(
                    "ultralight: NDEF message without a ring text ({} bytes)",
                    msg_len
                );
                return None;
            }
            // Message continues in the next pages.
            bell::NdefTlv::Incomplete => {}
            bell::NdefTlv::None => {
                blog!("ultralight: no BELL/pattern text in pages 4..");
                return None;
            }
        }
        page = page.saturating_add(4);
    }
    None
}

/// Helper to execute the cryptographic provisioning sequence on the tapped tag.
async fn execute_tag_provisioning<I: pn532::Interface>(
    pn: &mut Pn532<I, Pn532Delay, 300>,
    job_id: &str,
    key_hex: &str,
) {
    blog!("[prov] provisioning tag (job {})", job_id);
    // The write-progress tone (conn::PROV_WRITING) owns the sound here; the
    // identity melody must not fight it (the tag obviously stays in field).
    piezo::set_field_uid(&[]).await;
    piezo::set_conn_state(piezo::conn::PROV_WRITING);
    status_led::set_state(status_led::LedState::TagReading);

    let mut rnda = [0u8; 16];
    let mut rng = esp_hal::rng::Rng::new();
    for chunk in rnda.chunks_mut(4) {
        let w = rng.random().to_le_bytes();
        chunk.copy_from_slice(&w[..chunk.len()]);
    }

    let mut key = [0u8; 16];
    let run = if decode_key16(key_hex, &mut key) {
        let mut report = provision::ProvisionReport { uid: [0; 7], counter: 0 };
        let mut exchange = async move |apdu: &[u8], out: &mut [u8]| -> Result<usize, ntag424::NdefError> {
            blog_serial!("[apdu-tx] (len {}) {:02x?}", apdu.len(), apdu);
            let resp = nfc::in_data_exchange(pn, 1, apdu)
                .await
                .map_err(|e| {
                    blog!("[exchange] in_data_exchange error: {:?}", e);
                    ntag424::NdefError::Transport
                })?;
            blog_serial!("[apdu-rx] (len {}) {:02x?}", resp.len(), resp);
            if out.len() < resp.len() {
                return Err(ntag424::NdefError::BufferTooSmall);
            }
            out[..resp.len()].copy_from_slice(resp);
            Ok(resp.len())
        };
        provision::provision_tag(
            &mut exchange,
            &rnda,
            &key,
            config::PROVISION_URL_TEMPLATE,
            &mut report,
        )
        .await
        .map(|_| report)
    } else {
        Err(provision::ProvisionError::BadTemplate)
    };

    let (ok, counter, reason) = match &run {
        Ok(report) => (true, report.counter, ""),
        Err(e) => {
            blog!("[prov] provision sequence error: {:?}", e);
            let reason = match e {
                provision::ProvisionError::KeyMismatch => "key-mismatch",
                _ => "provision error",
            };
            (false, 0, reason)
        }
    };

    let _action = {
        let mut m = PROV_MACHINE.lock().await;
        m.on_provision_done(ok, counter, reason)
    };

    let mut j_id = heapless::String::<32>::new();
    let _ = j_id.push_str(job_id);
    let _ = PROV_DONE_OUTBOUND.try_send((j_id, ok, counter, reason));

    piezo::set_conn_state(piezo::conn::ONLINE);

    if ok {
        blog!("[prov] tag successfully provisioned");
        let _ = PZ.try_send(BeepEvent::Granted);
        status_led::set_state(status_led::LedState::Grant);
    } else {
        blog!("[prov] provisioning failed");
        let _ = PZ.try_send(BeepEvent::Denied);
        status_led::set_state(status_led::LedState::DeniedOrOffline);
    }
}

// ---------------------------------------------------------------------------
// MQTT & Wi-Fi Runner (Network & Broker Management)
// ---------------------------------------------------------------------------

async fn mqtt_runner(
    stack: embassy_net::Stack<'static>,
    mut wifi_controller: esp_radio::wifi::WifiController<'static>,
) -> ! {
    static TCP_RX: static_cell::StaticCell<[u8; 1024]> = static_cell::StaticCell::new();
    static TCP_TX: static_cell::StaticCell<[u8; 1024]> = static_cell::StaticCell::new();
    static MQTT_RX: static_cell::StaticCell<[u8; 1024]> = static_cell::StaticCell::new();
    static MQTT_TX: static_cell::StaticCell<[u8; 1024]> = static_cell::StaticCell::new();

    let tcp_rx_buf = TCP_RX.init([0u8; 1024]);
    let tcp_tx_buf = TCP_TX.init([0u8; 1024]);
    let mqtt_rx_buf = MQTT_RX.init([0u8; 1024]);
    let mqtt_tx_buf = MQTT_TX.init([0u8; 1024]);

    let mut auth_topic = heapless::String::<96>::new();
    let mut cmd_topic = heapless::String::<96>::new();
    let mut log_topic = heapless::String::<96>::new();
    let mut presence_topic = heapless::String::<96>::new();
    let mut job_topic = heapless::String::<96>::new();
    let mut claim_topic = heapless::String::<96>::new();
    let mut done_topic = heapless::String::<96>::new();
    let mut ota_meta_topic = heapless::String::<96>::new();
    let mut ota_data_topic = heapless::String::<96>::new();
    let mut ota_end_topic = heapless::String::<96>::new();
    let mut ota_status_topic = heapless::String::<96>::new();
    let mut diag_drain_topic = heapless::String::<96>::new();
    let mut v2_diag_topic = heapless::String::<96>::new();
    let mut v2_hello_topic = heapless::String::<96>::new();
    let mut v2_tap_topic = heapless::String::<96>::new();
    let mut v2_report_topic = heapless::String::<96>::new();
    let mut v2_ack_topic = heapless::String::<96>::new();
    let mut v2_sync_topic = heapless::String::<96>::new();
    let mut v2_commission_topic = heapless::String::<96>::new();

    let _ = write!(&mut auth_topic, "access/{}/auth", config::DEVICE_ID);
    let _ = write!(&mut cmd_topic, "access/{}/cmd", config::DEVICE_ID);
    let _ = write!(&mut presence_topic, "access/{}/presence", config::DEVICE_ID);
    let _ = write!(&mut log_topic, "access/{}/log", config::DEVICE_ID);
    let _ = write!(&mut job_topic, "writer/{}/job", config::DEVICE_ID);
    let _ = write!(&mut claim_topic, "writer/{}/claim", config::DEVICE_ID);
    let _ = write!(&mut done_topic, "writer/{}/done", config::DEVICE_ID);
    let _ = write!(&mut ota_meta_topic, "access/{}/ota/meta", config::DEVICE_ID);
    let _ = write!(&mut ota_data_topic, "access/{}/ota/data", config::DEVICE_ID);
    let _ = write!(&mut ota_end_topic, "access/{}/ota/end", config::DEVICE_ID);
    let _ = write!(&mut ota_status_topic, "access/{}/ota/status", config::DEVICE_ID);
    let _ = write!(&mut diag_drain_topic, "keygate/v2/{}/diag/drain", config::DEVICE_ID);
    let _ = write!(&mut v2_diag_topic, "keygate/v2/{}/diag", config::DEVICE_ID);
    let _ = write!(&mut v2_hello_topic, "keygate/v2/{}/hello", config::DEVICE_ID);
    let _ = write!(&mut v2_tap_topic, "keygate/v2/{}/tap", config::DEVICE_ID);
    let _ = write!(&mut v2_report_topic, "keygate/v2/{}/report", config::DEVICE_ID);
    let _ = write!(&mut v2_ack_topic, "keygate/v2/{}/ack", config::DEVICE_ID);
    let _ = write!(&mut v2_sync_topic, "keygate/v2/{}/sync", config::DEVICE_ID);
    let _ = write!(&mut v2_commission_topic, "keygate/v2/{}/commission", config::DEVICE_ID);

    let broker_port: u16 = config::MQTT_PORT.parse().unwrap_or(1883);
    let mut backoff_secs: u64 = 1;
    let mut cycle: u32 = 0;

    let boot_ms = uptime_ms();
    let probation_active = matches!(
        (*crate::BOOT_INFO.lock().await).map(|i| i.state),
        Some(ota_probation::MarkerState::Pending { .. })
    );
    let mut confirm_pending = probation_active;
    let mut last_online_ms = uptime_ms();
    LAST_ONLINE_MS.store(last_online_ms, core::sync::atomic::Ordering::Relaxed);
    let mut alarm = ConnAlarm::new();

    let check_probation_deadline = || async {
        if probation_active && ota_probation::deadline_expired(boot_ms as u64, uptime_ms() as u64) {
            blog!("probation deadline hit — rebooting");
            esp_hal::system::software_reset();
        }
    };

    // Pick the STRONGEST AP for our SSID and pin the association to it.
    //
    // The fleet SSID is broadcast by many BSSIDs with ~50 dB of spread (bench
    // survey: two APs at ≈-40 dBm across the room, distant cisco units at
    // -70..-90). Without pinning, association landed on a -86 dBm distant AP
    // while two -40 dBm APs sat next to the bench — every packet-starved
    // keepalive kick and boot marathon followed from that.
    match wifi_controller
        .scan_async(&esp_radio::wifi::scan::ScanConfig::default())
        .await
    {
        Ok(aps) => {
            let best = aps
                .iter()
                .filter(|ap| ap.ssid.as_str() == config::WIFI_SSID)
                .max_by_key(|ap| ap.signal_strength);
            match best {
                Some(ap) => {
                    blog!(
                        "wifi: best AP rssi {} dBm (of {} scanned)",
                        ap.signal_strength,
                        aps.len()
                    );
                    let station_config = esp_radio::wifi::Config::Station(
                        esp_radio::wifi::sta::StationConfig::default()
                            .with_ssid(config::WIFI_SSID)
                            .with_password(config::WIFI_PASS.into())
                            .with_bssid(ap.bssid)
                            .with_auth_method(
                                ap.auth_method
                                    .unwrap_or(esp_radio::wifi::AuthenticationMethod::Wpa2Personal),
                            ),
                    );
                    wifi_controller.set_config(&station_config).unwrap();
                }
                None => {
                    blog!("wifi: scan found no AP — keeping default config");
                }
            }
        }
        Err(e) => {
            blog!("wifi: scan failed ({:?})", e);
        }
    }

    fn next_backoff(secs: &mut u64) -> u64 {
        let current = *secs;
        *secs = match current {
            1 => 2,
            2 => 5,
            _ => 15,
        };
        current
    }

    let mut deny_limiter = DenyRateLimiter::<8>::new(60_000);

    loop {
        cycle += 1;
        // HARD rate floor: this loop may never cycle faster than 1 Hz. A hot
        // loop here floods the broker with CONNECT takeovers (runq_overload),
        // spams the UART at line rate, and masks the real failure cadence.
        // Every retry path funnels back through here; no exceptions.
        Timer::after(Duration::from_secs(1)).await;
        blog_serial!("[mqtt-cycle {}]", cycle);

        // Evaluate connectivity alarms and recovery ladder (F-fix-c, F-fix-d)
        let now_ms = Instant::now().as_millis() as u64;
        let alarm_out = alarm.tick(now_ms, wifi_controller.is_connected(), false);
        if let Some(chirp) = alarm_out.chirp {
            match chirp {
                Chirp::Wifi => {
                    blog!("[alarm] chirp: wifi lost >60s");
                    let _ = PZ.try_send(BeepEvent::AlarmWifi);
                }
                Chirp::Broker => {
                    blog!("[alarm] chirp: broker unreachable >120s");
                    let _ = PZ.try_send(BeepEvent::AlarmBroker);
                }
            }
        }
        match alarm_out.action {
            conn_alarm::LadderAction::WifiReinit => {
                blog!(
                    "[alarm] ladder: {}s broker down -> wifi reinit",
                    CONTINUOUS_BROKER_DOWN_SECS
                );
                let _ = wifi_controller.disconnect_async().await;
            }
            conn_alarm::LadderAction::Restart => {
                blog!("[alarm] ladder: 30m total offline -> software reset");
                esp_hal::system::software_reset();
            }
            conn_alarm::LadderAction::None => {}
        }

        // Probation deadline check at outer-loop top
        check_probation_deadline().await;

        // Connectivity watchdog: warm wedge lives INSIDE the inner loop;
        // outer-only checks cannot see it. Check outer loop as well.
        if !ota::transfer_active()
            && uptime_ms().saturating_sub(last_online_ms) > ota_probation::OFFLINE_RESET_MS as u32
        {
            blog!("[net-watch] no network evidence 180s — resetting");
            esp_hal::system::software_reset();
        }

        // Paced erase tick at outer-loop top
        ota::erase_tick().await;

        // Audible connection progress: joining Wi-Fi first.
        piezo::set_conn_state(piezo::conn::WAIT_WIFI);
        status_led::set_state(status_led::LedState::WifiConnecting);

        if !wifi_controller.is_connected() {
            match embassy_time::with_timeout(Duration::from_secs(30), wifi_controller.connect_async()).await {
                Ok(Ok(_)) => {
                    blog!("wifi connected");
                }
                Ok(Err(e)) => {
                    blog!("wifi assoc failed: {:?}", e);
                    check_probation_deadline().await;
                    Timer::after(Duration::from_secs(5)).await;
                    continue;
                }
                Err(_) => {
                    blog!("wifi connect timeout (30s)");
                    check_probation_deadline().await;
                    Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                    continue;
                }
            }
        }
        check_probation_deadline().await;

        // Wait for DHCP (up to 30 s).
        let mut dhcp_ok = false;
        for _ in 0..30 {
            if stack.config_v4().is_some() {
                dhcp_ok = true;
                break;
            }
            Timer::after(Duration::from_secs(1)).await;
        }
        if !dhcp_ok {
            blog!("dhcp timeout — retrying");
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }

        let ip_info = stack.config_v4().unwrap();
        blog!("IP: {}", ip_info.address);

        // Wi-Fi + DHCP up; audible progress moves to MQTT joining.
        piezo::set_conn_state(piezo::conn::WAIT_MQTT);

        // Resolve broker address (bounded 15s).
        let broker_addr = match embassy_time::with_timeout(
            Duration::from_secs(15),
            stack.dns_query(config::MQTT_HOST, embassy_net::dns::DnsQueryType::A),
        )
        .await
        {
            Ok(Ok(addrs)) if !addrs.is_empty() => addrs[0],
            Ok(Ok(_)) => {
                blog!("dns: no addresses for {}", config::MQTT_HOST);
                check_probation_deadline().await;
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
            Ok(Err(e)) => {
                blog!("dns lookup failed: {:?}", e);
                check_probation_deadline().await;
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
            Err(_) => {
                blog!("dns lookup timeout (15s)");
                check_probation_deadline().await;
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
        };
        check_probation_deadline().await;
        blog!("broker resolved {}:{}", config::MQTT_HOST, broker_addr);

        // Open TCP transport (bounded 15s), then the MQTT session — both bounded. A broker
        // that accepts TCP but stalls CONNACK must not hold a zombie session
        // (and our pump hostage) for minutes.
        let mut socket = TcpSocket::new(stack, &mut tcp_rx_buf[..], &mut tcp_tx_buf[..]);
        match embassy_time::with_timeout(
            Duration::from_secs(15),
            socket.connect((broker_addr, broker_port)),
        )
        .await
        {
            Ok(Ok(_)) => {
                blog!("tcp connected to broker");
            }
            Ok(Err(e)) => {
                blog!("tcp connect failed: {:?}", e);
                check_probation_deadline().await;
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
            Err(_) => {
                blog!("tcp connect timeout (15s)");
                check_probation_deadline().await;
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
        }
        check_probation_deadline().await;

        // Build MQTT session with retained offline LWT.
        let will = match Will::new(presence_topic.as_str(), b"offline", &[]) {
            Ok(w) => w.retained(),
            Err(e) => {
                blog!("invalid LWT configuration: {:?}", e);
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
        };

        let mqtt_config = match ConfigBuilder::new(Buffers::new(&mut mqtt_rx_buf[..], &mut mqtt_tx_buf[..]))
            .client_id(config::DEVICE_ID)
            .and_then(|c| c.auth(config::DEVICE_ID, config::MQTT_PASSWORD.as_bytes()))
            .and_then(|c| c.will(will))
        {
            Ok(c) => c,
            Err(e) => {
                blog!("invalid MQTT configuration: {:?}", e);
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                continue;
            }
        };

        let mut session = Session::new(mqtt_config);

        match embassy_time::with_timeout(Duration::from_secs(10), session.connect(socket)).await {
            Ok(Ok(ConnectEvent::Connected)) | Ok(Ok(ConnectEvent::Reconnected)) => {
                blog!("mqtt connected — broker online");
                status_led::set_state(status_led::LedState::MqttConnected);
                backoff_secs = 1;

                // Discard the pre-connect live-stream backlog: blog! wrote
                // every one of these lines into the diag ring as well, and
                // the ring flush below owns publishing pre-connect lines —
                // draining-to-publish here would double them. LOG_OUTBOUND
                // serves the connected pump loop only.
                while crate::diag::LOG_OUTBOUND.try_receive().is_ok() {}

                // Flush buffered diagnostics (bounded — boot milestones +
                // recent events; non-destructive snapshot of recent lines).
                let recent = crate::diag::get_recent_lines::<12>(12);
                for line in recent {
                    let pkt = Publication::new(log_topic.as_str(), line.as_str());
                    if embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt))
                        .await
                        .map_or(true, |r| r.is_err())
                    {
                        break;
                    }
                }

                // Announce retained online presence (bounded 5s timeout).
                let online = Publication::new(presence_topic.as_str(), "online").retain();
                match embassy_time::with_timeout(Duration::from_secs(5), session.publish(online)).await {
                    Ok(Ok(_)) => {
                        LAST_ONLINE_MS.store(uptime_ms(), core::sync::atomic::Ordering::Relaxed);
                    }
                    Ok(Err(e)) => {
                        if mqtt_error::handle_publish_error(&e, presence_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                            blog!("[mqtt] presence publish failed: {:?}", e);
                            status_led::set_state(status_led::LedState::DeniedOrOffline);
                            check_probation_deadline().await;
                            Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                            continue;
                        }
                    }
                    Err(_) => {
                        blog!("[mqtt] presence publish timeout (5s)");
                        status_led::set_state(status_led::LedState::DeniedOrOffline);
                        check_probation_deadline().await;
                        Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                        continue;
                    }
                }

                // Subscribe to command, provisioning, OTA, and v2 exchange topics (one
                // SUBSCRIBE carries them all).
                // OTA topics at QoS1: image chunks must not be dropped (the
                // 1KB rx buffer cannot absorb a line-rate chunk burst).
                // v2 ack, sync, and commission topics at QoS1 (Plan D2, D8).
                let qos1 = minimq::SubscriptionOptions::default()
                    .maximum_qos(minimq::QoS::AtLeastOnce);
                let filters = [
                    TopicFilter::new(cmd_topic.as_str()),
                    TopicFilter::new(job_topic.as_str()),
                    TopicFilter::new(presence_topic.as_str()),
                    TopicFilter::new(diag_drain_topic.as_str()),
                    TopicFilter::new(ota_meta_topic.as_str()).options(qos1),
                    TopicFilter::new(ota_data_topic.as_str()).options(qos1),
                    TopicFilter::new(ota_end_topic.as_str()).options(qos1),
                    TopicFilter::new(v2_ack_topic.as_str()).options(qos1),
                    TopicFilter::new(v2_sync_topic.as_str()).options(qos1),
                    TopicFilter::new(v2_commission_topic.as_str()).options(qos1),
                ];
                match embassy_time::with_timeout(
                    Duration::from_secs(10),
                    session.subscribe(&filters, &[]),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        blog!("mqtt subscribe failed: {:?}", e);
                        status_led::set_state(status_led::LedState::DeniedOrOffline);
                        check_probation_deadline().await;
                        Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                        continue;
                    }
                    Err(_) => {
                        blog!("mqtt subscribe timeout (10s)");
                        status_led::set_state(status_led::LedState::DeniedOrOffline);
                        check_probation_deadline().await;
                        Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                        continue;
                    }
                }
                check_probation_deadline().await;

                blog!("subscriptions live — online");
                last_online_ms = uptime_ms();
                LAST_ONLINE_MS.store(last_online_ms, core::sync::atomic::Ordering::Relaxed);
                let _ = alarm.tick(Instant::now().as_millis() as u64, true, true);

                if confirm_pending {
                    match ota::confirm_locked().await {
                        Ok(()) => {
                            confirm_pending = false;
                        }
                        Err(()) => {
                            blog!("probation confirm write failed — will retry");
                        }
                    }
                }

                // Audible confirmation: online (plays only when truly online & subscribed!).
                piezo::set_conn_state(piezo::conn::ONLINE);

                // Publish v2 hello on every connect (Plan D2, D8) unless OTA is active.
                #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                if !ota::transfer_active() {
                    let (roster_gen, key_versions, outbox_depth) = {
                        let mut store_guard = STORE.lock().await;
                        if let Some(store) = store_guard.as_mut() {
                            let r_gen = store.read_roster_snapshot_header().ok().flatten().map(|h| h.roster_gen).unwrap_or(0);
                            let mut k_vers = heapless::Vec::<u32, 2>::new();
                            for m in &store.header().masters {
                                if m.version > 0 {
                                    let _ = k_vers.push(m.version);
                                }
                            }
                            (r_gen, k_vers, store.outbox_count() as u64)
                        } else {
                            (0u64, heapless::Vec::<u32, 2>::new(), 0u64)
                        }
                    };

                    let time_uncertain = {
                        let anchor = TIME_ANCHOR.lock().await;
                        anchor.is_time_uncertain()
                    };

                    let mut hello_buf = heapless::String::<256>::new();
                    if exchange::build_hello_json(
                        roster_gen,
                        &key_versions,
                        outbox_depth,
                        time_uncertain,
                        env!("KEYGATE_GIT_SHA"),
                        &mut hello_buf,
                    ).is_ok() {
                        blog!("[v2] publishing hello (gen: {}, outbox: {})", roster_gen, outbox_depth);
                        let pkt = Publication::new(v2_hello_topic.as_str(), hello_buf.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, v2_hello_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[v2] hello publish error: {:?}", e);
                                }
                            }
                            Err(_) => {
                                blog!("[v2] hello publish timeout (5s)");
                            }
                        }
                    }
                }

                // Inner connected MQTT pump loop driven by select4.
                // Connected MQTT pump loop: drain outbound queues then poll with bounded wait.
                let mut pump_iters: u32 = 0;
                let mut last_hb_ms = uptime_ms();
                let mut hb_count: u32 = 0;
                let mut drain_cursor = crate::diag::DrainCursor::idle();
                let mut sync_assembler = SyncAssembler::<256>::new();
                let mut last_outbox_flush_ms = uptime_ms();
                let mut flush_idle_streak: u32 = 0;
                let mut last_poison_log_ms: u64 = 0;
                loop {
                    pump_iters += 1;
                    let now_ms = uptime_ms();
                    // Heartbeat 30 -> 60 s (still ringed at Ring tier; skipped while OTA transfer is active)
                    if !ota::transfer_active() && now_ms.saturating_sub(last_hb_ms) >= 60_000 {
                        // Liveness heartbeat on the broker log too: a
                        // missing live heartbeat localizes starvation
                        // without a USB capture (60 s cadence).
                        blog!("[pump hb] iters {}", pump_iters);
                        last_hb_ms = now_ms;
                        hb_count = hb_count.wrapping_add(1);

                        // Every hb (~60s): re-publish retained "online" QoS1 (bounded 5s timeout)
                        let refresh = Publication::new(presence_topic.as_str(), "online")
                            .retain()
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(refresh)).await {
                            Ok(Ok(_)) => {
                                last_online_ms = uptime_ms();
                                LAST_ONLINE_MS.store(last_online_ms, core::sync::atomic::Ordering::Relaxed);
                            }
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, presence_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[mqtt] presence refresh publish failed: {:?}", e);
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[mqtt] presence refresh publish timeout (5s)");
                                break;
                            }
                        }

                        // Feed connected state to alarm machine on hb
                        let _ = alarm.tick(Instant::now().as_millis() as u64, true, true);

                        // Connectivity watchdog check every hb
                        if uptime_ms().saturating_sub(last_online_ms) > ota_probation::OFFLINE_RESET_MS as u32 {
                            blog!("[net-watch] no network evidence 180s — resetting");
                            esp_hal::system::software_reset();
                        }

                        // Confirm retry on every 60s pump-hb tick while pending
                        if confirm_pending {
                            match ota::confirm_locked().await {
                                Ok(()) => {
                                    confirm_pending = false;
                                }
                                Err(()) => {
                                    blog!("probation confirm write failed — will retry");
                                }
                            }
                        }
                    }

                    // 0. Bounded non-destructive ring drain to keygate/v2/{device_id}/diag (QoS0).
                    // Publish up to 4 lines per pass so drain never hogs the pump loop.
                    let mut pub_err = false;
                    if drain_cursor.is_active() {
                        let mut drain_batch = 0u8;
                        while drain_batch < 4 && drain_cursor.is_active() {
                            if let Some(line) = crate::diag::get_drain_line(&mut drain_cursor) {
                                drain_batch += 1;
                                let pkt = Publication::new(v2_diag_topic.as_str(), line.as_str());
                                match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e)) => {
                                        if mqtt_error::handle_publish_error(&e, v2_diag_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                            blog!("[mqtt] drain publish error: {:?}", e);
                                            pub_err = true;
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        blog!("[mqtt] drain publish timeout (5s)");
                                        pub_err = true;
                                        break;
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        if pub_err {
                            break;
                        }
                    }

                    // 1. Drain and publish live diagnostic lines (blog!
                    //    mirror → LOG_OUTBOUND). QoS0, drop-on-full at the
                    //    source; a publish error breaks out like the auth
                    //    drain — the reconnect path re-flushes via the ring.
                    while let Ok(line) = crate::diag::LOG_OUTBOUND.try_receive() {
                        let pkt = Publication::new(log_topic.as_str(), line.as_str());
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, log_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[mqtt] log publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[mqtt] log publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 2. Drain and publish any pending auth requests.
                    while let Ok(auth_payload) = AUTH_OUTBOUND.try_receive() {
                        let pkt = Publication::new(auth_topic.as_str(), auth_payload.as_str());
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, auth_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[mqtt] auth publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[mqtt] auth publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 2b. Doorbell: publish a pending ring request (`bell`,
                    //     doorbell card tap). Latency-sensitive — someone is
                    //     standing at the door — so it rides ahead of the
                    //     v2 and outbox work below.
                    while let Ok(ring_pattern) = BELL_OUTBOUND.try_receive() {
                        let requested_ms = BELL_REQUESTED_MS.load(core::sync::atomic::Ordering::Relaxed);
                        let age_ms = uptime_ms().saturating_sub(requested_ms);
                        if requested_ms == 0 || age_ms > bell::MAX_RING_AGE_MS {
                            blog!(
                                "bell: ring request {} ms old — dropped, nobody is waiting",
                                age_ms
                            );
                            let _ = PZ.try_send(BeepEvent::Denied);
                            continue;
                        }
                        let pkt = Publication::new(bell::TOPIC, ring_pattern.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {
                                // The knock confirms the ring reached the
                                // broker. (A broker-side ACL drop with
                                // `deny_action = ignore` still PUBACKs —
                                // see README "Doorbell Card".)
                                let _ = PZ.try_send(BeepEvent::BellRung);
                                blog!("bell: rang (+{} ms since tap)", age_ms);
                            }
                            Ok(Err(e)) => {
                                let _ = PZ.try_send(BeepEvent::Denied);
                                if mqtt_error::handle_publish_error(&e, bell::TOPIC, &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("bell: publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = PZ.try_send(BeepEvent::Denied);
                                blog!("bell: publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 3. Drain and publish any claim requests.
                    while let Ok(claim_payload) = PROV_CLAIM_OUTBOUND.try_receive() {
                        blog!("[mqtt] sending claim to verifier");
                        let pkt = Publication::new(claim_topic.as_str(), claim_payload.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, claim_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[mqtt] claim publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[mqtt] claim publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 4. Drain and publish any done reports.
                    while let Ok((job_id, ok, counter, reason)) = PROV_DONE_OUTBOUND.try_receive() {
                        blog!("[mqtt] sending done report to verifier");
                        let done = provision_flow::build_done_json(job_id.as_str(), ok, counter, reason);
                        let pkt = Publication::new(done_topic.as_str(), done.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, done_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[mqtt] done report publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[mqtt] done report publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 4b. Drain and publish v2 tap consults on keygate/v2/{id}/tap QoS1.
                    while let Ok(tap_payload) = V2_TAP_OUTBOUND.try_receive() {
                        let pkt = Publication::new(v2_tap_topic.as_str(), tap_payload.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, v2_tap_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[v2] tap consult publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[v2] tap consult publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 4c. Drain and publish v2 reports on keygate/v2/{id}/report QoS1.
                    while let Ok(report_payload) = V2_REPORT_OUTBOUND.try_receive() {
                        let pkt = Publication::new(v2_report_topic.as_str(), report_payload.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, v2_report_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[v2] report publish error: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[v2] report publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    // 4d. Outbox flush (A19 / Plan D4): <= 1 unacked WAL record republished per pass (100 ms cadence; backed off to 1000 ms on idle; paused during OTA)
                    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                    if !ota::transfer_active() && now_ms.saturating_sub(last_outbox_flush_ms) >= if flush_idle_streak > 0 { 1000 } else { 100 } {
                        last_outbox_flush_ms = now_ms;
                        let mut flush_payload: Option<heapless::String<256>> = None;
                        {
                            let mut store_guard = STORE.lock().await;
                            if let Some(store) = store_guard.as_mut() {
                                if let Ok(Some(rec)) = store.first_unacked_record(8) {
                                    if rec.tap_seq > 0 && rec.payload_len >= 18 {
                                        let mut uid = [0u8; 7];
                                        uid.copy_from_slice(&rec.payload[0..7]);
                                        let counter = rec.payload[7] as u32
                                            | ((rec.payload[8] as u32) << 8)
                                            | ((rec.payload[9] as u32) << 16);
                                        let dec = if rec.payload[10] == 1 {
                                            Decision::Grant
                                        } else {
                                            Decision::Deny
                                        };
                                        let r_code = rec.payload[11];
                                        let reason_str = match r_code {
                                            0 => tap_decision::reasons::GRANTED,
                                            1 => tap_decision::reasons::UNKNOWN_TAG,
                                            2 => tap_decision::reasons::COUNTER_REPLAY,
                                            3 => tap_decision::reasons::COUNTER_SATURATED,
                                            4 => tap_decision::reasons::EXPIRED,
                                            5 => tap_decision::reasons::INACTIVE,
                                            6 => tap_decision::reasons::OVERRIDDEN,
                                            7 => tap_decision::reasons::CMAC_FAIL,
                                            8 => tap_decision::reasons::UNCOMMISSIONED,
                                            _ => tap_decision::reasons::POLICY_DENIED,
                                        };
                                        let kv = rec.payload[12];
                                        let mut tap_id_str = heapless::String::<32>::new();
                                        let _ = write!(&mut tap_id_str, "{}:{}", config::DEVICE_ID, rec.tap_seq);

                                        let mut p_buf = heapless::String::<256>::new();
                                        let empty_cmac = [0u8; 8];
                                        if exchange::build_tap_payload(
                                            tap_id_str.as_str(),
                                            &uid,
                                            counter,
                                            &empty_cmac,
                                            Some(dec),
                                            Some(reason_str),
                                            if kv > 0 { Some(kv as u32) } else { None },
                                            &mut p_buf,
                                        ).is_ok() {
                                            flush_payload = Some(p_buf);
                                        }
                                    } else {
                                        let now_u64 = now_ms as u64;
                                        if now_u64.saturating_sub(last_poison_log_ms) >= 60_000 {
                                            blog!("[wal] poison outbox head: seq={} len={} — skipping (advancing watermark)", rec.tap_seq, rec.payload_len);
                                            last_poison_log_ms = now_u64;
                                        }
                                        store.ack_up_to(rec.tap_seq.max(1));
                                    }
                                }
                            }
                        }

                        if let Some(report_body) = flush_payload {
                            let pkt = Publication::new(v2_report_topic.as_str(), report_body.as_str())
                                .qos(minimq::QoS::AtLeastOnce);
                            match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                                Ok(Ok(_)) => {
                                    flush_idle_streak = 0;
                                }
                                Ok(Err(e)) => {
                                    flush_idle_streak = flush_idle_streak.saturating_add(1);
                                    if mqtt_error::handle_publish_error(&e, v2_report_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                        blog!("[v2] outbox flush publish error: {:?}", e);
                                        pub_err = true;
                                        break;
                                    }
                                }
                                Err(_) => {
                                    flush_idle_streak = flush_idle_streak.saturating_add(1);
                                    blog!("[v2] outbox flush publish timeout (5s)");
                                    pub_err = true;
                                }
                            }
                            if pub_err {
                                break;
                            }
                        } else {
                            flush_idle_streak = flush_idle_streak.saturating_add(1);
                        }

                        // 4e. Wear-bounded compaction check: compact unacked records if acked count >= threshold
                        {
                            let mut store_guard = STORE.lock().await;
                            if let Some(store) = store_guard.as_mut() {
                                if let Ok(acked_cnt) = store.acked_record_count() {
                                    if acked_cnt >= 32 {
                                        match store.compact(ota::transfer_active()) {
                                            Ok(true) => {
                                                blog!("[wal] compacted outbox (evicted {} acked records, remaining: {})", acked_cnt, store.outbox_count());
                                            }
                                            Ok(false) => {
                                                // Suppressed by OTA interlock
                                            }
                                            Err(e) => {
                                                blog!("[wal] outbox compaction error: {:?}", e);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 5. Drive MQTT with a bounded 100 ms wait (as documented in minimq examples).
                    // OTA: advance the batched erase; drain status messages.
                    ota::erase_tick().await;
                    ota::rx_timeout_check(uptime_ms() as u64).await;
                    while let Ok(status) = crate::ota::STATUS_OUTBOUND.try_receive() {
                        let pkt = minimq::Publication::new(ota_status_topic.as_str(), status.as_str())
                            .qos(minimq::QoS::AtLeastOnce);
                        match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                if mqtt_error::handle_publish_error(&e, ota_status_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                    blog!("[mqtt] ota status publish failed: {:?}", e);
                                    pub_err = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                blog!("[mqtt] ota status publish timeout (5s)");
                                pub_err = true;
                                break;
                            }
                        }
                    }
                    if pub_err {
                        break;
                    }

                    #[cfg(feature = "bench-wedge")]
                    if ASYNC_WEDGE.load(core::sync::atomic::Ordering::Relaxed) {
                        blog!("[bench] async-wedge: stalling pump indefinitely");
                        core::future::pending::<()>().await;
                    }

                    match embassy_time::with_timeout(Duration::from_millis(100), session.poll()).await {
                        Ok(Ok(Some(msg))) => {
                            let topic = msg.topic();
                            let payload = msg.payload();
                            blog_serial!("[mqtt] rx {} ({}B)", topic, payload.len());

                            if topic == presence_topic.as_str() {
                                last_online_ms = uptime_ms();
                                LAST_ONLINE_MS.store(last_online_ms, core::sync::atomic::Ordering::Relaxed);
                                let _ = alarm.tick(Instant::now().as_millis() as u64, true, true);
                            } else if topic == diag_drain_topic.as_str() {
                                // Trigger non-destructive drain of the entire ring
                                drain_cursor = crate::diag::snapshot_drain();
                                blog!("diag drain initiated (count: {})", drain_cursor.snap_count);
                            } else if topic == ota_meta_topic.as_str() {
                                ota::on_meta(payload).await;
                            } else if topic == ota_data_topic.as_str() {
                                ota::on_data(payload).await;
                            } else if topic == ota_end_topic.as_str() {
                                ota::on_end().await;
                            } else if topic == cmd_topic.as_str() {
                                // Bench-only executor-starvation injection (plan task 8)
                                // or async socket stall injection (D11 F-fix-e).
                                #[cfg(feature = "bench-wedge")]
                                if payload.windows(11).any(|w| w == b"async-wedge")
                                    || payload.windows(11).any(|w| w == b"async_wedge")
                                {
                                    blog!("[bench] async-wedge armed: pump will stall");
                                    ASYNC_WEDGE.store(true, core::sync::atomic::Ordering::Relaxed);
                                } else if payload.windows(5).any(|w| w == b"wedge") {
                                    crate::rwdt_diag("wedge-entry");
                                    blog_serial!(
                                        "[bench] wedge: spinning (expect WDT reset <=30s)"
                                    );
                                    loop {
                                        core::hint::black_box(0u32);
                                    }
                                }
                                if let Ok(c) = cmd::parse_cmd_slice(payload) {
                                    if c.grant {
                                        // Door timing is LOCAL policy — the
                                        // verifier says accept/deny, nothing more.
                                        let _ =
                                            relay::RELAY_CHANNEL.try_send(config::RELAY_HOLD_MS);
                                        let _ = PZ.try_send(BeepEvent::Granted);
                                        status_led::set_state(status_led::LedState::Grant);
                                        let dt = uptime_ms().saturating_sub(TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed));
                                        blog!(
                                            "GRANT (+{} ms since tap): {}",
                                            dt,
                                            c.reason
                                        );
                                    } else {
                                        let _ = PZ.try_send(BeepEvent::Denied);
                                        status_led::set_state(status_led::LedState::DeniedOrOffline);
                                        let dt = uptime_ms().saturating_sub(TAP_T0_MS.load(core::sync::atomic::Ordering::Relaxed));
                                        blog!("DENY (+{} ms since tap): {}", dt, c.reason);
                                    }
                                }
                            } else if topic == job_topic.as_str() {
                                let now_ms = Instant::now().as_millis() as u64;
                                if let Ok(text) = core::str::from_utf8(payload) {
                                    let action = {
                                        let mut m = PROV_MACHINE.lock().await;
                                        let was_claim = matches!(m.state, ProvState::ClaimWait(..));
                                        if was_claim {
                                            m.on_claim(text, now_ms)
                                        } else {
                                            m.on_job(text, now_ms, config::PROVISION_WINDOW_SECS).1
                                        }
                                    };
                                    match action {
                                        ProvAction::Arm => {
                                            blog!("[prov] job armed — tap blank tag now");
                                            piezo::set_conn_state(piezo::conn::PROV_ARMED);
                                            let _ = PZ.try_send(BeepEvent::ProvisionArmed);
                                        }
                                        ProvAction::PublishClaim(claim) => {
                                            let pkt = Publication::new(claim_topic.as_str(), claim.as_str())
                                                .qos(minimq::QoS::AtLeastOnce);
                                            match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                                                Ok(Ok(_)) => {}
                                                Ok(Err(e)) => {
                                                    if mqtt_error::handle_publish_error(&e, claim_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                                        blog!("[mqtt] claim publish error: {:?}", e);
                                                        break;
                                                    }
                                                }
                                                Err(_) => {
                                                    blog!("[mqtt] claim publish timeout (5s)");
                                                    break;
                                                }
                                            }
                                        }
                                        ProvAction::ProvisionStart => {
                                            blog!("[prov] keyed claim reply received");
                                        }
                                        ProvAction::Fail(j_id, reason) => {
                                            blog!("[prov] job rejected: {}", reason);
                                            piezo::set_conn_state(piezo::conn::ONLINE);
                                            let done = provision_flow::build_done_json(j_id.as_str(), false, 0, reason);
                                            let pkt = Publication::new(done_topic.as_str(), done.as_str())
                                                .qos(minimq::QoS::AtLeastOnce);
                                            let _ = PZ.try_send(BeepEvent::Denied);
                                            match embassy_time::with_timeout(Duration::from_secs(5), session.publish(pkt)).await {
                                                Ok(Ok(_)) => {}
                                                Ok(Err(e)) => {
                                                    if mqtt_error::handle_publish_error(&e, done_topic.as_str(), &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                                        blog!("[mqtt] done report publish error: {:?}", e);
                                                        break;
                                                    }
                                                }
                                                Err(_) => {
                                                    blog!("[mqtt] done report publish timeout (5s)");
                                                    break;
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            } else if topic == v2_ack_topic.as_str() {
                                // Received ack on keygate/v2/{device}/ack
                                if let Ok(ack) = exchange::parse_ack_json(payload) {
                                    // 1. Update TimeAnchor from verifier epoch timestamp (R12)
                                    if ack.time_s > 0 {
                                        let mut anchor = TIME_ANCHOR.lock().await;
                                        anchor.update(ack.time_s, uptime_ms() as u64);
                                    }

                                    // 2. Correlate with pending consult slot
                                    let mut matched = false;
                                    {
                                        let pc_guard = PENDING_CONSULT.lock().await;
                                        if let Some(ref pc) = *pc_guard {
                                            if pc.tap_id.as_str() == ack.tap_id.as_str() {
                                                matched = true;
                                            }
                                        }
                                    }

                                    if matched {
                                        let _ = CONSULT_ACK_CHANNEL.try_send(ack.clone());
                                    }

                                    // 2b. Adopt the verifier's sequence floor. A reader whose
                                    // numbering restarted (or that predates the mark log) is
                                    // behind the ids the verifier already stores, so every tap
                                    // would collide with old history; jump past it and persist.
                                    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                    if let Some(floor) = ack.seq_floor {
                                        let mut store_guard = STORE.lock().await;
                                        if let Some(store) = store_guard.as_mut() {
                                            match store.set_seq_floor(floor) {
                                                Ok(true) => blog!(
                                                    "[v2] tap_seq floor adopted: next id {}",
                                                    store.next_tap_seq()
                                                ),
                                                Ok(false) => {}
                                                Err(e) => blog!("[v2] seq floor apply failed: {:?}", e),
                                            }
                                        }
                                    }

                                    // 3. Advance outbox watermark ONLY on unambiguous report acks
                                    // (verifier 0.5.3+: report acks carry entry=None + counter_floor=0;
                                    // consult verdict acks always carry an entry — including late ones
                                    // arriving after PENDING_CONSULT timed out, which must never orphan
                                    // pending offline records).
                                    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                    if ack.entry.is_none() && ack.counter_floor == 0 {
                                        // tap_id format: "<device_id>:<seq-decimal>"
                                        if let Some(pos) = ack.tap_id.find(':') {
                                            if let Ok(seq) = ack.tap_id[pos + 1..].parse::<u64>() {
                                                let mut store_guard = STORE.lock().await;
                                                if let Some(store) = store_guard.as_mut() {
                                                    store.ack_up_to(seq);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if topic == v2_commission_topic.as_str() {
                                // Received commissioning payload on keygate/v2/{device}/commission
                                if let Ok(comm) = exchange::parse_commission_json(payload) {
                                    blog!("[v2] commissioning received: key_version {}", comm.key_version);
                                    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                    {
                                        let mut store_guard = STORE.lock().await;
                                        if let Some(store) = store_guard.as_mut() {
                                            let mut masters = store.header().masters;
                                            if exchange::apply_commission_key(&mut masters, &comm) {
                                                if let Err(_) = store.set_masters(masters) {
                                                    blog!("[v2] failed to persist commissioned master key");
                                                } else {
                                                    blog!("[v2] commissioned master key v{} persisted successfully", comm.key_version);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if topic == v2_sync_topic.as_str() {
                                // Received sync chunk or authoritative flip on keygate/v2/{device}/sync
                                if let Some(authoritative) = exchange::parse_authoritative_flip(payload) {
                                    blog!("[v2] authoritative flip received: {}", authoritative);
                                    #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                    {
                                        let mut store_guard = STORE.lock().await;
                                        if let Some(store) = store_guard.as_mut() {
                                            if let Err(_) = store.set_authoritative(authoritative) {
                                                blog!("[v2] failed to persist authoritative flip");
                                            } else {
                                                blog!("[v2] authoritative mode updated to {}", authoritative);
                                            }
                                        }
                                    }
                                } else {
                                    // Binary sync chunk
                                    let now_ms = uptime_ms() as u64;
                                    match sync_assembler.ingest_chunk(payload, now_ms) {
                                        Ok(Some((roster_gen, entries))) => {
                                            blog!("[v2] sync complete: applying {} entries (gen {})", entries.len(), roster_gen);
                                            #[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
                                            {
                                                let mut store_guard = STORE.lock().await;
                                                if let Some(store) = store_guard.as_mut() {
                                                    if let Err(_) = store.write_roster_snapshot(roster_gen, entries) {
                                                        blog!("[v2] failed to write roster snapshot");
                                                    } else {
                                                        blog!("[v2] roster snapshot v{} applied cleanly", roster_gen);
                                                    }
                                                }
                                            }
                                        }
                                        Ok(None) => {
                                            // Partial chunk ingested
                                        }
                                        Err(e) => {
                                            blog!("[v2] sync chunk ingest error: {:?}", e);
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Ok(None)) => {
                            // Cooperative yield so other executor tasks (Wi-Fi, NFC, timers) run cleanly
                            Timer::after(Duration::from_millis(15)).await;
                        }
                        Ok(Err(e)) => {
                            if mqtt_error::handle_poll_error(&e, &mut deny_limiter, uptime_ms()) == SessionAction::Teardown {
                                blog!("mqtt poll error: {:?}", e);
                                // Back off before reconnecting: a flapping link
                                // otherwise hot-cycles TCP+MQTT setup at line
                                // rate and hammers the broker.
                                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
                                break;
                            }
                        }
                        Err(_) => {
                            // 100 ms timeout with no incoming publish packet: loop to service outbound queues
                        }
                    }
                }

                // If inner loop exits, session dropped.
                alarm.on_broker_state(false, Instant::now().as_millis() as u64);
                piezo::set_conn_state(piezo::conn::RECONNECT);
                let wait = next_backoff(&mut backoff_secs);
                blog!("mqtt session dropped — reconnect in {}s", wait);
                Timer::after(Duration::from_secs(wait)).await;
            }
            Ok(Err(e)) => {
                blog!("mqtt session connect failed: {:?}", e);
                status_led::set_state(status_led::LedState::DeniedOrOffline);
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
            }
            Err(_) => {
                blog!("mqtt connect timeout (10s)");
                status_led::set_state(status_led::LedState::DeniedOrOffline);
                Timer::after(Duration::from_secs(next_backoff(&mut backoff_secs))).await;
            }
        }
    }
}
