//! Connectivity alarms and recovery ladder (D11 F-fix-c, F-fix-d).
//!
//! Chip-agnostic, no_std, host-testable state machine monitoring Wi-Fi and MQTT
//! broker liveness to drive audible diagnostic chirps and recovery escalations.

use core::sync::atomic::AtomicU32;

/// Last successful MQTT session activity (uptime ms).
/// Written by the MQTT pump on subscribe success and presence publishes;
/// read independently by the connectivity supervisor to detect hangs.
pub static LAST_ONLINE_MS: AtomicU32 = AtomicU32::new(0);

/// Recovery ladder threshold: 10 minutes of continuous broker unreachability
/// despite Wi-Fi association triggers a full Wi-Fi re-init.
pub const CONTINUOUS_BROKER_DOWN_SECS: u64 = 600;

/// Boot grace period: 5 minutes of silence after boot for OTA and probation.
pub const BOOT_GRACE_SECS: u64 = 300;

/// Audible alarm: Wi-Fi lost for > 60 seconds.
pub const WIFI_DOWN_ALARM_SECS: u64 = 60;

/// Audible alarm: Broker unreachable for > 120 seconds while Wi-Fi is connected.
pub const BROKER_DOWN_ALARM_SECS: u64 = 120;

/// Periodic repeat interval for audible chirps: once every 60 seconds.
pub const CHIRP_INTERVAL_SECS: u64 = 60;

/// Recovery ladder threshold: 30 minutes total offline triggers software reset.
pub const TOTAL_OFFLINE_RESET_SECS: u64 = 1800;

/// Distinct chirp pattern requested by the alarm state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chirp {
    /// Wi-Fi lost > 60s (single 1200 Hz tone).
    Wifi,
    /// Broker unreachable > 120s (double 900 Hz tone).
    Broker,
}

/// Recovery ladder actions returned to the chip-specific supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderAction {
    /// No recovery action needed.
    None,
    /// 10 minutes continuous broker down despite Wi-Fi: attempt Wi-Fi reinit.
    WifiReinit,
    /// 30 minutes total offline: perform software reset.
    Restart,
}

/// Result of evaluating the connectivity alarm state machine on a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlarmOutput {
    /// Chirp to sound on this tick, if any.
    pub chirp: Option<Chirp>,
    /// Recovery ladder action to take, if any.
    pub action: LadderAction,
}

/// Connectivity alarm state machine.
#[derive(Debug, Clone)]
pub struct ConnAlarm {
    wifi_connected: bool,
    broker_connected: bool,
    wifi_down_since_ms: Option<u64>,
    broker_down_since_ms: Option<u64>,
    broker_down_despite_wifi_since_ms: Option<u64>,
    last_wifi_chirp_ms: Option<u64>,
    last_broker_chirp_ms: Option<u64>,
    last_online_ms: Option<u64>,
    reinit_fired: bool,
    restart_fired: bool,
}

impl Default for ConnAlarm {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnAlarm {
    /// Initialize state machine at boot.
    pub const fn new() -> Self {
        Self {
            wifi_connected: false,
            broker_connected: false,
            wifi_down_since_ms: Some(0),
            broker_down_since_ms: Some(0),
            broker_down_despite_wifi_since_ms: None,
            last_wifi_chirp_ms: None,
            last_broker_chirp_ms: None,
            last_online_ms: None,
            reinit_fired: false,
            restart_fired: false,
        }
    }

    /// Notify state machine of current Wi-Fi association state.
    pub fn on_wifi_state(&mut self, connected: bool, now_ms: u64) {
        if self.wifi_connected != connected {
            self.wifi_connected = connected;
            if connected {
                self.wifi_down_since_ms = None;
                self.last_wifi_chirp_ms = None;
                if !self.broker_connected {
                    self.broker_down_despite_wifi_since_ms = Some(now_ms);
                }
            } else {
                self.wifi_down_since_ms = Some(now_ms);
                self.broker_down_despite_wifi_since_ms = None;
                self.reinit_fired = false;
            }
        }
    }

    /// Notify state machine of current MQTT broker session state.
    pub fn on_broker_state(&mut self, connected: bool, now_ms: u64) {
        if self.broker_connected != connected {
            self.broker_connected = connected;
            if connected {
                self.broker_down_since_ms = None;
                self.broker_down_despite_wifi_since_ms = None;
                self.last_broker_chirp_ms = None;
                self.last_online_ms = Some(now_ms);
                self.reinit_fired = false;
                self.restart_fired = false;
                LAST_ONLINE_MS.store(now_ms as u32, core::sync::atomic::Ordering::Relaxed);
            } else {
                self.broker_down_since_ms = Some(now_ms);
                if self.wifi_connected {
                    self.broker_down_despite_wifi_since_ms = Some(now_ms);
                }
                self.reinit_fired = false;
            }
        } else if connected {
            // Refresh last_online_ms on keepalive / message activity
            self.last_online_ms = Some(now_ms);
            LAST_ONLINE_MS.store(now_ms as u32, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Evaluate alarms and ladder actions given current timestamp.
    pub fn on_tick(&mut self, now_ms: u64) -> AlarmOutput {
        let mut action = LadderAction::None;
        let mut chirp = None;

        // 1. Evaluate recovery ladder
        // 30-minute total offline reset
        let offline_duration_ms = match self.last_online_ms {
            Some(last) => now_ms.saturating_sub(last),
            None => now_ms,
        };
        if offline_duration_ms >= TOTAL_OFFLINE_RESET_SECS * 1000 && !self.restart_fired {
            self.restart_fired = true;
            action = LadderAction::Restart;
        } else if self.wifi_connected && !self.broker_connected {
            // 10-minute continuous broker down despite Wi-Fi reinit
            if let Some(since) = self.broker_down_despite_wifi_since_ms {
                if now_ms.saturating_sub(since) >= CONTINUOUS_BROKER_DOWN_SECS * 1000
                    && !self.reinit_fired
                {
                    self.reinit_fired = true;
                    action = LadderAction::WifiReinit;
                }
            }
        }

        // 2. Evaluate audible chirps (silenced during 5-minute boot grace)
        if now_ms >= BOOT_GRACE_SECS * 1000 {
            if !self.wifi_connected {
                // Wi-Fi lost alarm: down > 60s, repeat every 60s
                let down_ms = now_ms.saturating_sub(self.wifi_down_since_ms.unwrap_or(0));
                if down_ms >= WIFI_DOWN_ALARM_SECS * 1000 {
                    let should_chirp = match self.last_wifi_chirp_ms {
                        None => true,
                        Some(last) => now_ms.saturating_sub(last) >= CHIRP_INTERVAL_SECS * 1000,
                    };
                    if should_chirp {
                        self.last_wifi_chirp_ms = Some(now_ms);
                        chirp = Some(Chirp::Wifi);
                    }
                }
            } else if !self.broker_connected {
                // Broker down alarm: down > 120s despite Wi-Fi, repeat every 60s
                let down_ms = now_ms.saturating_sub(
                    self.broker_down_despite_wifi_since_ms
                        .or(self.broker_down_since_ms)
                        .unwrap_or(0),
                );
                if down_ms >= BROKER_DOWN_ALARM_SECS * 1000 {
                    let should_chirp = match self.last_broker_chirp_ms {
                        None => true,
                        Some(last) => now_ms.saturating_sub(last) >= CHIRP_INTERVAL_SECS * 1000,
                    };
                    if should_chirp {
                        self.last_broker_chirp_ms = Some(now_ms);
                        chirp = Some(Chirp::Broker);
                    }
                }
            }
        }

        AlarmOutput { chirp, action }
    }

    /// Convenience helper: update states and evaluate tick in one call.
    pub fn tick(&mut self, now_ms: u64, wifi_connected: bool, broker_connected: bool) -> AlarmOutput {
        self.on_wifi_state(wifi_connected, now_ms);
        self.on_broker_state(broker_connected, now_ms);
        self.on_tick(now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_boot_grace_silence() {
        let mut alarm = ConnAlarm::new();
        // At boot (t=0..299s), no chirps even though wifi and broker are down
        for s in 0..300 {
            let out = alarm.tick(s * 1000, false, false);
            assert_eq!(out.chirp, None, "must not chirp at {}s within boot grace", s);
            assert_eq!(out.action, LadderAction::None);
        }
    }

    #[test]
    fn test_wifi_alarm_after_boot_grace() {
        let mut alarm = ConnAlarm::new();
        // At t=300s, boot grace expires and wifi has been down since t=0 (>60s)
        let out = alarm.tick(300 * 1000, false, false);
        assert_eq!(out.chirp, Some(Chirp::Wifi));

        // Sub-60s ticks do not chirp
        let out = alarm.tick(359 * 1000, false, false);
        assert_eq!(out.chirp, None);

        // At t=360s (60s later), repeats chirp
        let out = alarm.tick(360 * 1000, false, false);
        assert_eq!(out.chirp, Some(Chirp::Wifi));

        // At t=420s (60s later), repeats chirp
        let out = alarm.tick(420 * 1000, false, false);
        assert_eq!(out.chirp, Some(Chirp::Wifi));
    }

    #[test]
    fn test_wifi_drop_after_boot() {
        let mut alarm = ConnAlarm::new();
        // Online at t=400s
        let _ = alarm.tick(400 * 1000, true, true);
        assert_eq!(LAST_ONLINE_MS.load(core::sync::atomic::Ordering::Relaxed), 400_000);

        // Wifi drops at t=500s
        let _ = alarm.tick(500 * 1000, false, false);

        // Before 60s elapsed (e.g. t=559s), no chirp
        let out = alarm.tick(559 * 1000, false, false);
        assert_eq!(out.chirp, None);

        // At t=560s (60s down), chirps Wifi
        let out = alarm.tick(560 * 1000, false, false);
        assert_eq!(out.chirp, Some(Chirp::Wifi));

        // At t=620s, repeats
        let out = alarm.tick(620 * 1000, false, false);
        assert_eq!(out.chirp, Some(Chirp::Wifi));

        // Wifi reconnects at t=630s: chirps stop immediately
        let out = alarm.tick(630 * 1000, true, true);
        assert_eq!(out.chirp, None);
    }

    #[test]
    fn test_broker_alarm_threshold_and_cadence() {
        let mut alarm = ConnAlarm::new();
        // Both connect at t=400s
        let _ = alarm.tick(400 * 1000, true, true);

        // Broker drops at t=500s, Wi-Fi stays up
        let _ = alarm.tick(500 * 1000, true, false);

        // Broker down < 120s (e.g. t=619s): no chirp
        let out = alarm.tick(619 * 1000, true, false);
        assert_eq!(out.chirp, None);

        // Broker down >= 120s at t=620s: Chirp::Broker
        let out = alarm.tick(620 * 1000, true, false);
        assert_eq!(out.chirp, Some(Chirp::Broker));

        // 60s cadence
        let out = alarm.tick(679 * 1000, true, false);
        assert_eq!(out.chirp, None);

        let out = alarm.tick(680 * 1000, true, false);
        assert_eq!(out.chirp, Some(Chirp::Broker));
    }

    #[test]
    fn test_ladder_wifi_reinit_action() {
        let mut alarm = ConnAlarm::new();
        // Online at t=400s
        let _ = alarm.tick(400 * 1000, true, true);

        // Broker drops at t=500s, Wi-Fi stays up
        let _ = alarm.tick(500 * 1000, true, false);

        // Continuous broker down despite Wi-Fi for 600s (at t=1100s)
        let out = alarm.tick(1099 * 1000, true, false);
        assert_eq!(out.action, LadderAction::None);

        let out = alarm.tick(1100 * 1000, true, false);
        assert_eq!(out.action, LadderAction::WifiReinit);

        // Reinit does not fire continuously on every tick
        let out = alarm.tick(1101 * 1000, true, false);
        assert_eq!(out.action, LadderAction::None);
    }

    #[test]
    fn test_ladder_restart_action() {
        let mut alarm = ConnAlarm::new();
        // Never connects: at t=1800s, total offline reset
        let out = alarm.tick(1799 * 1000, false, false);
        assert_eq!(out.action, LadderAction::None);

        let out = alarm.tick(1800 * 1000, false, false);
        assert_eq!(out.action, LadderAction::Restart);

        // Does not repeat on every subsequent tick
        let out = alarm.tick(1801 * 1000, false, false);
        assert_eq!(out.action, LadderAction::None);
    }
}
