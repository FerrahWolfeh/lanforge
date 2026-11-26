use crate::app::sd_notify_ready;
use crate::bootstrap::BootstrapResult;
use crate::config::Config;
use crate::supervisor::GraphSupervisor;

use anyhow::Result;
use lanforge_core::bus::{LanforgeEvent, SystemEvent, TimedEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_types::system::{ServiceId, ServiceState};

use std::collections::HashSet;
use std::fs;
use std::hash::BuildHasher;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast::{Receiver, error::RecvError};
use tokio::time::{Duration, Instant, interval, sleep_until};
use tracing::{debug, error, info, warn};

/// How long systemd waits for `READY=1` before it is sent anyway.
///
/// Well under the unit's `TimeoutStartSec` (30 s): one service stuck in its start must not get the
/// whole daemon — and the LAN it serves — killed by systemd.
pub const SYSTEMD_READY_DEADLINE: Duration = Duration::from_secs(15);

/// Tracks service settled states and emits `SystemReady` when all expected services are settled.
pub struct ReadinessTracker<'a, S> {
    ctx: &'a LanforgeContext,
    expected_services: HashSet<ServiceId, S>,
    ready_services: HashSet<ServiceId, S>,
    system_ready_sent: bool,
    /// `READY=1` already sent to systemd (possibly at the deadline, before `SystemReady`).
    systemd_ready_sent: bool,
    started: Instant,
}

impl<'a, S: BuildHasher + Clone> ReadinessTracker<'a, S> {
    /// `started` is when the process started: systemd's start timeout runs from exec, so the
    /// deadline must too (counting from here added the whole bootstrap on top of it).
    pub fn new(
        ctx: &'a LanforgeContext,
        expected_services: HashSet<ServiceId, S>,
        started: Instant,
    ) -> Self {
        let mut tracker = Self {
            ctx,
            ready_services: HashSet::with_hasher(expected_services.hasher().clone()),
            expected_services,
            system_ready_sent: false,
            systemd_ready_sent: false,
            started,
        };

        // Pre-seed any services that already settled before subscription
        tracker.reconcile_settled();
        tracker.try_emit_system_ready();
        tracker
    }

    /// Adds every expected service whose real state is settled. `ServiceReady` events are only a
    /// fast path: one lost to a lagged bus must not leave readiness waiting forever.
    fn reconcile_settled(&mut self) {
        for s in &self.expected_services {
            let st = self.ctx.get_service_state(*s);
            // No WAN yet (link down, upstreams unreachable): not online, keep READY=1
            // (deadline-bound).
            let held = self
                .ctx
                .get_service_detail(*s)
                .is_some_and(|d| d.holds_readiness());
            if is_settled_state(st) && !held && self.ready_services.insert(*s) {
                debug!(
                    "Service '{}' settled ({:?}) ({}/{})",
                    s,
                    st,
                    self.ready_services.len(),
                    self.expected_services.len()
                );
            }
        }
    }

    /// `SystemReady` has been published: nothing is left to track.
    #[must_use]
    pub const fn system_ready_sent(&self) -> bool {
        self.system_ready_sent
    }

    /// `READY=1` has been sent to systemd.
    #[must_use]
    pub const fn systemd_ready_sent(&self) -> bool {
        self.systemd_ready_sent
    }

    /// When `READY=1` goes out at the latest, whoever is still starting.
    #[must_use]
    pub fn ready_deadline(&self) -> Instant {
        self.started + SYSTEMD_READY_DEADLINE
    }

    pub fn on_service_ready(&mut self, id: ServiceId) {
        if self.expected_services.contains(&id) && self.ready_services.insert(id) {
            if self.ctx.get_service_state(id) == ServiceState::Starting {
                self.ctx.set_service_state(id, ServiceState::Online);
            }
            debug!(
                "Service '{}' reported ready ({}/{})",
                id,
                self.ready_services.len(),
                self.expected_services.len()
            );
            self.try_emit_system_ready();
        }
    }

    pub fn try_emit_system_ready(&mut self) {
        if self.system_ready_sent {
            return;
        }

        let all_ready = self
            .expected_services
            .iter()
            .all(|s| self.ready_services.contains(s));

        if all_ready && !self.expected_services.is_empty() {
            self.system_ready_sent = true;
            info!(
                "All {} expected services settled. Emitting SystemReady.",
                self.expected_services.len()
            );
            let _ = self
                .ctx
                .bus()
                .publish(LanforgeEvent::System(SystemEvent::SystemReady));
            sd_notify_ready("Lanforge daemon is ready");
            self.systemd_ready_sent = true;
        }
    }

    pub fn check_pending(&mut self) {
        self.check_pending_at(Instant::now());
    }

    /// Periodic check: re-reads real states, then, past [`SYSTEMD_READY_DEADLINE`], tells systemd
    /// the daemon is up with the laggards named in its status (`SystemReady` still waits for them).
    pub fn check_pending_at(&mut self, now: Instant) {
        self.reconcile_settled();
        self.try_emit_system_ready();
        if self.system_ready_sent {
            return;
        }
        let mut missing: Vec<_> = self
            .expected_services
            .iter()
            .filter(|s| !self.ready_services.contains(s))
            .map(ServiceId::as_str)
            .collect();
        missing.sort_unstable();
        warn!(
            "Still waiting for {} services to settle: {:?}",
            missing.len(),
            missing
        );
        if !self.systemd_ready_sent
            && now.saturating_duration_since(self.started) >= SYSTEMD_READY_DEADLINE
        {
            warn!(
                ?missing,
                "Readiness deadline reached; reporting READY to systemd while these services start"
            );
            sd_notify_ready(&format!("Running; still starting: {}", missing.join(", ")));
            self.systemd_ready_sent = true;
        }
    }
}

#[must_use]
pub const fn is_settled_state(st: ServiceState) -> bool {
    matches!(
        st,
        ServiceState::Online
            | ServiceState::Degraded
            | ServiceState::Inactive
            | ServiceState::Error
    )
}

/// The stale-expiry tick: drops expired leases and stale observed addresses.
///
/// Lease expiry is not a discovery concern, so this runs in every build (a DHCP-only build once
/// kept expired leases forever, and its devices never became prunable).
pub fn on_stale_tick(ctx: &LanforgeContext, cfg: &Config) {
    ctx.expire_stale(cfg.stale_timeout());
}

pub async fn run_event_loop<S>(
    bootstrap: BootstrapResult,
    ctx: LanforgeContext,
    mut sys_rx: Receiver<TimedEvent>,
    mut net_rx: Receiver<TimedEvent>,
    expected_services: HashSet<ServiceId, S>,
    supervisor: &GraphSupervisor,
    started: Instant,
) -> Result<()>
where
    S: BuildHasher + Clone + Send + 'static,
{
    let cfg = bootstrap.cfg;

    let mut sigusr1 = signal(SignalKind::user_defined1())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let stale_check_interval = Duration::from_secs(30);
    let mut stale_timer = interval(stale_check_interval);
    stale_timer.tick().await;

    // Device retention is counted in hours and days, so a coarse tick is enough.
    let mut prune_timer = interval(Duration::from_mins(10));
    prune_timer.tick().await;

    let mut expected_sorted: Vec<_> = expected_services.iter().map(ServiceId::as_str).collect();
    expected_sorted.sort_unstable();
    info!(
        "Event loop: expecting readiness from {} services: {:?}",
        expected_sorted.len(),
        expected_sorted
    );

    let mut tracker = ReadinessTracker::new(&ctx, expected_services, started);
    let ready_deadline = tracker.ready_deadline();

    let mut status_timer = interval(Duration::from_secs(10));
    status_timer.tick().await;

    loop {
        tokio::select! {
            _ = stale_timer.tick() => {
                on_stale_tick(&ctx, &cfg);
            }
            _ = prune_timer.tick() => {
                let _ = ctx.prune_zombies();
            }
            _ = sigusr1.recv() => {
                info!("SIGUSR1 received; re-evaluating conditions");
                supervisor.reevaluate_conditions();
            }
            _ = sigterm.recv() => {
                info!("SIGTERM received — starting graceful shutdown...");
                break;
            }
            _ = sigint.recv() => {
                info!("SIGINT received — starting graceful shutdown...");
                break;
            }
            // Only until `SystemReady`: past it every tick re-read all service states for nothing.
            _ = status_timer.tick(), if !tracker.system_ready_sent() => {
                tracker.check_pending();
            }
            // Fires at the deadline itself (at once if the bootstrap already passed it): the
            // 10 s status tick alone sent READY=1 up to 10 s late.
            () = sleep_until(ready_deadline), if !tracker.systemd_ready_sent() => {
                tracker.check_pending();
            }
            event = sys_rx.recv() => {
                match event {
                    Ok(timed_event) => {
                        match timed_event.event {
                            LanforgeEvent::System(SystemEvent::ServiceReady { id }) => {
                                tracker.on_service_ready(id);
                            }
                            LanforgeEvent::System(SystemEvent::ConfigUpdate { password_hash }) => {
                                let hash_path = cfg.get_password_hash_path();
                                info!("ConfigUpdate: Saving new API password hash to {:?}...", hash_path);
                                if let Err(e) = fs::write(&hash_path, password_hash) {
                                    error!("Failed to save password hash: {e}");
                                } else {
                                    info!("Configuration updated and saved to {:?}", hash_path);
                                }
                            }
                            LanforgeEvent::System(SystemEvent::Shutdown) => {
                                debug!("EventLoop: shutdown received via bus");
                                break;
                            }
                            _ => {}
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        warn!("EventBus (system): consumer lagged, lost {n} events");
                    }
                    Err(RecvError::Closed) => {
                        error!("EventBus (system): channel closed unexpectedly");
                        break;
                    }
                }
            }
            event = net_rx.recv() => {
                match event {
                    Ok(_) => {}
                    Err(RecvError::Lagged(n)) => {
                        warn!("EventBus (network): consumer lagged, lost {n} events");
                    }
                    Err(RecvError::Closed) => {
                        error!("EventBus (network): channel closed unexpectedly");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::on_stale_tick;
    use crate::config::Config;
    use lanforge_core::bus::EventBus;
    use lanforge_core::context::LanforgeContext;
    use lanforge_core::context::state::State;
    use lanforge_types::device::IPv4State;
    use lanforge_types::identifiers::MacAddr;
    use lanforge_types::update::DeviceUpdate;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    /// Runs in every feature set (the daemon feature matrix tests the no-service build): an
    /// expired `DHCPv4` lease must leave memory on the stale tick even without `discovery`.
    #[test]
    fn stale_tick_expires_leases_in_every_build() {
        let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 0x10]);
        let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
            mac,
            ip: "192.168.0.10".parse().expect("valid IPv4"),
            expires: SystemTime::now() - Duration::from_secs(60),
        });

        on_stale_tick(&ctx, &Config::default());

        // A lease-only device with nothing left is dropped as a whole; either way no lease stays.
        let v4 = ctx.get_device(&mac).map(|dev| dev.v4.clone());
        assert!(
            v4.as_ref().is_none_or(|v4| matches!(v4, IPv4State::None)),
            "expired lease kept in memory: {v4:?}"
        );
    }
}
