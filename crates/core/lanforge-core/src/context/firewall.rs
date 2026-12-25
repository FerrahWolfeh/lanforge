//! Firewall dynamic ports and transaction staging/rollback coordination.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use lanforge_types::events::FirewallEvent;
use lanforge_types::network::firewall::{
    ActiveInterfaces, DynamicPortRequest, FirewallConfig, FirewallStopAction,
    FirewallTransactionState, FirewallValidationReport, L4Protocol, RulesetFormat,
    validate_firewall_candidate,
};

use crate::bus::LanforgeEvent;
use crate::context::LanforgeContext;

/// Lists the `inet` table named by its first argument from the kernel, in the given format.
/// Blocking (it may run `nft`). The error says why nothing could be listed.
pub type RulesetLister = Arc<dyn Fn(&str, RulesetFormat) -> Result<String, String> + Send + Sync>;

impl LanforgeContext {
    /// Registers how the firewall's table is listed from the kernel (the firewall service does,
    /// with its own applier).
    pub fn set_ruleset_lister(&self, lister: RulesetLister) {
        *self.inner.runtime.ruleset_lister.write() = Some(lister);
    }

    /// How to list the firewall's table, once the firewall service registered it.
    #[must_use]
    pub fn ruleset_lister(&self) -> Option<RulesetLister> {
        self.inner.runtime.ruleset_lister.read().clone()
    }

    /// Records what the firewall left in the kernel when it stopped serving (lockdown table or
    /// no table); `None` each time a full ruleset is applied. Shown in the firewall's status.
    pub fn set_firewall_left(&self, left: Option<FirewallStopAction>) {
        *self.inner.runtime.firewall_applied.write() = left.is_none().then(Instant::now);
        *self.inner.runtime.firewall_left.write() = left;
    }

    /// How long ago the running ruleset was applied; `None` when no ruleset runs.
    #[must_use]
    pub fn firewall_applied_ago(&self) -> Option<Duration> {
        self.inner
            .runtime
            .firewall_applied
            .read()
            .map(|at| at.elapsed())
    }

    /// What a firewall that is not serving left in the kernel, if it recorded it.
    #[must_use]
    pub fn firewall_left(&self) -> Option<FirewallStopAction> {
        *self.inner.runtime.firewall_left.read()
    }

    /// Registers a dynamic port requirement for an internal service (e.g. HTTP `WebUI`, DNS, DHCP).
    ///
    /// Stores the port in context and broadcasts a `FirewallEvent::PortOpenRequested` on the bus.
    pub fn register_service_port(&self, request: DynamicPortRequest) {
        let added = {
            let mut ports = self.inner.runtime.firewall_ports.write();
            if ports.iter().any(|p| {
                p.service == request.service
                    && p.port == request.port
                    && p.protocol == request.protocol
            }) {
                false
            } else {
                ports.push(request.clone());
                true
            }
        };
        if added {
            let _ =
                self.inner
                    .bus
                    .publish(LanforgeEvent::Firewall(FirewallEvent::PortOpenRequested(
                        Box::new(request),
                    )));
        }
    }

    /// Releases a previously registered dynamic port requirement.
    pub fn release_service_port(&self, service: &str, port: u16, protocol: L4Protocol) {
        let removed = {
            let mut ports = self.inner.runtime.firewall_ports.write();
            let initial = ports.len();
            ports.retain(|p| !(p.service == service && p.port == port && p.protocol == protocol));
            ports.len() != initial
        };
        if removed {
            let _ = self.inner.bus.publish(LanforgeEvent::Firewall(
                FirewallEvent::PortReleaseRequested {
                    service: service.to_string(),
                    port,
                    protocol,
                },
            ));
        }
    }

    /// Returns all registered dynamic service ports.
    #[must_use]
    pub fn registered_service_ports(&self) -> Vec<DynamicPortRequest> {
        self.inner.runtime.firewall_ports.read().clone()
    }

    /// Pre-flight checks of `candidate` against the running firewall, the registered service
    /// ports and the router's active WAN and primary LAN; `tx_id` is set when it passes.
    #[must_use]
    pub fn check_firewall_candidate(&self, candidate: &FirewallConfig) -> FirewallValidationReport {
        let current = self.get_firewall_config().unwrap_or_default();
        let dynamic_ports = self.registered_service_ports();
        let wan = self.wan_snapshot().ifname;
        let lan = self.target_interface_name();
        let active = ActiveInterfaces {
            wan: wan.as_deref(),
            lan: lan.as_deref(),
        };
        validate_firewall_candidate(candidate, &current, &dynamic_ports, active, || {
            let id = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            format!("tx-{id:x}")
        })
    }

    /// Evaluates a candidate firewall configuration, runs pre-flight sanity checks,
    /// and stages it as an active pending transaction if valid.
    #[must_use]
    pub fn stage_firewall_transaction(
        &self,
        candidate: FirewallConfig,
    ) -> FirewallValidationReport {
        let current = self.get_firewall_config().unwrap_or_default();
        let report = self.check_firewall_candidate(&candidate);

        if let Some(ref tx_id) = report.tx_id {
            let now = Instant::now();
            let mut tx_lock = self.inner.runtime.firewall_tx.write();
            *tx_lock = Some(FirewallTransactionState {
                tx_id: tx_id.clone(),
                candidate_config: candidate,
                previous_config: Some(current),
                created_at: now,
                expires_at: now + Duration::from_secs(300),
                auto_rollback_deadline: None,
            });
        }

        report
    }

    /// Retrieves the staged firewall transaction if not expired.
    #[must_use]
    pub fn get_staged_firewall_transaction(&self) -> Option<FirewallTransactionState> {
        let mut tx_lock = self.inner.runtime.firewall_tx.write();
        if let Some(ref tx) = *tx_lock
            && Instant::now() > tx.expires_at
        {
            *tx_lock = None;
            return None;
        }
        tx_lock.clone()
    }

    /// Sets an auto-rollback deadline for the active staged transaction.
    pub fn set_firewall_transaction_rollback(&self, tx_id: &str, deadline: Instant) {
        let mut tx_lock = self.inner.runtime.firewall_tx.write();
        if let Some(ref mut tx) = *tx_lock
            && tx.tx_id == tx_id
        {
            tx.auto_rollback_deadline = Some(deadline);
        }
    }

    /// Clears the staged firewall transaction.
    #[must_use]
    pub fn clear_staged_firewall_transaction(
        &self,
        tx_id: Option<&str>,
    ) -> Option<FirewallTransactionState> {
        let mut tx_lock = self.inner.runtime.firewall_tx.write();
        if let Some(ref tx) = *tx_lock
            && (tx_id.is_none() || tx_id == Some(tx.tx_id.as_str()))
        {
            return tx_lock.take();
        }
        None
    }
}
