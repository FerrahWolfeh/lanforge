//! Lifecycle, readiness, service telemetry, and status coordination.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use lanforge_types::events::{LanforgeEvent, StorageEvent};
use lanforge_types::network::ipv6_pd::DelegationRecord;
use lanforge_types::network::snapshot::{
    InterfaceSnapshot, TransportMetrics, TransportSnapshot, WanSnapshot,
};
use lanforge_types::network::traffic::TrafficTelemetryResponse;
use lanforge_types::system::{
    Cap, PppoeStatusResponse, RaStatusResponse, ServerCapabilities, ServiceBanner, ServiceId,
    ServiceState, StateDetail, SystemStatus, TrafficStatusResponse,
};
use lanforge_types::update::{DhcpV4PoolUpdate, DhcpV6PoolUpdate};
use smallvec::SmallVec;
use tokio::sync::{mpsc, watch};

use crate::context::state::network::DhcpPoolStats;
use crate::context::{DnsHandle, DnsRequestRx, LanforgeContext, StorageHandle};
use crate::error::CoreError;
use crate::service::{Edge, LossPolicy};

impl LanforgeContext {
    /// Sets the global system status.
    pub fn set_status(&self, status: SystemStatus) {
        *self.inner.runtime.status.write() = Some(status);
    }

    /// Returns a copy of the current system status, if set.
    #[must_use]
    pub fn get_status(&self) -> Option<SystemStatus> {
        self.inner.runtime.status.read().clone()
    }

    /// Sets the compiled capabilities for this daemon binary.
    pub fn set_compiled_caps(&self, caps: SmallVec<[Cap; 32]>) {
        *self.inner.runtime.compiled_caps.write() = caps;
    }

    /// Returns the compiled capabilities for this daemon binary.
    #[must_use]
    pub fn compiled_caps(&self) -> SmallVec<[Cap; 32]> {
        self.inner.runtime.compiled_caps.read().clone()
    }

    /// Evaluates compiled vs enabled server capabilities based on runtime configuration.
    #[must_use]
    pub fn server_capabilities(&self) -> ServerCapabilities {
        let compiled = self.compiled_caps();
        let mut enabled = SmallVec::new();
        let status = self.get_status();

        for &cap in &compiled {
            let is_enabled = match cap {
                Cap::Dns => status.as_ref().is_none_or(|s| s.dns_enabled),
                Cap::UpstreamUdpTcp | Cap::UpstreamDoT | Cap::UpstreamDoQ | Cap::UpstreamDoH => {
                    status.as_ref().is_none_or(|s| s.dns_enabled)
                }
                Cap::DohDownstream => status
                    .as_ref()
                    .is_none_or(|s| s.dns_enabled && s.http_enabled),
                Cap::DhcpV4 => status.as_ref().is_none_or(|s| s.dhcp_v4_enabled),
                Cap::DhcpV6 => status.as_ref().is_none_or(|s| s.dhcp_v6_enabled),
                Cap::Ra => {
                    let from_status = status.as_ref().is_none_or(|s| s.ra_enabled);
                    let from_config = self.with_config(|c| c.ra_server.enabled);
                    from_status && from_config
                }
                Cap::NdpDiscovery | Cap::MdnsProbe | Cap::Uds | Cap::Storage => true,
                Cap::Http => status.as_ref().is_none_or(|s| s.http_enabled),
                Cap::Webui => status.as_ref().is_none_or(|s| s.http_enabled),
                Cap::Pppoe => {
                    let from_status = status.as_ref().is_none_or(|s| s.pppoe_enabled);
                    let from_config =
                        self.with_config(|c| c.pppoe.as_ref().is_none_or(|p| p.enabled));
                    from_status && from_config
                }
                Cap::Tftp => status.as_ref().and_then(|s| s.boot_dir.as_ref()).is_some(),
                Cap::Firewall => {
                    let from_status = status.as_ref().is_none_or(|s| s.firewall_enabled);
                    let from_config =
                        self.with_config(|c| c.firewall.as_ref().is_none_or(|f| f.enabled));
                    from_status && from_config
                }
                Cap::Traffic => {
                    let from_status = status.as_ref().is_none_or(|s| s.traffic_enabled);
                    let from_config = self.with_config(|c| {
                        c.traffic
                            .as_ref()
                            .is_none_or(|t| t.tuning.enabled || t.sqm.enabled)
                    });
                    from_status && from_config
                }
                Cap::Adblock => self.with_config(|c| c.dns_adblock.enabled),
            };

            if is_enabled {
                enabled.push(cap);
            }
        }

        ServerCapabilities { compiled, enabled }
    }

    /// Stores the latest traffic telemetry snapshot.
    pub fn set_traffic_telemetry(&self, telemetry: TrafficTelemetryResponse) {
        self.inner.runtime.set_traffic_telemetry(telemetry);
    }

    /// Retrieves the latest traffic telemetry snapshot, if available.
    #[must_use]
    pub fn traffic_telemetry(&self) -> Option<Arc<TrafficTelemetryResponse>> {
        self.inner.runtime.traffic_telemetry()
    }

    /// Sets the traffic counters of the sockets a service holds now: call it on every (re)bind
    /// from the serving instance. Cleared when the service stops, goes dormant or fails.
    pub fn set_service_transports(&self, id: ServiceId, transports: Vec<Arc<TransportMetrics>>) {
        self.inner.runtime.set_service_transports(id, transports);
    }

    /// The summed counters of the sockets the service holds now, if it registered any.
    #[must_use]
    pub fn service_transport(&self, id: ServiceId) -> Option<TransportSnapshot> {
        self.inner.runtime.service_transport(id)
    }

    /// Names a registered service, so it appears in the banners, and records its dependency
    /// edges (its spec's `deps`) for [`Self::stop_dependents`].
    pub fn register_service(
        &self,
        id: ServiceId,
        name: &'static str,
        deps: &'static [Edge],
        stop_warning: Option<&'static str>,
    ) {
        self.inner
            .runtime
            .register_service(id, name, deps, stop_warning);
    }

    /// What stopping `id` does beyond the graph, while it is serving (D-20).
    #[must_use]
    pub fn stop_warning(&self, id: ServiceId) -> Option<&'static str> {
        self.inner.runtime.stop_warning(id)
    }

    /// The serving services that `Require` `id`, with the policy each applies when it stops
    /// (D-20 stop impact).
    #[must_use]
    pub fn stop_dependents(&self, id: ServiceId) -> Vec<(ServiceId, &'static str, LossPolicy)> {
        self.inner.runtime.stop_dependents(id)
    }

    /// The lifecycle banner of every registered service.
    #[must_use]
    pub fn service_banners(&self) -> Vec<ServiceBanner> {
        self.inner.runtime.service_banners()
    }

    /// Sets the decoupled DNS handle.
    pub fn set_dns_handle(&self, handle: DnsHandle) {
        *self.inner.runtime.dns_handle.write() = Some(handle);
    }

    /// Hands the DNS request queue to a starting DNS instance. The queue (and the `DnsHandle`
    /// senders) outlive a DNS restart: requests sent meanwhile wait and are answered by the next
    /// instance. Creates the queue on first use, or anew if the previous receiver was lost.
    #[must_use]
    pub fn take_dns_requests(&self) -> DnsRequestRx {
        let parked = self.inner.runtime.dns_requests.lock().take();
        if let Some(rx) = parked {
            return rx;
        }
        let (tx, rx) = mpsc::channel(100);
        self.set_dns_handle(DnsHandle::new(tx));
        rx
    }

    /// Parks the DNS request queue when a DNS instance stops, for the next one.
    pub fn return_dns_requests(&self, rx: DnsRequestRx) {
        *self.inner.runtime.dns_requests.lock() = Some(rx);
    }

    /// Returns the decoupled DNS handle, if available.
    #[must_use]
    pub fn dns_handle(&self) -> Option<DnsHandle> {
        self.inner.runtime.dns_handle.read().clone()
    }

    /// Sets the decoupled storage handle.
    pub fn set_storage_handle(&self, handle: StorageHandle) {
        *self.inner.runtime.storage_handle.write() = Some(handle);
    }

    /// Returns the decoupled storage handle, if available.
    #[must_use]
    pub fn storage_handle(&self) -> Option<StorageHandle> {
        self.inner.runtime.storage_handle.read().clone()
    }

    /// Triggers an immediate commit of pending batches and live config to disk, awaiting completion.
    ///
    /// # Errors
    /// Returns an error if the database worker channel is closed or if the worker failed to flush.
    pub async fn flush_now(&self) -> Result<(), String> {
        if let Some(storage) = self.storage_handle() {
            storage.flush_now().await
        } else {
            Ok(())
        }
    }

    /// Sets the dynamic state of a service.
    pub fn set_service_state(&self, id: ServiceId, state: ServiceState) {
        self.inner.runtime.set_service_state(id, state);
    }

    /// Sets the state detail explanation of a service.
    pub fn set_service_detail(&self, id: ServiceId, detail: Option<StateDetail>) {
        self.inner.runtime.set_service_detail(id, detail);
    }

    /// Returns the state detail of a service if any.
    #[must_use]
    pub fn get_service_detail(&self, id: ServiceId) -> Option<StateDetail> {
        self.inner.runtime.get_service_detail(id)
    }

    /// Returns the dynamic state of a service, defaulting to Offline.
    #[must_use]
    pub fn get_service_state(&self, id: ServiceId) -> ServiceState {
        self.inner.runtime.get_service_state(id)
    }

    /// Returns the uptime of a service in seconds, or 0 if not running.
    #[must_use]
    pub fn get_service_uptime(&self, id: ServiceId) -> u64 {
        self.inner.runtime.get_service_uptime(id)
    }

    /// Registers an arbitrary typed shared service state.
    pub fn provide_shared<T: Any + Send + Sync + 'static>(&self, instance: Arc<T>) {
        self.inner.runtime.provide_shared(instance);
    }

    /// Removes a shared state registered with `provide_shared`, if `instance` is still the one
    /// registered (a newer run's instance is left alone).
    pub fn withdraw_shared<T: Any + Send + Sync + 'static>(&self, instance: &Arc<T>) {
        self.inner.runtime.withdraw_shared(instance);
    }

    /// Retrieves an arbitrary typed shared service state by type.
    #[must_use]
    pub fn get_shared<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.inner.runtime.get_shared::<T>()
    }

    /// The `DHCPv6-PD` client's identity and lease.
    #[must_use]
    pub fn delegation(&self) -> DelegationRecord {
        self.inner.runtime.delegation.read().clone()
    }

    /// Puts back what the database kept (boot only: nothing is saved again).
    pub fn restore_delegation(&self, record: DelegationRecord) {
        *self.inner.runtime.delegation.write() = record;
    }

    /// Replaces the `DHCPv6-PD` client's identity and lease and has them saved.
    pub fn set_delegation(&self, record: DelegationRecord) {
        *self.inner.runtime.delegation.write() = record;
        let _ = self
            .bus()
            .publish(LanforgeEvent::Storage(StorageEvent::DelegationChanged));
    }

    /// Stores the active `PPPoE` WAN status response.
    pub fn set_pppoe_status(&self, status: Option<PppoeStatusResponse>) {
        self.inner.runtime.set_pppoe_status(status);
    }

    /// Retrieves the active `PPPoE` WAN status response.
    #[must_use]
    pub fn pppoe_status(&self) -> Option<Arc<PppoeStatusResponse>> {
        self.inner.runtime.pppoe_status()
    }

    /// Stores the active RA status response and synchronizes fallback prefixes with State.
    pub fn set_ra_status(&self, status: Option<RaStatusResponse>) {
        let (new_ula, new_gua) = status
            .as_ref()
            .map_or((None, None), |s| (s.active_ula_prefix, s.active_gua_prefix));
        let prefixes_changed = self.with_state_mut(|state| {
            let changed = state.interfaces.ra_ula_fallback != new_ula
                || state.interfaces.ra_gua_fallback != new_gua;
            state.interfaces.ra_ula_fallback = new_ula;
            state.interfaces.ra_gua_fallback = new_gua;
            changed
        });
        if prefixes_changed {
            self.rebuild_dns_indices();
        }
        self.inner.runtime.set_ra_status(status);
    }

    /// Retrieves the active RA status response.
    #[must_use]
    pub fn ra_status(&self) -> Option<Arc<RaStatusResponse>> {
        self.inner.runtime.ra_status()
    }

    /// Stores the active Traffic & SQM status response.
    pub fn set_traffic_status(&self, status: Option<TrafficStatusResponse>) {
        self.inner.runtime.set_traffic_status(status);
    }

    /// Retrieves the active Traffic & SQM status response.
    #[must_use]
    pub fn traffic_status(&self) -> Option<Arc<TrafficStatusResponse>> {
        self.inner.runtime.traffic_status()
    }

    /// Stores the active `DHCPv4` pool stats.
    pub fn set_dhcp_v4_pool_stats(&self, stats: Option<DhcpPoolStats>) {
        self.inner.runtime.set_dhcp_v4_pool_stats(stats);
    }

    /// Updates active `DHCPv4` pool stats from a pool update struct.
    pub fn set_dhcp_v4_pool_update(&self, update: &DhcpV4PoolUpdate) {
        self.inner.runtime.set_dhcp_v4_pool_update(update);
    }

    /// Retrieves the active `DHCPv4` pool stats.
    #[must_use]
    pub fn dhcp_v4_pool_stats(&self) -> Option<Arc<DhcpPoolStats>> {
        self.inner.runtime.dhcp_v4_pool_stats()
    }

    /// Stores `DHCPv6` pool stats for an IAID.
    pub fn set_dhcp_v6_pool_stats(&self, iaid: u32, stats: DhcpPoolStats) {
        self.inner.runtime.set_dhcp_v6_pool_stats(iaid, stats);
    }

    /// Updates active `DHCPv6` pool stats from a pool update struct.
    pub fn set_dhcp_v6_pool_update(&self, update: &DhcpV6PoolUpdate) {
        self.inner.runtime.set_dhcp_v6_pool_update(update);
    }

    /// Retrieves all active `DHCPv6` pool stats.
    #[must_use]
    pub fn dhcp_v6_pool_stats(&self) -> HashMap<u32, DhcpPoolStats> {
        self.inner.runtime.dhcp_v6_pool_stats()
    }

    /// Clears all active `DHCPv6` pool stats.
    pub fn clear_dhcp_v6_pool_stats(&self) {
        self.inner.runtime.clear_dhcp_v6_pool_stats();
    }

    /// Blocks until the network interfaces are ready.
    ///
    /// # Errors
    ///
    /// Returns `CoreError` if the wait condition cannot be met or the system shuts down.
    pub async fn wait_for_interfaces(&self) -> Result<(), CoreError> {
        self.inner.runtime.wait_for_interfaces().await
    }

    /// Blocks until the specified service is `Online`.
    ///
    /// # Errors
    ///
    /// Returns `CoreError::Shutdown` if the system shuts down before the service is online.
    pub async fn wait_for_service(&self, id: ServiceId) -> Result<(), CoreError> {
        self.inner.runtime.wait_for_service(id).await
    }

    /// Returns true if this instance is currently running.
    ///
    /// When false, the system is in shutdown mode and services should exit.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.inner.runtime.is_running()
    }

    /// Sets the system lifecycle to shutdown mode for this instance.
    pub fn terminate(&self) {
        self.inner.runtime.terminate();
    }

    /// Records that the coming shutdown is a restart: the service manager starts the daemon again
    /// right away. Set before [`Self::terminate`]; services may then leave live kernel state
    /// (the `PPPoE` session) to the next instance instead of tearing it down.
    pub fn set_restarting(&self, restarting: bool) {
        self.inner.runtime.set_restarting(restarting);
    }

    /// Whether the daemon is shutting down to be started again ([`Self::set_restarting`]).
    #[must_use]
    pub fn is_restarting(&self) -> bool {
        self.inner.runtime.is_restarting()
    }

    /// Resets the lifecycle flags (`running` and the service/synthetic node slots) to initial state.
    pub fn reset_lifecycle(&self) {
        self.inner.runtime.reset_lifecycle();
    }

    /// Returns true if the system is running in recovery mode (in-memory fallback due to database unavailability).
    #[must_use]
    pub fn is_recovery_mode(&self) -> bool {
        self.inner.runtime.is_recovery_mode()
    }

    /// Sets the recovery mode state.
    pub fn set_recovery_mode(&self, recovery: bool) {
        self.inner.runtime.set_recovery_mode(recovery);
    }

    /// Returns a point-in-time snapshot of the effective WAN L3 connectivity.
    #[must_use]
    pub fn wan_snapshot(&self) -> WanSnapshot {
        self.inner.runtime.wan_snapshot()
    }

    /// Subscribes to changes in effective WAN L3 connectivity.
    #[must_use]
    pub fn watch_wan(&self) -> watch::Receiver<WanSnapshot> {
        self.inner.runtime.watch_wan()
    }

    /// Sets the current WAN snapshot.
    pub fn set_wan_snapshot(&self, snapshot: WanSnapshot) {
        self.inner.runtime.set_wan_snapshot(snapshot);
    }

    /// Returns a point-in-time snapshot of discovered network interfaces.
    #[must_use]
    pub fn interfaces_snapshot(&self) -> InterfaceSnapshot {
        self.inner.runtime.interfaces_snapshot()
    }

    /// Subscribes to changes in discovered network interfaces.
    #[must_use]
    pub fn watch_interfaces(&self) -> watch::Receiver<InterfaceSnapshot> {
        self.inner.runtime.watch_interfaces()
    }

    /// Sets the current network interface snapshot.
    pub fn set_interfaces_snapshot(&self, snapshot: InterfaceSnapshot) {
        self.inner.runtime.set_interfaces_snapshot(snapshot);
    }
}
