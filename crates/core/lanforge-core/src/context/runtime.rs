use crate::bus::{EventBus, LanforgeEvent, SystemEvent};
use crate::context::caps::CompiledCaps;
use crate::context::state::network::DhcpPoolStats;
use crate::context::{
    DbWorkerMetrics, DnsHandle, DnsRequestRx, EventCounters, RulesetLister, StorageHandle,
};
use crate::error::CoreError;
use crate::service::{Edge, EdgeKind, LossPolicy};
use arc_swap::ArcSwapOption;
use lanforge_types::build::BuildInfo;
use lanforge_types::dhcp::{Dhcpv4Stats, Dhcpv6Stats};
use lanforge_types::network::firewall::{
    DynamicPortRequest, FirewallStopAction, FirewallTransactionState,
};
use lanforge_types::network::ipv6_pd::DelegationRecord;
use lanforge_types::network::traffic::TrafficTelemetryResponse;
use lanforge_types::system::{
    Cap, PppoeStatusResponse, RaStatusResponse, RuntimeTasks, ServiceBanner, ServiceId,
    ServiceState, SystemStatus, TrafficStatusResponse,
};
use lanforge_types::update::{DhcpV4PoolUpdate, DhcpV6PoolUpdate};
use parking_lot::RwLock;
use smallvec::SmallVec;
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
#[cfg(test)]
use std::time::Duration;
use std::time::{Instant, SystemTime};
use tokio::runtime::Handle;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::watch;

use lanforge_types::network::snapshot::{
    InterfaceSnapshot, TransportMetrics, TransportSnapshot, WanSnapshot,
};
use lanforge_types::system::StateDetail;

/// Registered service runtime slot tracking its lifecycle.
pub struct ServiceSlot {
    pub state_tx: watch::Sender<ServiceState>,
    pub detail: Option<StateDetail>,
    pub started_at: Option<Instant>,
    /// Display name, set when the service is registered: only named slots get a banner.
    pub name: Option<&'static str>,
    /// The service's dependency edges (its spec's `deps`), set when it is registered.
    pub deps: &'static [Edge],
    /// What stopping it does beyond the graph (`LanforgeService::stop_warning`).
    pub stop_warning: Option<&'static str>,
    /// Traffic counters of the sockets the serving instance holds (never the sockets).
    pub transports: Vec<Arc<TransportMetrics>>,
}

impl ServiceSlot {
    fn new() -> Self {
        let (state_tx, _) = watch::channel(ServiceState::Offline);
        Self {
            state_tx,
            detail: None,
            started_at: None,
            name: None,
            deps: &[],
            stop_warning: None,
            transports: Vec::new(),
        }
    }

    /// The summed counters of the service's sockets, if it registered any.
    fn transport(&self) -> Option<TransportSnapshot> {
        let (first, rest) = self.transports.split_first()?;
        let mut sum = first.snapshot();
        for metrics in rest {
            sum.absorb(&metrics.snapshot());
        }
        Some(sum)
    }

    /// Seconds since the service started serving, 0 while it is not.
    fn uptime_secs(&self) -> u64 {
        self.started_at.map_or(0, |s| s.elapsed().as_secs())
    }
}

/// Central service execution coordinator and status container.
pub struct ServiceRuntime {
    pub bus: Arc<EventBus>,
    running_tx: watch::Sender<bool>,
    wan_tx: watch::Sender<WanSnapshot>,
    interfaces_tx: watch::Sender<InterfaceSnapshot>,
    recovery_mode: AtomicBool,
    /// The daemon is exiting to be started again at once (a service-manager restart).
    restarting: AtomicBool,
    services: RwLock<BTreeMap<ServiceId, ServiceSlot>>,
    shared_by_type: RwLock<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,

    // Operational telemetries (decoupled from State)
    pub pppoe_status: ArcSwapOption<PppoeStatusResponse>,
    pub ra_status: ArcSwapOption<RaStatusResponse>,
    pub traffic_status: ArcSwapOption<TrafficStatusResponse>,
    pub traffic_telemetry: ArcSwapOption<TrafficTelemetryResponse>,
    pub v4_pool_stats: ArcSwapOption<DhcpPoolStats>,
    pub v6_pool_stats: RwLock<HashMap<u32, DhcpPoolStats>>,
    pub dhcpv4_stats: Arc<Dhcpv4Stats>,
    pub dhcpv6_stats: Arc<Dhcpv6Stats>,
    pub db_metrics: DbWorkerMetrics,
    pub event_counters: EventCounters,
    pub active_clients: Arc<AtomicUsize>,
    pub firewall_ports: RwLock<Vec<DynamicPortRequest>>,
    pub firewall_tx: RwLock<Option<FirewallTransactionState>>,
    /// What a firewall that is not serving left in the kernel (`None` while a ruleset runs).
    pub firewall_left: RwLock<Option<FirewallStopAction>>,
    /// When the running ruleset was applied (`None` while no ruleset runs).
    pub firewall_applied: RwLock<Option<Instant>>,
    /// Lists a firewall table from the kernel; set by the firewall service.
    pub ruleset_lister: RwLock<Option<RulesetLister>>,
    pub status: RwLock<Option<SystemStatus>>,
    pub last_db_flush: RwLock<Option<SystemTime>>,
    pub start_time: Instant,
    pub dns_handle: RwLock<Option<DnsHandle>>,
    /// Receiving end of `dns_handle`, parked here while no DNS instance is serving it.
    pub dns_requests: parking_lot::Mutex<Option<DnsRequestRx>>,
    pub storage_handle: RwLock<Option<StorageHandle>>,
    /// The `DHCPv6-PD` client's identity and lease, as saved in the database.
    pub delegation: RwLock<DelegationRecord>,
    pub config_path: RwLock<Option<PathBuf>>,
    pub config_writable: AtomicBool,
    /// The daemon binary's build, set once at startup.
    pub build: OnceLock<BuildInfo>,
    /// Serializes read-modify-write of the config file between its writers (API, db worker).
    pub config_file_lock: parking_lot::Mutex<()>,
    /// Serializes changes built from the live config, written to the file, then applied.
    pub config_change_lock: parking_lot::Mutex<()>,
    /// Config file problems found at the last load or reload, shown to the admin.
    pub config_issues: RwLock<Vec<String>>,
    pub compiled_caps: RwLock<SmallVec<[Cap; 32]>>,
    /// The daemon's Tokio runtimes by name, for their task counts.
    tokio_runtimes: RwLock<Vec<(&'static str, Handle)>>,
}

impl ServiceRuntime {
    #[must_use]
    pub fn new(bus: Arc<EventBus>) -> Self {
        let (running_tx, _) = watch::channel(true);
        let (wan_tx, _) = watch::channel(WanSnapshot::default());
        let (interfaces_tx, _) = watch::channel(InterfaceSnapshot::default());

        Self {
            bus,
            running_tx,
            wan_tx,
            interfaces_tx,
            recovery_mode: AtomicBool::new(false),
            restarting: AtomicBool::new(false),
            services: RwLock::new(BTreeMap::new()),
            shared_by_type: RwLock::new(HashMap::new()),
            pppoe_status: ArcSwapOption::empty(),
            ra_status: ArcSwapOption::empty(),
            traffic_status: ArcSwapOption::empty(),
            traffic_telemetry: ArcSwapOption::empty(),
            v4_pool_stats: ArcSwapOption::empty(),
            v6_pool_stats: RwLock::new(HashMap::new()),
            dhcpv4_stats: Arc::new(Dhcpv4Stats::default()),
            dhcpv6_stats: Arc::new(Dhcpv6Stats::default()),
            db_metrics: DbWorkerMetrics::default(),
            event_counters: EventCounters::default(),
            active_clients: Arc::new(AtomicUsize::new(0)),
            firewall_ports: RwLock::new(Vec::new()),
            firewall_tx: RwLock::new(None),
            firewall_left: RwLock::new(None),
            firewall_applied: RwLock::new(None),
            ruleset_lister: RwLock::new(None),
            status: RwLock::new(None),
            last_db_flush: RwLock::new(None),
            start_time: Instant::now(),
            dns_handle: RwLock::new(None),
            dns_requests: parking_lot::Mutex::new(None),
            storage_handle: RwLock::new(None),
            delegation: RwLock::new(DelegationRecord::default()),
            config_path: RwLock::new(None),
            config_writable: AtomicBool::new(true),
            build: OnceLock::new(),
            config_file_lock: parking_lot::Mutex::new(()),
            config_change_lock: parking_lot::Mutex::new(()),
            config_issues: RwLock::new(Vec::new()),
            compiled_caps: RwLock::new(CompiledCaps::detect_default_compiled()),
            tokio_runtimes: RwLock::new(Vec::new()),
        }
    }

    /// Records a Tokio runtime under `name`, replacing one a restarted service left.
    pub fn register_tokio_runtime(&self, name: &'static str, handle: Handle) {
        let mut runtimes = self.tokio_runtimes.write();
        runtimes.retain(|(n, _)| *n != name);
        runtimes.push((name, handle));
    }

    /// Workers and live tasks of every registered Tokio runtime.
    #[must_use]
    pub fn tokio_runtime_tasks(&self) -> Vec<RuntimeTasks> {
        self.tokio_runtimes
            .read()
            .iter()
            .map(|(name, handle)| {
                let metrics = handle.metrics();
                RuntimeTasks {
                    name: (*name).to_owned(),
                    workers: metrics.num_workers(),
                    alive_tasks: metrics.num_alive_tasks(),
                }
            })
            .collect()
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        *self.running_tx.borrow()
    }

    pub fn terminate(&self) {
        self.running_tx.send_replace(false);
    }

    pub fn set_restarting(&self, restarting: bool) {
        self.restarting.store(restarting, Ordering::Release);
    }

    #[must_use]
    pub fn is_restarting(&self) -> bool {
        self.restarting.load(Ordering::Acquire)
    }

    pub fn reset_lifecycle(&self) {
        self.running_tx.send_replace(true);
        self.restarting.store(false, Ordering::Release);
        self.wan_tx.send_replace(WanSnapshot::default());
        self.interfaces_tx
            .send_replace(InterfaceSnapshot::default());
        let mut services = self.services.write();
        for slot in services.values_mut() {
            slot.state_tx.send_replace(ServiceState::Offline);
            slot.started_at = None;
        }
    }

    #[must_use]
    pub fn wan_snapshot(&self) -> WanSnapshot {
        self.wan_tx.borrow().clone()
    }

    #[must_use]
    pub fn watch_wan(&self) -> watch::Receiver<WanSnapshot> {
        self.wan_tx.subscribe()
    }

    pub fn set_wan_snapshot(&self, snapshot: WanSnapshot) {
        self.wan_tx.send_replace(snapshot);
    }

    #[must_use]
    pub fn interfaces_snapshot(&self) -> InterfaceSnapshot {
        self.interfaces_tx.borrow().clone()
    }

    /// Reads the current interface snapshot in place (no copy).
    pub fn with_interfaces<R>(&self, f: impl FnOnce(&InterfaceSnapshot) -> R) -> R {
        f(&self.interfaces_tx.borrow())
    }

    #[must_use]
    pub fn watch_interfaces(&self) -> watch::Receiver<InterfaceSnapshot> {
        self.interfaces_tx.subscribe()
    }

    pub fn set_interfaces_snapshot(&self, snapshot: InterfaceSnapshot) {
        self.interfaces_tx.send_replace(snapshot);
    }

    #[must_use]
    pub fn is_recovery_mode(&self) -> bool {
        self.recovery_mode.load(Ordering::Relaxed)
    }

    pub fn set_recovery_mode(&self, recovery: bool) {
        self.recovery_mode.store(recovery, Ordering::Relaxed);
    }

    /// Waits until network interfaces are ready.
    ///
    /// # Errors
    ///
    /// Returns `CoreError::Shutdown` if the system shuts down while waiting.
    pub async fn wait_for_interfaces(&self) -> Result<(), CoreError> {
        self.wait_for_service(ServiceId::Interfaces).await
    }

    /// Waits until a specific service becomes `Online`.
    ///
    /// # Errors
    ///
    /// Returns `CoreError::Shutdown` if the system shuts down or channel is closed.
    pub async fn wait_for_service(&self, id: ServiceId) -> Result<(), CoreError> {
        if !self.is_running() {
            return Err(CoreError::Shutdown);
        }
        let (is_online, rx) = {
            let mut services = self.services.write();
            let slot = services.entry(id).or_insert_with(ServiceSlot::new);
            let online = *slot.state_tx.borrow() == ServiceState::Online;
            let rx = slot.state_tx.subscribe();
            drop(services);
            (online, rx)
        };
        if is_online {
            return Ok(());
        }
        let mut rx = rx;
        let mut stop_rx = self.running_tx.subscribe();
        let mut sys_rx = self.bus.subscribe_system();
        loop {
            tokio::select! {
                res = rx.changed() => {
                    res.map_err(|_| CoreError::Shutdown)?;
                    if *rx.borrow() == ServiceState::Online {
                        return Ok(());
                    }
                }
                _ = stop_rx.changed() => {
                    if !*stop_rx.borrow() {
                        return Err(CoreError::Shutdown);
                    }
                }
                event = sys_rx.recv() => {
                    match event {
                        Ok(evt) => {
                            if matches!(evt.event, LanforgeEvent::System(SystemEvent::Shutdown)) {
                                self.terminate();
                                return Err(CoreError::Shutdown);
                            }
                        }
                        // A lagged receiver only missed events; keep waiting.
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => return Err(CoreError::Shutdown),
                    }
                }
            }
        }
    }

    /// Sets a service's state; entering a serving state starts its uptime, leaving one ends it.
    /// (Nothing called the old `set_service_start`, so every uptime read 0.)
    pub fn set_service_state(&self, id: ServiceId, state: ServiceState) {
        let mut services = self.services.write();
        let slot = services.entry(id).or_insert_with(ServiceSlot::new);
        let was_serving = slot.state_tx.send_replace(state).is_serving();
        match (was_serving, state.is_serving()) {
            (false, true) => slot.started_at = Some(Instant::now()),
            (true, false) => slot.started_at = None,
            _ => {}
        }
        // Stopped, dormant or failed: its sockets are gone (a restart registers new ones).
        if matches!(
            state,
            ServiceState::Offline | ServiceState::Inactive | ServiceState::Error
        ) {
            slot.transports.clear();
        }
        drop(services);
    }

    pub fn set_service_detail(&self, id: ServiceId, detail: Option<StateDetail>) {
        self.services
            .write()
            .entry(id)
            .or_insert_with(ServiceSlot::new)
            .detail = detail;
    }

    #[must_use]
    pub fn get_service_detail(&self, id: ServiceId) -> Option<StateDetail> {
        self.services
            .read()
            .get(&id)
            .and_then(|slot| slot.detail.clone())
    }

    #[must_use]
    pub fn get_service_state(&self, id: ServiceId) -> ServiceState {
        self.services
            .read()
            .get(&id)
            .map_or(ServiceState::Offline, |slot| *slot.state_tx.borrow())
    }

    #[must_use]
    pub fn get_service_uptime(&self, id: ServiceId) -> u64 {
        self.services
            .read()
            .get(&id)
            .map_or(0, ServiceSlot::uptime_secs)
    }

    /// The summed counters of the sockets the service holds now, if it registered any.
    #[must_use]
    pub fn service_transport(&self, id: ServiceId) -> Option<TransportSnapshot> {
        self.services
            .read()
            .get(&id)
            .and_then(ServiceSlot::transport)
    }

    /// Sets the traffic counters of the sockets a service holds now (on every (re)bind).
    pub fn set_service_transports(&self, id: ServiceId, transports: Vec<Arc<TransportMetrics>>) {
        self.services
            .write()
            .entry(id)
            .or_insert_with(ServiceSlot::new)
            .transports = transports;
    }

    /// Names a registered service, so it appears in the banners, and records its dependency
    /// edges for [`Self::stop_dependents`].
    pub fn register_service(
        &self,
        id: ServiceId,
        name: &'static str,
        deps: &'static [Edge],
        stop_warning: Option<&'static str>,
    ) {
        let mut services = self.services.write();
        let slot = services.entry(id).or_insert_with(ServiceSlot::new);
        slot.name = Some(name);
        slot.deps = deps;
        slot.stop_warning = stop_warning;
        drop(services);
    }

    /// The service's stop warning, while it is serving (stopping it otherwise changes nothing).
    #[must_use]
    pub fn stop_warning(&self, id: ServiceId) -> Option<&'static str> {
        self.services
            .read()
            .get(&id)
            .filter(|slot| slot.state_tx.borrow().is_serving())
            .and_then(|slot| slot.stop_warning)
    }

    /// The serving services that `Require` `id`, with the policy each applies when it stops
    /// (D-20). `Wants`/`After` edges are left out: losing them changes nothing in a dependent.
    #[must_use]
    pub fn stop_dependents(&self, id: ServiceId) -> Vec<(ServiceId, &'static str, LossPolicy)> {
        self.services
            .read()
            .iter()
            .filter(|(_, slot)| slot.state_tx.borrow().is_serving())
            .filter_map(|(&dep, slot)| {
                let edge = slot
                    .deps
                    .iter()
                    .find(|e| e.kind == EdgeKind::Requires && e.target == id)?;
                Some((dep, slot.name?, edge.on_loss))
            })
            .collect()
    }

    /// The lifecycle banner of every registered service (no summary: the API adds it).
    #[must_use]
    pub fn service_banners(&self) -> Vec<ServiceBanner> {
        self.services
            .read()
            .iter()
            .filter_map(|(&id, slot)| {
                slot.name.map(|name| ServiceBanner {
                    id,
                    name: name.to_string(),
                    state: *slot.state_tx.borrow(),
                    uptime_secs: slot.uptime_secs(),
                    summary: None,
                    detail: slot.detail.clone(),
                    transport: slot.transport(),
                })
            })
            .collect()
    }

    pub fn provide_shared<T: Any + Send + Sync>(&self, instance: Arc<T>) {
        self.shared_by_type
            .write()
            .insert(TypeId::of::<T>(), instance);
    }

    pub fn withdraw_shared<T: Any + Send + Sync>(&self, instance: &Arc<T>) {
        let mut shared = self.shared_by_type.write();
        let ours = shared
            .get(&TypeId::of::<T>())
            .is_some_and(|any| Arc::as_ptr(any).cast::<()>() == Arc::as_ptr(instance).cast::<()>());
        if ours {
            shared.remove(&TypeId::of::<T>());
        }
    }

    #[must_use]
    pub fn get_shared<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.shared_by_type
            .read()
            .get(&TypeId::of::<T>())
            .and_then(|any| Arc::clone(any).downcast::<T>().ok())
    }

    // Telemetry getters / setters
    pub fn set_pppoe_status(&self, status: Option<PppoeStatusResponse>) {
        self.pppoe_status.store(status.map(Arc::new));
    }

    #[must_use]
    pub fn pppoe_status(&self) -> Option<Arc<PppoeStatusResponse>> {
        self.pppoe_status.load_full()
    }

    pub fn set_ra_status(&self, status: Option<RaStatusResponse>) {
        self.ra_status.store(status.map(Arc::new));
    }

    #[must_use]
    pub fn ra_status(&self) -> Option<Arc<RaStatusResponse>> {
        self.ra_status.load_full()
    }

    pub fn set_traffic_status(&self, status: Option<TrafficStatusResponse>) {
        self.traffic_status.store(status.map(Arc::new));
    }

    #[must_use]
    pub fn traffic_status(&self) -> Option<Arc<TrafficStatusResponse>> {
        self.traffic_status.load_full()
    }

    pub fn set_traffic_telemetry(&self, telemetry: TrafficTelemetryResponse) {
        self.traffic_telemetry.store(Some(Arc::new(telemetry)));
    }

    #[must_use]
    pub fn traffic_telemetry(&self) -> Option<Arc<TrafficTelemetryResponse>> {
        self.traffic_telemetry.load_full()
    }

    pub fn set_dhcp_v4_pool_stats(&self, stats: Option<DhcpPoolStats>) {
        self.v4_pool_stats.store(stats.map(Arc::new));
    }

    pub fn set_dhcp_v4_pool_update(&self, update: &DhcpV4PoolUpdate) {
        self.v4_pool_stats.store(Some(Arc::new(DhcpPoolStats {
            range_start: Some(IpAddr::V4(update.range_start)),
            range_end: Some(IpAddr::V4(update.range_end)),
            prefix: None,
            prefix_len: None,
            total: update.total,
            used: update.used,
            available: update.available,
            utilization_percent: update.utilization_percent,
        })));
    }

    #[must_use]
    pub fn dhcp_v4_pool_stats(&self) -> Option<Arc<DhcpPoolStats>> {
        self.v4_pool_stats.load_full()
    }

    pub fn set_dhcp_v6_pool_stats(&self, iaid: u32, stats: DhcpPoolStats) {
        self.v6_pool_stats.write().insert(iaid, stats);
    }

    pub fn set_dhcp_v6_pool_update(&self, update: &DhcpV6PoolUpdate) {
        self.v6_pool_stats.write().insert(
            update.pool_id,
            DhcpPoolStats {
                range_start: None,
                range_end: None,
                prefix: Some(IpAddr::V6(update.prefix)),
                prefix_len: Some(update.prefix_len),
                total: update.total,
                used: update.used,
                available: update.available,
                utilization_percent: update.utilization_percent,
            },
        );
    }

    #[must_use]
    pub fn dhcp_v6_pool_stats(&self) -> HashMap<u32, DhcpPoolStats> {
        self.v6_pool_stats.read().clone()
    }

    pub fn clear_dhcp_v6_pool_stats(&self) {
        self.v6_pool_stats.write().clear();
    }

    #[cfg(test)]
    pub(crate) fn backdate_service_start(&self, id: ServiceId, ago: Duration) {
        if let Some(slot) = self.services.write().get_mut(&id) {
            slot.started_at = slot.started_at.and_then(|t| t.checked_sub(ago));
        }
    }
}

impl Default for ServiceRuntime {
    fn default() -> Self {
        Self::new(Arc::new(EventBus::new()))
    }
}
