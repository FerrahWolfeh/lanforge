//! NDP (`Neighbor Discovery Protocol`) monitor for IPv6 and ARP.
//!
//! Reacts to Linux kernel neighbor events (`RTM_NEWNEIGH`/`RTM_DELNEIGH`) and
//! keeps the `LanforgeContext` synchronized with the kernel's NDP/ARP cache.
//!
//! ## Integration Flow
//!
//! ```mermaid
//! sequenceDiagram
//!     participant K as Kernel netlink
//!     participant N as NeighborMonitor
//!     participant E as NeighborEvent
//!     participant C as LanforgeContext
//!
//!     K->>N: RTM_NEWNEIGH / RTM_DELNEIGH
//!     N->>E: extract_neigh_info
//!     E->>C: to_device_update
//!     C->>C: apply update (SlaacObserved/NdpSeen/ArpSeen)
//! ```
//!
//! ## Features
//!
//! - **Event-driven**: Listens to netlink broadcast for neighbor state changes
//! - **Bootstrap**: Full neighbor table dump on startup via `slaac::bootstrap_table()`
//! - **ARP subnet scan**: On `NeighborScanRequested`, probes every IPv4 in the subnet
//!   (paced at 10ms/address to avoid CPU spikes)
//! - **Prefix tracking**: Updates GUA/ULA context from RA for SLAAC classification
//!
//! ## Failure Handling
//!
//! Failures are retried by the supervisor with backoff; they never halt the daemon.

pub mod config;
#[cfg(test)]
pub mod tests;
pub mod utils;

use crate::interface::refresh_interface;
use crate::ndp::config::MonitorConfig;
use crate::ndp::utils::{extract_neigh_info, get_ipv4_neighbors, get_ipv6_neighbors};
use crate::ping::IcmpPinger;
use lanforge_core::bus::{DeviceEvent, LanforgeEvent, NetworkChange, NetworkEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    AsyncService, Condition, Edge, LanforgeService, LossPolicy, RestartPolicy, RuntimeClass,
    ServiceCommand, ServiceHandle, ServiceSpec,
};
use lanforge_transport::{ArpProber, TransportMetrics, sys};
use lanforge_types::device::{IPv4State, IPv6State, Origin};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::{Ipv6Prefix, NeighborEvent};
use lanforge_types::system::DormantReason;
use lanforge_types::update::DeviceUpdate;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_sys::SocketAddr;
use parking_lot::Mutex;
use pnet::datalink;
use pnet::ipnetwork::{IpNetwork, Ipv4Network};
use rtnetlink::Handle;
use rtnetlink::packet_route::RouteNetlinkMessage;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::mem;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::task::JoinSet;
use tokio::time::{Instant as TokioInstant, interval, sleep, sleep_until};
use tracing::{debug, error, info, trace, warn};

// ---------------------------------------------------------------------------
// NeighborMonitor — Reacts to netlink neighbor events
// ---------------------------------------------------------------------------

type NetlinkMessageStream = broadcast::Receiver<(NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>;

#[derive(Default)]
pub(crate) struct IfNameCache {
    pub(crate) cache: HashMap<u32, String>,
}

impl IfNameCache {
    pub(crate) fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub(crate) fn get(&mut self, ifindex: u32) -> Option<&str> {
        match self.cache.entry(ifindex) {
            Entry::Occupied(e) => Some(e.into_mut().as_str()),
            Entry::Vacant(e) => {
                let name = sys::if_index_to_name(ifindex)?;
                Some(e.insert(name).as_str())
            }
        }
    }
}

use lanforge_types::system::ServiceId;

const MONITOR_DEPS: &[Edge] = &[
    Edge::requires(ServiceId::Interfaces, LossPolicy::Degrade),
    Edge::after(ServiceId::Db),
];

/// Unified neighbor discovery (NDP/ARP) and active ICMP ping engine.
///
/// Maintains synchronization with the `LanforgeContext` by applying
/// `DeviceUpdate` events for every neighbor state change.
pub struct DiscoveryService {
    cfg: MonitorConfig,
    handle: Handle,
    messages: NetlinkMessageStream,
    target_ifindexes: Vec<u32>,
    ctx: LanforgeContext,
    pinger: Option<Arc<IcmpPinger>>,
}

impl DiscoveryService {
    /// Static identifier for the service.
    pub const SERVICE_ID: ServiceId = ServiceId::Discovery;

    /// Creates a new `DiscoveryService` for the given interfaces.
    #[must_use]
    pub fn new(
        cfg: MonitorConfig,
        handle: Handle,
        messages: NetlinkMessageStream,
        target_ifindexes: Vec<u32>,
        ctx: LanforgeContext,
    ) -> Self {
        let pinger = if cfg.ping_enabled {
            IcmpPinger::new().ok().map(Arc::new)
        } else {
            None
        };
        Self {
            cfg,
            handle,
            messages,
            target_ifindexes,
            ctx,
            pinger,
        }
    }

    /// Pings through `pinger` instead of the raw ICMP sockets `new` opens (inert tests).
    #[must_use]
    pub fn with_pinger(mut self, pinger: Arc<IcmpPinger>) -> Self {
        self.pinger = Some(pinger);
        self
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub(crate) fn flush_neighbor_batch(&self, batch: Vec<(MacAddr, IpAddr, bool)>) {
        let start = Instant::now();
        let total = batch.len();

        // Apply to state and collect returned events
        let events = self
            .ctx
            .apply_with_events(DeviceUpdate::NeighborBatch { entries: batch });

        // Publish a summary only when the batch found new devices; quiet batches log at trace.
        let duration = start.elapsed();
        let new_count = events
            .iter()
            .filter(|e| matches!(e, LanforgeEvent::Device(DeviceEvent::Discovered { .. })))
            .count();

        if new_count > 0 {
            let _ =
                self.ctx
                    .bus()
                    .publish(LanforgeEvent::Device(DeviceEvent::NeighborBatchSummary {
                        total,
                        new: new_count,
                        duration_ms: u64::try_from(duration.as_millis()).unwrap_or_default(),
                    }));
        } else {
            // Every kernel neighbor refresh lands here: at debug it buried everything else.
            trace!(
                service = "DiscoveryService",
                total,
                duration_ms = duration.as_millis(),
                "Neighbor batch processed with 0 new devices"
            );
        }
    }

    pub(crate) fn process_neighbor_event(
        &self,
        event: &NeighborEvent,
        ifname_cache: &mut IfNameCache,
        ctx: &LanforgeContext,
        pending_batch: &mut Vec<(MacAddr, IpAddr, bool)>,
        current_gua: Option<&Ipv6Prefix>,
        current_ula: Option<&Ipv6Prefix>,
    ) {
        if let NeighborEvent::Added {
            mac,
            ip,
            is_active,
            ifindex,
        } = *event
        {
            if let Some(ifname) = ifname_cache.get(ifindex) {
                let needs_update = ctx.with_state(|state| {
                    state
                        .devices
                        .get(&mac)
                        .is_none_or(|dev| dev.iface.as_deref() != Some(ifname))
                });
                if needs_update {
                    let _ = ctx.apply(DeviceUpdate::DeviceInterfaceSeen {
                        mac,
                        iface: ifname.to_string(),
                    });
                }
            }
            pending_batch.push((mac, ip, is_active));
            if pending_batch.len() >= 50 {
                let batch = mem::replace(pending_batch, Vec::with_capacity(50));
                self.flush_neighbor_batch(batch);
            }
        } else {
            if !pending_batch.is_empty() {
                let batch = mem::take(pending_batch);
                self.flush_neighbor_batch(batch);
            }
            if let Some(update) = event.to_device_update(current_gua, current_ula) {
                let _ = ctx.apply(update);
            }
        }
    }
}

impl LanforgeService for DiscoveryService {
    fn spec(&self) -> ServiceSpec {
        ServiceSpec {
            id: Self::SERVICE_ID,
            display_name: "Discovery Service",
            runtime: RuntimeClass::Shared,
            restart: RestartPolicy::default(),
            shutdown_timeout: Duration::from_secs(5),
            deps: MONITOR_DEPS,
            condition: Condition::ALWAYS,
        }
    }
}

impl AsyncService for DiscoveryService {
    async fn init(&mut self, ctx: &LanforgeContext) -> Result<(), CoreError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let primary_ifindex = self.target_ifindexes.first().copied().unwrap_or(0);
        let if_state = ctx.get_interface_state(primary_ifindex);
        let current_gua = if_state.gua.map(Ipv6Prefix::from_addr);
        let current_ula = if_state.ula.map(Ipv6Prefix::from_addr);

        debug!("Performing initial neighbor bootstrap...");
        let mut bootstrap_events = Vec::new();

        for &ifindex in &self.target_ifindexes {
            match get_ipv4_neighbors(&self.handle, Some(ifindex)).await {
                Ok(evs) => bootstrap_events.extend(evs),
                Err(e) => error!("Failed to dump IPv4 neighbors on ifindex {ifindex}: {e}"),
            }

            match get_ipv6_neighbors(&self.handle, "", Some(ifindex)).await {
                Ok(evs) => bootstrap_events.extend(evs),
                Err(e) => error!("Failed to dump IPv6 neighbors on ifindex {ifindex}: {e}"),
            }
        }

        let mut ifname_cache = IfNameCache::new();
        for event in bootstrap_events {
            let ifindex = event.ifindex();
            if let Some(mac) = event.mac()
                && let Some(ifname) = ifname_cache.get(ifindex)
            {
                let _ = ctx.apply(DeviceUpdate::DeviceInterfaceSeen {
                    mac,
                    iface: ifname.to_string(),
                });
            }
            if let Some(update) = event.to_device_update(current_gua.as_ref(), current_ula.as_ref())
            {
                let _ = ctx.apply(update);
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn serve(&mut self, ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        if !self.cfg.enabled {
            info!("Discovery service is disabled in configuration.");
            h.dormant(DormantReason::disabled("discovery.enabled"));
            return Ok(());
        }

        // The sweep and the offline checks are this instance's: a stop or restart ends them (and
        // closes their sockets) instead of leaving one more pair running per restart.
        let mut probes = JoinSet::new();
        if self.cfg.ping_enabled {
            if let Some(ref pinger) = self.pinger {
                info!("Active ICMP ping probe initialized");
                let arp_metrics = Arc::new(TransportMetrics::new());
                ctx.set_service_transports(
                    Self::SERVICE_ID,
                    vec![pinger.metrics_handle(), Arc::clone(&arp_metrics)],
                );
                probes.spawn(sweep_pings(
                    Arc::clone(pinger),
                    ctx.clone(),
                    self.cfg.ping_interval_secs,
                ));
                probes.spawn(verify_offline(Arc::clone(pinger), arp_metrics, ctx.clone()));
            } else {
                warn!("Failed to initialize ICMP ping probe");
            }
        }

        let mut handle = ctx.service_handle_network();
        let mut ifname_cache = IfNameCache::new();

        let primary_ifindex = self.target_ifindexes.first().copied().unwrap_or(0);
        let if_state = ctx.get_interface_state(primary_ifindex);
        let mut current_gua: Option<Ipv6Prefix> = if_state.gua.map(Ipv6Prefix::from_addr);
        let mut current_ula: Option<Ipv6Prefix> = if_state.ula.map(Ipv6Prefix::from_addr);

        let mut pending_batch = Vec::with_capacity(50);
        // Armed by the first entry of a batch, so an idle LAN never wakes this loop.
        let batch_interval = Duration::from_millis(self.cfg.batch_interval_ms);
        let mut flush_at: Option<TokioInstant> = None;
        h.ready();

        loop {
            if !ctx.is_running() {
                break;
            }
            tokio::select! {
                cmd = h.next_command() => {
                    match cmd {
                        ServiceCommand::Stop | ServiceCommand::Shutdown => break,
                        ServiceCommand::Restart => {
                            h.request_restart();
                            break;
                        }
                        _ => {}
                    }
                }
                res = self.messages.recv() => {
                    let Ok((msg, _addr)) = res else {
                        if let Err(RecvError::Lagged(n)) = res {
                            warn!(service = "DiscoveryService", lost = n, "Netlink broadcast lagged");
                            continue;
                        }
                        break;
                    };
                    if let NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::NewAddress(addr) | RouteNetlinkMessage::DelAddress(addr),
                    ) = &msg.payload
                        && self.target_ifindexes.contains(&addr.header.index)
                    {
                        let event_ifindex = addr.header.index;
                        debug!(
                            "Address event on ifindex {event_ifindex}, refreshing interface..."
                        );
                        if let Err(e) = refresh_interface(
                            &self.handle,
                            event_ifindex,
                            ctx,
                        )
                        .await
                        {
                            warn!(
                                "Failed to refresh interface {event_ifindex}: {e}"
                            );
                        }
                    }

                    if let Some(event) = extract_neigh_info(&msg)
                        && self.target_ifindexes.contains(&event.ifindex())
                    {
                        self.process_neighbor_event(
                            &event,
                            &mut ifname_cache,
                            ctx,
                            &mut pending_batch,
                            current_gua.as_ref(),
                            current_ula.as_ref(),
                        );
                        if pending_batch.is_empty() {
                            flush_at = None;
                        } else {
                            flush_at.get_or_insert_with(|| TokioInstant::now() + batch_interval);
                        }
                    }
                }

                () = sleep_until(flush_at.unwrap_or_else(TokioInstant::now)), if flush_at.is_some() => {
                    flush_at = None;
                    let batch = mem::replace(&mut pending_batch, Vec::with_capacity(50));
                    self.flush_neighbor_batch(batch);
                }

                res = handle.next_event() => {
                    let Some(timed_event) = res else {
                        break;
                    };
                    lanforge_core::match_event!(timed_event, {
                        LanforgeEvent::Network(NetworkEvent::PrefixChanged(details)) => {
                            current_gua = details.gua;
                            current_ula = details.ula;
                        }
                    });
                }
            }
        }

        probes.shutdown().await;
        info!("Service stopped");
        Ok(())
    }
}

/// Pings every device not seen for a sweep interval. The pings are children of this task: they
/// end with it.
async fn sweep_pings(pinger: Arc<IcmpPinger>, ctx: LanforgeContext, ping_interval: u64) {
    let mut sweep_timer = interval(Duration::from_secs(ping_interval));
    let mut seq_counter = 0u16;
    let sweep_threshold = Duration::from_secs(ping_interval);
    let mut pings = JoinSet::new();
    loop {
        if !ctx.is_running() {
            break;
        }
        sweep_timer.tick().await;
        while pings.try_join_next().is_some() {}

        let now = SystemTime::now();
        let ips = ctx.with_state(|state| {
            let mut all_ips = SmallVec::<[IpAddr; 32]>::new();
            for dev in state.devices.values() {
                if dev.origin == Origin::System {
                    continue;
                }
                match &dev.v4 {
                    IPv4State::Static(ip) => {
                        let elapsed = now.duration_since(dev.last_seen).unwrap_or(Duration::MAX);
                        if elapsed >= sweep_threshold {
                            all_ips.push(IpAddr::V4(*ip));
                        }
                    }
                    IPv4State::Dynamic(lease) => {
                        let elapsed = now
                            .duration_since(lease.last_seen_system_time())
                            .unwrap_or(Duration::MAX);
                        if elapsed >= sweep_threshold {
                            all_ips.push(IpAddr::V4(lease.ip));
                        }
                    }
                    IPv4State::Discovery(ip, ts) => {
                        let elapsed = now.duration_since(*ts).unwrap_or(Duration::MAX);
                        if elapsed >= sweep_threshold {
                            all_ips.push(IpAddr::V4(*ip));
                        }
                    }
                    IPv4State::None => {}
                }
                for v6_state in &dev.v6 {
                    if let Some(v6_ip) = v6_state.ip() {
                        let ts = match v6_state {
                            IPv6State::Static(_, ts)
                            | IPv6State::Slaac(_, ts)
                            | IPv6State::Discovery(_, ts)
                            | IPv6State::LinkLocal(_, ts) => *ts,
                            IPv6State::Dynamic(lease) => lease.last_seen_system_time(),
                        };
                        let elapsed = now.duration_since(ts).unwrap_or(Duration::MAX);
                        if elapsed >= sweep_threshold {
                            all_ips.push(IpAddr::V6(v6_ip));
                        }
                    }
                }
            }
            all_ips
        });

        for ip in ips {
            seq_counter = seq_counter.wrapping_add(1);
            let pinger_c = Arc::clone(&pinger);
            let ctx_c = ctx.clone();
            pings.spawn(async move {
                if matches!(pinger_c.ping(ip, seq_counter).await, Ok(true))
                    && let Some(mac) = ctx_c.get_mac_by_ip(ip)
                {
                    let update = match ip {
                        IpAddr::V4(v4) => DeviceUpdate::ArpSeen {
                            mac,
                            ip: v4,
                            is_active: true,
                        },
                        IpAddr::V6(v6) => DeviceUpdate::NdpSeen {
                            mac,
                            ip: v6,
                            is_active: true,
                        },
                    };
                    let _ = ctx_c.apply(update);
                }
            });
            sleep(Duration::from_millis(10)).await;
        }
    }
}

/// Per interface: its ARP prober and IPv4 networks.
type ProberCache = HashMap<String, (ArpProber, Vec<Ipv4Network>)>;

/// A prober for `iface_name` and the address to send from when checking `target`: the
/// interface's IPv4 address on `target`'s subnet, else its first one. `None` when the interface
/// has no IPv4 address: an ARP request from 0.0.0.0 is an RFC 5227 probe, which makes a client
/// still checking that address (address conflict detection at boot) give it up.
fn get_or_create_arp_prober(
    cache: &Mutex<ProberCache>,
    iface_name: &str,
    target: Ipv4Addr,
    metrics: &Arc<TransportMetrics>,
) -> Option<(ArpProber, Ipv4Addr)> {
    let pick = |(prober, nets): &(ArpProber, Vec<Ipv4Network>)| {
        let sender = nets
            .iter()
            .find(|n| n.contains(target))
            .or_else(|| nets.first())?
            .ip();
        Some((prober.clone(), sender))
    };
    if let Some(entry) = cache.lock().get(iface_name) {
        return pick(entry);
    }

    let iface = datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == iface_name)?;
    let mac = iface.mac?;
    let prober = ArpProber::bind(iface.index, mac.octets())
        .ok()?
        .with_metrics(Arc::clone(metrics));
    let nets = iface
        .ips
        .iter()
        .filter_map(|n| match n {
            IpNetwork::V4(v4) => Some(*v4),
            IpNetwork::V6(_) => None,
        })
        .collect();
    let entry = (prober, nets);
    let picked = pick(&entry);
    cache.lock().insert(iface_name.to_string(), entry);
    picked
}

/// Re-checks a device reported offline: ping, then an ARP probe for hosts that drop ICMP. The
/// probers (raw sockets, opened on demand) and the checks belong to this task and end with it.
async fn verify_offline(
    pinger: Arc<IcmpPinger>,
    arp_metrics: Arc<TransportMetrics>,
    ctx: LanforgeContext,
) {
    let prober_cache: Arc<Mutex<ProberCache>> = Arc::default();
    let mut checks = JoinSet::new();
    let mut bus_rx = ctx.bus_ref().subscribe_device();
    let mut seq_counter = 0u16;
    loop {
        if !ctx.is_running() {
            break;
        }
        while checks.try_join_next().is_some() {}
        match bus_rx.recv().await {
            Ok(timed_event) => {
                if let LanforgeEvent::Device(DeviceEvent::NetworkActivity { change, .. }) =
                    &timed_event.event
                    && let NetworkChange::IpOffline { ip } = &**change
                {
                    seq_counter = seq_counter.wrapping_add(1);
                    let pinger_c = Arc::clone(&pinger);
                    let ctx_c = ctx.clone();
                    let probers_c = Arc::clone(&prober_cache);
                    let arp_metrics_c = Arc::clone(&arp_metrics);
                    let target_ip = *ip;
                    checks.spawn(async move {
                        debug!(
                            "JIT verification ping triggered for offline transition of {target_ip}"
                        );
                        let ping_ok =
                            matches!(pinger_c.ping(target_ip, seq_counter).await, Ok(true));
                        if ping_ok && let Some(mac) = ctx_c.get_mac_by_ip(target_ip) {
                            let update = match target_ip {
                                IpAddr::V4(v4) => DeviceUpdate::ArpSeen {
                                    mac,
                                    ip: v4,
                                    is_active: true,
                                },
                                IpAddr::V6(v6) => DeviceUpdate::NdpSeen {
                                    mac,
                                    ip: v6,
                                    is_active: true,
                                },
                            };
                            let _ = ctx_c.apply(update);
                        } else if !ping_ok && let IpAddr::V4(v4) = target_ip {
                            let dev_opt = ctx_c.with_state(|state| {
                                state.get_mac_by_ip(target_ip).and_then(|mac| {
                                    state.devices.get(&mac).map(|d| (mac, d.iface.clone()))
                                })
                            });
                            if let Some((mac, Some(ref iface_name))) = dev_opt
                                && let Some((prober, sender)) = get_or_create_arp_prober(
                                    &probers_c,
                                    iface_name,
                                    v4,
                                    &arp_metrics_c,
                                )
                            {
                                debug!(
                                    target_ip = %v4,
                                    iface = %iface_name,
                                    "ICMP ping failed, running fallback ARP probe to verify if device is firewalled..."
                                );
                                if let Ok(Some(reply)) =
                                    prober
                                        .probe(v4, Some(sender), Duration::from_millis(500))
                                        .await
                                {
                                    debug!(
                                        target_ip = %v4,
                                        rtt_us = reply.rtt.as_micros(),
                                        "Device responded to ARP probe; keeping device online (ICMP was dropped by host firewall)"
                                    );
                                    let update = DeviceUpdate::ArpSeen {
                                        mac,
                                        ip: v4,
                                        is_active: true,
                                    };
                                    let _ = ctx_c.apply(update);
                                }
                            }
                        }
                    });
                }
            }
            Err(RecvError::Lagged(n)) => {
                warn!(
                    service = "DiscoveryServicePinger",
                    lost = n,
                    "Event bus lagged"
                );
            }
            Err(_) => break,
        }
    }
}
