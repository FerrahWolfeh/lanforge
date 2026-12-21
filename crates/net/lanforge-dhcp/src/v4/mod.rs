//! `DHCPv4` service — Dynamic IPv4 address management (RFC 2131).
//!
//! This service listens for requests on port 67/UDP and manages an address pool,
//! supporting static MAC-based reservations.
//!
//! ## DORA Cycle (Discovery, Offer, Request, Ack)
//!
//! ```mermaid
//! sequenceDiagram
//!     participant C as Client
//!     participant S as DhcpServer (Lanforge)
//!     participant Ctx as LanforgeContext
//!
//!     C->>S: 1. DHCP Discover (Broadcast)
//!     S->>C: 2. DHCP Offer (Unicast/Broadcast)
//!
//!     C->>S: 3. DHCP Request
//!     S->>Ctx: 4. apply(DeviceUpdate::V4LeaseGranted)
//!     Ctx-->>S: 5. EventBus Signal
//!     S->>C: 6. DHCP Ack
//! ```
//!
//! ## Manager Integration
//!
//! The `dhcpv4_service` uses the `LanforgeContext` to persist leases and suggest
//! hostnames learned via Option 12. State merging and `EventBus` signaling
//! are handled automatically by the `LanforgeContext`.

pub mod config;
pub mod io;
pub mod pool;
pub mod raw;
pub mod sanity;
pub mod server;
pub(crate) mod system_dns;

use dhcproto::v4::{DhcpOption, Message, MessageType, Opcode, OptionCode};
use dhcproto::{Decodable, Decoder};
use io::ReplyMode;
use lanforge_core::bus::{
    AdminChange, DeviceEvent, DhcpV4MessageType, LanforgeEvent, NetworkChange, NetworkEvent,
    PppoeEvent,
};
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, Condition, Edge, LanforgeService, LossPolicy, RestartPolicy,
    RuntimeClass, ServiceCommand, ServiceHandle, ServiceSpec,
};
use lanforge_types::config::{ChangeImpact, ConfigDomain, DnsListenConfig};
use lanforge_types::device::IPv4State;
use lanforge_types::events::TimedEvent;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dhcp::{Dhcpv4Options, Dhcpv4Pool};
use lanforge_types::system::{DormantReason, PppoeSessionState, RunResult, ServiceId};
use lanforge_types::update::{DeviceUpdate, DhcpV4PoolUpdate, LeaseTarget};
use server::{DhcpServer, HandleResult};
use smallvec::SmallVec;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::interval;
use tracing::{debug, info, warn};

use crate::traits::DhcpPool;
pub use config::Dhcpv4Config;
pub use io::{Dhcpv4InertChannels, Dhcpv4InertHandle, Dhcpv4InertReply, Dhcpv4Transport};
use lanforge_core::context::LanforgeContext;

const DHCPV4_DEPS: &[Edge] = &[Edge::requires(ServiceId::Interfaces, LossPolicy::Degrade)];

/// `DHCPv4` Server Service.
#[derive(Clone)]
pub struct Dhcpv4Service {
    cfg: Dhcpv4Config,
    ctx: LanforgeContext,
    transport: Option<Dhcpv4Transport>,
}

impl Dhcpv4Service {
    /// Static identifier for the service.
    pub const SERVICE_ID: ServiceId = ServiceId::Dhcp4;

    #[must_use]
    pub const fn new(cfg: Dhcpv4Config, ctx: LanforgeContext) -> Self {
        Self {
            cfg,
            ctx,
            transport: None,
        }
    }

    #[must_use]
    pub const fn with_transport(
        cfg: Dhcpv4Config,
        ctx: LanforgeContext,
        transport: Dhcpv4Transport,
    ) -> Self {
        Self {
            cfg,
            ctx,
            transport: Some(transport),
        }
    }
}

impl LanforgeService for Dhcpv4Service {
    fn spec(&self) -> ServiceSpec {
        ServiceSpec {
            id: Self::SERVICE_ID,
            display_name: "DHCPv4 Server",
            runtime: RuntimeClass::Shared,
            restart: RestartPolicy {
                base_backoff: Duration::from_secs(2),
                max_backoff: Duration::from_secs(30),
                max_retries: 0,
                healthy_uptime: Duration::from_secs(30),
            },
            shutdown_timeout: Duration::from_secs(3),
            deps: DHCPV4_DEPS,
            condition: Condition {
                sections: &[ConfigDomain::DhcpV4Options, ConfigDomain::Interfaces],
                eval: |ctx| {
                    if !ctx.get_dhcp_options().v4.enabled {
                        return Activation::Dormant(DormantReason::disabled("dhcp.v4.enabled"));
                    }
                    ctx.lan_link_wait()
                        .map_or(Activation::Active, Activation::Dormant)
                },
            },
        }
    }

    fn describe(&self) -> String {
        format!("DHCPv4 on {}", self.cfg.iface)
    }
}

impl AsyncService for Dhcpv4Service {
    async fn serve(&mut self, ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        loop {
            let options = ctx.get_dhcp_options();
            if !options.v4.enabled {
                self.cfg.enabled = false;
                info!("Service disabled in configuration — server idle");
                h.dormant(DormantReason::disabled("dhcp.v4.enabled"));
                match self.wait_for_config_change_or_shutdown(h).await? {
                    RunResult::Shutdown => break,
                    RunResult::ConfigChanged => continue,
                }
            }
            self.cfg.enabled = true;

            let pools = ctx.get_dhcp_v4_pools();

            if pools.is_empty() {
                // Settled, not starting: system readiness must not wait for a pool.
                warn!("Service enabled but no pools configured — server idle");
                h.dormant(DormantReason::not_applicable("no address pools configured"));
                match self.wait_for_config_change_or_shutdown(h).await? {
                    RunResult::Shutdown => break,
                    RunResult::ConfigChanged => continue,
                }
            }

            h.ready();
            match self.run_server(pools, h).await? {
                RunResult::Shutdown => break,
                RunResult::ConfigChanged => {}
            }
        }

        Ok(())
    }
}

impl Dhcpv4Service {
    /// Idles until the pools/options become serviceable or the supervisor stops the service.
    async fn wait_for_config_change_or_shutdown(
        &self,
        h: &ServiceHandle,
    ) -> Result<RunResult, CoreError> {
        let mut pools_sub = self.ctx.config_subscription::<Vec<Dhcpv4Pool>>();
        let mut options_sub = self.ctx.config_subscription::<Dhcpv4Options>();
        loop {
            tokio::select! {
                cmd = h.next_command() => {
                    match cmd {
                        ServiceCommand::Stop | ServiceCommand::Shutdown => return Ok(RunResult::Shutdown),
                        ServiceCommand::Restart => {
                            h.request_restart();
                            return Ok(RunResult::Shutdown);
                        }
                        _ => {}
                    }
                }
                delta_opt = pools_sub.next() => {
                    if let Some(delta) = delta_opt
                        && !delta.new.is_empty()
                    {
                        return Ok(RunResult::ConfigChanged);
                    }
                }
                delta_opt = options_sub.next() => {
                    if let Some(delta) = delta_opt
                        && delta.new.enabled
                    {
                        return Ok(RunResult::ConfigChanged);
                    }
                }
            }
        }
    }

    fn prepare_config(&self, pools: Vec<Dhcpv4Pool>) -> Option<Dhcpv4Config> {
        let mut current_cfg = self.cfg.clone();
        let options = self.ctx.get_dhcp_options();
        if !options.v4.enabled {
            warn!("Service disabled via options configuration — server idle");
            return None;
        }

        if let Some(r) = options.v4.router {
            current_cfg.router = r;
        }
        if let Some(m) = options.v4.subnet_mask {
            current_cfg.subnet_mask = m;
        }
        if !options.v4.dns_servers.is_empty() {
            current_cfg.dns = options.v4.dns_servers;
        }
        if let Some(d) = options.v4.domain_name {
            current_cfg.domain_name = Some(d);
        }
        if !options.v4.search_domains.is_empty() {
            current_cfg.search_domains = options.v4.search_domains;
        }
        if !options.v4.ntp_servers.is_empty() {
            current_cfg.ntp_servers = options.v4.ntp_servers;
        }
        if options.v4.lease_time > 0 {
            current_cfg.lease_time = options.v4.lease_time;
        }
        if let Some(t) = options.v4.tftp_server {
            current_cfg.tftp_server = Some(t);
        }
        if let Some(b) = options.v4.boot_file {
            current_cfg.boot_file = Some(b);
        }
        current_cfg.pools = pools;

        // Audit network topology against physical interface and auto-heal if needed
        sanity::audit_and_auto_heal_dhcpv4(&mut current_cfg);
        // No router configured: announce this server (its live LAN address, healed above),
        // never a guessed one. No DNS configured: the nearest resolver that works.
        if current_cfg.router.is_unspecified() {
            current_cfg.router = current_cfg.server_id;
        }
        if current_cfg.dns.is_empty() {
            current_cfg.dns = self.nearest_dns(&current_cfg);
        }
        Some(current_cfg)
    }

    /// The transport this service serves on: the injected one, or a socket bound once.
    fn transport_for(&mut self, cfg: &Dhcpv4Config) -> Result<Dhcpv4Transport, CoreError> {
        if let Some(t) = &self.transport {
            return Ok(t.clone());
        }
        let t = Dhcpv4Transport::new(&cfg.iface, cfg.port)?;
        self.transport = Some(t.clone());
        Ok(t)
    }

    /// The resolvers to announce when `[dhcp.v4]` names none, nearest first: this server when
    /// its DNS server is built in and enabled; else the ISP's from the live `PPPoE` session;
    /// else the host's own upstreams. None at all: no option 6 rather than a guess.
    fn nearest_dns(&self, cfg: &Dhcpv4Config) -> Vec<Ipv4Addr> {
        let listen = self.ctx.get_dns_listen();
        if cfg.local_dns && listen.enabled && !listen.listen.as_slice().is_empty() {
            return vec![cfg.server_id];
        }
        let wan = self.wan_dns();
        if !wan.is_empty() {
            return wan;
        }
        let host = system_dns::host_resolvers(cfg.server_id);
        if host.is_empty() {
            warn!("No DNS server to announce: set `dns` in [dhcp.v4]");
        }
        host
    }

    /// Whether `event` can change the ISP's resolvers in the `PPPoE` status.
    const fn moves_wan_dns(event: &LanforgeEvent) -> bool {
        matches!(
            event,
            LanforgeEvent::Pppoe(
                PppoeEvent::SessionUp(_)
                    | PppoeEvent::SessionDown { .. }
                    | PppoeEvent::DnsServersChanged { .. }
            )
        )
    }

    /// Re-applies the config in place so new replies carry the nearest resolvers.
    fn resync_dns(&self, server: &mut DhcpServer, current_cfg: &mut Dhcpv4Config) {
        if let Some(new_cfg) = self.prepare_config(self.ctx.get_dhcp_v4_pools()) {
            if new_cfg.dns != current_cfg.dns {
                info!("DNS servers announced: {:?}", new_cfg.dns);
            }
            *current_cfg = new_cfg;
            server.cfg = current_cfg.clone();
        }
    }

    /// The IPv4 resolvers the ISP announced on the live `PPPoE` session (IPCP), read from its
    /// status so a lagged bus or a restart with the session up loses nothing. Empty when down.
    fn wan_dns(&self) -> Vec<Ipv4Addr> {
        self.ctx
            .pppoe_status()
            .filter(|s| s.state == PppoeSessionState::Connected)
            .map_or_default(|s| {
                s.dns_servers
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(*v4),
                        IpAddr::V6(_) => None,
                    })
                    .collect()
            })
    }

    fn publish_pool_update(&self, server: &DhcpServer, current_cfg: &Dhcpv4Config) {
        let (total, used, available, util_pct) = server.pool.stats();
        let range_start = current_cfg
            .range_start
            .or_else(|| current_cfg.pools.first().map(|p| p.range_start))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let range_end = current_cfg
            .range_end
            .or_else(|| current_cfg.pools.first().map(|p| p.range_end))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        self.ctx.set_dhcp_v4_pool_update(&DhcpV4PoolUpdate {
            range_start,
            range_end,
            subnet_mask: current_cfg.subnet_mask,
            total,
            used,
            available,
            utilization_percent: util_pct,
        });
    }

    fn reconcile_and_report(
        &self,
        server: &mut DhcpServer,
        transport: &Dhcpv4Transport,
        current_cfg: &Dhcpv4Config,
    ) {
        server.pool.cleanup_quarantine(Instant::now());
        self.reconcile_dynamic_leases(server, transport, current_cfg);
        server.pool.reconcile_active(&self.ctx);
        self.publish_pool_update(server, current_cfg);
    }

    /// A server for `cfg`: its pool, precompiled options and reservations. Built again on
    /// every config change, never patched: swapping only `cfg` left the old ranges and
    /// options in force.
    fn new_server(&self, cfg: &Dhcpv4Config, transport: &Dhcpv4Transport) -> DhcpServer {
        let mut server = DhcpServer::new(cfg.clone(), self.ctx.clone());
        // Pre-allocate static reservations to avoid collisions with dynamic pool
        let registry = self.ctx.get_static_registry();
        server.pool.reserve_statics(registry.v4_ips());
        self.reconcile_and_report(&mut server, transport, cfg);
        server
    }

    async fn run_server(
        &mut self,
        pools: Vec<Dhcpv4Pool>,
        h: &ServiceHandle,
    ) -> Result<RunResult, CoreError> {
        let Some(mut current_cfg) = self.prepare_config(pools) else {
            return self.wait_for_config_change_or_shutdown(h).await;
        };

        let transport = self.transport_for(&current_cfg)?;
        self.ctx
            .set_service_transports(ServiceId::Dhcp4, vec![transport.metrics_handle()]);
        let mut server = self.new_server(&current_cfg, &transport);

        let mut buf = [0u8; 1500];
        // Lease renew/release requests are the only bus events this loop consumes.
        let mut handle = self.ctx.service_handle_network();
        let mut pools_sub = self.ctx.config_subscription::<Vec<Dhcpv4Pool>>();
        let mut options_sub = self.ctx.config_subscription::<Dhcpv4Options>();
        let mut cleanup_timer = interval(Duration::from_mins(1));
        // The announced DNS follows the local DNS server being switched and the WAN session.
        let mut dns_listen_sub = self.ctx.config_subscription::<DnsListenConfig>();
        let mut pppoe_rx = self.ctx.bus_ref().subscribe_pppoe();

        loop {
            tokio::select! {
                cmd = h.next_command() => {
                    match cmd {
                        ServiceCommand::Stop | ServiceCommand::Shutdown => return Ok(RunResult::Shutdown),
                        ServiceCommand::Restart => {
                            h.request_restart();
                            return Ok(RunResult::Shutdown);
                        }
                        _ => {}
                    }
                }
                delta_opt = pools_sub.next() => {
                    if let Some(delta) = delta_opt {
                        match delta.impact {
                            ChangeImpact::None => {}
                            ChangeImpact::Hot | ChangeImpact::Rebind | ChangeImpact::Reconnect => {
                                info!("pools updated in place");
                                if let Some(new_cfg) = self.prepare_config((*delta.new).clone()) {
                                    current_cfg = new_cfg;
                                    server = self.new_server(&current_cfg, &transport);
                                } else {
                                    return Ok(RunResult::ConfigChanged);
                                }
                            }
                        }
                    }
                }
                delta_opt = options_sub.next() => {
                    if let Some(delta) = delta_opt {
                        match delta.impact {
                            ChangeImpact::None => {}
                            ChangeImpact::Hot | ChangeImpact::Rebind | ChangeImpact::Reconnect => {
                                info!("options updated in place");
                                let active_pools = self.ctx.get_dhcp_v4_pools();
                                if let Some(new_cfg) = self.prepare_config(active_pools) {
                                    current_cfg = new_cfg;
                                    server = self.new_server(&current_cfg, &transport);
                                } else {
                                    return Ok(RunResult::ConfigChanged);
                                }
                            }
                        }
                    }
                }
                res = transport.recv(&mut buf) => {
                    match res {
                        Ok((len, _)) => {
                            self.handle_incoming_packet(
                                &buf[..len],
                                &mut server,
                                &transport,
                            );
                        }
                        Err(e) => warn!("recv_from error: {e}"),
                    }
                }
                event = handle.next_event() => {
                    let Some(timed_event) = event else {
                        return Ok(RunResult::Shutdown);
                    };
                    self.handle_bus_event(&timed_event, &mut server, &transport);
                }
                _ = cleanup_timer.tick() => {
                    self.reconcile_and_report(&mut server, &transport, &current_cfg);
                }
                event = pppoe_rx.recv() => match event {
                    Err(RecvError::Closed) => return Ok(RunResult::Shutdown),
                    Ok(e) if !Self::moves_wan_dns(&e.event) => {}
                    _ => self.resync_dns(&mut server, &mut current_cfg),
                },
                Some(_) = dns_listen_sub.next() => self.resync_dns(&mut server, &mut current_cfg),
            }
        }
    }
}

impl Dhcpv4Service {
    fn record_incoming_transaction(&self, msg: &Message, mac: MacAddr) {
        if let Some(DhcpOption::MessageType(t)) = msg.opts().get(OptionCode::MessageType) {
            let msg_type = u8::from(*t);
            let stats = self.ctx.dhcpv4_stats();
            match msg_type {
                1 => stats.discovers.fetch_add(1, Ordering::Relaxed),
                3 => stats.requests.fetch_add(1, Ordering::Relaxed),
                4 => stats.declines.fetch_add(1, Ordering::Relaxed),
                7 => stats.releases.fetch_add(1, Ordering::Relaxed),
                8 => stats.informs.fetch_add(1, Ordering::Relaxed),
                _ => 0,
            };
            // A REQUEST names its address: option 50 while selecting, ciaddr while renewing
            // (RFC 2131 §4.3.2). Shown by `lanforge watch`.
            let details = (msg_type == 3)
                .then(|| match msg.opts().get(OptionCode::RequestedIpAddress) {
                    Some(DhcpOption::RequestedIpAddress(ip)) => Some(*ip),
                    _ => Some(msg.ciaddr()).filter(|ip| !ip.is_unspecified()),
                })
                .flatten()
                .map(|ip| format!("asks for {ip}"));
            let _ = self
                .ctx
                .bus()
                .publish(LanforgeEvent::Device(DeviceEvent::DhcpV4Transaction {
                    mac,
                    msg_type: DhcpV4MessageType::from(msg_type),
                    details,
                }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_reply_result(
        &self,
        server: &mut DhcpServer,
        transport: &Dhcpv4Transport,
        mac: MacAddr,
        packet: &[u8],
        broadcast: bool,
        dest_ip: Ipv4Addr,
        giaddr: Ipv4Addr,
        req_hostname: Option<String>,
        msg_type: MessageType,
    ) {
        let stats = self.ctx.dhcpv4_stats();
        match msg_type {
            MessageType::Offer => {
                stats.offers.fetch_add(1, Ordering::Relaxed);
            }
            MessageType::Ack => {
                stats.acks.fetch_add(1, Ordering::Relaxed);
            }
            MessageType::Nak => {
                stats.naks.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }

        if let Err(e) = transport.send_reply(
            packet,
            self.cfg.server_id,
            ReplyMode::from_broadcast(broadcast),
            dest_ip,
            giaddr,
            mac,
            self.cfg.port,
        ) {
            warn!("Failed to send reply: {e}");
        }

        let mut updates = SmallVec::<[DeviceUpdate; 3]>::new();

        // RFC 2131 §4.3.1: an OFFER only reserves the address (in the pool); the lease exists
        // once we ACK.
        let leased = server
            .last_assignment_for()
            .filter(|_| msg_type == MessageType::Ack);
        if let Some(assigned_ip) = leased {
            let lease_secs = u64::from(server.lease_time_for(assigned_ip));
            let expires = SystemTime::now() + Duration::from_secs(lease_secs);

            updates.push(DeviceUpdate::V4LeaseGranted {
                mac,
                ip: assigned_ip,
                expires,
            });

            if !self.cfg.iface.is_empty() {
                updates.push(DeviceUpdate::DeviceInterfaceSeen {
                    mac,
                    iface: self.cfg.iface.clone(),
                });
            }
        }

        // A name creates a device only along with a lease, which the pool bounds: an OFFER or
        // an INFORM (answered for any chaddr, RFC 2131 §3.4) from an unknown MAC would let one
        // host mint named devices without limit.
        if let Some(hostname) = req_hostname
            && !hostname.is_empty()
            && (leased.is_some() || self.ctx.with_state(|s| s.devices.contains_key(&mac)))
        {
            updates.push(DeviceUpdate::DhcpHostnameHint { mac, hostname });
        }

        if !updates.is_empty() {
            let _ = self.ctx.apply_batch(updates);
        }
    }

    fn handle_incoming_packet(
        &self,
        data: &[u8],
        server: &mut DhcpServer,
        transport: &Dhcpv4Transport,
    ) {
        if let Ok(msg) = Message::decode(&mut Decoder::new(data))
            && msg.opcode() == Opcode::BootRequest
        {
            let chaddr = msg.chaddr();
            if chaddr.len() >= 6 {
                let mac = MacAddr([
                    chaddr[0], chaddr[1], chaddr[2], chaddr[3], chaddr[4], chaddr[5],
                ]);

                self.record_incoming_transaction(&msg, mac);

                let handle_res = self.ctx.with_state(|state| {
                    let device = state.devices.get(&mac);
                    server.handle_message(&msg, device)
                });

                match handle_res {
                    HandleResult::Reply {
                        packet,
                        broadcast,
                        dest_ip,
                        giaddr,
                        hostname: req_hostname,
                        msg_type,
                    } => {
                        self.handle_reply_result(
                            server,
                            transport,
                            mac,
                            &packet,
                            broadcast,
                            dest_ip,
                            giaddr,
                            req_hostname,
                            msg_type,
                        );
                    }
                    HandleResult::Release { ip: _ } => {
                        let _ = self.ctx.apply(DeviceUpdate::LeaseReleased {
                            mac,
                            target: LeaseTarget::V4,
                        });
                    }
                    HandleResult::Ignore => {}
                }
            }
        }
    }

    fn handle_bus_event(
        &self,
        event: &TimedEvent,
        server: &mut DhcpServer,
        transport: &Dhcpv4Transport,
    ) {
        lanforge_core::match_event!(event, {
            LanforgeEvent::Network(NetworkEvent::LeaseReleaseRequested { mac, target }) => {
                if target.is_none() || target == &Some(LeaseTarget::V4) {
                    info!("Forcing release of {mac} via API/CLI");
                    let ip = self.ctx.with_device(mac, |d| d.v4.ip()).flatten();
                    if let Some(i) = ip {
                        server.pool.release(&i);
                    }
                    let _ = self.ctx.apply(DeviceUpdate::LeaseReleased {
                        mac: *mac,
                        target: LeaseTarget::V4,
                    });
                }
            }
            LanforgeEvent::Network(NetworkEvent::LeaseRenewRequested { mac, target }) => {
                if target.is_none() || target == &Some(LeaseTarget::V4) {
                    let ip = self.ctx.with_device(mac, |d| d.v4.ip()).flatten();
                    if let Some(ip) = ip {
                        let packet = server.build_forcerenew(*mac, ip);
                        if let Err(e) = transport.send_reply(
                            &packet,
                            self.cfg.server_id,
                            ReplyMode::Unicast,
                            ip,
                            Ipv4Addr::UNSPECIFIED,
                            *mac,
                            self.cfg.port,
                        ) {
                            warn!("Failed to send FORCERENEW to {ip} ({mac}): {e}");
                        }
                    }
                }
            }
            LanforgeEvent::Device(DeviceEvent::LeaseRelease {
                mac,
                target: LeaseTarget::V4,
            }) => {
                info!("Forcing release of {} via CLI", mac);
                let ip = self.ctx.with_device(mac, |d| d.v4.ip()).flatten();
                if let Some(i) = ip {
                    server.pool.release(&i);
                }
            }
            LanforgeEvent::Device(DeviceEvent::LeaseRenew {
                mac,
                target: LeaseTarget::V4,
            }) => {
                let ip = self.ctx.with_device(mac, |d| d.v4.ip()).flatten();
                if let Some(ip) = ip {
                    let packet = server.build_forcerenew(*mac, ip);
                    if let Err(e) = transport.send_reply(
                        &packet,
                        self.cfg.server_id,
                        ReplyMode::Unicast,
                        ip,
                        Ipv4Addr::UNSPECIFIED,
                        *mac,
                        self.cfg.port,
                    ) {
                        warn!("Failed to send FORCERENEW to {ip} ({mac}): {e}");
                    }
                }
            }
            LanforgeEvent::Device(DeviceEvent::NetworkUpdate { change, .. }) => {
                match change.as_ref() {
                    NetworkChange::LeaseExpired { target: LeaseTarget::V4 } => {
                        server.pool.reconcile_active(&self.ctx);
                    }
                    NetworkChange::IpDeleted { ip: IpAddr::V4(ip) } => {
                        server.pool.release(ip);
                    }
                    _ => {}
                }
            }
            LanforgeEvent::Device(DeviceEvent::AdminUpdate { mac, change, .. }) => {
                if let AdminChange::V4StaticChanged { ip } = change.as_ref() {
                    match ip {
                        Some(v) => {
                            info!("New static reservation via CLI: {mac} -> {v}");
                            server.pool.remove_from_available(*v);
                            info!("Handled statically.");
                        }
                        None => {
                            info!("Static reservation cleared for {mac}");
                        }
                    }
                }
            }
        });
    }

    /// Audits and reconciles all in-memory and database dynamic leases against the active pools
    /// and subnet configuration.
    ///
    /// - Static leases with fixed IPs (inside or outside pools) are NEVER touched.
    /// - Dynamic leases outside active pools or with mismatched subnet/router are invalidated
    ///   via `DeviceUpdate::LeaseReleased`, removing them from limbo.
    /// - A proactive RFC 3203 `FORCERENEW` packet is injected via raw L2 to prompt the client
    ///   to immediately renew/re-authenticate into the valid pool range.
    /// - Only verified valid dynamic leases are seeded into the pool allocation bitmap.
    fn reconcile_dynamic_leases(
        &self,
        server: &mut DhcpServer,
        transport: &Dhcpv4Transport,
        cfg: &Dhcpv4Config,
    ) {
        let dynamic_leases: Vec<(MacAddr, Ipv4Addr)> = self.ctx.with_state(|state| {
            state
                .devices
                .values()
                .filter_map(|dev| match &dev.v4 {
                    IPv4State::Dynamic(lease) => Some((dev.mac, lease.ip)),
                    // Static reservations (fixed IPs inside or outside pool ranges) and discovered IPs MUST NOT be touched
                    IPv4State::Static(_) | IPv4State::Discovery(..) | IPv4State::None => None,
                })
                .collect()
        });

        let mut valid_dynamic_ips = Vec::with_capacity(dynamic_leases.len());

        for (mac, ip) in dynamic_leases {
            if server
                .pool
                .is_valid_dynamic_ip(ip, cfg.subnet_mask, Some(cfg.router))
            {
                valid_dynamic_ips.push(ip);
            } else {
                let hostname = self.ctx.with_state(|state| {
                    state
                        .devices
                        .get(&mac)
                        .map_or_default(|d| d.hostname.name.clone())
                });
                let name = if hostname.is_empty() {
                    "unknown"
                } else {
                    &hostname
                };
                let reason = if server.pool.is_in_range(ip) {
                    format!(
                        "IP {ip} does not match subnet mask {} or gateway {}",
                        cfg.subnet_mask, cfg.router
                    )
                } else {
                    format!("IP {ip} is outside active dynamic pool ranges")
                };

                warn!(
                    "DHCPv4 SANITY CHECK: Invalidating stale dynamic lease {ip} for {mac} ({name}) — {reason}"
                );

                // 1. Proactively notify the client to re-authenticate (RFC 3203 FORCERENEW)
                let packet = server.build_forcerenew(mac, ip);
                if let Err(e) = transport.send_reply(
                    &packet,
                    cfg.server_id,
                    ReplyMode::Unicast,
                    ip,
                    Ipv4Addr::UNSPECIFIED,
                    mac,
                    cfg.port,
                ) {
                    debug!("Could not send FORCERENEW to {ip} ({mac}): {e}");
                }

                // 2. Invalidate lease in State and DB so it no longer lingers in limbo
                let _ = self.ctx.apply(DeviceUpdate::LeaseReleased {
                    mac,
                    target: LeaseTarget::V4,
                });
            }
        }

        // Reserve only valid dynamic leases in the pool
        server.pool.reserve_statics(valid_dynamic_ips);
    }
}
