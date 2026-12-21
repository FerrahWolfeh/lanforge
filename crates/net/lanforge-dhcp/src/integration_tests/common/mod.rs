#![allow(dead_code)]

use std::collections::HashMap;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::v4::Dhcpv4Config;
use crate::v4::io::Dhcpv4InertHandle;
use crate::v4::server::DhcpServer;
use crate::v6::Dhcpv6Config;
use crate::v6::pool::Ipv6Pool;
use crate::v6::server::Dhcpv6Server;
use crate::{Dhcpv4Service, Dhcpv4Transport, Dhcpv6Service, Dhcpv6Transport};
use dhcproto::v4::{
    DhcpOption as Dhcpv4Option, Flags as FlagsV4, Message as MessageV4,
    MessageType as MessageTypeV4,
};
use dhcproto::v6::{
    DhcpOption as Dhcpv6Option, DhcpOptions as Dhcpv6Options, IAAddr as IAAddrV6, IANA,
    Message as MessageV6, MessageType as MessageTypeV6,
};
use dhcproto::{Decodable, Decoder, Encodable, Encoder};
use lanforge_core::bus::EventBus;
use lanforge_core::bus::{LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_types::device::Ipv6AddrOrSuffix;
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::network::dhcp::{Dhcpv4Pool, Dhcpv6Pool};
use lanforge_types::system::{ServiceId, ServiceState};
use lanforge_types::update::{DeviceUpdate, InterfaceState};
use tokio::task::{self, JoinHandle};
use tokio::time::{sleep, timeout};

/// Initializes a fresh isolated `LanforgeContext` for integration testing.
#[must_use]
pub fn init_test_context() -> (LanforgeContext, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    let table = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), table, None);
    (ctx, bus)
}

/// Initializes an isolated `LanforgeContext` with interface state configured.
#[must_use]
pub fn init_test_context_with_interface(
    ifindex: u32,
    iface_name: &str,
    mac: MacAddr,
) -> (LanforgeContext, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    let table = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), table, Some(ifindex));
    ctx.set_target_interface_name(iface_name.to_string());

    let ula = "fd97:f00d:cafe:3731::".parse::<Ipv6Addr>().unwrap();

    let state = InterfaceState {
        v4: Some((Ipv4Addr::new(192, 168, 1, 1), 24)),
        link_local: Some("fe80::1".parse().unwrap()),
        gua: None,
        ula: Some(ula),
        gua_preferred: 3600,
        gua_valid: 3600,
        mac: Some(mac),
    };

    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex,
        state: Box::new(state),
    });
    (ctx, bus)
}

/// Returns a standard test configuration for `Dhcpv4Service`.
#[must_use]
pub fn create_test_v4_config() -> Dhcpv4Config {
    Dhcpv4Config {
        enabled: true,
        iface: "lan0".into(),
        server_id: Ipv4Addr::new(192, 168, 1, 1),
        lease_time: 3600,
        router: Ipv4Addr::new(192, 168, 1, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
        domain_name: Some("lan".to_string()),
        pools: vec![Dhcpv4Pool {
            name: Some("Primary LAN Scope".to_string()),
            range_start: Ipv4Addr::new(192, 168, 1, 100),
            range_end: Ipv4Addr::new(192, 168, 1, 200),
            lease_time: Some(3600),
            router: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 1, 1)],
            domain_name: Some("lan".to_string()),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Returns a standard test configuration for `Dhcpv6Service`.
#[must_use]
pub fn create_test_v6_config() -> Dhcpv6Config {
    let ula = "fd97:f00d:cafe:3731::".parse::<Ipv6Addr>().unwrap();
    let start = "fd97:f00d:cafe:3731::100".parse::<Ipv6Addr>().unwrap();
    let end = "fd97:f00d:cafe:3731::200".parse::<Ipv6Addr>().unwrap();

    Dhcpv6Config {
        enabled: true,
        iface: "lan0".to_string(),
        lease_time: 86400,
        ula_prefix: Some(ula),
        ula_prefix_len: 64,
        port: 547,
        pools: vec![Dhcpv6Pool {
            name: Some("Primary IPv6 Scope".to_string()),
            range_start: Some(Ipv6AddrOrSuffix::Full(start)),
            range_end: Some(Ipv6AddrOrSuffix::Full(end)),
            ..Default::default()
        }],
        dns_servers: vec![ula],
        local_dns: true,
        search_domains: vec!["lan".to_string()],
        boot_file: None,
        options: HashMap::new(),
        ntp_servers: Vec::new(),
    }
}

/// Creates a standard test `DhcpServer` (v4) instance with isolated context.
#[must_use]
pub fn create_test_v4_server(ctx: LanforgeContext) -> DhcpServer {
    let cfg = create_test_v4_config();
    DhcpServer::new(cfg, ctx)
}

/// Creates a standard test `Dhcpv6Server` instance with isolated context and pool.
#[must_use]
pub fn create_test_v6_server(ctx: LanforgeContext) -> (Dhcpv6Server, Duid) {
    let cfg = create_test_v6_config();
    let pool = Ipv6Pool::new(&cfg.pools, cfg.ula_prefix, cfg.ula_prefix_len);
    let server_duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ]);
    (
        Dhcpv6Server::new(cfg, pool, server_duid.clone(), ctx),
        server_duid,
    )
}

/// Fluent builder for constructing synthetic `DHCPv4` client packets.
#[derive(Debug, Clone)]
pub struct Dhcpv4PacketBuilder {
    msg_type: MessageTypeV4,
    mac: MacAddr,
    ciaddr: Ipv4Addr,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    hostname: Option<String>,
    broadcast: bool,
}

impl Dhcpv4PacketBuilder {
    #[must_use]
    pub fn discover(mac: MacAddr) -> Self {
        Self {
            msg_type: MessageTypeV4::Discover,
            mac,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested_ip: None,
            server_id: None,
            hostname: None,
            broadcast: false,
        }
    }

    #[must_use]
    pub fn request(mac: MacAddr, requested_ip: Ipv4Addr, server_id: Ipv4Addr) -> Self {
        Self {
            msg_type: MessageTypeV4::Request,
            mac,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested_ip: Some(requested_ip),
            server_id: Some(server_id),
            hostname: None,
            broadcast: false,
        }
    }

    #[must_use]
    pub fn decline(mac: MacAddr, declined_ip: Ipv4Addr, server_id: Ipv4Addr) -> Self {
        Self {
            msg_type: MessageTypeV4::Decline,
            mac,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested_ip: Some(declined_ip),
            server_id: Some(server_id),
            hostname: None,
            broadcast: false,
        }
    }

    #[must_use]
    pub fn inform(mac: MacAddr, client_ip: Ipv4Addr) -> Self {
        Self {
            msg_type: MessageTypeV4::Inform,
            ciaddr: client_ip,
            ..Self::discover(mac)
        }
    }

    #[must_use]
    pub fn release(mac: MacAddr, client_ip: Ipv4Addr, server_id: Ipv4Addr) -> Self {
        Self {
            msg_type: MessageTypeV4::Release,
            mac,
            ciaddr: client_ip,
            requested_ip: None,
            server_id: Some(server_id),
            hostname: None,
            broadcast: false,
        }
    }

    #[must_use]
    pub fn with_hostname(mut self, hostname: &str) -> Self {
        self.hostname = Some(hostname.to_string());
        self
    }

    #[must_use]
    pub const fn with_ciaddr(mut self, ciaddr: Ipv4Addr) -> Self {
        self.ciaddr = ciaddr;
        self
    }

    #[must_use]
    pub const fn with_broadcast(mut self, broadcast: bool) -> Self {
        self.broadcast = broadcast;
        self
    }

    #[must_use]
    pub const fn with_requested_ip(mut self, ip: Ipv4Addr) -> Self {
        self.requested_ip = Some(ip);
        self
    }

    #[must_use]
    pub const fn with_server_id(mut self, server_id: Ipv4Addr) -> Self {
        self.server_id = Some(server_id);
        self
    }

    #[must_use]
    pub fn build_message(&self) -> MessageV4 {
        let mut msg = MessageV4::new(
            self.ciaddr,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            &self.mac.0,
        );
        if self.broadcast {
            msg.set_flags(FlagsV4::default().set_broadcast());
        }
        msg.opts_mut()
            .insert(Dhcpv4Option::MessageType(self.msg_type));

        if let Some(req_ip) = self.requested_ip {
            msg.opts_mut()
                .insert(Dhcpv4Option::RequestedIpAddress(req_ip));
        }
        if let Some(srv) = self.server_id {
            msg.opts_mut().insert(Dhcpv4Option::ServerIdentifier(srv));
        }
        if let Some(ref host) = self.hostname {
            msg.opts_mut().insert(Dhcpv4Option::Hostname(host.clone()));
        }

        msg
    }

    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let msg = self.build_message();
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        msg.encode(&mut enc)
            .expect("Failed to encode DHCPv4 test message");
        buf
    }
}

/// Fluent builder for constructing synthetic `DHCPv6` client packets.
#[derive(Debug, Clone)]
pub struct Dhcpv6PacketBuilder {
    msg_type: MessageTypeV6,
    client_duid: Duid,
    server_duid: Option<Duid>,
    ia_na: Option<(u32, Option<Ipv6Addr>)>,
    /// More addresses in the same `IA_NA` (after the one of `ia_na`).
    more_addrs: Vec<Ipv6Addr>,
    rapid_commit: bool,
}

impl Dhcpv6PacketBuilder {
    #[must_use]
    pub const fn solicit(client_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Solicit,
            client_duid,
            server_duid: None,
            ia_na: Some((1, None)),
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    #[must_use]
    pub const fn request(client_duid: Duid, server_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Request,
            client_duid,
            server_duid: Some(server_duid),
            ia_na: Some((1, None)),
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    #[must_use]
    pub const fn renew(client_duid: Duid, server_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Renew,
            client_duid,
            server_duid: Some(server_duid),
            ia_na: Some((1, None)),
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    /// Multicast Rebind: carries no Server Identifier (RFC 8415 §18.2.5).
    #[must_use]
    pub const fn rebind(client_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Rebind,
            client_duid,
            server_duid: None,
            ia_na: Some((1, None)),
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    #[must_use]
    pub const fn release(client_duid: Duid, server_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Release,
            client_duid,
            server_duid: Some(server_duid),
            ia_na: Some((1, None)),
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    /// Declines one address (DAD failed); name it with `with_ia_na`.
    #[must_use]
    pub const fn decline(client_duid: Duid, server_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Decline,
            client_duid,
            server_duid: Some(server_duid),
            ia_na: Some((1, None)),
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    /// A Confirm carries no Server Identifier (RFC 8415 16.5); add the addresses with
    /// `with_ia_na`.
    #[must_use]
    pub const fn confirm(client_duid: Duid) -> Self {
        Self {
            msg_type: MessageTypeV6::Confirm,
            client_duid,
            server_duid: None,
            ia_na: None,
            more_addrs: Vec::new(),
            rapid_commit: false,
        }
    }

    #[must_use]
    pub const fn with_ia_na(mut self, iaid: u32, ip: Option<Ipv6Addr>) -> Self {
        self.ia_na = Some((iaid, ip));
        self
    }

    /// Adds `ip` to the `IA_NA` (a client releasing every address of its IA).
    #[must_use]
    pub fn with_more_addr(mut self, ip: Ipv6Addr) -> Self {
        self.more_addrs.push(ip);
        self
    }

    #[must_use]
    pub const fn with_rapid_commit(mut self, rapid_commit: bool) -> Self {
        self.rapid_commit = rapid_commit;
        self
    }

    #[must_use]
    pub fn build_message(&self) -> MessageV6 {
        let mut msg = MessageV6::new(self.msg_type);
        msg.opts_mut()
            .insert(Dhcpv6Option::ClientId(self.client_duid.as_bytes().to_vec()));

        if let Some(ref srv) = self.server_duid {
            msg.opts_mut()
                .insert(Dhcpv6Option::ServerId(srv.as_bytes().to_vec()));
        }

        if let Some((iaid, maybe_ip)) = self.ia_na {
            let mut opts = Dhcpv6Options::new();
            for &ip in maybe_ip.iter().chain(&self.more_addrs) {
                opts.insert(Dhcpv6Option::IAAddr(IAAddrV6 {
                    addr: ip,
                    preferred_life: 0,
                    valid_life: 0,
                    opts: Dhcpv6Options::new(),
                }));
            }
            msg.opts_mut().insert(Dhcpv6Option::IANA(IANA {
                id: iaid,
                t1: 0,
                t2: 0,
                opts,
            }));
        }

        if self.rapid_commit {
            msg.opts_mut().insert(Dhcpv6Option::RapidCommit);
        }

        msg
    }

    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let msg = self.build_message();
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        msg.encode(&mut enc)
            .expect("Failed to encode DHCPv6 test message");
        buf
    }
}

/// Bound on every wait of an integration test (virtual time under `start_paused`).
pub const TEST_TIMEOUT: Duration = Duration::from_millis(1000);

/// The inert handle of a `DHCPv6` transport.
pub type Dhcpv6InertHandle = lanforge_transport::InertHandle<SocketAddr>;

/// Waits (cooperatively, bounded) until `service_id` reports `state`.
pub async fn wait_for_state(
    ctx: &LanforgeContext,
    service_id: ServiceId,
    state: ServiceState,
) -> Result<(), Box<dyn Error>> {
    for _ in 0..100 {
        if ctx.get_service_state(service_id) == state {
            return Ok(());
        }
        task::yield_now().await;
    }
    Err(format!(
        "{service_id:?} is {:?}, expected {state:?}",
        ctx.get_service_state(service_id)
    )
    .into())
}

/// Lets the services drain the events just applied (virtual time under `start_paused`).
pub async fn settle() {
    sleep(Duration::from_millis(50)).await;
}

/// A `DHCPv4` service serving over an inert transport.
pub struct V4Harness {
    pub ctx: LanforgeContext,
    pub handle: Dhcpv4InertHandle,
    pub server_id: Ipv4Addr,
    task: JoinHandle<()>,
}

impl V4Harness {
    /// A context with the LAN interface name set and `cfg`'s pools installed.
    #[must_use]
    pub fn context(cfg: &Dhcpv4Config) -> LanforgeContext {
        let (ctx, _bus) = init_test_context();
        ctx.set_target_interface_name("lan0".to_string());
        ctx.update_dhcp_v4_pools(cfg.pools.clone());
        ctx
    }

    /// Spawns `serve` and waits until it is `Online`.
    pub async fn start(ctx: LanforgeContext, cfg: Dhcpv4Config) -> Result<Self, Box<dyn Error>> {
        let server_id = cfg.server_id;
        let (handle, transport) = Dhcpv4Transport::inert();
        let mut service = Dhcpv4Service::with_transport(cfg, ctx.clone(), transport);
        let serve_ctx = ctx.clone();
        let task = tokio::spawn(async move {
            let h = ServiceHandle::new(ServiceId::Dhcp4, serve_ctx.clone());
            let _ = service.serve(&serve_ctx, &h).await;
        });
        wait_for_state(&ctx, ServiceId::Dhcp4, ServiceState::Online).await?;
        Ok(Self {
            ctx,
            handle,
            server_id,
            task,
        })
    }

    /// Sends `bytes` as a client without an address (0.0.0.0:68).
    pub async fn send(&self, bytes: Vec<u8>) {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 68);
        self.handle.inject(bytes, src).await;
    }

    /// The next reply, bounded by [`TEST_TIMEOUT`].
    pub async fn reply(&self) -> Result<MessageV4, Box<dyn Error>> {
        Ok(timeout(TEST_TIMEOUT, self.handle.recv_reply())
            .await?
            .ok_or("reply channel closed")?
            .message()?)
    }

    /// `true` when the server stays silent for `window`.
    pub async fn stays_silent(&self, window: Duration) -> bool {
        timeout(window, self.handle.recv_reply()).await.is_err()
    }

    /// Sends `bytes` and returns the reply.
    pub async fn exchange(&self, bytes: Vec<u8>) -> Result<MessageV4, Box<dyn Error>> {
        self.send(bytes).await;
        self.reply().await
    }

    /// DISCOVER -> OFFER -> REQUEST -> ACK for `mac`; returns the ACK.
    pub async fn acquire(&self, mac: MacAddr) -> Result<MessageV4, Box<dyn Error>> {
        let offer = self
            .exchange(Dhcpv4PacketBuilder::discover(mac).build())
            .await?;
        self.exchange(Dhcpv4PacketBuilder::request(mac, offer.yiaddr(), self.server_id).build())
            .await
    }

    /// Publishes `Shutdown` and waits (bounded) for `serve` to return.
    pub async fn stop(self) -> Result<(), Box<dyn Error>> {
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::Shutdown));
        timeout(TEST_TIMEOUT, self.task).await??;
        Ok(())
    }
}

/// A `DHCPv6` service serving over an inert transport.
pub struct V6Harness {
    pub ctx: LanforgeContext,
    pub handle: Dhcpv6InertHandle,
    /// Where the test client's packets come from.
    pub src: SocketAddr,
    task: JoinHandle<()>,
}

impl V6Harness {
    /// Spawns `serve` and waits until it is `Online`.
    pub async fn start(ctx: LanforgeContext, cfg: Dhcpv6Config) -> Result<Self, Box<dyn Error>> {
        let (handle, transport) = Dhcpv6Transport::inert();
        let mut service = Dhcpv6Service::with_transport(cfg, ctx.clone(), transport);
        let serve_ctx = ctx.clone();
        let task = tokio::spawn(async move {
            let h = ServiceHandle::new(ServiceId::Dhcp6, serve_ctx.clone());
            let _ = service.serve(&serve_ctx, &h).await;
        });
        wait_for_state(&ctx, ServiceId::Dhcp6, ServiceState::Online).await?;
        Ok(Self {
            ctx,
            handle,
            src: "[fe80::5644:a3ff:fe46:c294]:546".parse()?,
            task,
        })
    }

    #[must_use]
    pub fn with_src(mut self, src: SocketAddr) -> Self {
        self.src = src;
        self
    }

    /// Sends `bytes` and returns the server's answer, `None` when there is none in time.
    pub async fn exchange(&self, bytes: Vec<u8>) -> Option<MessageV6> {
        self.handle.inject(bytes, self.src).await;
        let reply = timeout(TEST_TIMEOUT, self.handle.recv_payload())
            .await
            .ok()??;
        MessageV6::decode(&mut Decoder::new(&reply)).ok()
    }

    /// Publishes `Shutdown` and waits (bounded) for `serve` to return.
    pub async fn stop(self) -> Result<(), Box<dyn Error>> {
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::Shutdown));
        timeout(TEST_TIMEOUT, self.task).await??;
        Ok(())
    }
}
