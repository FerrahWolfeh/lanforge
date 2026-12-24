//! The `DHCPv6-PD` client as a supervised service: runs [`PdClient`] on the WAN link and keeps
//! the LAN in line with the lease.
//!
//! The lease is the truth and lives in the context (`DelegatedGuaChanged`) and, for the next
//! run, in the database (`DelegationRecord`). The address on the LAN interface is its effect,
//! put back whenever something removes it.

use super::host::{KernelHost, LanPrefix};
use super::{PdClient, PdLease, PdProblem};
use lanforge_core::bus::{LanforgeEvent, NetworkEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, Condition, DegradedReason, DormantReason, Edge, LanforgeService,
    LossPolicy, RestartPolicy, RuntimeClass, ServiceCommand, ServiceHandle, ServiceId, ServiceSpec,
};
use lanforge_transport::UdpTransport;
use lanforge_types::config::ConfigDomain;
use lanforge_types::network::ipv6_pd::{DelegationLease, DelegationLink, Ipv6PdConfig};
use lanforge_types::network::snapshot::WanSnapshot;
use lanforge_types::system::PppoeSessionState;
use lanforge_types::update::{DelegatedGua, DeviceUpdate};
use std::future::{self, Future};
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{debug, info, warn};

const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const CLIENT_PORT: u16 = 546;
const SERVER_PORT: u16 = 547;
/// One `IA_PD` per client; the DUID already tells clients apart.
const IAID: u32 = 1;
/// Pause before opening the WAN socket again after an error.
const REOPEN_DELAY: Duration = Duration::from_secs(5);
/// How soon a LAN address event is checked. Doubles with each repair up to [`REPAIR_MAX`], so a
/// network manager that insists on removing the address is not fought in a tight loop.
const REPAIR_MIN: Duration = Duration::from_millis(200);
const REPAIR_MAX: Duration = Duration::from_secs(30);
/// Without repairs for this long, the next one is prompt again.
const REPAIR_CALM: Duration = Duration::from_secs(60);
const RETRY_DELAY: Duration = Duration::from_secs(2);
/// Failures in a row to set the LAN address before the prefix is withdrawn: announcing one the
/// router itself does not have only breaks the hosts.
const MAX_FAILURES: u32 = 3;
/// How long the ISP may take to delegate before it shows as a problem.
const ANSWER_TIME: Duration = Duration::from_secs(30);
/// How long a client that starts turned off waits for the WAN, to release what it still holds.
const RELEASE_WAIT: Duration = Duration::from_secs(10);

const PD_DEPS: &[Edge] = &[
    Edge::requires(ServiceId::Interfaces, LossPolicy::Continue),
    Edge::wants(ServiceId::Wan),
];

/// What the service needs from the machine.
pub trait PdHost: Clone + Send + Sync + 'static {
    /// The client socket on the WAN interface `ifname`.
    fn open(&self, ifname: &str) -> Result<UdpTransport, CoreError>;

    /// See [`KernelHost::ensure`].
    fn ensure(
        &self,
        ifindex: u32,
        want: Option<&LanPrefix>,
    ) -> impl Future<Output = Result<usize, String>> + Send;
}

impl PdHost for KernelHost {
    fn open(&self, ifname: &str) -> Result<UdpTransport, CoreError> {
        let addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, CLIENT_PORT));
        Ok(UdpTransport::bind_device(ifname, addr)?)
    }

    async fn ensure(&self, ifindex: u32, want: Option<&LanPrefix>) -> Result<usize, String> {
        Self::ensure(self, ifindex, want)
            .await
            .map_err(|e| e.to_string())
    }
}

/// `DHCPv6-PD` client service.
#[derive(Clone)]
pub struct PdService<H = KernelHost> {
    host: H,
}

impl<H: PdHost> PdService<H> {
    #[must_use]
    pub const fn new(host: H) -> Self {
        Self { host }
    }
}

impl<H: PdHost> LanforgeService for PdService<H> {
    fn spec(&self) -> ServiceSpec {
        ServiceSpec {
            id: ServiceId::Ipv6Pd,
            display_name: "IPv6 Prefix Client",
            runtime: RuntimeClass::Shared,
            restart: RestartPolicy::default(),
            shutdown_timeout: Duration::from_secs(3),
            deps: PD_DEPS,
            condition: Condition {
                sections: &[ConfigDomain::Ipv6Pd, ConfigDomain::Interfaces],
                eval: |ctx| {
                    // Turned off with a lease left (the daemon was down): one run gives it back.
                    if !ctx.get_ipv6_pd_config().enabled && ctx.delegation().lease.is_none() {
                        return Activation::Dormant(DormantReason::disabled("ipv6_pd.enabled"));
                    }
                    ctx.lan_link_wait()
                        .map_or(Activation::Active, Activation::Dormant)
                },
            },
        }
    }
}

impl<H: PdHost> AsyncService for PdService<H> {
    async fn serve(&mut self, ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        let mut config = ctx.config_subscription::<Ipv6PdConfig>();
        let mut wan = ctx.watch_wan();
        let mut net = ctx.bus_ref().subscribe_network();
        let lan = ctx
            .target_ifindex()
            .ok_or_else(|| CoreError::Generic("The LAN interface is not known".to_string()))?;
        let mut run = Run::new(&self.host, ctx, h, lan);
        h.ready();

        let mut buf = [0u8; 1500];
        run.follow_wan(&wan.borrow_and_update().clone());
        if !ctx.get_ipv6_pd_config().enabled {
            let link = async {
                while run.link.is_none() && wan.changed().await.is_ok() {
                    run.follow_wan(&wan.borrow_and_update().clone());
                }
            };
            tokio::select! {
                // Stopped before it is done: the lease stays for the next run to give back.
                _ = h.next_command() => return Ok(()),
                _ = timeout(RELEASE_WAIT, link) => {}
            }
            if !ctx.get_ipv6_pd_config().enabled {
                run.give_back().await;
            }
            h.request_restart();
            return Ok(());
        }
        loop {
            run.step().await;
            let wake = run.next_wake();
            tokio::select! {
                cmd = h.next_command() => match cmd {
                    ServiceCommand::Stop | ServiceCommand::Shutdown => {
                        // Turned off by the admin: give the prefix back. On any other stop the
                        // lease and the address stay, for the next run or until they expire.
                        if !ctx.get_ipv6_pd_config().enabled {
                            run.give_back().await;
                        }
                        return Ok(());
                    }
                    ServiceCommand::Restart => {
                        h.request_restart();
                        return Ok(());
                    }
                    _ => {}
                },
                delta = config.next() => match delta {
                    Some(delta) if !delta.new.enabled => {
                        run.give_back().await;
                        // The supervisor looks at the condition again and finds it off.
                        h.request_restart();
                        return Ok(());
                    }
                    Some(delta) => run.client.set_hint(delta.new.prefix_hint),
                    None => return Ok(()),
                },
                changed = wan.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    run.follow_wan(&wan.borrow_and_update().clone());
                }
                received = receive(run.socket.as_ref(), &mut buf) => match received {
                    Ok(len) => run.client.receive(&buf[..len], Instant::now()),
                    Err(e) => run.socket_failed(&e),
                },
                event = net.recv() => match event {
                    Ok(timed) => {
                        if matches!(timed.event, LanforgeEvent::Network(NetworkEvent::InterfaceUpdated { ifindex }) if ifindex == lan) {
                            run.check_soon();
                        }
                    }
                    Err(RecvError::Lagged(_)) => run.check_soon(),
                    Err(RecvError::Closed) => return Ok(()),
                },
                () = wait_until(wake) => {}
            }
        }
    }
}

async fn receive(socket: Option<&UdpTransport>, buf: &mut [u8]) -> io::Result<usize> {
    match socket {
        Some(socket) => socket.recv(buf).await.map(|(len, _)| len),
        None => future::pending().await,
    }
}

async fn wait_until(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => future::pending().await,
    }
}

/// The WAN link the client runs on.
struct Link {
    id: DelegationLink,
    ifname: String,
    since: Instant,
}

/// One run of the service.
struct Run<'a, H> {
    host: &'a H,
    ctx: &'a LanforgeContext,
    h: &'a ServiceHandle,
    lan: u32,
    client: PdClient,
    link: Option<Link>,
    /// The link of the lease a previous run left, until the first link comes up.
    previous_link: Option<DelegationLink>,
    socket: Option<UdpTransport>,
    open_at: Option<Instant>,
    /// The lease the database has.
    saved: Option<PdLease>,
    /// The address the context has from us, and the lease its lifetimes came from.
    announced: Option<(Ipv6Addr, PdLease)>,
    /// When the LAN is to be compared with the lease.
    check_at: Option<Instant>,
    repair_delay: Duration,
    last_repair: Option<Instant>,
    failures: u32,
    health: Option<&'static str>,
}

impl<'a, H: PdHost> Run<'a, H> {
    fn new(host: &'a H, ctx: &'a LanforgeContext, h: &'a ServiceHandle, lan: u32) -> Self {
        let now = Instant::now();
        let mut record = ctx.delegation();
        if record.duid.is_empty() {
            record.duid = new_duid();
            ctx.set_delegation(record.clone());
        }
        let previous_link = record.lease.as_ref().map(|l| l.link);
        let lease = record
            .lease
            .as_ref()
            .and_then(|l| PdLease::restore(l, now, unix_now()));
        if let Some(lease) = &lease {
            info!(prefix = %lease.prefix, len = lease.prefix_len, "Holding the prefix of the last run");
        } else if record.lease.take().is_some() {
            ctx.set_delegation(record.clone());
        }
        let hint = ctx.get_ipv6_pd_config().prefix_hint;
        Self {
            host,
            ctx,
            h,
            lan,
            client: PdClient::new(record.duid, IAID, Some(hint), lease.clone(), now),
            link: None,
            previous_link,
            socket: None,
            open_at: None,
            saved: lease,
            announced: None,
            // At once: puts a held prefix back, or removes what a failed run left.
            check_at: Some(now),
            repair_delay: REPAIR_MIN,
            last_repair: None,
            failures: 0,
            health: None,
        }
    }

    /// Tells the client which link it has now.
    fn follow_wan(&mut self, wan: &WanSnapshot) {
        let now = Instant::now();
        let id = wan.ifname.as_ref().filter(|_| wan.is_up()).map(|ifname| {
            let session = self
                .ctx
                .pppoe_status()
                .filter(|s| {
                    s.state == PppoeSessionState::Connected && s.interface.as_ref() == Some(ifname)
                })
                .and_then(|s| Some((s.session_id?, s.local_ip)));
            let ifindex = wan.ifindex.unwrap_or(0);
            (ifname, DelegationLink { ifindex, session })
        });
        if id.map(|(_, id)| id) == self.link.as_ref().map(|l| l.id) {
            return;
        }
        self.socket = None;
        self.open_at = None;
        self.link = id.map(|(ifname, id)| Link {
            id,
            ifname: ifname.clone(),
            since: now,
        });
        let Some((_, id)) = id else {
            self.client.link_down();
            return;
        };
        self.open_at = Some(now);
        // Only a PPPoE session is known to be the same after a restart of the daemon.
        if id.session.is_some() && self.previous_link == Some(id) {
            self.client.link_kept(now);
        } else {
            self.client.link_up(now);
        }
        self.previous_link = None;
    }

    /// Does everything due: opens the socket, sends, brings the lease to the LAN.
    async fn step(&mut self) {
        let now = Instant::now();
        if self.open_at.is_some_and(|at| at <= now) {
            self.open(now);
        }
        if let Some(datagram) = self.client.poll(now) {
            self.send(&datagram).await;
        }
        let changed = self.client.lease() != self.saved.as_ref();
        if changed {
            self.save_lease();
        }
        if changed || self.check_at.is_some_and(|at| at <= now) {
            self.sync_lan().await;
        }
        self.report();
    }

    fn next_wake(&self) -> Option<Instant> {
        [self.client.deadline(), self.open_at, self.check_at]
            .into_iter()
            .flatten()
            .min()
    }

    fn open(&mut self, now: Instant) {
        self.open_at = None;
        let Some(link) = &self.link else { return };
        match self.host.open(&link.ifname) {
            Ok(socket) => {
                self.ctx
                    .set_service_transports(ServiceId::Ipv6Pd, vec![socket.metrics_handle()]);
                self.socket = Some(socket);
            }
            Err(e) => {
                warn!(
                    "Cannot open the DHCPv6 client socket on {}: {e}",
                    link.ifname
                );
                self.open_at = Some(now + REOPEN_DELAY);
            }
        }
    }

    fn socket_failed(&mut self, e: &io::Error) {
        debug!("DHCPv6 client socket: {e}; opening it again");
        self.socket = None;
        self.open_at = Some(Instant::now() + REOPEN_DELAY);
    }

    /// A datagram that cannot be sent is lost like any other: the client retransmits. The usual
    /// case is a new session whose link-local address is not there yet.
    async fn send(&self, datagram: &[u8]) {
        let (Some(socket), Some(link)) = (&self.socket, &self.link) else {
            return;
        };
        let group = ALL_DHCP_RELAY_AGENTS_AND_SERVERS;
        let to = SocketAddrV6::new(group, SERVER_PORT, 0, link.id.ifindex);
        if let Err(e) = socket.send(datagram, &to.into()).await {
            debug!("DHCPv6 message not sent on {}: {e}", link.ifname);
        }
    }

    /// Has the lease saved for the next run. A lease only changes on the word of a server, so it
    /// belongs to the link there is now.
    fn save_lease(&mut self) {
        self.saved = self.client.lease().cloned();
        let link = self.link.as_ref().map(|l| l.id);
        let mut record = self.ctx.delegation();
        record.lease = self
            .saved
            .as_ref()
            .zip(link)
            .map(|(lease, link)| lease.save(link, Instant::now(), unix_now()));
        self.ctx.set_delegation(record);
    }

    /// An address on the LAN interface changed: compare it with the lease shortly.
    fn check_soon(&mut self) {
        let now = Instant::now();
        if self.last_repair.is_some_and(|at| now - at > REPAIR_CALM) {
            self.repair_delay = REPAIR_MIN;
        }
        let at = now + self.repair_delay;
        self.check_at = Some(self.check_at.map_or(at, |old| old.min(at)));
    }

    /// Makes the LAN interface match the lease, then tells the rest of the daemon.
    async fn sync_lan(&mut self) {
        let now = Instant::now();
        self.check_at = None;
        let lease = self.client.lease().cloned();
        let result = match (&lease, self.ctx.get_interface_state(self.lan).mac) {
            (None, _) => Ok(None),
            (Some(lease), Some(mac)) => Ok(Some(LanPrefix::new(lease, &mac, now))),
            (Some(_), None) => Err("its MAC address is not known".to_string()),
        };
        let result = match result {
            Ok(want) => {
                let done = self.host.ensure(self.lan, want.as_ref()).await;
                done.map(|changes| (want, changes))
            }
            Err(e) => Err(e),
        };
        match result {
            Ok((want, changes)) => {
                if self.failures > 0 {
                    info!("The LAN interface has the delegated prefix again");
                }
                self.failures = 0;
                let gua = want.map(|w| w.gua);
                let target = gua.map(|g| g.address).zip(lease);
                if target != self.announced {
                    self.announced = target;
                    self.announce(gua);
                } else if changes > 0 && target.is_some() {
                    info!("The delegated prefix was removed from the LAN interface; put back");
                    self.last_repair = Some(now);
                    self.repair_delay = (self.repair_delay * 2).min(REPAIR_MAX);
                }
            }
            Err(e) => {
                self.failures = self.failures.saturating_add(1);
                self.check_at = Some(now + RETRY_DELAY * self.failures.min(15));
                if self.failures == 1 {
                    warn!("Cannot set the delegated prefix on the LAN interface: {e}");
                }
                if self.failures >= MAX_FAILURES && self.announced.take().is_some() {
                    warn!("Withdrawing the delegated prefix from the LAN");
                    self.announce(None);
                }
            }
        }
    }

    fn announce(&self, gua: Option<DelegatedGua>) {
        let _ = self.ctx.apply(DeviceUpdate::DelegatedGuaChanged {
            ifindex: self.lan,
            gua: gua.map(Box::new),
        });
    }

    /// Reports a change of health. A WAN that is down is not this service's problem.
    fn report(&mut self) {
        let waiting = self
            .link
            .as_ref()
            .filter(|_| self.client.lease().is_none())
            .map(|l| l.since.elapsed());
        let health = if self.failures >= MAX_FAILURES {
            Some("cannot set the delegated prefix on the LAN interface")
        } else {
            match (waiting, self.client.problem()) {
                (Some(_), Some(PdProblem::NoPrefixAvailable)) => {
                    Some("the ISP has no IPv6 prefix for this router")
                }
                (Some(_), Some(PdProblem::PrefixTooLong(_))) => {
                    Some("the ISP delegates a prefix longer than /64")
                }
                (Some(waited), None) if waited >= ANSWER_TIME => {
                    Some("the ISP does not answer the request for an IPv6 prefix")
                }
                _ => None,
            }
        };
        if health != self.health {
            self.health = health;
            match health {
                Some(why) => self.h.degraded(DegradedReason::custom(why)),
                None => self.h.recovered(),
            }
        }
    }

    /// The admin turned the client off: Release (once, RFC 8415 §18.2.7), and nothing of ours
    /// stays.
    async fn give_back(&mut self) {
        if self.open_at.is_some() {
            self.open(Instant::now());
        }
        if let Some(release) = self.client.release(Instant::now()) {
            self.send(&release).await;
        }
        self.save_lease();
        self.sync_lan().await;
        // Also what an earlier run announced.
        self.announce(None);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A DUID-UUID (RFC 6355): random, so it needs neither a clock nor a permanent interface.
fn new_duid() -> Vec<u8> {
    let mut uuid: [u8; 16] = rand::random();
    // Version 4, RFC 9562 variant.
    uuid[6] = uuid[6] & 0x0f | 0x40;
    uuid[8] = uuid[8] & 0x3f | 0x80;
    [&[0, 4], &uuid[..]].concat()
}

impl PdLease {
    fn save(&self, link: DelegationLink, now: Instant, saved_at: u64) -> DelegationLease {
        let left = |at: Option<Instant>| at.map(|at| at.saturating_duration_since(now).as_secs());
        DelegationLease {
            server_duid: self.server_duid.clone(),
            prefix: self.prefix,
            prefix_len: self.prefix_len,
            saved_at,
            renew: left(self.renew_at),
            rebind: left(self.rebind_at),
            preferred: left(self.preferred_until),
            valid: left(self.valid_until),
            link,
        }
    }

    /// The saved lease with the time since then taken off; `None` once it expired. A clock that
    /// went back counts as no time at all: a lease never comes back longer than it was.
    fn restore(saved: &DelegationLease, now: Instant, unix_now: u64) -> Option<Self> {
        let elapsed = unix_now.saturating_sub(saved.saved_at);
        let at = |left: Option<u64>| {
            left.map(|left| now + Duration::from_secs(left.saturating_sub(elapsed)))
        };
        if saved.valid.is_some_and(|left| left <= elapsed) {
            return None;
        }
        Some(Self {
            renew_at: at(saved.renew),
            rebind_at: at(saved.rebind),
            preferred_until: at(saved.preferred),
            valid_until: at(saved.valid),
            server_duid: saved.server_duid.clone(),
            prefix: saved.prefix,
            prefix_len: saved.prefix_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{NEW, OLD, named, reply};
    use super::*;
    use dhcproto::v6::{Message, MessageType, OptionCode};
    use dhcproto::{Decodable, Decoder, Encodable};
    use lanforge_core::bus::EventBus;
    use lanforge_core::context::ConfigPatch;
    use lanforge_core::context::state::State;
    use lanforge_transport::InertHandle;
    use lanforge_types::identifiers::MacAddr;
    use lanforge_types::network::snapshot::WanState;
    use lanforge_types::system::{PppoeStatusResponse, ServiceState};
    use lanforge_types::update::InterfaceState;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tokio::time::sleep;

    const LAN: u32 = 2;

    #[derive(Default)]
    struct Kernel {
        lan: Option<LanPrefix>,
        broken: bool,
        wire: Option<InertHandle<SocketAddr>>,
    }

    /// A machine whose kernel is a variable.
    #[derive(Clone, Default)]
    struct TestHost(Arc<Mutex<Kernel>>);

    impl PdHost for TestHost {
        fn open(&self, ifname: &str) -> Result<UdpTransport, CoreError> {
            assert_eq!(ifname, "ppp0");
            let (wire, socket) = UdpTransport::inert();
            self.0.lock().wire = Some(wire);
            Ok(socket)
        }

        fn ensure(
            &self,
            ifindex: u32,
            want: Option<&LanPrefix>,
        ) -> impl Future<Output = Result<usize, String>> + Send {
            assert_eq!(ifindex, LAN);
            let mut kernel = self.0.lock();
            let address = |p: Option<&LanPrefix>| p.map(|p| p.gua.address);
            let changes = usize::from(address(kernel.lan.as_ref()) != address(want));
            let result = if kernel.broken {
                Err("no".to_string())
            } else {
                kernel.lan = want.copied();
                Ok(changes)
            };
            drop(kernel);
            future::ready(result)
        }
    }

    struct Bench {
        ctx: LanforgeContext,
        host: TestHost,
        run: Option<(mpsc::Sender<ServiceCommand>, JoinHandle<()>)>,
    }

    impl Bench {
        fn new() -> Self {
            let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), Some(LAN));
            ctx.hydrate_config(ConfigPatch::new().with_ipv6_pd(Ipv6PdConfig {
                enabled: true,
                ..Ipv6PdConfig::default()
            }));
            let bench = Self {
                ctx,
                host: TestHost::default(),
                run: None,
            };
            bench.kernel_reports(None);
            bench
        }

        fn enable(&self, enabled: bool) {
            self.ctx
                .apply_config(ConfigPatch::new().with_ipv6_pd(Ipv6PdConfig {
                    enabled,
                    ..Ipv6PdConfig::default()
                }));
        }

        /// Whether the supervisor would run the service now.
        fn wanted(&self) -> bool {
            let condition = PdService::new(self.host.clone()).spec().condition;
            matches!(condition.evaluate(&self.ctx), Activation::Active)
        }

        /// The interface observer reads the LAN's addresses.
        fn kernel_reports(&self, gua: Option<Ipv6Addr>) {
            let _ = self.ctx.apply(DeviceUpdate::InterfaceIpsChanged {
                ifindex: LAN,
                state: Box::new(InterfaceState {
                    mac: Some(MacAddr([2, 0, 0, 0, 0, 1])),
                    gua,
                    ..InterfaceState::default()
                }),
            });
        }

        fn start(&mut self) {
            self.host.0.lock().wire = None;
            let (tx, rx) = mpsc::channel(4);
            let ctx = self.ctx.clone();
            let mut service = PdService::new(self.host.clone());
            let task = tokio::spawn(async move {
                let h = ServiceHandle::with_command_channel(ServiceId::Ipv6Pd, ctx.clone(), rx);
                service.serve(&ctx, &h).await.unwrap();
            });
            self.run = Some((tx, task));
        }

        async fn stop(&mut self) {
            let (tx, task) = self.run.take().unwrap();
            tx.send(ServiceCommand::Stop).await.unwrap();
            task.await.unwrap();
        }

        /// A `PPPoE` session with id `session`; 0 is none.
        fn session(&self, session: u16) {
            let up = session != 0;
            self.host.0.lock().wire = None;
            self.ctx.set_pppoe_status(up.then(|| PppoeStatusResponse {
                state: PppoeSessionState::Connected,
                interface: Some("ppp0".to_string()),
                session_id: Some(session),
                ..PppoeStatusResponse::default()
            }));
            self.ctx.set_wan_snapshot(WanSnapshot {
                state: if up { WanState::Up } else { WanState::Down },
                ifindex: up.then(|| u32::from(session)),
                ifname: up.then(|| "ppp0".to_string()),
                ..WanSnapshot::default()
            });
        }

        async fn sent(&self) -> Option<Message> {
            let wire = async {
                loop {
                    // The guard must not live across the await.
                    let wire = self.host.0.lock().wire.clone();
                    match wire {
                        Some(wire) => break wire,
                        None => sleep(Duration::from_millis(1)).await,
                    }
                }
            };
            let sent = async { wire.await.recv_reply().await.expect("a live socket") };
            let (bytes, to) = timeout(Duration::from_secs(20), sent).await.ok()?;
            assert_eq!(to.port(), SERVER_PORT);
            assert_eq!(to.ip(), ALL_DHCP_RELAY_AGENTS_AND_SERVERS);
            Some(Message::decode(&mut Decoder::new(&bytes)).unwrap())
        }

        async fn answer(&self, to: &Message, kind: MessageType, prefix: &'static str) {
            let bytes = reply(to, kind, &[(prefix, 56, 2000, 3000)], None).to_vec();
            let wire = self.host.0.lock().wire.clone().unwrap();
            wire.inject(bytes.unwrap(), "[fe80::1]:547".parse().unwrap())
                .await;
            sleep(Duration::from_millis(1)).await;
        }

        /// Answers a Solicit and the Request that follows with `prefix`.
        async fn delegate(&self, solicit: &Message, prefix: &'static str) {
            assert_eq!(solicit.msg_type(), MessageType::Solicit);
            self.answer(solicit, MessageType::Advertise, prefix).await;
            let request = self.sent().await.expect("a Request");
            assert_eq!(request.msg_type(), MessageType::Request);
            self.answer(&request, MessageType::Reply, prefix).await;
        }

        /// The LAN address as the kernel has it and as the rest of the daemon sees it.
        fn lan(&self) -> (Option<Ipv6Addr>, Option<Ipv6Addr>) {
            let kernel = self.host.0.lock().lan.map(|p| p.gua.address);
            (kernel, self.ctx.get_interface_state(LAN).gua)
        }
    }

    fn both(prefix: &str) -> (Option<Ipv6Addr>, Option<Ipv6Addr>) {
        let net: Ipv6Addr = prefix.parse().unwrap();
        let gua = Some(Ipv6Addr::from(u128::from(net) | 0x0000_00ff_fe00_0001));
        (gua, gua)
    }

    /// The life of a delegation on this router: granted, wiped by a network manager and put back
    /// unnoticed, untouched by a daemon restart on the same session, kept through an outage and
    /// replaced on the next session, given back only when the admin turns the client off.
    #[tokio::test(start_paused = true)]
    async fn the_lan_keeps_its_prefix_until_the_isp_or_the_admin_takes_it() {
        let mut b = Bench::new();
        b.start();
        assert!(b.sent().await.is_none(), "no WAN, no traffic");
        b.session(7);
        let solicit = b.sent().await.expect("a Solicit");
        assert_eq!(named(&solicit), Some((Ipv6Addr::UNSPECIFIED, 56)));
        b.delegate(&solicit, OLD).await;
        assert_eq!(b.lan(), both(OLD));

        // Wiped: put back, and nobody was told the prefix changed.
        let mut net = b.ctx.bus_ref().subscribe_network();
        b.host.0.lock().lan = None;
        b.kernel_reports(None);
        sleep(Duration::from_secs(1)).await;
        assert_eq!(b.lan(), both(OLD));
        while let Ok(ev) = net.try_recv() {
            let changed = matches!(
                ev.event,
                LanforgeEvent::Network(NetworkEvent::PrefixChanged(_))
            );
            assert!(!changed, "{ev:?}");
        }

        // The daemon restarts on the same session: silence until T1.
        b.stop().await;
        assert_eq!(b.lan(), both(OLD), "left for the next run");
        b.start();
        assert!(b.sent().await.is_none());
        assert_eq!(b.lan(), both(OLD));

        // An outage, a restart in it, then a new session with a new prefix.
        b.session(0);
        sleep(Duration::from_secs(60)).await;
        b.stop().await;
        b.start();
        sleep(Duration::from_secs(1)).await;
        assert_eq!(b.lan(), both(OLD), "kept while the WAN is down");
        b.session(8);
        let mut msg = b.sent().await.expect("a question about the old prefix");
        assert_eq!(msg.msg_type(), MessageType::Rebind);
        while msg.msg_type() == MessageType::Rebind {
            msg = b.sent().await.expect("a Solicit");
        }
        b.delegate(&msg, NEW).await;
        assert_eq!(b.lan(), both(NEW));

        // Turned off: while it runs, then while the daemon is down.
        for running in [true, false] {
            if !running {
                b.enable(true);
                b.start();
                let solicit = b.sent().await.expect("a Solicit");
                b.delegate(&solicit, OLD).await;
                assert_eq!(b.lan(), both(OLD));
                b.stop().await;
            }
            b.enable(false);
            assert!(b.wanted(), "there is a lease to give back");
            if !running {
                b.start();
            }
            let release = b.sent().await.expect("a Release");
            assert_eq!(release.msg_type(), MessageType::Release);
            assert!(release.opts().get(OptionCode::ServerId).is_some());
            b.run.take().unwrap().1.await.unwrap();
            assert_eq!(b.lan(), (None, None));
            let record = b.ctx.delegation();
            assert!(record.lease.is_none() && !record.duid.is_empty());
            assert!(!b.wanted());
        }
    }

    /// A prefix the router cannot put on its own interface is not announced to the LAN, and shows
    /// as a problem; both end by themselves.
    #[tokio::test(start_paused = true)]
    async fn a_prefix_the_kernel_refuses_is_withdrawn_until_it_works() {
        let mut b = Bench::new();
        let state = |b: &Bench| b.ctx.get_service_state(ServiceId::Ipv6Pd);
        b.start();
        b.session(7);
        let solicit = b.sent().await.expect("a Solicit");
        b.delegate(&solicit, OLD).await;
        assert_eq!(b.lan(), both(OLD));
        assert_eq!(state(&b), ServiceState::Online);

        *b.host.0.lock() = Kernel {
            broken: true,
            ..Kernel::default()
        };
        b.kernel_reports(None);
        sleep(Duration::from_secs(1)).await;
        assert_eq!(b.lan().1, both(OLD).1, "one failure is no reason");
        sleep(Duration::from_secs(20)).await;
        assert_eq!(b.lan(), (None, None));
        assert_eq!(state(&b), ServiceState::Degraded);

        b.host.0.lock().broken = false;
        sleep(Duration::from_secs(60)).await;
        assert_eq!(b.lan(), both(OLD));
        assert_eq!(state(&b), ServiceState::Online);
    }
}
