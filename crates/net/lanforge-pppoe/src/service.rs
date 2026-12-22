use crate::auth::authenticate;
use crate::backoff::{ReconnectBackoff, SessionEnd};
use crate::config::{PppoeConfig, PppoeCredentials};
use crate::discovery::{DiscoveryResult, PppoeDiscovery, send_padt};
use crate::error::PppoeError;
use crate::handoff::SessionRecord;
use crate::host::{KeptLink, KernelHost, PppoeHost, resolve_parent_iface};
use crate::ipcp::{IpcpNegotiated, negotiate_ipcp};
use crate::keepalive::{Layer, PadtWatch, Renegotiation, Watched, confirm_alive, run_keepalive};
use crate::kernel::KernelSession;
use crate::lcp::{LcpNegotiated, negotiate_lcp};
use crate::session::PppoeSession;
use crate::wan_dns::follow_wan_rdnss;
use lanforge_core::bus::{LanforgeEvent, PppoeEvent, SystemEvent};
use lanforge_core::context::{ConfigSubscription, LanforgeContext};
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, Condition, Edge, LanforgeService, LossPolicy, RestartPolicy,
    RuntimeClass, ServiceCommand, ServiceHandle, ServiceSpec,
};
use lanforge_transport::{ArpProber, Icmp6Transport, PppoeTransport};
use lanforge_types::config::{ChangeImpact, ConfigDomain};
use lanforge_types::events::pppoe::PppoeSessionUp;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::system::{
    DegradedReason, DormantReason, PppoeSessionState, PppoeStatusResponse, ServiceId, ServiceState,
    StateDetail,
};
use std::future::pending;
use std::mem;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, interval, interval_at, sleep, sleep_until};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
struct ActiveSessionMeta {
    wan_mac: MacAddr,
    ac_mac: MacAddr,
    session_id: u16,
    peer_ip: Option<Ipv4Addr>,
}

/// The link an established session runs on, and the record a restart takes it over from.
struct EstablishedLink<'a> {
    interface: &'a str,
    /// The kernel PPP link (`None` with test stand-ins).
    kernel: Option<&'a KernelSession>,
    record: SessionRecord,
}

/// Whether a teardown tells the concentrator (PADT).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Padt {
    Send,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SystemInterrupt {
    Shutdown,
    ConfigUpdated,
    ConfigDisabled,
}

/// Admin stop/restart arrive as `ServiceCommand`s from the supervisor (`h.next_command()`),
/// never from the bus; only the daemon-wide shutdown is observed here.
pub(crate) const fn classify_system_event(event: &LanforgeEvent) -> Option<SystemInterrupt> {
    match event {
        LanforgeEvent::System(SystemEvent::Shutdown) => Some(SystemInterrupt::Shutdown),
        _ => None,
    }
}

/// Jitter factor for reconnect delays, uniform in `[0.8, 1.2]`.
fn reconnect_jitter() -> f64 {
    0.4f64.mul_add(rand::random::<f64>(), 0.8)
}

/// How long the concentrator may keep a session after our PADT and hand its ID out again: the
/// owner's MX204 BNG released it between 2.9 s and 6.0 s after the PADT (box logs). No discovery
/// starts sooner than this after a PADT.
const PADT_RELEASE: Duration = Duration::from_secs(6);

/// While no concentrator answers at all, the service only polls with a single PADI this often
/// (no full attempts, no backoff), so the session returns within seconds of the WAN (fibre, OLT,
/// BNG) coming back. A PADI creates no session, so this is not the reconnect cycling the backoff
/// protects the ISP from.
const PADO_PROBE_INTERVAL: Duration = Duration::from_secs(20);

/// While the WAN has no carrier, link changes wake the wait; this re-check (and reminder log)
/// only covers a change the interfaces snapshot might not carry.
const CARRIER_RECHECK: Duration = Duration::from_secs(30);

/// Sends a probe every [`PADO_PROBE_INTERVAL`] and returns once a concentrator answers.
async fn probe_until_pado(discovery: &PppoeDiscovery, transport: &PppoeTransport) {
    loop {
        sleep(PADO_PROBE_INTERVAL).await;
        match discovery.probe(transport).await {
            Ok(true) => return,
            Ok(false) => debug!("PADO probe: still no concentrator"),
            Err(e) => debug!(error = %e, "PADO probe could not be sent"),
        }
    }
}

const PPPOE_DEPS: &[Edge] = &[Edge::requires(ServiceId::Interfaces, LossPolicy::Continue)];

pub struct PppoeService<H: PppoeHost = KernelHost> {
    cfg: PppoeConfig,
    transport: Option<PppoeTransport>,
    ctx: LanforgeContext,
    backoff: ReconnectBackoff,
    active_session: Option<ActiveSessionMeta>,
    connected_at: Option<Instant>,
    /// Uptime of the session that just ended, `None` if it never came up.
    last_uptime: Option<Duration>,
    /// `SessionUp` was published and its `SessionDown` not yet: consumers pair the two.
    announced: bool,
    /// Handle of the current `serve`; states go through it so the supervisor node (followed by
    /// `wan`) sees them. `None` outside `serve` (direct calls in tests).
    handle: Option<ServiceHandle>,
    prober: Option<ArpProber>,
    terminal_status: Option<(bool, Option<MacAddr>, Option<u32>)>,
    config_sub: ConfigSubscription<PppoeConfig>,
    /// Injected RA listener for the session link (tests); live sessions bind one on the PPP
    /// interface once it exists.
    wan_ra: Option<Icmp6Transport>,
    /// Interface lookup, link state and the kernel side of the PPP link.
    host: H,
    /// (AC MAC, session ID) the concentrator left half-open: LCP opened, no CHAP Challenge.
    /// Handed out again by the next discovery, it is terminated instead of negotiated.
    stale_session: Option<(MacAddr, u16)>,
    /// When this process last sent a PADT ([`PADT_RELEASE`]).
    last_padt: Option<Instant>,
    /// The live session is also held by a keeper that outlives the process
    /// ([`PppoeHost::keep_session`]): a daemon restart leaves it up for the next instance.
    kept: bool,
}

impl PppoeService<KernelHost> {
    /// The production service: `PPPoE` over the kernel's `ppp_generic`.
    #[must_use]
    pub fn new(mut cfg: PppoeConfig, ctx: LanforgeContext) -> Self {
        if let Some(dynamic_cfg) = ctx.get_pppoe_config() {
            cfg = dynamic_cfg;
        }
        let mut config_sub = ctx.config_subscription::<PppoeConfig>();
        config_sub.mark_applied(Arc::new(cfg.clone()));
        Self {
            backoff: ReconnectBackoff::new(Duration::from_secs(cfg.reconnect_delay_secs)),
            cfg,
            transport: None,
            ctx,
            active_session: None,
            connected_at: None,
            last_uptime: None,
            announced: false,
            handle: None,
            prober: None,
            terminal_status: None,
            config_sub,
            wan_ra: None,
            host: KernelHost,
            stale_session: None,
            last_padt: None,
            kept: false,
        }
    }
}

impl<H: PppoeHost> PppoeService<H> {
    /// Static identifier for the service.
    pub const SERVICE_ID: ServiceId = ServiceId::Pppoe;

    /// A service on an injected transport and host (rootless tests use in-memory ones).
    #[must_use]
    pub fn with_host(
        mut cfg: PppoeConfig,
        ctx: LanforgeContext,
        transport: PppoeTransport,
        host: H,
    ) -> Self {
        if let Some(dynamic_cfg) = ctx.get_pppoe_config() {
            cfg = dynamic_cfg;
        }
        let mut config_sub = ctx.config_subscription::<PppoeConfig>();
        config_sub.mark_applied(Arc::new(cfg.clone()));
        Self {
            backoff: ReconnectBackoff::new(Duration::from_secs(cfg.reconnect_delay_secs)),
            cfg,
            transport: Some(transport),
            ctx,
            active_session: None,
            connected_at: None,
            last_uptime: None,
            announced: false,
            handle: None,
            prober: None,
            terminal_status: None,
            config_sub,
            wan_ra: None,
            host,
            stale_session: None,
            last_padt: None,
            kept: false,
        }
    }

    fn apply_hot_config(&mut self, new_cfg: &PppoeConfig) {
        self.cfg.lcp_echo_interval_secs = new_cfg.lcp_echo_interval_secs;
        self.cfg.lcp_echo_max_failures = new_cfg.lcp_echo_max_failures;
        self.cfg.reconnect_delay_secs = new_cfg.reconnect_delay_secs;
        self.backoff
            .set_base(Duration::from_secs(new_cfg.reconnect_delay_secs));
        self.cfg.send_padt_on_shutdown = new_cfg.send_padt_on_shutdown;
        self.cfg.discovery_padi_retries = new_cfg.discovery_padi_retries;
        self.cfg.discovery_padi_timeout_secs = new_cfg.discovery_padi_timeout_secs;
        self.cfg.terminal_probe.clone_from(&new_cfg.terminal_probe);
        self.cfg.nftables.clone_from(&new_cfg.nftables);
    }

    /// Waits `delay` before the next attempt. Returns `false` when the service must exit instead.
    /// An admin restart or a reconnect-level config change ends the wait early (no pacing for
    /// explicit requests); a lagged bus never does.
    /// With `probe_wan` (the last attempt got no PADO at all) the wait has no deadline: it ends
    /// when a concentrator answers a probe ([`PADO_PROBE_INTERVAL`]). Without a probe (no WAN
    /// interface or socket) it falls back to `delay`.
    async fn wait_before_reconnect(
        &mut self,
        h: &ServiceHandle,
        delay: Duration,
        probe_wan: bool,
    ) -> bool {
        let mut sys_rx = self.ctx.bus_ref().subscribe_system();
        let probe = if probe_wan { self.pado_probe() } else { None };
        let wake = probe.is_none().then(|| Instant::now() + delay);
        let wan_back = async {
            match &probe {
                Some((discovery, transport)) => probe_until_pado(discovery, transport).await,
                None => pending().await,
            }
        };
        tokio::pin!(wan_back);
        loop {
            tokio::select! {
                () = async {
                    match wake {
                        Some(at) => sleep_until(at).await,
                        None => pending().await,
                    }
                } => return true,
                () = &mut wan_back => {
                    info!(
                        wan_iface = %self.cfg.wan_iface,
                        "A concentrator answers again (PADO); reconnecting now"
                    );
                    return true;
                }
                event_res = sys_rx.recv() => match event_res {
                    Ok(timed)
                        if classify_system_event(&timed.event) == Some(SystemInterrupt::Shutdown) =>
                    {
                        info!("PPPoE service received shutdown during reconnect delay");
                        return false;
                    }
                    Err(RecvError::Closed) => return false,
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                },
                delta_opt = self.config_sub.next() => {
                    let Some(delta) = delta_opt else { return false };
                    match delta.impact {
                        ChangeImpact::Hot => {
                            info!("PPPoE service received hot config update during reconnect delay");
                            self.apply_hot_config(&delta.new);
                        }
                        ChangeImpact::Reconnect | ChangeImpact::Rebind => {
                            info!("PPPoE config changed during reconnect delay, retrying immediately");
                            self.cfg = (*delta.new).clone();
                            self.backoff.reset();
                            return self.cfg.enabled;
                        }
                        ChangeImpact::None => {}
                    }
                }
                cmd = h.next_command() => match cmd {
                    ServiceCommand::Stop | ServiceCommand::Shutdown => {
                        info!("PPPoE service received stop/shutdown during reconnect delay");
                        return false;
                    }
                    ServiceCommand::Restart => {
                        info!("PPPoE service received restart during reconnect delay, retrying immediately");
                        self.backoff.reset();
                        return true;
                    }
                    _ => {}
                },
            }
        }
    }

    /// The discovery that probes for a concentrator during the reconnect wait, `None` when the
    /// WAN interface or its socket is not there (the next attempt reports that).
    fn pado_probe(&mut self) -> Option<(PppoeDiscovery, PppoeTransport)> {
        let (ifindex, mac) = self.get_interface_details().ok()?;
        let transport = self.discovery_transport(ifindex).ok()?;
        let discovery = PppoeDiscovery::new(
            ifindex,
            mac,
            1,
            self.cfg.discovery_padi_timeout_secs,
            self.cfg.service_name.clone(),
            self.cfg.ac_name.clone(),
        );
        Some((discovery, transport))
    }

    /// Settles the service for daemon readiness without a session. WAN readiness is the physical
    /// path to the modem/terminal; the ISP session must never hold back the LAN services (or
    /// systemd's start timeout kills the whole daemon). A live session is left as is.
    fn settle_degraded(&self, why: DegradedReason) {
        if self.ctx.get_service_state(Self::SERVICE_ID) == ServiceState::Online {
            return;
        }
        if let Some(h) = &self.handle {
            h.degraded(why);
            return;
        }
        self.ctx
            .set_service_state(Self::SERVICE_ID, ServiceState::Degraded);
        self.ctx
            .set_service_detail(Self::SERVICE_ID, Some(StateDetail::Degraded(why)));
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::ServiceReady {
                id: Self::SERVICE_ID,
            }));
    }

    #[must_use]
    pub fn with_prober(mut self, prober: ArpProber) -> Self {
        self.prober = Some(prober);
        self
    }

    /// Injects the listener for the Router Advertisements on the session link (rootless tests).
    #[must_use]
    pub fn with_wan_ra_transport(mut self, ra: Icmp6Transport) -> Self {
        self.wan_ra = Some(ra);
        self
    }

    /// The RA listener for `interface` (the PPP link just brought up): the injected one, else a
    /// passive raw socket. Without one the session runs on, with IPCP's IPv4 resolvers only.
    fn wan_ra_listener(&self, interface: &str) -> Option<Icmp6Transport> {
        if let Some(ra) = &self.wan_ra {
            return Some(ra.clone());
        }
        self.host.ra_listener(interface)
    }

    /// The end of the service (stop, shutdown): the PADT follows `send_padt_on_shutdown`.
    async fn teardown_active_session(&mut self, reason: String) {
        let padt = if self.config_sub.current().send_padt_on_shutdown {
            Padt::Send
        } else {
            Padt::Skip
        };
        self.teardown_session(reason, padt).await;
    }

    /// Idempotent: PADT once per negotiated session, `SessionDown` once per `SessionUp`.
    /// `padt` is `Skip` when the concentrator already ended the session, or on a stop with
    /// `send_padt_on_shutdown` off. Every other end (a bounce, a stale or failed session) tells
    /// the concentrator, or it keeps a session the next discovery runs into.
    /// Runtime settings changed during the session (PADT on stop, reconnect pacing) rule its end;
    /// the identity fields are left alone, the session's link is still the one to deconfigure.
    ///
    /// A kept session outlives a daemon restart ([`LanforgeContext::is_restarting`]): no PADT, no
    /// `SessionDown`, the next instance takes it over. Every other end lets the keeper go.
    async fn teardown_session(&mut self, reason: String, padt: Padt) {
        let latest = self.config_sub.current();
        self.apply_hot_config(&latest);
        let had_session = mem::take(&mut self.announced);
        let session_meta = self.active_session.take();
        self.connected_at = None;
        let kept = mem::take(&mut self.kept);
        if kept && !self.ctx.is_running() && self.ctx.is_restarting() {
            info!(
                session_id = session_meta.as_ref().map(|m| m.session_id),
                "Daemon restarting: leaving the PPPoE session up for the next instance (no PADT)"
            );
            return;
        }
        if let Some(ref meta) = session_meta
            && padt == Padt::Send
            && let Some(ref transport) = self.transport
        {
            info!(
                wan_iface = %self.cfg.wan_iface,
                session_id = meta.session_id,
                "Sending PPPoE PADT frame during session teardown"
            );
            let _ = send_padt(
                transport,
                &self.cfg.wan_iface,
                meta.wan_mac,
                meta.ac_mac,
                meta.session_id,
            )
            .await;
            self.last_padt = Some(Instant::now());
        }
        if kept {
            self.host.release_session();
        }

        self.ctx.set_pppoe_status(None);

        if had_session {
            warn!(
                wan_iface = %self.cfg.wan_iface,
                reason = %reason,
                "PPPoE session disconnected, publishing SessionDown"
            );
            let _ = self
                .ctx
                .bus()
                .publish(LanforgeEvent::Pppoe(PppoeEvent::SessionDown { reason }));
        }
    }

    fn get_interface_details(&self) -> Result<(u32, MacAddr), PppoeError> {
        if let Some(details) = self.host.interface(&self.cfg.wan_iface) {
            return Ok(details);
        }
        Err(PppoeError::NegotiationFailed(format!(
            "Interface {} not found or has no MAC address",
            self.cfg.wan_iface
        )))
    }

    async fn perform_discovery(
        &mut self,
        ifindex: u32,
        mac: MacAddr,
        transport: &PppoeTransport,
    ) -> Result<DiscoveryResult, PppoeError> {
        info!(wan_iface = %self.cfg.wan_iface, "Starting PPPoE discovery");
        let discovery = PppoeDiscovery::new(
            ifindex,
            mac,
            self.cfg.discovery_padi_retries,
            self.cfg.discovery_padi_timeout_secs,
            self.cfg.service_name.clone(),
            self.cfg.ac_name.clone(),
        );
        let disc_res = discovery.run_with_transport(transport).await?;
        self.active_session = Some(ActiveSessionMeta {
            wan_mac: mac,
            ac_mac: disc_res.ac_mac,
            session_id: disc_res.session_id,
            peer_ip: None,
        });
        info!(
            ac_mac = %disc_res.ac_mac,
            ac_name = disc_res.ac_name.as_deref().unwrap_or("unknown"),
            session_id = disc_res.session_id,
            "PPPoE discovery complete"
        );
        Ok(disc_res)
    }

    async fn negotiate_session(
        &self,
        disc_res: &DiscoveryResult,
        mac: MacAddr,
        transport: &PppoeTransport,
    ) -> Result<(PppoeSession, LcpNegotiated, IpcpNegotiated), PppoeError> {
        let session = PppoeSession::connect(
            transport.clone(),
            &self.cfg.wan_iface,
            disc_res.ac_mac,
            disc_res.session_id,
        )?;

        debug!(wan_iface = %self.cfg.wan_iface, "Negotiating LCP");
        let lcp_res = negotiate_lcp(&session, self.cfg.mru, self.cfg.auth, None).await?;
        debug!(
            wan_iface = %self.cfg.wan_iface,
            mru = lcp_res.mru,
            auth = ?lcp_res.auth_method,
            "LCP negotiation succeeded"
        );

        self.authenticate_session(&session, &lcp_res).await?;

        debug!(wan_iface = %self.cfg.wan_iface, "Negotiating IPCP and IPv6CP");
        let ipcp_res = negotiate_ipcp(&session, mac, lcp_res.local_magic, None).await?;
        debug!(
            wan_iface = %self.cfg.wan_iface,
            ipv4 = ?ipcp_res.local_ip,
            peer = ?ipcp_res.peer_ip,
            dns_count = ipcp_res.dns.len(),
            ipv6_link_local = ipcp_res.local_v6_ll.is_some(),
            "IPCP negotiation succeeded"
        );

        Ok((session, lcp_res, ipcp_res))
    }

    /// Authenticates with the method LCP agreed on; a failure is published as `AuthFailed`.
    async fn authenticate_session(
        &self,
        session: &PppoeSession,
        lcp: &LcpNegotiated,
    ) -> Result<(), PppoeError> {
        debug!(wan_iface = %self.cfg.wan_iface, auth = ?lcp.auth_method, "Authenticating PPPoE session");
        let creds = PppoeCredentials {
            username: self.cfg.username.clone(),
            password: self.cfg.password.clone(),
            auth: lcp.auth_method,
        };
        if let Err(e) = authenticate(session, &creds, lcp).await {
            let _ = self
                .ctx
                .bus()
                .publish(LanforgeEvent::Pppoe(PppoeEvent::AuthFailed {
                    reason: e.to_string(),
                }));
            return Err(e);
        }
        debug!(wan_iface = %self.cfg.wan_iface, "PPPoE authentication succeeded");
        Ok(())
    }

    /// Renegotiates the opened link in place after the peer's Configure-Request (RFC 1661 §4.3,
    /// Opened + RCR: This-Layer-Down, then negotiation again). From LCP, authentication and the
    /// NCPs follow (§3.2); from an NCP, only the NCPs. The session, its PPP unit and interface
    /// stay: tearing them down would cost a new session and a new delegated prefix.
    async fn renegotiate(
        &self,
        session: &PppoeSession,
        renegotiation: &Renegotiation,
        lcp: &LcpNegotiated,
        wan_mac: MacAddr,
    ) -> Result<(LcpNegotiated, IpcpNegotiated), PppoeError> {
        info!(layer = ?renegotiation.layer, "Peer renegotiating the link; renegotiating in place on the same session");
        self.publish_session_state(PppoeSessionState::Authenticating, None);
        let request = Some(renegotiation.request.as_slice());
        let (lcp, ncp_request) = match renegotiation.layer {
            Layer::Lcp => {
                let lcp = negotiate_lcp(session, self.cfg.mru, self.cfg.auth, request).await?;
                self.authenticate_session(session, &lcp).await?;
                (lcp, None)
            }
            Layer::Ncp => (lcp.clone(), request),
        };
        let ipcp = negotiate_ipcp(session, wan_mac, lcp.local_magic, ncp_request).await?;
        info!(
            mru = lcp.mru,
            ipv4 = ?ipcp.local_ip,
            peer = ?ipcp.peer_ip,
            ipv6_link_local = ?ipcp.local_v6_ll,
            "PPPoE link renegotiated in place"
        );
        Ok((lcp, ipcp))
    }

    /// Publishes the session up since `connected_at` (earlier than now for a session taken over).
    fn announce_session(
        &mut self,
        interface_name: &str,
        disc_res: &DiscoveryResult,
        lcp_res: &LcpNegotiated,
        ipcp_res: &IpcpNegotiated,
        connected_at: Instant,
    ) {
        self.publish_connected(interface_name, disc_res, lcp_res, ipcp_res, connected_at);

        let session_up = PppoeSessionUp {
            interface: interface_name.to_string(),
            ipv4: ipcp_res.local_ip,
            ipv4_peer: ipcp_res.peer_ip,
            dns: ipcp_res.dns.to_vec(),
            ipv6_link_local: ipcp_res.local_v6_ll.is_some(),
            mru: lcp_res.mru,
            session_id: disc_res.session_id,
            ac_mac: Some(disc_res.ac_mac),
            ac_name: disc_res.ac_name.clone(),
        };

        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::Pppoe(PppoeEvent::SessionUp(Box::new(
                session_up,
            ))));
        if let Some(h) = &self.handle {
            h.ready();
            return;
        }
        self.ctx
            .set_service_state(Self::SERVICE_ID, ServiceState::Online);
        self.ctx.set_service_detail(Self::SERVICE_ID, None);
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::ServiceReady {
                id: Self::SERVICE_ID,
            }));
    }

    /// The Connected status of the session (no event: [`Self::announce_session`] announces it).
    fn publish_connected(
        &mut self,
        interface_name: &str,
        disc_res: &DiscoveryResult,
        lcp_res: &LcpNegotiated,
        ipcp_res: &IpcpNegotiated,
        connected_at: Instant,
    ) {
        let (terminal_reachable, terminal_mac, terminal_rtt_us) = self
            .terminal_status
            .map_or((None, None, None), |(r, m, rtt)| (Some(r), m, rtt));

        let pppoe_status = PppoeStatusResponse {
            enabled: true,
            state: PppoeSessionState::Connected,
            interface: Some(interface_name.to_string()),
            wan_iface: Some(self.cfg.wan_iface.clone()),
            local_ip: ipcp_res.local_ip,
            peer_ip: ipcp_res.peer_ip,
            ac_mac: Some(disc_res.ac_mac),
            ac_name: disc_res.ac_name.clone(),
            session_id: Some(disc_res.session_id),
            mru: Some(lcp_res.mru),
            dns_servers: ipcp_res.dns.to_vec(),
            uptime_secs: Some(connected_at.elapsed().as_secs()),
            reconnect_attempts: self.backoff.failures(),
            last_error: None,
            auth: Some(lcp_res.auth_method),
            terminal_reachable,
            terminal_mac,
            terminal_rtt_us,
            connected_at: Some(connected_at.into_std()),
        };

        self.ctx.set_pppoe_status(Some(pppoe_status));
        self.connected_at = Some(connected_at);
        self.announced = true;
    }

    pub fn publish_session_state(&self, state: PppoeSessionState, last_error: Option<String>) {
        let (terminal_reachable, terminal_mac, terminal_rtt_us) = self
            .terminal_status
            .map_or((None, None, None), |(r, m, rtt)| (Some(r), m, rtt));

        let pppoe_status = PppoeStatusResponse {
            enabled: true,
            state,
            interface: None,
            wan_iface: Some(self.cfg.wan_iface.clone()),
            local_ip: None,
            peer_ip: None,
            ac_mac: None,
            ac_name: None,
            session_id: None,
            mru: Some(self.cfg.mru),
            dns_servers: Vec::new(),
            uptime_secs: None,
            reconnect_attempts: self.backoff.failures(),
            last_error,
            auth: Some(self.cfg.auth),
            terminal_reachable,
            terminal_mac,
            terminal_rtt_us,
            connected_at: None,
        };

        self.ctx.set_pppoe_status(Some(pppoe_status));
    }

    async fn wait_for_carrier(&mut self) -> Result<(), PppoeError> {
        // Subscribed before the first look, so a carrier arriving in between still wakes us.
        let mut links = self.ctx.watch_interfaces();
        links.borrow_and_update();
        if self.host.carrier(&self.cfg.wan_iface) == Some(true) {
            info!(
                wan_iface = %self.cfg.wan_iface,
                "Physical carrier detected on WAN interface (link UP)"
            );
            return Ok(());
        }

        warn!(
            wan_iface = %self.cfg.wan_iface,
            "No physical carrier detected on WAN interface (cable disconnected or terminal power off), waiting for link UP..."
        );
        self.publish_session_state(
            PppoeSessionState::WaitingForCarrier,
            Some("No physical carrier detected (cable disconnected or power off)".into()),
        );
        self.settle_degraded(DegradedReason::custom("no carrier on the WAN interface"));

        let mut bus_rx = self.ctx.bus_ref().subscribe_system();
        let started = Instant::now();
        let mut recheck = interval_at(started + CARRIER_RECHECK, CARRIER_RECHECK);

        loop {
            if !self.ctx.is_running() {
                return Err(PppoeError::NegotiationFailed(
                    "Daemon shutdown while waiting for carrier".into(),
                ));
            }

            tokio::select! {
                delta_opt = self.config_sub.next() => {
                    let Some(delta) = delta_opt else {
                        return Err(PppoeError::NegotiationFailed("Shutdown received".into()));
                    };
                    if !delta.new.enabled {
                        return Err(PppoeError::ConfigDisabled);
                    }
                    match delta.impact {
                        ChangeImpact::None => {}
                        ChangeImpact::Hot => {
                            self.apply_hot_config(&delta.new);
                        }
                        ChangeImpact::Reconnect | ChangeImpact::Rebind => {
                            info!(wan_iface = %self.cfg.wan_iface, "Carrier wait interrupted by configuration update");
                            self.cfg = (*delta.new).clone();
                            return Err(PppoeError::ConfigChanged);
                        }
                    }
                }
                Ok(()) = links.changed() => {
                    links.borrow_and_update();
                    if self.carrier_back(started) {
                        return Ok(());
                    }
                }
                _ = recheck.tick() => {
                    if self.carrier_back(started) {
                        return Ok(());
                    }
                    warn!(
                        wan_iface = %self.cfg.wan_iface,
                        waited_secs = started.elapsed().as_secs(),
                        "Still waiting for physical carrier on WAN interface..."
                    );
                }
                res = bus_rx.recv() => {
                    // A closed bus means the daemon is going away; a lagged one only missed events.
                    let shutdown = match res {
                        Ok(event) => classify_system_event(&event.event) == Some(SystemInterrupt::Shutdown),
                        Err(RecvError::Closed) => true,
                        Err(RecvError::Lagged(_)) => false,
                    };
                    if shutdown {
                        debug!(wan_iface = %self.cfg.wan_iface, "Carrier wait interrupted by daemon shutdown");
                        return Err(PppoeError::NegotiationFailed("Shutdown received".into()));
                    }
                }
            }
        }
    }

    /// Whether the WAN carrier is back; a re-plugged cable resets the reconnect backoff.
    fn carrier_back(&mut self, waiting_since: Instant) -> bool {
        if self.host.carrier(&self.cfg.wan_iface) != Some(true) {
            return false;
        }
        info!(
            wan_iface = %self.cfg.wan_iface,
            waited_secs = waiting_since.elapsed().as_secs(),
            "Physical carrier detected on WAN interface (link UP), proceeding to PPPoE discovery"
        );
        // A re-plugged cable is a new situation, not one more failure.
        self.backoff.reset();
        true
    }

    #[allow(clippy::too_many_lines)]
    async fn wait_for_terminal(&mut self) -> Result<Option<ArpProber>, PppoeError> {
        if !self.cfg.terminal_probe.enabled {
            return Ok(None);
        }

        let probe_iface_name = self
            .cfg
            .terminal_probe
            .iface
            .as_deref()
            .unwrap_or_else(|| resolve_parent_iface(&self.cfg.wan_iface));

        let prober = if let Some(p) = self.prober.clone() {
            p
        } else {
            let Some((probe_ifindex, probe_mac)) = self.host.interface(probe_iface_name) else {
                warn!(
                    target_ip = %self.cfg.terminal_probe.target_ip,
                    probe_iface = %probe_iface_name,
                    "Probe interface not found for terminal probe; proceeding to PPPoE discovery without probe"
                );
                return Ok(None);
            };

            match ArpProber::bind(probe_ifindex, probe_mac.0) {
                Ok(p) => p,
                Err(e) => {
                    warn!(
                        error = %e,
                        probe_iface = %probe_iface_name,
                        "Failed to bind raw ARP prober socket; proceeding to PPPoE discovery without probe"
                    );
                    return Ok(None);
                }
            }
        };

        let target_ip = self.cfg.terminal_probe.target_ip;
        let sender_ip = self.cfg.terminal_probe.sender_ip;
        let probe_timeout = Duration::from_millis(self.cfg.terminal_probe.timeout_ms);

        info!(
            target_ip = %target_ip,
            sender_ip = ?sender_ip,
            probe_iface = %probe_iface_name,
            timeout_ms = self.cfg.terminal_probe.timeout_ms,
            "Probing GPON ONT / modem underlay via Layer 2 ARP"
        );

        match prober.probe(target_ip, sender_ip, probe_timeout).await {
            Ok(Some(reply)) => {
                let rtt_us = u32::try_from(reply.rtt.as_micros()).unwrap_or(u32::MAX);
                let terminal_mac = MacAddr(reply.mac);
                info!(
                    target_ip = %target_ip,
                    mac = %terminal_mac,
                    rtt_us,
                    "Terminal (GPON ONT/modem) is reachable via Layer 2 ARP"
                );
                self.terminal_status = Some((true, Some(terminal_mac), Some(rtt_us)));
                return Ok(Some(prober));
            }
            Ok(None) => {
                warn!(
                    target_ip = %target_ip,
                    timeout_ms = self.cfg.terminal_probe.timeout_ms,
                    "Terminal did not answer initial ARP probe"
                );
            }
            Err(e) => {
                warn!(
                    target_ip = %target_ip,
                    error = %e,
                    "ARP probe execution error on initial check"
                );
            }
        }

        if self.cfg.terminal_probe.max_wait_secs == 0 {
            warn!(
                target_ip = %target_ip,
                "Soft-gate max_wait_secs is 0; proceeding with PPPoE discovery immediately"
            );
            self.terminal_status = Some((false, None, None));
            return Ok(Some(prober));
        }

        self.terminal_status = Some((false, None, None));
        self.publish_session_state(
            PppoeSessionState::WaitingForTerminal,
            Some(format!("Waiting for terminal ({target_ip})")),
        );

        warn!(
            target_ip = %target_ip,
            max_wait_secs = self.cfg.terminal_probe.max_wait_secs,
            poll_interval_secs = self.cfg.terminal_probe.poll_interval_secs,
            "Waiting for terminal to respond before dialing PPPoE (soft gate)..."
        );

        let mut bus_rx = self.ctx.bus_ref().subscribe_system();
        let poll_duration = Duration::from_secs(self.cfg.terminal_probe.poll_interval_secs.max(1));
        let mut poll_timer = interval(poll_duration);
        poll_timer.tick().await;
        let start = Instant::now();
        let deadline = Duration::from_secs(self.cfg.terminal_probe.max_wait_secs);

        loop {
            if !self.ctx.is_running() {
                return Err(PppoeError::NegotiationFailed(
                    "Daemon shutdown while waiting for terminal".into(),
                ));
            }

            tokio::select! {
                delta_opt = self.config_sub.next() => {
                    let Some(delta) = delta_opt else {
                        return Err(PppoeError::NegotiationFailed("Shutdown received".into()));
                    };
                    if !delta.new.enabled {
                        return Err(PppoeError::ConfigDisabled);
                    }
                    match delta.impact {
                        ChangeImpact::None => {}
                        ChangeImpact::Hot => {
                            self.apply_hot_config(&delta.new);
                        }
                        ChangeImpact::Reconnect | ChangeImpact::Rebind => {
                            info!(wan_iface = %self.cfg.wan_iface, "Terminal wait interrupted by configuration update");
                            self.cfg = (*delta.new).clone();
                            return Err(PppoeError::ConfigChanged);
                        }
                    }
                }
                _ = poll_timer.tick() => {
                    if start.elapsed() >= deadline {
                        warn!(
                            target_ip = %target_ip,
                            waited_secs = start.elapsed().as_secs(),
                            "Soft gate deadline expired without reply from terminal; proceeding with PPPoE discovery anyway"
                        );
                        return Ok(Some(prober));
                    }

                    match prober.probe(target_ip, sender_ip, probe_timeout).await {
                        Ok(Some(reply)) => {
                            let rtt_us = u32::try_from(reply.rtt.as_micros()).unwrap_or(u32::MAX);
                            let terminal_mac = MacAddr(reply.mac);
                            info!(
                                target_ip = %target_ip,
                                mac = %terminal_mac,
                                rtt_us,
                                waited_secs = start.elapsed().as_secs(),
                                "Terminal responded to ARP probe; proceeding to PPPoE discovery"
                            );
                            self.terminal_status = Some((true, Some(terminal_mac), Some(rtt_us)));
                            return Ok(Some(prober));
                        }
                        Ok(None) => {
                            debug!(
                                target_ip = %target_ip,
                                waited_secs = start.elapsed().as_secs(),
                                "Terminal still not responding to ARP probe..."
                            );
                        }
                        Err(e) => {
                            debug!(
                                target_ip = %target_ip,
                                error = %e,
                                "ARP probe poll error"
                            );
                        }
                    }
                }
                res = bus_rx.recv() => {
                    // A closed bus means the daemon is going away; a lagged one only missed events.
                    let shutdown = match res {
                        Ok(event) => classify_system_event(&event.event) == Some(SystemInterrupt::Shutdown),
                        Err(RecvError::Closed) => true,
                        Err(RecvError::Lagged(_)) => false,
                    };
                    if shutdown {
                        debug!(wan_iface = %self.cfg.wan_iface, "Terminal wait interrupted by daemon shutdown");
                        return Err(PppoeError::NegotiationFailed("Shutdown received".into()));
                    }
                }
            }
        }
    }

    /// The discovery transport bound to `ifindex` (rebinding the existing one keeps its metrics).
    fn discovery_transport(&mut self, ifindex: u32) -> Result<PppoeTransport, PppoeError> {
        let transport = if let Some(t) = &self.transport {
            t.bind_discovery(ifindex)
                .map_err(|e| PppoeError::NegotiationFailed(e.to_string()))?;
            t.clone()
        } else {
            let t = PppoeTransport::bind(ifindex)
                .map_err(|e| PppoeError::NegotiationFailed(e.to_string()))?;
            self.transport = Some(t.clone());
            t
        };
        self.ctx
            .set_service_transports(ServiceId::Pppoe, vec![transport.metrics_handle()]);
        Ok(transport)
    }

    #[allow(clippy::too_many_lines)]
    async fn run_session_flow(&mut self) -> Result<Option<SystemInterrupt>, PppoeError> {
        self.last_uptime = None;
        if let Some((record, link)) = self.host.kept_session()
            && let Some(res) = self.take_over(record, link).await
        {
            return res;
        }

        self.wait_for_carrier().await?;

        let prober = self.wait_for_terminal().await?;

        let (ifindex, mac) = self.get_interface_details()?;
        let transport = self.discovery_transport(ifindex)?;

        if let Some(padt) = self.last_padt {
            let release = padt + PADT_RELEASE;
            if Instant::now() < release {
                info!(
                    wait_ms = (release - Instant::now()).as_millis(),
                    "Waiting for the concentrator to release the session it was sent a PADT for"
                );
                sleep_until(release).await;
            }
        }
        info!(
            wan_iface = %self.cfg.wan_iface,
            ifindex,
            mac = %mac,
            "Initiating PPPoE Active Discovery (PADI)"
        );
        self.publish_session_state(PppoeSessionState::Discovering, None);
        // The physical path to the modem/terminal is confirmed (or its soft gate expired): what
        // remains depends on the ISP and must not hold back daemon readiness.
        self.settle_degraded(DegradedReason::custom("negotiating PPPoE session"));
        let disc_res = self.perform_discovery(ifindex, mac, &transport).await?;
        let keepalive_prober = if matches!(self.terminal_status, Some((true, _, _))) {
            prober.as_ref().map(|p| {
                (
                    p,
                    self.cfg.terminal_probe.target_ip,
                    self.cfg.terminal_probe.sender_ip,
                    Duration::from_millis(self.cfg.terminal_probe.timeout_ms),
                )
            })
        } else {
            None
        };

        let flow_res = async {
            if self.stale_session == Some((disc_res.ac_mac, disc_res.session_id)) {
                // Still the half-open session: negotiating it would only wait for a Challenge
                // that never comes. The teardown below sends its PADT. Refused once only: a
                // concentrator that always hands out the same ID is negotiated next time.
                self.stale_session = None;
                warn!(
                    ac_mac = %disc_res.ac_mac,
                    session_id = disc_res.session_id,
                    "Access concentrator handed out the half-open session again; terminating it"
                );
                return Err(PppoeError::StaleSession(disc_res.session_id));
            }
            self.stale_session = None;
            info!(
                ac_name = disc_res.ac_name.as_deref().unwrap_or("unknown"),
                ac_mac = %disc_res.ac_mac,
                session_id = disc_res.session_id,
                "PADO/PADS handshake complete, starting LCP/Authentication negotiation"
            );
            self.publish_session_state(PppoeSessionState::Authenticating, None);
            let (session, lcp_res, ipcp_res) =
                self.negotiate_session(&disc_res, mac, &transport).await?;
            if let Some(ref mut meta) = self.active_session {
                meta.peer_ip = ipcp_res.peer_ip;
            }
            let (interface_name, kernel_session) =
                self.host.bring_up(&session, &lcp_res, &ipcp_res).await?;

            let record = SessionRecord::new(
                &self.cfg,
                mac,
                &disc_res,
                &lcp_res,
                &ipcp_res,
                &interface_name,
                kernel_session.as_ref().map_or(0, |k| k.unit_id),
                unix_ms(SystemTime::now()),
            );
            self.kept = self.host.keep_session(kernel_session.as_ref(), &record);

            let link = EstablishedLink {
                interface: &interface_name,
                kernel: kernel_session.as_ref(),
                record,
            };
            let res = self
                .run_established(
                    &session,
                    &transport,
                    link,
                    (&disc_res, lcp_res, ipcp_res),
                    keepalive_prober,
                    Instant::now(),
                )
                .await;
            // The kernel session must live as long as the link.
            drop(kernel_session);
            res
        }
        .await;

        self.end_session(flow_res, &disc_res).await
    }

    /// Takes over the session a previous process (or service task) kept. `None` when it is not
    /// taken over: it was dialled with other settings, the link changed, or the concentrator no
    /// longer answers on it. It is then terminated (PADT) and a new session is dialled.
    async fn take_over(
        &mut self,
        record: SessionRecord,
        link: KeptLink,
    ) -> Option<Result<Option<SystemInterrupt>, PppoeError>> {
        let disc = record.discovery();
        let lcp = record.lcp();
        let ipcp = record.ipcp();
        // From here on the old session ends like any other: PADT, and the keeper lets go.
        self.kept = true;
        self.active_session = Some(ActiveSessionMeta {
            wan_mac: MacAddr(record.wan_mac),
            ac_mac: disc.ac_mac,
            session_id: disc.session_id,
            peer_ip: record.peer_ip,
        });

        let ready = async {
            // On the link the session runs on, so a PADT reaches its concentrator even when the
            // configuration moved to another interface.
            let (ifindex, mac) = self
                .host
                .interface(&record.wan_iface)
                .ok_or_else(|| format!("interface {} is gone", record.wan_iface))?;
            if mac.0 != record.wan_mac {
                return Err(format!("the MAC of {} changed", record.wan_iface));
            }
            let transport = self
                .discovery_transport(ifindex)
                .map_err(|e| e.to_string())?;
            if !record.dialled_with(&self.cfg) {
                return Err("it was dialled with other settings".to_owned());
            }
            let session = PppoeSession::adopt(transport.clone(), &link)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "its link did not survive the restart".to_owned())?;
            if !confirm_alive(&session, lcp.local_magic, lcp.peer_magic).await {
                return Err("the access concentrator does not answer on it".to_owned());
            }
            Ok((transport, session))
        }
        .await;

        let (transport, session) = match ready {
            Ok(ready) => ready,
            Err(why) => {
                warn!(
                    interface = %record.interface,
                    session_id = disc.session_id,
                    why = %why,
                    "Not taking over the kept PPPoE session; terminating it"
                );
                self.teardown_session(format!("Kept session not taken over: {why}"), Padt::Send)
                    .await;
                return None;
            }
        };

        info!(
            interface = %record.interface,
            session_id = disc.session_id,
            ac_mac = %disc.ac_mac,
            "Took over the PPPoE session kept across the restart (no PADT, no discovery)"
        );
        let interface = record.interface.clone();
        // Before the Router Solicitation that follows: its answer also configures the link.
        self.host.adopt_interface(&interface);
        let since = instant_of(record.connected_at_unix_ms);
        let established = EstablishedLink {
            interface: &interface,
            kernel: match &link {
                KeptLink::Kernel(k) => Some(k),
                KeptLink::Transport | KeptLink::Lost => None,
            },
            record,
        };
        let res = self
            .run_established(
                &session,
                &transport,
                established,
                (&disc, lcp, ipcp),
                None,
                since,
            )
            .await;
        drop(link);
        Some(self.end_session(res, &disc).await)
    }

    /// Announces the established session and watches it until it ends; a peer that
    /// renegotiates the link is renegotiated in place ([`Self::renegotiate`]).
    async fn run_established(
        &mut self,
        session: &PppoeSession,
        transport: &PppoeTransport,
        mut link: EstablishedLink<'_>,
        (disc_res, mut lcp, mut ipcp): (&DiscoveryResult, LcpNegotiated, IpcpNegotiated),
        prober: Option<(&ArpProber, Ipv4Addr, Option<Ipv4Addr>, Duration)>,
        since: Instant,
    ) -> Result<Option<SystemInterrupt>, PppoeError> {
        let interface_name = link.interface;
        self.announce_session(interface_name, disc_res, &lcp, &ipcp, since);

        info!(
            interface = %interface_name,
            ipv4 = ?ipcp.local_ip,
            peer = ?ipcp.peer_ip,
            dns_count = ipcp.dns.len(),
            "PPPoE session established, entering keepalive monitoring loop"
        );

        // The ISP's IPv6 resolvers (RA RDNSS) are followed for as long as the session lives.
        let wan_ra = self.wan_ra_listener(interface_name);
        let ctx = self.ctx.clone();
        let rdnss = async {
            if let Some(ra) = &wan_ra {
                follow_wan_rdnss(&ctx, ra).await;
            }
        };
        tokio::pin!(rdnss);
        let mut following = true;
        loop {
            let watched = {
                let keepalive = run_keepalive(
                    session,
                    &self.ctx,
                    lcp.local_magic,
                    lcp.peer_magic,
                    &mut self.config_sub,
                    prober,
                    PadtWatch {
                        transport,
                        ac_mac: disc_res.ac_mac,
                        session_id: disc_res.session_id,
                    },
                );
                tokio::pin!(keepalive);
                loop {
                    tokio::select! {
                        res = &mut keepalive => break res,
                        () = &mut rdnss, if following => following = false,
                    }
                }
            }?;
            let renegotiation = match watched {
                Watched::Interrupted(why) => return Ok(Some(why)),
                Watched::Renegotiate(renegotiation) => renegotiation,
            };

            let wan_mac = MacAddr(link.record.wan_mac);
            let (new_lcp, new_ipcp) = self
                .renegotiate(session, &renegotiation, &lcp, wan_mac)
                .await?;
            self.host
                .reconfigure(
                    interface_name,
                    link.kernel,
                    (&lcp, &ipcp),
                    (&new_lcp, &new_ipcp),
                )
                .await?;
            // A restart takes over the link as it is now.
            link.record.renegotiated(&new_lcp, &new_ipcp);
            if self.kept {
                self.kept = self.host.keep_session(link.kernel, &link.record);
            }
            let changed =
                new_ipcp != ipcp || new_lcp.mru != lcp.mru || new_lcp.link_mtu() != lcp.link_mtu();
            (lcp, ipcp) = (new_lcp, new_ipcp);
            if changed {
                // Consumers of the session (firewall, DNS, WAN) follow the new addresses.
                self.announce_session(interface_name, disc_res, &lcp, &ipcp, since);
            } else {
                self.publish_connected(interface_name, disc_res, &lcp, &ipcp, since);
            }
        }
    }

    /// Ends the session `disc_res` dialled, after it ended with `flow_res`.
    async fn end_session(
        &mut self,
        flow_res: Result<Option<SystemInterrupt>, PppoeError>,
        disc_res: &DiscoveryResult,
    ) -> Result<Option<SystemInterrupt>, PppoeError> {
        if matches!(flow_res, Err(PppoeError::TerminalUnreachable(..))) {
            self.terminal_status = Some((false, None, None));
        }
        if matches!(flow_res, Err(PppoeError::NoChallenge)) {
            self.stale_session = Some((disc_res.ac_mac, disc_res.session_id));
        }

        let reason = match &flow_res {
            Ok(Some(SystemInterrupt::Shutdown) | None) => "Graceful shutdown".to_string(),
            Ok(Some(SystemInterrupt::ConfigUpdated)) => {
                "Configuration updated (reconnect required)".to_string()
            }
            Ok(Some(SystemInterrupt::ConfigDisabled)) => {
                "Configuration updated (disabled)".to_string()
            }
            Err(e) => e.to_string(),
        };

        self.last_uptime = self.connected_at.map(|t| t.elapsed());
        let peer_ended = matches!(flow_res, Err(PppoeError::PadtReceived));
        let padt = if peer_ended { Padt::Skip } else { Padt::Send };
        self.teardown_session(reason, padt).await;
        // The next session runs on everything seen so far, identity fields included.
        self.cfg = (*self.config_sub.current()).clone();

        flow_res
    }
}

/// Milliseconds since the Unix epoch.
fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The monotonic instant of wall-clock time `unix_ms` (now if it lies in the future).
fn instant_of(unix_ms_then: u64) -> Instant {
    let age = Duration::from_millis(unix_ms(SystemTime::now()).saturating_sub(unix_ms_then));
    Instant::now().checked_sub(age).unwrap_or_else(Instant::now)
}

impl<H: PppoeHost> LanforgeService for PppoeService<H> {
    fn stop_warning(&self) -> Option<&'static str> {
        Some(
            "This ends the PPPoE session: the network loses internet access until PPPoE is started again.",
        )
    }

    fn spec(&self) -> ServiceSpec {
        ServiceSpec {
            id: Self::SERVICE_ID,
            display_name: "PPPoE Client",
            runtime: RuntimeClass::Shared,
            restart: RestartPolicy {
                base_backoff: Duration::from_secs(5),
                max_backoff: Duration::from_secs(10),
                max_retries: 0,
                healthy_uptime: Duration::from_secs(60),
            },
            shutdown_timeout: Duration::from_secs(10),
            deps: PPPOE_DEPS,
            condition: Condition {
                sections: &[ConfigDomain::Pppoe, ConfigDomain::Interfaces],
                eval: |ctx| match ctx.get_pppoe_config() {
                    Some(cfg) if cfg.enabled => ctx
                        .wan_link_wait(&cfg.wan_iface)
                        .map_or(Activation::Active, Activation::Dormant),
                    _ => Activation::Dormant(DormantReason::disabled("pppoe.enabled")),
                },
            },
        }
    }

    fn describe(&self) -> String {
        format!(
            "PPPoE on {} (user: {})",
            self.cfg.wan_iface, self.cfg.username
        )
    }
}

impl<H: PppoeHost> AsyncService for PppoeService<H> {
    #[allow(clippy::too_many_lines)]
    async fn serve(&mut self, ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        self.handle = Some(h.clone());
        if let Some(dynamic_cfg) = ctx.get_pppoe_config() {
            self.cfg = dynamic_cfg;
        }

        if !self.cfg.enabled {
            info!("PPPoE service is disabled in configuration.");
            h.dormant(DormantReason::disabled("pppoe.enabled"));
            return Ok(());
        }

        if !self.host.ppp_available() {
            warn!(
                service = "PPPoE",
                "/dev/ppp device unavailable (ppp_generic kernel module missing). Disabling PPPoE service."
            );
            let _ = ctx
                .bus()
                .publish(LanforgeEvent::Pppoe(PppoeEvent::SessionDown {
                    reason: "/dev/ppp device unavailable".into(),
                }));
            ctx.set_service_state(Self::SERVICE_ID, ServiceState::Error);
            return Ok(());
        }

        // A previous instance that died mid-session (panic, abort past the shutdown timeout) left
        // its status behind and never paired its SessionUp: close it for the consumers.
        if ctx
            .pppoe_status()
            .is_some_and(|s| s.state == PppoeSessionState::Connected)
        {
            warn!("PPPoE status left over by a previous instance; publishing its SessionDown");
            ctx.set_pppoe_status(None);
            let _ = ctx
                .bus()
                .publish(LanforgeEvent::Pppoe(PppoeEvent::SessionDown {
                    reason: "PPPoE task restarted, previous session lost".into(),
                }));
        }

        'main_loop: loop {
            if !ctx.is_running() {
                break 'main_loop;
            }

            // Only Stop/Shutdown/Restart may interrupt the session. Racing every command against
            // the session future dropped a live session on mere notifications (DependencyLost
            // when `interfaces` flaps): no PADT, no SessionDown, and a new discovery while the
            // concentrator still held the old session.
            let interrupted = {
                let flow = self.run_session_flow();
                tokio::pin!(flow);
                loop {
                    tokio::select! {
                        biased;
                        cmd = h.next_command() => match cmd {
                            ServiceCommand::Stop | ServiceCommand::Shutdown | ServiceCommand::Restart => {
                                break Err(cmd);
                            }
                            other => debug!(command = ?other, "PPPoE keeps its session on a service notification"),
                        },
                        res = &mut flow => break Ok(res),
                    }
                }
            };
            let flow_res = match interrupted {
                Ok(res) => res,
                Err(ServiceCommand::Restart) => {
                    // Bounced in place (PADT + new discovery); the task keeps running.
                    info!("PPPoE service received restart command, restarting session");
                    self.teardown_session("Service restarted".into(), Padt::Send)
                        .await;
                    self.backoff.reset();
                    continue 'main_loop;
                }
                Err(cmd) => {
                    info!("PPPoE service received stop/shutdown command, exiting serve loop");
                    let reason = if cmd == ServiceCommand::Stop {
                        "Service stopped"
                    } else {
                        "Graceful shutdown"
                    };
                    self.teardown_active_session(reason.into()).await;
                    ctx.set_service_state(Self::SERVICE_ID, ServiceState::Inactive);
                    break 'main_loop;
                }
            };
            let (end, error) = match flow_res {
                Ok(Some(SystemInterrupt::Shutdown)) => {
                    info!("PPPoE service session finished cleanly (daemon shutting down)");
                    ctx.set_service_state(Self::SERVICE_ID, ServiceState::Inactive);
                    break 'main_loop;
                }
                Ok(Some(SystemInterrupt::ConfigDisabled)) => {
                    info!("PPPoE service stopped");
                    ctx.set_service_state(Self::SERVICE_ID, ServiceState::Inactive);
                    break 'main_loop;
                }
                Ok(Some(SystemInterrupt::ConfigUpdated)) => {
                    info!("PPPoE session restart requested, reconnecting");
                    self.backoff.reset();
                    continue 'main_loop;
                }
                Ok(None) => {
                    if !ctx.is_running() {
                        info!("PPPoE service session finished cleanly (daemon shutting down)");
                        break 'main_loop;
                    }
                    if let Some(dynamic_cfg) = ctx.get_pppoe_config() {
                        self.cfg = dynamic_cfg;
                    }
                    if !self.cfg.enabled {
                        info!("PPPoE service disabled in config, transitioning to Inactive");
                        h.dormant(DormantReason::disabled("pppoe.enabled"));
                        break 'main_loop;
                    }
                    (
                        SessionEnd {
                            uptime: self.last_uptime,
                            rejected: false,
                            stale: false,
                        },
                        None,
                    )
                }
                // Interrupted before dialling: no attempt was made, so nothing is paced.
                Err(PppoeError::ConfigChanged) => {
                    info!("PPPoE settings changed before dialling, connecting with them now");
                    self.backoff.reset();
                    continue 'main_loop;
                }
                Err(PppoeError::ConfigDisabled) => {
                    info!("PPPoE service disabled in config, transitioning to Inactive");
                    h.dormant(DormantReason::disabled("pppoe.enabled"));
                    break 'main_loop;
                }
                Err(e) => {
                    if !ctx.is_running() {
                        break 'main_loop;
                    }
                    let rejected = matches!(e, PppoeError::AuthFailed(_));
                    let stale = matches!(e, PppoeError::NoChallenge | PppoeError::StaleSession(_));
                    (
                        SessionEnd {
                            uptime: self.last_uptime,
                            rejected,
                            stale,
                        },
                        Some(e),
                    )
                }
            };

            let wan_dark = matches!(error, Some(PppoeError::NoConcentrator));
            let delay = self.backoff.next_delay(end, reconnect_jitter());
            let attempt = self.backoff.failures();
            if wan_dark {
                // One line for the whole outage: until a PADO comes back there is no attempt to log.
                warn!(
                    wan_iface = %self.cfg.wan_iface,
                    interval_secs = PADO_PROBE_INTERVAL.as_secs(),
                    "No PPPoE concentrator answers; polling with a single PADI until one does"
                );
                h.degraded(DegradedReason::custom("no concentrator"));
            } else {
                warn!(
                    wan_iface = %self.cfg.wan_iface,
                    attempt,
                    uptime_secs = end.uptime.map(|u| u.as_secs()),
                    error = error.as_ref().map(ToString::to_string),
                    delay_secs = delay.as_secs(),
                    "PPPoE session ended; scheduling reconnection"
                );
                if attempt >= 3 {
                    h.degraded(DegradedReason::custom("no session"));
                }
            }
            self.publish_session_state(
                PppoeSessionState::Reconnecting,
                error.as_ref().map(ToString::to_string),
            );
            let _ = ctx
                .bus()
                .publish(LanforgeEvent::Pppoe(PppoeEvent::Reconnecting {
                    attempt,
                    next_retry_secs: if wan_dark {
                        PADO_PROBE_INTERVAL.as_secs()
                    } else {
                        delay.as_secs()
                    },
                }));

            if !self.wait_before_reconnect(h, delay, wan_dark).await {
                ctx.set_service_state(Self::SERVICE_ID, ServiceState::Inactive);
                break 'main_loop;
            }
        }

        Ok(())
    }

    async fn cleanup(&mut self, _ctx: &LanforgeContext) -> Result<(), CoreError> {
        self.teardown_active_session("Service stopped or shut down".to_string())
            .await;
        Ok(())
    }
}
