use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use crate::packet::test_support::ra_options;
use crate::{RaConfig, RaService};
use lanforge_core::bus::{EventBus, LanforgeEvent, NetworkEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::error::CoreError;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_transport::InertHandle;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::Ipv6Prefix;
use lanforge_types::network::ra::{
    PrefixLifetime, PrefixSource, PreviousLanPrefixes, RAPrefix, RaServerConfig, RouterPriority,
};
use lanforge_types::system::{ServiceId, ServiceState};
use lanforge_types::update::{DeviceUpdate, InterfaceState};
use tokio::task::JoinHandle;
use tokio::time::{Instant, advance, sleep, timeout};

// Every test runs on paused time: the RA timers (RS delay, 3 s minimum gap, startup burst) and
// every `timeout` auto-advance, so nothing waits on the wall clock. The transport is the inert
// channel pair, so no socket is involved.

/// Interface index of the LAN the RA serves in these tests.
const LAN: u32 = 2;

const RS: [u8; 8] = [133, 0, 0, 0, 0, 0, 0, 0];

/// Longer than `MIN_DELAY_BETWEEN_RAS`: a triggered burst waits 3 s after the last multicast RA.
const WAIT: Duration = Duration::from_millis(4000);

fn create_test_context() -> (LanforgeContext, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, Some(LAN));

    ctx.set_target_interface_name("lan0".to_string());
    (ctx, bus)
}

/// Prefix options `(prefix, valid, preferred)` of an RA payload.
fn ra_prefixes(ra: &[u8]) -> Vec<(Ipv6Addr, u32, u32)> {
    ra_options(ra)
        .into_iter()
        .filter(|(kind, _)| *kind == 3)
        .map(|(_, o)| {
            let valid = u32::from_be_bytes(o[4..8].try_into().unwrap());
            let preferred = u32::from_be_bytes(o[8..12].try_into().unwrap());
            let addr: [u8; 16] = o[16..32].try_into().unwrap();
            (Ipv6Addr::from(addr), valid, preferred)
        })
        .collect()
}

/// The RDNSS servers in an RA's options.
fn rdnss_servers(ra: &[u8]) -> Vec<Ipv6Addr> {
    ra_options(ra)
        .into_iter()
        .filter(|(kind, _)| *kind == 25)
        .flat_map(|(_, o)| o[8..].chunks(16))
        .map(|c| Ipv6Addr::from(<[u8; 16]>::try_from(c).unwrap()))
        .collect()
}

/// The Router Lifetime field of an RA (RFC 4861 §4.2).
fn router_lifetime(ra: &[u8]) -> u16 {
    u16::from_be_bytes([ra[6], ra[7]])
}

/// `(valid, preferred)` of `prefix` in `ra`, if advertised.
fn lifetimes(ra: &[u8], prefix: Ipv6Addr) -> Option<(u32, u32)> {
    ra_prefixes(ra)
        .into_iter()
        .find(|(a, _, _)| *a == prefix)
        .map(|(_, v, p)| (v, p))
}

/// Sets the LAN-side addresses the way netlink does (emits `PrefixChanged`), with the given
/// remaining valid lifetime for the GUA.
fn set_lan(ctx: &LanforgeContext, ifindex: u32, gua: Option<Ipv6Addr>, valid: u32) {
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex,
        state: Box::new(InterfaceState {
            v4: None,
            link_local: Some("fe80::1".parse().unwrap()),
            gua,
            ula: None,
            gua_preferred: valid / 2,
            gua_valid: valid,
            mac: Some(MacAddr([0x02, 0, 0, 0, 0, 0x01])),
        }),
    });
}

fn set_iface_gua(ctx: &LanforgeContext, ifindex: u32, gua: Option<Ipv6Addr>) {
    set_lan(ctx, ifindex, gua, 7200);
}

fn gua_config(deprecate_on_renumber: bool) -> RaServerConfig {
    RaServerConfig {
        enabled: true,
        iface: Some("lan0".into()),
        prefixes: vec![RAPrefix::gua_dynamic()],
        deprecate_on_renumber,
        ..RaServerConfig::default()
    }
}

/// Serves one RA instance on the daemon context over a fresh inert transport.
fn spawn_ra(
    ctx: &LanforgeContext,
) -> (InertHandle<SocketAddrV6>, JoinHandle<Result<(), CoreError>>) {
    let (handle, transport) = lanforge_transport::Icmp6Transport::inert();
    let mut service = RaService::with_transport(RaConfig::default(), ctx.clone(), transport);
    let ctx_clone = ctx.clone();
    let task = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Ra, ctx_clone.clone());
        service.serve(&ctx_clone, &h).await
    });
    (handle, task)
}

async fn next_ra(handle: &InertHandle<SocketAddrV6>) -> Vec<u8> {
    timeout(WAIT, handle.recv_payload())
        .await
        .expect("Timeout waiting for RA")
        .expect("RA channel closed")
}

async fn inject(handle: &InertHandle<SocketAddrV6>, src: Ipv6Addr) {
    timeout(
        WAIT,
        handle.inject(RS.to_vec(), SocketAddrV6::new(src, 0, 0, 0)),
    )
    .await
    .expect("inject RS");
}

async fn shutdown(bus: &EventBus, task: JoinHandle<Result<(), CoreError>>) {
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    assert!(
        timeout(Duration::from_millis(500), task).await.is_ok(),
        "serve must end on Shutdown"
    );
}

/// A run that ends in error before sending anything.
async fn assert_refuses_to_serve(ctx: &LanforgeContext, cfg: RaConfig, why: &str) {
    let (handle, transport) = lanforge_transport::Icmp6Transport::inert();
    let mut service = RaService::with_transport(cfg, ctx.clone(), transport);
    let h = ServiceHandle::new(ServiceId::Ra, ctx.clone());
    let res = timeout(Duration::from_millis(500), service.serve(ctx, &h))
        .await
        .unwrap_or_else(|_| panic!("serve must return ({why})"));
    assert!(res.is_err(), "serve must fail: {why}");
    assert!(
        timeout(Duration::from_millis(50), handle.recv_payload())
            .await
            .is_err(),
        "no RA may be sent: {why}"
    );
}

#[tokio::test(start_paused = true)]
async fn test_ra_inert_full_lifecycle() {
    let (ctx, bus) = create_test_context();
    let mut net_sub = bus.subscribe_network();

    let prefix = RAPrefix {
        source: PrefixSource::Static,
        address: Some("2001:db8:cafe::".to_string()),
        prefix_len: 64,
        on_link: true,
        autonomous: true,
        router_addr: false,
        valid_lifetime: PrefixLifetime::Secs(86400),
        preferred_lifetime: PrefixLifetime::Secs(14400),
    };
    ctx.update_ra_server_config(RaServerConfig {
        enabled: true,
        iface: Some("lan0".into()),
        priority: RouterPriority::Medium,
        max_interval_secs: 600,
        min_interval_secs: Some(200),
        lifetime_secs: Some(1800),
        mtu: Some(1500),
        prefixes: vec![prefix],
        ..RaServerConfig::default()
    });
    set_iface_gua(&ctx, LAN, None);

    let (handle, task) = spawn_ra(&ctx);

    // The startup multicast RA.
    let (startup_ra, dst) = timeout(WAIT, handle.recv_reply())
        .await
        .expect("Timeout waiting for initial inert RA")
        .expect("RA channel closed unexpectedly");
    assert_eq!(startup_ra[0], 134, "ICMPv6 type 134 (Router Advertisement)");
    assert_eq!(router_lifetime(&startup_ra), 1800);
    assert!(dst.ip().is_multicast());
    assert_eq!(ctx.get_service_state(ServiceId::Ra), ServiceState::Online);
    let st = ctx.ra_status().expect("status published");
    assert_eq!((st.sent_multicast_ras, st.received_solicitations), (1, 0));

    // A known client solicits: it gets a unicast answer and a passive-discovery event.
    let client_mac = MacAddr::parse("00:11:22:33:44:55").unwrap();
    let client_ip: Ipv6Addr = "fe80::211:22ff:fe33:4455".parse().unwrap();
    let _ = ctx.apply(DeviceUpdate::NdpSeen {
        mac: client_mac,
        ip: client_ip,
        is_active: true,
    });
    inject(&handle, client_ip).await;

    // RFC 4861 §6.2.6: answered after a random delay of up to 500 ms. A periodic multicast of
    // the startup burst (3..16 s) may come first; the unicast one is what is awaited.
    let unicast_dst = timeout(WAIT, async {
        loop {
            let (ra, dst) = handle.recv_reply().await.expect("RA channel closed");
            assert_eq!(ra[0], 134);
            if !dst.ip().is_multicast() {
                return *dst.ip();
            }
        }
    })
    .await
    .expect("Timeout waiting for the unicast RA response");
    assert_eq!(unicast_dst, client_ip);

    let rs_mac = timeout(WAIT, async {
        loop {
            if let Ok(event) = net_sub.recv().await
                && let LanforgeEvent::Network(NetworkEvent::RsReceived { mac }) = event.event
            {
                return mac;
            }
        }
    })
    .await
    .expect("Timeout waiting for NetworkEvent::RsReceived");
    assert_eq!(rs_mac, client_mac);

    // The status is published right after the unicast send.
    let st = timeout(WAIT, async {
        loop {
            let st = ctx.ra_status().unwrap();
            if st.sent_unicast_ras > 0 {
                return st;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("status shows the unicast answer");
    assert_eq!((st.sent_unicast_ras, st.received_solicitations), (1, 1));
    assert!(st.sent_multicast_ras >= 1);

    // Disabling the RA withdraws the router (RFC 4861 §6.2.5): a final multicast RA with
    // Router Lifetime 0, so hosts do not keep it as their default for up to 1800 s.
    let mut disabled = ctx.get_ra_server_config();
    disabled.enabled = false;
    ctx.update_ra_server_config(disabled);
    timeout(WAIT, async {
        loop {
            let (ra, dst) = handle.recv_reply().await.expect("RA channel closed");
            if dst.ip().is_multicast() && router_lifetime(&ra) == 0 {
                return;
            }
        }
    })
    .await
    .expect("a final RA with router lifetime 0");

    // Now dormant: it waits for the supervisor's command, which this bare handle never sends.
    task.abort();
    let _ = task.await;
}

/// RA follows the LAN prefix (delegated by the OS), never the WAN link prefix, and a prefix
/// that goes away is deprecated (RFC 4862 §5.5.3e / RFC 9096 L-13: preferred 0, valid =
/// min(what remains of the advertised one, 2 h)).
#[tokio::test(start_paused = true)]
async fn test_ra_prefix_renumbering_and_deprecation() {
    // `ppp0` is interface 10.
    const PPP0: u32 = 10;
    let (ctx, bus) = create_test_context();
    ctx.update_ra_server_config(gua_config(true));

    let lan_p1: Ipv6Addr = "2001:db8:1000::".parse().unwrap();
    let lan_p2: Ipv6Addr = "2001:db8:2000::".parse().unwrap();
    let wan_prefix: Ipv6Addr = "2001:db8:ffff::".parse().unwrap();
    // The first LAN prefix has only 10 minutes left.
    set_lan(&ctx, LAN, Some("2001:db8:1000::1".parse().unwrap()), 600);
    set_iface_gua(&ctx, PPP0, Some("2001:db8:ffff::1".parse().unwrap()));

    let (handle, task) = spawn_ra(&ctx);

    // 1. Startup: the LAN prefix is advertised with its real lifetime, the WAN link prefix never.
    let ra = next_ra(&handle).await;
    assert_eq!(lifetimes(&ra, lan_p1).map(|l| l.0), Some(600));
    assert!(lifetimes(&ra, lan_p1).is_some_and(|(_, p)| p > 0));
    assert!(
        lifetimes(&ra, wan_prefix).is_none(),
        "WAN prefix must never be advertised"
    );

    // 2. A `ppp0`-only change (reconnect, new WAN /64) must not touch the LAN advertisement.
    set_iface_gua(&ctx, PPP0, Some("2001:db8:eeee::1".parse().unwrap()));
    let _ = bus.publish(LanforgeEvent::Network(NetworkEvent::RaTriggerRequested));
    let ra = next_ra(&handle).await;
    assert!(
        lifetimes(&ra, lan_p1).is_some_and(|(_, p)| p > 0),
        "LAN prefix must stay preferred"
    );

    // 2a. Later RAs carry what the prefix has left, not what it had when it was learned.
    advance(Duration::from_secs(100)).await;
    let ra = next_ra(&handle).await;
    let (valid, preferred) = lifetimes(&ra, lan_p1).expect("still advertised");
    assert!(
        (400..=500).contains(&valid) && preferred == valid - 300,
        "600/300 s minus the 100 s gone by (and the RA spacing): {valid}/{preferred}"
    );

    // 2b. The OS deprecates the LAN address (preferred 0, still valid: the delegation is being
    // withdrawn). The RA says so; it used to read 0 as "unknown" and advertise 3600 s.
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex: LAN,
        state: Box::new(InterfaceState {
            v4: None,
            link_local: Some("fe80::1".parse().unwrap()),
            gua: Some("2001:db8:1000::1".parse().unwrap()),
            ula: None,
            gua_preferred: 0,
            gua_valid: 600,
            mac: Some(MacAddr([0x02, 0, 0, 0, 0, 0x01])),
        }),
    });
    let _ = bus.publish(LanforgeEvent::Network(NetworkEvent::RaTriggerRequested));
    let ra = next_ra(&handle).await;
    let (valid, preferred) = lifetimes(&ra, lan_p1).expect("still advertised");
    assert_eq!(preferred, 0);
    assert!((590..=600).contains(&valid), "still valid: {valid}");

    // 3. The LAN is renumbered: the old prefix is deprecated with what remains of its
    // lifetime (600 s), not stretched to 2 h.
    set_lan(&ctx, LAN, Some("2001:db8:2000::1".parse().unwrap()), 86_400);
    let ra = next_ra(&handle).await;
    let (new_valid, new_pref) = lifetimes(&ra, lan_p2).expect("new prefix advertised");
    assert!(new_valid > 0 && new_pref > 0);
    let (dep_valid, dep_pref) = lifetimes(&ra, lan_p1).expect("old prefix deprecated");
    assert_eq!(dep_pref, 0, "preferred_lifetime = 0");
    assert!(
        dep_valid > 0 && dep_valid <= 600,
        "valid = what remains (600 s), not 2 h: {dep_valid}"
    );

    // 4. The LAN loses its prefix (PD withdrawn mid-reconnect): the 24 h prefix is deprecated
    // with the 2 h cap, nothing new is advertised.
    set_iface_gua(&ctx, LAN, None);
    let ra = next_ra(&handle).await;
    let (dep_valid, dep_pref) = lifetimes(&ra, lan_p2).expect("lost prefix is deprecated");
    assert_eq!(dep_pref, 0);
    assert!(
        dep_valid > 0 && dep_valid <= 7200,
        "valid capped at 2 h: {dep_valid}"
    );
    assert!(
        lifetimes(&ra, wan_prefix).is_none()
            && lifetimes(&ra, "2001:db8:eeee::".parse().unwrap()).is_none()
    );

    // 5. The same prefix comes back: advertised once, preferred again (not also as deprecated).
    set_iface_gua(&ctx, LAN, Some("2001:db8:2000::1".parse().unwrap()));
    let ra = next_ra(&handle).await;
    let opts: Vec<_> = ra_prefixes(&ra)
        .into_iter()
        .filter(|(a, _, _)| *a == lan_p2)
        .collect();
    assert_eq!(
        opts.len(),
        1,
        "a returning prefix must not be advertised twice"
    );
    assert!(opts[0].2 > 0);

    shutdown(&bus, task).await;
}

/// A prefix advertised before RA (re)started must still be deprecated by the first RA of the
/// new run, or clients keep preferring it until it expires: a delegation that changed while
/// the daemon was down (hydrated from the DB), one withdrawn before RA started, and a plain
/// service restart on the same daemon context.
#[tokio::test(start_paused = true)]
async fn test_ra_deprecation_survives_restarts() {
    // The prefix advertised before the daemon restarted is no longer delegated.
    {
        let (ctx, bus) = create_test_context();
        ctx.update_ra_server_config(gua_config(true));
        let old: Ipv6Addr = "2804:bdc:508e:db00::".parse().unwrap();
        let new: Ipv6Addr = "2804:bdc:509d:4500::".parse().unwrap();
        ctx.provide_shared(Arc::new(PreviousLanPrefixes(vec![Ipv6Prefix::from_addr(
            old,
        )])));
        set_iface_gua(&ctx, LAN, Some("2804:bdc:509d:4500::1".parse().unwrap()));
        let (handle, task) = spawn_ra(&ctx);
        let ra = next_ra(&handle).await;
        assert!(
            lifetimes(&ra, new).is_some_and(|(_, p)| p > 0),
            "current prefix advertised"
        );
        assert_eq!(
            lifetimes(&ra, old).map(|l| l.1),
            Some(0),
            "previous prefix deprecated"
        );
        shutdown(&bus, task).await;
    }

    // The boot prefix is withdrawn before RA starts (NetworkManager during a reconnect).
    {
        let (ctx, bus) = create_test_context();
        ctx.update_ra_server_config(gua_config(true));
        let boot: Ipv6Addr = "2804:bdc:50a7:e800::".parse().unwrap();
        let new: Ipv6Addr = "2804:bdc:50a9:f300::".parse().unwrap();
        ctx.provide_shared(Arc::new(PreviousLanPrefixes(vec![Ipv6Prefix::from_addr(
            boot,
        )])));
        set_iface_gua(&ctx, LAN, None);
        let (handle, task) = spawn_ra(&ctx);
        let ra = next_ra(&handle).await;
        assert_eq!(
            lifetimes(&ra, boot).map(|l| l.1),
            Some(0),
            "boot prefix deprecated at startup"
        );
        set_iface_gua(&ctx, LAN, Some("2804:bdc:50a9:f300::1".parse().unwrap()));
        let ra = next_ra(&handle).await;
        assert!(
            lifetimes(&ra, new).is_some_and(|(_, p)| p > 0),
            "new prefix advertised"
        );
        assert_eq!(
            lifetimes(&ra, boot).map(|l| l.1),
            Some(0),
            "boot prefix kept deprecated"
        );
        shutdown(&bus, task).await;
    }

    // The LAN is renumbered, then the RA restarts (rebind, admin restart, or the supervisor
    // building a new instance after a failure).
    {
        let (ctx, bus) = create_test_context();
        let old: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let new: Ipv6Addr = "2001:db8:2::".parse().unwrap();
        ctx.update_ra_server_config(gua_config(true));
        set_iface_gua(&ctx, LAN, Some("2001:db8:1::1".parse().unwrap()));
        let (handle, task) = spawn_ra(&ctx);
        next_ra(&handle).await;
        set_iface_gua(&ctx, LAN, Some("2001:db8:2::1".parse().unwrap()));
        let ra = next_ra(&handle).await;
        assert_eq!(
            lifetimes(&ra, old).map(|l| l.1),
            Some(0),
            "old prefix deprecated"
        );
        shutdown(&bus, task).await;

        let (handle, task) = spawn_ra(&ctx);
        let ra = next_ra(&handle).await;
        assert!(
            lifetimes(&ra, new).is_some_and(|(_, p)| p > 0),
            "new prefix advertised"
        );
        assert_eq!(
            lifetimes(&ra, old).map(|l| l.1),
            Some(0),
            "withdrawn prefix still deprecated after the restart"
        );
        task.abort();
    }
}

/// Without a LAN interface index the RA must refuse to serve, never fall back to interface 1
/// (the loopback); and with no MAC known (not in the interface state, no sysfs entry, a
/// non-EUI-64 link-local) it must not advertise a made-up one (it used `02:11:22:33:44:55`).
#[tokio::test(start_paused = true)]
async fn test_ra_refuses_to_serve_without_ifindex_or_mac() {
    // No ifindex.
    let bus = Arc::new(EventBus::new());
    let ctx = LanforgeContext::new(bus, State::new(), None);
    ctx.set_target_interface_name("lan0".to_string());
    ctx.update_ra_server_config(gua_config(false));
    set_iface_gua(&ctx, 1, Some("2001:db8:1::1".parse().unwrap()));
    assert_refuses_to_serve(&ctx, RaConfig::default(), "no LAN ifindex").await;

    // No MAC.
    let (ctx, _bus) = create_test_context();
    ctx.update_ra_server_config(RaServerConfig {
        iface: Some("lf-no-such-iface".into()),
        ..gua_config(false)
    });
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex: LAN,
        state: Box::new(InterfaceState {
            link_local: Some("fe80::1".parse().unwrap()),
            gua: Some("2001:db8:1::1".parse().unwrap()),
            mac: None,
            ..InterfaceState::default()
        }),
    });
    let cfg = RaConfig {
        iface: "lf-no-such-iface".into(),
        ..RaConfig::default()
    };
    assert_refuses_to_serve(&ctx, cfg, "no MAC").await;
}

/// RFC 4861 §6.2.6: the answer to each RS is delayed by up to `MAX_RA_DELAY_TIME` (500 ms), but
/// solicitations are answered concurrently: a burst from many hosts (Wi-Fi coming back) must
/// not be served one delay after the other, stalling the loop for seconds.
#[tokio::test(start_paused = true)]
async fn test_ra_answers_a_solicitation_burst_concurrently() {
    const HOSTS: u16 = 12;
    let (ctx, bus) = create_test_context();
    ctx.update_ra_server_config(gua_config(false));
    set_iface_gua(&ctx, LAN, Some("2001:db8:1::1".parse().unwrap()));
    let (handle, task) = spawn_ra(&ctx);
    next_ra(&handle).await;

    let started = Instant::now();
    for i in 1..=HOSTS {
        inject(&handle, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i)).await;
    }
    let mut answered = HashSet::new();
    while answered.len() < usize::from(HOSTS) {
        let (pkt, dst) = timeout(Duration::from_millis(2000), handle.recv_reply())
            .await
            .expect("every RS answered")
            .expect("RA channel closed");
        assert_eq!(pkt[0], 134);
        if !dst.ip().is_multicast() {
            answered.insert(*dst.ip());
        }
    }
    // Twelve delays in a row average 3 s; concurrent answers all fit in one delay.
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "burst answered in {:?}",
        started.elapsed()
    );

    shutdown(&bus, task).await;
}

/// RFC 4861 §6.2.6: an RS from the unspecified address (a host without an address yet) right
/// after a multicast RA is answered with a multicast RA `MIN_DELAY_BETWEEN_RAS` (3 s) plus the
/// random delay after the previous one, never dropped.
#[tokio::test(start_paused = true)]
async fn test_ra_answers_unspecified_source_rs_after_min_delay() {
    let (ctx, bus) = create_test_context();
    ctx.update_ra_server_config(gua_config(false));
    set_iface_gua(&ctx, LAN, Some("2001:db8:1::1".parse().unwrap()));
    let (handle, task) = spawn_ra(&ctx);
    next_ra(&handle).await;
    let startup = Instant::now();

    inject(&handle, Ipv6Addr::UNSPECIFIED).await;
    // A periodic RA of the startup burst may come first; the answer must arrive within
    // MIN_DELAY_BETWEEN_RAS + MAX_RA_DELAY_TIME of the startup RA either way.
    let (_, dst) = timeout(Duration::from_millis(3700), handle.recv_reply())
        .await
        .expect("RS from :: must be answered, not dropped")
        .expect("RA channel closed");
    assert!(dst.ip().is_multicast());
    assert_eq!(ctx.ra_status().unwrap().ignored_solicitations, 0);
    assert!(startup.elapsed() < Duration::from_millis(3700));

    shutdown(&bus, task).await;
}

/// With no `[ra.rdnss]`, the RDNSS follows the same rule as `DHCPv6` option 23: this router
/// while its DNS serves; with `[dns] enabled = false`, the ISP's IPv6 resolvers from the live
/// `PPPoE` session (never its IPv4 ones); while an enabled DNS is not serving, none.
#[tokio::test(start_paused = true)]
async fn test_ra_rdnss_falls_back_to_the_isp_only_when_local_dns_is_off() {
    use lanforge_types::config::DnsListenConfig;
    use lanforge_types::system::{PppoeSessionState, PppoeStatusResponse};
    use std::net::{IpAddr, Ipv4Addr};

    let (ctx, _bus) = create_test_context();
    ctx.update_ra_server_config(RaServerConfig {
        enabled: true,
        iface: Some("lan0".into()),
        prefixes: vec![RAPrefix {
            source: PrefixSource::Static,
            address: Some("2001:db8:cafe::".to_string()),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            router_addr: false,
            valid_lifetime: PrefixLifetime::Secs(86400),
            preferred_lifetime: PrefixLifetime::Secs(14400),
        }],
        ..RaServerConfig::default()
    });
    let ula: Ipv6Addr = "fd97:f00d:cafe:3731::1".parse().unwrap();
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex: LAN,
        state: Box::new(InterfaceState {
            v4: None,
            link_local: Some("fe80::1".parse().unwrap()),
            gua: None,
            ula: Some(ula),
            gua_preferred: 0,
            gua_valid: 0,
            mac: Some(MacAddr([0x02, 0, 0, 0, 0, 0x01])),
        }),
    });
    let isp: Ipv6Addr = "2804:14d:1:0:181:213:132:2".parse().unwrap();
    ctx.set_pppoe_status(Some(PppoeStatusResponse {
        enabled: true,
        state: PppoeSessionState::Connected,
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(200, 175, 5, 139)), IpAddr::V6(isp)],
        ..Default::default()
    }));
    let dns_off = DnsListenConfig {
        enabled: false,
        ..DnsListenConfig::default()
    };

    // The startup RA of a fresh service.
    let first_ra = || async {
        let (handle, serve) = spawn_ra(&ctx);
        let ra = next_ra(&handle).await;
        serve.abort();
        let _ = timeout(WAIT, serve).await;
        rdnss_servers(&ra)
    };

    ctx.update_dns_listen(dns_off.clone());
    assert_eq!(first_ra().await, [isp], "DNS off: the ISP's IPv6 ones");

    ctx.update_dns_listen(DnsListenConfig::default());
    ctx.set_service_state(ServiceId::Dns, ServiceState::Online);
    assert_eq!(first_ra().await, [ula], "DNS serving: this router");

    ctx.set_service_state(ServiceId::Dns, ServiceState::Starting);
    assert_eq!(
        first_ra().await,
        Vec::<Ipv6Addr>::new(),
        "DNS restarting: none"
    );

    ctx.update_dns_listen(dns_off);
    ctx.set_pppoe_status(None);
    assert_eq!(
        first_ra().await,
        Vec::<Ipv6Addr>::new(),
        "DNS off, WAN down: none"
    );
}

/// Right after boot (or a cable replug) the LAN link is up but the kernel has not created its
/// link-local address yet. The RA must wait for it, dormant, and advertise as soon as it shows
/// up, instead of failing the run with `NoLinkLocal` into the supervisor's error backoff.
#[tokio::test(start_paused = true)]
async fn test_ra_waits_for_link_local_instead_of_failing() {
    let (ctx, _bus) = create_test_context();
    ctx.update_ra_server_config(gua_config(true));
    let lan = |link_local: Option<Ipv6Addr>| DeviceUpdate::InterfaceIpsChanged {
        ifindex: LAN,
        state: Box::new(InterfaceState {
            v4: None,
            link_local,
            gua: Some("2001:db8:1000::1".parse().unwrap()),
            ula: None,
            gua_preferred: 3600,
            gua_valid: 7200,
            mac: Some(MacAddr([0x02, 0, 0, 0, 0, 0x01])),
        }),
    };
    let _ = ctx.apply(lan(None));

    let (handle, mut serve_handle) = spawn_ra(&ctx);

    // No link-local yet: the run keeps going, dormant, and sends nothing.
    if let Ok(res) = timeout(Duration::from_millis(300), &mut serve_handle).await {
        panic!("RA run ended without a link-local address: {res:?}");
    }
    assert_eq!(ctx.get_service_state(ServiceId::Ra), ServiceState::Inactive);
    assert!(
        timeout(Duration::from_millis(50), handle.recv_payload())
            .await
            .is_err(),
        "no RA without a link-local source"
    );

    // The kernel adds the link-local address: the RA goes out right away.
    let _ = ctx.apply(lan(Some("fe80::1".parse().unwrap())));
    let ra = next_ra(&handle).await;
    assert!(!ra_prefixes(&ra).is_empty());
    assert_eq!(ctx.get_service_state(ServiceId::Ra), ServiceState::Online);

    // The address goes away while serving (LAN cable or switch replug): the run waits for it
    // again, dormant. It used to stay Online and, at the next periodic RA, retry the failing
    // send in a zero-delay loop (a busy core and a warning per iteration).
    let _ = ctx.apply(lan(None));
    sleep(Duration::from_millis(100)).await;
    assert_eq!(ctx.get_service_state(ServiceId::Ra), ServiceState::Inactive);
    let _ = ctx.apply(lan(Some("fe80::1".parse().unwrap())));
    let ra = next_ra(&handle).await;
    assert!(!ra_prefixes(&ra).is_empty());
    assert_eq!(ctx.get_service_state(ServiceId::Ra), ServiceState::Online);

    // It comes back but nothing can be sent from it yet (the kernel is still running DAD; here
    // the transport is full of unread RAs): the first RA is retried, the run does not fail.
    sleep(Duration::from_secs(64 * 200)).await;
    let _ = ctx.apply(lan(None));
    sleep(Duration::from_millis(100)).await;
    let _ = ctx.apply(lan(Some("fe80::1".parse().unwrap())));
    sleep(Duration::from_secs(1)).await;
    assert!(!serve_handle.is_finished(), "one failed send ended the run");
    let mut unread = 0;
    while handle.try_recv_reply().is_some() {
        unread += 1;
    }
    assert_eq!(unread, 64, "the transport was not full");
    next_ra(&handle).await;

    serve_handle.abort();
}
