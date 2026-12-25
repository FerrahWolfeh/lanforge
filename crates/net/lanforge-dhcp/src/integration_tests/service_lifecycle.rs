use super::common::{
    Dhcpv4PacketBuilder, Dhcpv6PacketBuilder, V4Harness, V6Harness, create_test_v4_config,
    create_test_v6_config, init_test_context, init_test_context_with_interface, settle,
    wait_for_state,
};
use crate::v4::Dhcpv4Config;
use crate::v4::system_dns::host_resolvers;
use crate::v6::Dhcpv6Config;
use crate::{Dhcpv4Service, Dhcpv4Transport, Dhcpv6Service, Dhcpv6Transport};
use dhcproto::v4::{
    DhcpOption as DhcpOptionV4, Message as MessageV4, MessageType as MessageTypeV4,
    OptionCode as OptionCodeV4,
};
use dhcproto::v6::{
    DhcpOption as Dhcpv6Option, Message as MessageV6, MessageType as MessageTypeV6,
    OptionCode as OptionCodeV6, Status,
};
use lanforge_core::bus::{DeviceEvent, LanforgeEvent, PppoeEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::config::ConfigPatch;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_types::config::DnsListenConfig;
use lanforge_types::device::{IPv4State, IPv6State, Ipv6AddrOrSuffix, Origin};
use lanforge_types::events::DhcpV4MessageType;
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::network::dhcp::{Dhcpv4Options, Dhcpv4Pool, Dhcpv6Pool};
use lanforge_types::network::{Ipv6Prefix, Ipv6Suffix};
use lanforge_types::system::{PppoeSessionState, PppoeStatusResponse, ServiceId, ServiceState};
use lanforge_types::update::{
    CliHostUpdate, DeviceUpdate, InterfaceState, LeaseTarget, V6LeaseUpdate,
};
use std::error::Error;
use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{advance, timeout};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Registers `mac` as a static host (`v4_static` and/or a `v6_suffix`).
fn static_host(
    ctx: &LanforgeContext,
    mac: MacAddr,
    name: &str,
    v4_static: Option<Ipv4Addr>,
    v6: Option<(Duid, Ipv6Suffix)>,
) {
    let (duid, suffix) = v6.unzip();
    let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
        mac,
        update: Box::new(CliHostUpdate {
            hostname: Some(name.to_string()).into(),
            duid: duid.into(),
            v4_static: v4_static.into(),
            v6_suffix: suffix.map(Ipv6AddrOrSuffix::Suffix).into(),
            boot_file: None.into(),
            class: None.into(),
            origin: Origin::Static,
        }),
    });
}

fn msg_type_v4(msg: &MessageV4) -> Option<&DhcpOptionV4> {
    msg.opts().get(OptionCodeV4::MessageType)
}

fn dns_of(ack: &MessageV4) -> Option<Vec<Ipv4Addr>> {
    match ack.opts().get(OptionCodeV4::DomainNameServer) {
        Some(DhcpOptionV4::DomainNameServer(servers)) => Some(servers.clone()),
        _ => None,
    }
}

fn server_duid_of(msg: &MessageV6) -> Result<Duid, Box<dyn Error>> {
    match msg.opts().get(OptionCodeV6::ServerId) {
        Some(Dhcpv6Option::ServerId(d)) => Ok(Duid::new(d.clone())),
        _ => Err("Expected ServerId".into()),
    }
}

/// `(addr, preferred, valid)` of every `IA_NA` address in `msg`.
fn ia_na_addrs(msg: &MessageV6) -> Vec<(Ipv6Addr, u32, u32)> {
    let mut addrs = Vec::new();
    for opt in msg.opts().iter() {
        if let Dhcpv6Option::IANA(iana) = opt {
            for o in iana.opts.iter() {
                if let Dhcpv6Option::IAAddr(a) = o {
                    addrs.push((a.addr, a.preferred_life, a.valid_life));
                }
            }
        }
    }
    addrs
}

/// The `(preferred, valid)` lifetimes of `addr` in `msg`.
fn lifetimes_of(msg: &MessageV6, addr: Ipv6Addr) -> Option<(u32, u32)> {
    ia_na_addrs(msg)
        .into_iter()
        .find(|(a, _, _)| *a == addr)
        .map(|(_, p, v)| (p, v))
}

/// T1 of the first `IA_NA`.
fn ia_na_t1(msg: &MessageV6) -> u32 {
    msg.opts()
        .iter()
        .find_map(|opt| match opt {
            Dhcpv6Option::IANA(iana) => Some(iana.t1),
            _ => None,
        })
        .unwrap_or(0)
}

fn status_code(msg: &MessageV6) -> Option<u16> {
    msg.opts().iter().find_map(|opt| match opt {
        Dhcpv6Option::IANA(iana) => iana.opts.iter().find_map(|o| match o {
            Dhcpv6Option::StatusCode(s) => Some(u16::from(s.status)),
            _ => None,
        }),
        Dhcpv6Option::StatusCode(s) => Some(u16::from(s.status)),
        _ => None,
    })
}

fn set_lan_gua(ctx: &LanforgeContext, ifindex: u32, server_mac: MacAddr, gua: &str) {
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex,
        state: Box::new(InterfaceState {
            v4: Some((Ipv4Addr::new(192, 168, 1, 1), 24)),
            link_local: Some("fe80::1".parse().unwrap()),
            gua: Some(gua.parse().unwrap()),
            ula: Some("fd97:f00d:cafe:3731::".parse().unwrap()),
            gua_preferred: 3600,
            gua_valid: 7200,
            mac: Some(server_mac),
        }),
    });
}

/// Seconds until the recorded dynamic v6 lease of `mac` on `ip` expires.
fn recorded_v6_lease_secs(ctx: &LanforgeContext, mac: &MacAddr, ip: Ipv6Addr) -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let dev = ctx.get_device(mac)?;
    dev.v6.iter().find_map(|s| match s {
        IPv6State::Dynamic(l) if l.ip == ip => Some(u64::from(l.expires).saturating_sub(now)),
        _ => None,
    })
}

/// Starts `DHCPv6` on a LAN with a GUA pool (the delegated prefix has 7200 s of validity left,
/// the configured lease time is 86400 s).
async fn start_v6_gua(
    ctx: &LanforgeContext,
    lan: u32,
    server_mac: MacAddr,
) -> Result<V6Harness, Box<dyn Error>> {
    let mut cfg = create_test_v6_config();
    assert_eq!(cfg.lease_time, 86_400);
    cfg.pools = vec![Dhcpv6Pool {
        range_start: Some(Ipv6AddrOrSuffix::Suffix("::200".parse()?)),
        range_end: Some(Ipv6AddrOrSuffix::Suffix("::2ff".parse()?)),
        ..Default::default()
    }];
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    set_lan_gua(ctx, lan, server_mac, "2804:bdc:5090:5600::1");
    V6Harness::start(ctx.clone(), cfg).await
}

// ---------------------------------------------------------------------------
// DHCPv4
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn test_dhcpv4_synthetic_full_lifecycle() -> Result<(), Box<dyn Error>> {
    let cfg = create_test_v4_config();
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;
    let ctx = h.ctx.clone();

    let client_mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    // --- Step 1: DISCOVER -> OFFER ---
    let offer_msg = h
        .exchange(
            Dhcpv4PacketBuilder::discover(client_mac)
                .with_hostname("client-laptop")
                .build(),
        )
        .await?;
    assert_eq!(
        msg_type_v4(&offer_msg),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Offer))
    );
    // RFC 2132 §3.3 / §3.5: the client configures its subnet and gateway from these.
    assert_eq!(
        offer_msg.opts().get(OptionCodeV4::SubnetMask),
        Some(&DhcpOptionV4::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)))
    );
    assert_eq!(
        offer_msg.opts().get(OptionCodeV4::Router),
        Some(&DhcpOptionV4::Router(vec![Ipv4Addr::new(192, 168, 1, 1)]))
    );
    let offered_ip = offer_msg.yiaddr();
    assert!(
        offered_ip >= Ipv4Addr::new(192, 168, 1, 100)
            && offered_ip <= Ipv4Addr::new(192, 168, 1, 200),
        "Offered IP {offered_ip} not within pool range"
    );

    // --- Step 2: REQUEST -> ACK ---
    let mut device_events = ctx.bus().subscribe_device();
    let ack_msg = h
        .exchange(
            Dhcpv4PacketBuilder::request(client_mac, offered_ip, cfg.server_id)
                .with_hostname("client-laptop")
                .build(),
        )
        .await?;
    assert_eq!(
        msg_type_v4(&ack_msg),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Ack))
    );
    assert_eq!(ack_msg.yiaddr(), offered_ip);

    // The REQUEST's transaction event names the address it asked for (shown by `lanforge watch`).
    let mut request_details = None;
    while let Ok(timed) = device_events.try_recv() {
        if let LanforgeEvent::Device(DeviceEvent::DhcpV4Transaction {
            msg_type: DhcpV4MessageType::Request,
            details,
            ..
        }) = timed.event.clone()
        {
            request_details = details;
        }
    }
    assert_eq!(request_details, Some(format!("asks for {offered_ip}")));

    // --- Step 3: Verify Context State Updates ---
    let dev = ctx
        .get_device(&client_mac)
        .ok_or("Device should be registered in context")?;
    assert_eq!(dev.display_hostname(), "client-laptop");
    match dev.v4 {
        IPv4State::Dynamic(ref lease) => assert_eq!(lease.ip, offered_ip),
        _ => return Err("Expected dynamic IPv4 lease in device state".into()),
    }
    let stats = ctx.dhcpv4_stats();
    assert_eq!(stats.discovers.load(Ordering::Relaxed), 1);
    assert_eq!(stats.offers.load(Ordering::Relaxed), 1);
    assert_eq!(stats.requests.load(Ordering::Relaxed), 1);
    assert_eq!(stats.acks.load(Ordering::Relaxed), 1);

    // --- Step 4: static reservations ---
    // A host pinned outside the pool is offered its address.
    let static_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let pinned_ip = Ipv4Addr::new(192, 168, 1, 50);
    static_host(&ctx, static_mac, "static-printer", Some(pinned_ip), None);
    let static_offer = h
        .exchange(
            Dhcpv4PacketBuilder::discover(static_mac)
                .with_hostname("printer")
                .build(),
        )
        .await?;
    assert_eq!(
        static_offer.yiaddr(),
        pinned_ip,
        "Expected offered IP to match pinned static IP"
    );

    // A reservation inside the pool beats a dynamic client asking for it (INIT-REBOOT), even
    // while its host is offline.
    let reserved = Ipv4Addr::new(192, 168, 1, 120);
    static_host(
        &ctx,
        MacAddr([0x02, 0, 0, 0, 0, 0x5a]),
        "nas",
        Some(reserved),
        None,
    );
    let intruder = MacAddr([0x02, 0, 0, 0, 0, 0x66]);
    let reply = h
        .exchange(Dhcpv4PacketBuilder::request(intruder, reserved, cfg.server_id).build())
        .await?;
    assert_eq!(
        msg_type_v4(&reply),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Nak)),
        "a reserved address must not be leased to another client"
    );

    // --- Step 5: Clean Shutdown ---
    h.stop().await
}

/// A hostname creates a device only along with a lease. INFORM is answered for any chaddr
/// (RFC 2131 §3.4) and an OFFER leases nothing, so naming unknown MACs through them let one
/// host fill the device table (and redb) with forged named devices, kept 7 days each.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_name_without_lease_creates_no_device() -> Result<(), Box<dyn Error>> {
    let cfg = create_test_v4_config();
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;
    let ctx = h.ctx.clone();

    // A known device that sends an INFORM is named by it.
    let known = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
    let ip = h.acquire(known).await?.yiaddr();
    h.exchange(
        Dhcpv4PacketBuilder::inform(known, ip)
            .with_hostname("desk")
            .build(),
    )
    .await?;
    settle().await;
    assert_eq!(
        ctx.get_device(&known)
            .map(|d| d.display_hostname().to_string()),
        Some("desk".to_string())
    );

    let forged = MacAddr([0x02, 0, 0, 0, 0, 0x02]);
    let inform = Dhcpv4PacketBuilder::inform(forged, Ipv4Addr::new(192, 168, 1, 77));
    let ack = h.exchange(inform.with_hostname("ghost").build()).await?;
    assert_eq!(
        msg_type_v4(&ack),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Ack))
    );
    let offered = MacAddr([0x02, 0, 0, 0, 0, 0x03]);
    h.exchange(
        Dhcpv4PacketBuilder::discover(offered)
            .with_hostname("ghost2")
            .build(),
    )
    .await?;
    settle().await;
    assert!(ctx.get_device(&forged).is_none(), "INFORM minted a device");
    assert!(ctx.get_device(&offered).is_none(), "OFFER minted a device");

    h.stop().await
}

/// The lease the daemon records must be the lease the client was given. With a pool lease longer
/// than the global one, the state expired the lease early and the address could be handed to
/// another device while the first still used it.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_records_the_pool_lease_the_client_received() -> Result<(), Box<dyn Error>> {
    let mut cfg = create_test_v4_config();
    cfg.lease_time = 3600;
    cfg.pools[0].lease_time = Some(86_400);
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;

    let mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x66]);
    let ack = h.acquire(mac).await?;
    assert_eq!(
        ack.opts().get(OptionCodeV4::AddressLeaseTime),
        Some(&DhcpOptionV4::AddressLeaseTime(86_400))
    );

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let dev = h.ctx.get_device(&mac).ok_or("device registered")?;
    let IPv4State::Dynamic(ref lease) = dev.v4 else {
        return Err("expected a dynamic lease".into());
    };
    let recorded = u64::from(lease.expires).saturating_sub(now);
    assert!(
        (86_390..=86_400).contains(&recorded),
        "state records a {recorded}s lease, the client was given 86400s"
    );

    h.stop().await
}

/// RFC 2131 §4.3.1: an OFFER only reserves the address; the lease exists once the server ACKs.
/// The daemon recorded a full lease on OFFER, so a client that took another server's offer (a
/// repeater or ISP modem with DHCP left on) kept a phantom lease and the address stayed taken.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_offer_is_not_a_lease() -> Result<(), Box<dyn Error>> {
    let mut cfg = create_test_v4_config();
    let only_ip = Ipv4Addr::new(192, 168, 1, 150);
    cfg.pools[0].range_start = only_ip;
    cfg.pools[0].range_end = only_ip;
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;

    // Client A is offered the only address but has not requested it yet: no lease.
    let a = MacAddr([0x02, 0, 0, 0, 0, 0x0a]);
    let offer = h.exchange(Dhcpv4PacketBuilder::discover(a).build()).await?;
    assert_eq!(offer.yiaddr(), only_ip);
    let leased = h
        .ctx
        .get_device(&a)
        .is_some_and(|d| matches!(d.v4, IPv4State::Dynamic(_)));
    assert!(!leased, "OFFER must not create a lease");

    // A takes another server's offer.
    let other_server = Ipv4Addr::new(192, 168, 1, 254);
    h.send(Dhcpv4PacketBuilder::request(a, only_ip, other_server).build())
        .await;

    // Client B must get the address A declined by choosing elsewhere.
    let b = MacAddr([0x02, 0, 0, 0, 0, 0x0b]);
    let ack = h.acquire(b).await?;
    assert_eq!(ack.yiaddr(), only_ip);

    h.stop().await
}

// characterization: pins behaviour that is already correct (owner-verified on hardware) so a
// refactor cannot silently break it; it cannot be made to fail on the current code.
/// Renaming or editing a pool without changing its range keeps every existing lease: a renewing
/// client gets the same address and the state keeps its lease.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_pool_rename_keeps_leases() -> Result<(), Box<dyn Error>> {
    let cfg = create_test_v4_config();
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;

    let mac = MacAddr([0x02, 0, 0, 0, 0, 0x42]);
    let leased = h.acquire(mac).await?.yiaddr();

    let mut renamed = cfg.pools.clone();
    renamed[0].name = Some("Renamed scope".into());
    renamed[0].dns_servers = vec![Ipv4Addr::new(1, 1, 1, 1)];
    h.ctx.update_dhcp_v4_pools(renamed);
    settle().await;

    let ack = h
        .exchange(Dhcpv4PacketBuilder::request(mac, leased, cfg.server_id).build())
        .await?;
    assert_eq!(
        msg_type_v4(&ack),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Ack))
    );
    assert_eq!(
        ack.yiaddr(),
        leased,
        "renewal after a pool rename keeps the address"
    );
    let dev = h.ctx.get_device(&mac).ok_or("device registered")?;
    assert!(matches!(dev.v4, IPv4State::Dynamic(ref l) if l.ip == leased));

    h.stop().await
}

/// A client with a dynamic lease whose host is then reserved a static address: its stale REQUEST
/// for the old address is NAKed, the next DISCOVER is offered the static address, and the ACK
/// keeps the device `Static` (never downgraded by a lease grant) with the reverse index intact.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_dynamic_lease_becomes_a_static_reservation() -> Result<(), Box<dyn Error>> {
    let cfg = create_test_v4_config();
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;
    let ctx = h.ctx.clone();
    let mac = MacAddr([0xAA, 0x11, 0x22, 0x33, 0x44, 0x55]);

    let initial_ip = h.acquire(mac).await?.yiaddr();
    settle().await;
    let dev = ctx.get_device(&mac).ok_or("device registered in core")?;
    assert!(matches!(dev.v4, IPv4State::Dynamic(ref l) if l.ip == initial_ip));
    assert_eq!(ctx.get_mac_by_ip(IpAddr::V4(initial_ip)), Some(mac));

    // The administrator reserves 192.168.1.50 for this host.
    let static_ip = Ipv4Addr::new(192, 168, 1, 50);
    static_host(&ctx, mac, "workstation-pc", Some(static_ip), None);
    settle().await;
    let dev = ctx.get_device(&mac).ok_or("device exists")?;
    assert!(matches!(dev.v4, IPv4State::Static(ip) if ip == static_ip));

    // Renewing the old dynamic address must be refused...
    let nak = h
        .exchange(Dhcpv4PacketBuilder::request(mac, initial_ip, cfg.server_id).build())
        .await?;
    assert_eq!(
        msg_type_v4(&nak),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Nak)),
        "stale dynamic lease must be NAKed once the host has a static reservation"
    );
    // ...and the client falling back to DISCOVER is offered the static address.
    let offer = h
        .exchange(Dhcpv4PacketBuilder::discover(mac).build())
        .await?;
    assert_eq!(offer.yiaddr(), static_ip);
    let ack = h
        .exchange(Dhcpv4PacketBuilder::request(mac, static_ip, cfg.server_id).build())
        .await?;
    assert_eq!(ack.yiaddr(), static_ip);

    settle().await;
    let dev = ctx.get_device(&mac).ok_or("device exists")?;
    assert!(
        matches!(dev.v4, IPv4State::Static(ip) if ip == static_ip),
        "core state must remain Static, never downgraded by a lease grant"
    );
    assert_eq!(ctx.get_mac_by_ip(IpAddr::V4(static_ip)), Some(mac));

    // RFC 5227 address conflict detection can make the client DECLINE its own reservation (a
    // stray ARP probe during its probe window) or it RELEASEs it on shutdown. Neither is the
    // administrator removing the reservation: the next DISCOVER is still offered the static
    // address. The reservation used to drop to `None`, so the host got a pool address until
    // it was configured again.
    for msg in [
        Dhcpv4PacketBuilder::decline(mac, static_ip, cfg.server_id).build(),
        Dhcpv4PacketBuilder::release(mac, static_ip, cfg.server_id).build(),
    ] {
        h.send(msg).await;
        settle().await;
        let dev = ctx.get_device(&mac).ok_or("device exists")?;
        assert!(
            matches!(dev.v4, IPv4State::Static(ip) if ip == static_ip),
            "a DECLINE or RELEASE must not drop the static reservation, got {:?}",
            dev.v4
        );
        let offer = h
            .exchange(Dhcpv4PacketBuilder::discover(mac).build())
            .await?;
        assert_eq!(offer.yiaddr(), static_ip);
    }

    h.stop().await
}

/// A pool edited while serving (WebUI, `lanforge reload`) applies in place, in DHCPv4 and
/// DHCPv6: only the config copy used to be swapped, so the old range kept being offered and a client renewing an
/// address of the new range was NAKed until the daemon restarted.
#[tokio::test(start_paused = true)]
async fn test_dhcp_pool_change_applies_in_place() -> Result<(), Box<dyn Error>> {
    let cfg = create_test_v4_config();
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;
    let first = h
        .acquire(MacAddr([0x02, 0, 0, 0, 0x10, 0x01]))
        .await?
        .yiaddr();
    assert!((100..=200).contains(&first.octets()[3]), "{first}");

    let only = Ipv4Addr::new(192, 168, 1, 50);
    let mut pools = cfg.pools.clone();
    pools[0].range_start = only;
    pools[0].range_end = only;
    h.ctx.update_dhcp_v4_pools(pools);
    // The lease now outside the pool is told to renew (RFC 3203)...
    let forcerenew = h.reply().await?;
    assert_eq!(
        msg_type_v4(&forcerenew),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::ForceRenew))
    );
    assert_eq!(forcerenew.ciaddr(), first);

    // ...and new clients are served from the new range.
    let mac = MacAddr([0x02, 0, 0, 0, 0x10, 0x02]);
    let offer = h
        .exchange(Dhcpv4PacketBuilder::discover(mac).build())
        .await?;
    assert_eq!(offer.yiaddr(), only, "offered from the new range");
    let ack = h
        .exchange(Dhcpv4PacketBuilder::request(mac, only, cfg.server_id).build())
        .await?;
    assert_eq!(
        msg_type_v4(&ack),
        Some(&DhcpOptionV4::MessageType(MessageTypeV4::Ack))
    );
    h.stop().await?;

    // DHCPv6 likewise: it swapped only its config copy and kept allocating from the old range.
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let (ctx, _bus) = init_test_context_with_interface(1, "lan0", server_mac);
    let mut cfg = create_test_v6_config();
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    let h = V6Harness::start(ctx.clone(), cfg.clone()).await?;
    let only: Ipv6Addr = "fd97:f00d:cafe:3731::50".parse()?;
    cfg.pools[0].range_start = Some(Ipv6AddrOrSuffix::Full(only));
    cfg.pools[0].range_end = Some(Ipv6AddrOrSuffix::Full(only));
    ctx.update_dhcp_v6_pools(cfg.pools);
    settle().await;
    let adv = h
        .exchange(
            Dhcpv6PacketBuilder::solicit(Duid::new(vec![0, 3, 0, 1, 2, 0, 0, 0, 0x10, 3])).build(),
        )
        .await
        .ok_or("no Advertise")?;
    let offered: Vec<_> = ia_na_addrs(&adv).into_iter().map(|(a, _, _)| a).collect();
    assert_eq!(offered, [only], "offered from the new range");
    h.stop().await
}

/// A lease released in core returns its address to the pool: with a one-address pool, a second
/// client gets no OFFER while the first holds the lease and is offered the address once the
/// lease is gone.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_released_lease_returns_the_address_to_the_pool() -> Result<(), Box<dyn Error>>
{
    let mut cfg = create_test_v4_config();
    let only_ip = Ipv4Addr::new(192, 168, 1, 100);
    cfg.pools[0].range_start = only_ip;
    cfg.pools[0].range_end = only_ip;
    let h = V4Harness::start(V4Harness::context(&cfg), cfg.clone()).await?;
    let mac1 = MacAddr([0x10; 6]);
    let mac2 = MacAddr([0x20; 6]);

    assert_eq!(h.acquire(mac1).await?.yiaddr(), only_ip);

    h.send(Dhcpv4PacketBuilder::discover(mac2).build()).await;
    assert!(
        h.stays_silent(Duration::from_millis(150)).await,
        "pool exhausted: no OFFER expected"
    );

    let _ = h.ctx.apply(DeviceUpdate::LeaseReleased {
        mac: mac1,
        target: LeaseTarget::V4,
    });
    settle().await;

    let offer = h
        .exchange(Dhcpv4PacketBuilder::discover(mac2).build())
        .await?;
    assert_eq!(
        offer.yiaddr(),
        only_ip,
        "the released address is offered again"
    );

    h.stop().await
}

/// The owner's `[dhcp.v4]`: a pool and no `dns`, no `router`. A file without them must announce
/// this server's own address (onboarding writes the LAN IP; the file may omit it). It announced
/// the hard-coded default `192.168.0.1`: inside the /22, so nothing healed it, and every
/// IPv4-only client (UPS, 3D printer) sent its queries and its traffic to an address nobody
/// answers.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_without_configured_dns_or_router_announces_this_server()
-> Result<(), Box<dyn Error>> {
    let (ctx, _bus) = init_test_context();
    ctx.set_target_interface_name("lan0".to_string());
    let server = Ipv4Addr::new(192, 168, 3, 1);
    let mask = Ipv4Addr::new(255, 255, 252, 0);
    let pool = Dhcpv4Pool {
        name: Some("Pool 1".to_string()),
        range_start: Ipv4Addr::new(192, 168, 1, 2),
        range_end: Ipv4Addr::new(192, 168, 1, 240),
        lease_time: Some(86_400),
        subnet_mask: Some(mask),
        ..Default::default()
    };
    // The server id is this server's LAN address (the sanity pass sets it from the interface);
    // the file names neither router nor DNS.
    let cfg = Dhcpv4Config {
        enabled: true,
        iface: "lan0".into(),
        server_id: server,
        subnet_mask: mask,
        pools: vec![pool.clone()],
        ..Default::default()
    };
    ctx.apply_config(
        ConfigPatch::new()
            .with_dhcp_v4_pools(vec![pool])
            .with_dhcp_v4_options(Dhcpv4Options {
                router: None,
                subnet_mask: Some(mask),
                dns_servers: Vec::new(),
                ..Default::default()
            }),
    );
    let h = V4Harness::start(ctx, cfg).await?;

    let ack = h
        .acquire(MacAddr([0x78, 0x1c, 0x3c, 0x3a, 0xe5, 0x28]))
        .await?;
    assert_eq!(dns_of(&ack), Some(vec![server]));
    assert_eq!(
        ack.opts().get(OptionCodeV4::Router),
        Some(&DhcpOptionV4::Router(vec![server]))
    );

    h.stop().await
}

/// Which resolvers a `[dhcp.v4]` without `dns` announces: with no local DNS (built without it, or
/// `[dns] enabled = false`) the ISP's IPv4 resolvers from the live `PPPoE` session, following
/// them when they change and falling back to the host's own upstreams while the session is down
/// (never this host, which answers no DNS, nor a guess); this server once the local DNS is on,
/// switched in place.
#[tokio::test(start_paused = true)]
async fn test_dhcpv4_dns_follows_the_local_dns_server_and_the_wan_resolvers()
-> Result<(), Box<dyn Error>> {
    let (ctx, _bus) = init_test_context();
    ctx.set_target_interface_name("lan0".to_string());
    let server = Ipv4Addr::new(192, 168, 3, 1);
    let mask = Ipv4Addr::new(255, 255, 252, 0);
    let pool = Dhcpv4Pool {
        name: Some("Pool 1".to_string()),
        range_start: Ipv4Addr::new(192, 168, 1, 2),
        range_end: Ipv4Addr::new(192, 168, 1, 240),
        lease_time: Some(86_400),
        ..Default::default()
    };
    let cfg = Dhcpv4Config {
        enabled: true,
        iface: "lan0".into(),
        server_id: server,
        router: server,
        subnet_mask: mask,
        pools: vec![pool.clone()],
        ..Default::default()
    };
    assert!(cfg.local_dns, "built with the DNS server");
    let dns_on = DnsListenConfig::default();
    let dns_off = DnsListenConfig {
        enabled: false,
        ..DnsListenConfig::default()
    };
    let options = Dhcpv4Options {
        router: Some(server),
        subnet_mask: Some(mask),
        ..Default::default()
    };
    ctx.apply_config(
        ConfigPatch::new()
            .with_dhcp_v4_pools(vec![pool])
            .with_dhcp_v4_options(options)
            .with_dns_listen(dns_off.clone()),
    );
    let isp_a = Ipv4Addr::new(200, 175, 5, 139);
    let isp_b = Ipv4Addr::new(200, 175, 89, 139);
    let session = |dns: Vec<IpAddr>| {
        Some(PppoeStatusResponse {
            enabled: true,
            state: PppoeSessionState::Connected,
            dns_servers: dns,
            ..Default::default()
        })
    };
    ctx.set_pppoe_status(session(vec![
        IpAddr::V4(isp_a),
        "2804:14d::1".parse::<IpAddr>()?,
    ]));
    let h = V4Harness::start(ctx.clone(), cfg.clone()).await?;
    let mac = |n: u8| MacAddr([0x00, 0x11, 0x22, 0x33, 0x66, n]);

    // DNS off, session up at start: the ISP's IPv4 resolver only.
    assert_eq!(dns_of(&h.acquire(mac(1)).await?), Some(vec![isp_a]));

    // The ISP's resolvers change: new clients get the new ones.
    ctx.set_pppoe_status(session(vec![IpAddr::V4(isp_b)]));
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::Pppoe(PppoeEvent::DnsServersChanged {
            servers: vec![IpAddr::V4(isp_b)],
        }));
    settle().await;
    assert_eq!(dns_of(&h.acquire(mac(2)).await?), Some(vec![isp_b]));

    // Local DNS switched on and off again, in place.
    ctx.update_dns_listen(dns_on.clone());
    settle().await;
    assert_eq!(
        dns_of(&h.acquire(mac(3)).await?),
        Some(vec![server]),
        "DNS on: this server"
    );
    ctx.update_dns_listen(dns_off.clone());
    settle().await;
    assert_eq!(
        dns_of(&h.acquire(mac(4)).await?),
        Some(vec![isp_b]),
        "DNS off again: the ISP's"
    );

    // Session down: the host's own upstreams (none known: no option 6).
    ctx.set_pppoe_status(None);
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::Pppoe(PppoeEvent::SessionDown {
            reason: "test".into(),
        }));
    settle().await;
    let host = host_resolvers(server);
    assert_eq!(
        dns_of(&h.acquire(mac(5)).await?),
        (!host.is_empty()).then_some(host)
    );
    h.stop().await?;

    // Built without the DNS server (`local_dns = false`): the ISP's even with `[dns]` enabled.
    ctx.update_dns_listen(dns_on);
    ctx.set_pppoe_status(session(vec![IpAddr::V4(isp_a)]));
    let h = V4Harness::start(
        ctx,
        Dhcpv4Config {
            local_dns: false,
            ..cfg
        },
    )
    .await?;
    assert_eq!(dns_of(&h.acquire(mac(6)).await?), Some(vec![isp_a]));
    h.stop().await
}

// ---------------------------------------------------------------------------
// DHCPv6
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn test_dhcpv6_synthetic_full_lifecycle() -> Result<(), Box<dyn Error>> {
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let (ctx, _bus) = init_test_context_with_interface(1, "lan0", server_mac);
    let cfg = create_test_v6_config();
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    let h = V6Harness::start(ctx.clone(), cfg)
        .await?
        .with_src("[fe80::cafe:100]:546".parse()?);

    let client_duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
    ]);

    // --- Step 1: SOLICIT -> ADVERTISE ---
    let adv_msg = h
        .exchange(Dhcpv6PacketBuilder::solicit(client_duid.clone()).build())
        .await
        .ok_or("no Advertise")?;
    assert_eq!(adv_msg.msg_type(), MessageTypeV6::Advertise);
    let server_duid = server_duid_of(&adv_msg)?;
    let offered_v6 = ia_na_addrs(&adv_msg)
        .first()
        .map(|(a, _, _)| *a)
        .ok_or("Expected IAAddr inside IANA in Advertise")?;
    let ula_start: Ipv6Addr = "fd97:f00d:cafe:3731::100".parse()?;
    let ula_end: Ipv6Addr = "fd97:f00d:cafe:3731::200".parse()?;
    assert!(
        offered_v6 >= ula_start && offered_v6 <= ula_end,
        "Offered IPv6 {offered_v6} not in ULA pool range"
    );

    // --- Step 2: REQUEST -> REPLY ---
    let reply_msg = h
        .exchange(
            Dhcpv6PacketBuilder::request(client_duid.clone(), server_duid)
                .with_ia_na(1, Some(offered_v6))
                .build(),
        )
        .await
        .ok_or("no Reply")?;
    assert_eq!(reply_msg.msg_type(), MessageTypeV6::Reply);

    // --- Step 3: Verify Context State Updates & Stats ---
    let dev = ctx
        .with_state(|state| {
            state
                .devices
                .values()
                .find(|d| d.duid.as_ref() == Some(&client_duid))
                .cloned()
        })
        .ok_or("Device with DUID should be registered in context state")?;
    assert!(
        dev.v6
            .iter()
            .any(|v6| matches!(v6, IPv6State::Dynamic(lease) if lease.ip == offered_v6)),
        "Device state must contain granted dynamic IPv6 lease"
    );
    let stats = ctx.dhcpv6_stats();
    assert_eq!(stats.solicits.load(Ordering::Relaxed), 1);
    assert_eq!(stats.advertises.load(Ordering::Relaxed), 1);
    assert_eq!(stats.requests.load(Ordering::Relaxed), 1);
    assert_eq!(stats.replies.load(Ordering::Relaxed), 1);

    // --- Step 4: Static Suffix Pinning ---
    let static_duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ]);
    static_host(
        &ctx,
        MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
        "static-v6-server",
        None,
        Some((static_duid.clone(), "::50".parse()?)),
    );
    let static_adv = h
        .exchange(Dhcpv6PacketBuilder::solicit(static_duid).build())
        .await
        .ok_or("no static Advertise")?;
    let expected_pinned: Ipv6Addr = "fd97:f00d:cafe:3731::50".parse()?;
    assert_eq!(
        ia_na_addrs(&static_adv).first().map(|(a, _, _)| *a),
        Some(expected_pinned),
        "Offered IPv6 must match pinned static suffix"
    );

    // --- Step 5: CONFIRM (RFC 8415 18.3.3) ---
    // A client back on a link (wake-up, replug) asks whether its addresses still fit: Success
    // for an on-link address, NotOnLink for one from a prefix this link no longer has (the
    // client then starts over). It used to get no Reply at all.
    let status_of = |m: &MessageV6| match m.opts().get(OptionCodeV6::StatusCode) {
        Some(Dhcpv6Option::StatusCode(s)) => Some(s.status),
        _ => None,
    };
    for (addr, want) in [
        (offered_v6, Status::Success),
        ("2001:db8:dead::1".parse()?, Status::NotOnLink),
    ] {
        let reply = h
            .exchange(
                Dhcpv6PacketBuilder::confirm(client_duid.clone())
                    .with_ia_na(1, Some(addr))
                    .build(),
            )
            .await
            .ok_or("no Reply to Confirm")?;
        assert_eq!(reply.msg_type(), MessageTypeV6::Reply);
        assert_eq!(status_of(&reply), Some(want), "{addr}");
    }

    // --- Step 6: Clean Shutdown ---
    h.stop().await
}

/// Pools follow the prefix of the served LAN interface only. On a `PPPoE` reconnect `ppp0` gets
/// its own /64; leasing addresses from it leaves clients with an unroutable IPv6 address.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_pool_ignores_wan_prefix_changes() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    const PPP0: u32 = 10;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let cfg = create_test_v6_config();
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    let h = V6Harness::start(ctx.clone(), cfg)
        .await?
        .with_src("[fe80::cafe:200]:546".parse()?);

    let set_gua = |ifindex: u32, gua: &str| {
        let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
            ifindex,
            state: Box::new(InterfaceState {
                v4: (ifindex == LAN).then_some((Ipv4Addr::new(192, 168, 1, 1), 24)),
                link_local: Some("fe80::1".parse().unwrap()),
                gua: Some(gua.parse().unwrap()),
                ula: (ifindex == LAN).then(|| "fd97:f00d:cafe:3731::".parse().unwrap()),
                gua_preferred: 3600,
                gua_valid: 7200,
                mac: Some(server_mac),
            }),
        });
    };
    let solicit = |n: u8| {
        let h = &h;
        async move {
            let duid = Duid::new(vec![
                0x00, 0x03, 0x00, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, n,
            ]);
            let adv = h
                .exchange(Dhcpv6PacketBuilder::solicit(duid).build())
                .await
                .expect("advertise in time");
            ia_na_addrs(&adv)
                .into_iter()
                .map(|(a, _, _)| a)
                .collect::<Vec<_>>()
        }
    };
    let in_prefix = |addr: &Ipv6Addr, prefix: &str| {
        let p: Ipv6Addr = prefix.parse().unwrap();
        addr.segments()[..4] == p.segments()[..4]
    };

    // `ppp0` renumbers: no lease may come from its prefix.
    set_gua(PPP0, "2804:bdc:1f38:c8e4::1");
    settle().await;
    let addrs = solicit(1).await;
    assert!(
        !addrs.iter().any(|a| in_prefix(a, "2804:bdc:1f38:c8e4::")),
        "leased from the WAN prefix: {addrs:?}"
    );

    // The LAN gets a delegated prefix: leases follow it.
    set_gua(LAN, "2804:bdc:508e:db00::1");
    settle().await;
    let addrs = solicit(2).await;
    assert!(
        addrs.iter().any(|a| in_prefix(a, "2804:bdc:508e:db00::")),
        "expected a lease from the LAN prefix: {addrs:?}"
    );
    assert!(!addrs.iter().any(|a| in_prefix(a, "2804:bdc:1f38:c8e4::")));

    // The delegation is lost (WAN outage): the GUA is withdrawn, the ULA, ours, is still leased.
    // It used to go out with zero lifetimes too, so clients lost their local address as well.
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex: LAN,
        state: Box::new(InterfaceState {
            link_local: Some("fe80::1".parse()?),
            ula: Some("fd97:f00d:cafe:3731::".parse()?),
            mac: Some(server_mac),
            ..InterfaceState::default()
        }),
    });
    settle().await;
    let duid = Duid::new(vec![0, 3, 0, 1, 0x10, 0x20, 0x30, 0x40, 0x50, 3]);
    let adv = h
        .exchange(Dhcpv6PacketBuilder::solicit(duid).build())
        .await
        .ok_or("no Advertise")?;
    let leases = ia_na_addrs(&adv);
    let ula = leases.iter().find(|(a, ..)| a.is_unique_local());
    assert!(ula.is_some_and(|(_, p, v)| *p > 0 && *v > 0), "{leases:?}");
    assert!(
        leases
            .iter()
            .all(|(a, _, v)| a.is_unique_local() || *v == 0),
        "no live GUA without a delegation: {leases:?}"
    );

    h.stop().await
}

/// Static host with a fixed suffix: the ULA lease is infinite (our own prefix), the GUA lease is
/// bounded by the delegated prefix, and T1 stays finite so the client renews and follows a
/// renumbered GUA (no Reconfigure: clients drop it unauthenticated). On the renewal after a
/// renumbering the old GUA address comes back with zero lifetimes and the new one keeps the
/// same suffix.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_static_suffix_follows_renumbered_gua() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let cfg = create_test_v6_config();
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:50a7:e800::1");

    // Static host with the `::1057:cafe` token.
    let duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
    ]);
    static_host(
        &ctx,
        MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
        "desktop",
        None,
        Some((duid.clone(), "::1057:cafe".parse()?)),
    );
    let h = V6Harness::start(ctx.clone(), cfg)
        .await?
        .with_src("[fe80::1057:cafe]:546".parse()?);

    let old_gua: Ipv6Addr = "2804:bdc:50a7:e800::1057:cafe".parse()?;
    let new_gua: Ipv6Addr = "2804:bdc:50a9:f300::1057:cafe".parse()?;
    let ula: Ipv6Addr = "fd97:f00d:cafe:3731::1057:cafe".parse()?;

    let adv = h
        .exchange(Dhcpv6PacketBuilder::solicit(duid.clone()).build())
        .await
        .ok_or("no Advertise")?;
    let server_duid = server_duid_of(&adv)?;
    assert_eq!(
        lifetimes_of(&adv, ula),
        Some((u32::MAX, u32::MAX)),
        "ULA lease is infinite: {:?}",
        ia_na_addrs(&adv)
    );
    assert_eq!(
        lifetimes_of(&adv, old_gua),
        Some((3600, 7200)),
        "GUA lease bounded by the PD: {:?}",
        ia_na_addrs(&adv)
    );

    // The bound is what the delegation has left now, not when the prefix was learned: it counts
    // down, and a renewal of the same prefix (no `PrefixChanged`) raises it again.
    let solicit = || h.exchange(Dhcpv6PacketBuilder::solicit(duid.clone()).build());
    advance(Duration::from_secs(1800)).await;
    let aged = solicit().await.ok_or("no Advertise")?;
    assert_eq!(lifetimes_of(&aged, old_gua), Some((1800, 5400)));
    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:50a7:e800::1");
    settle().await;
    let renewed = solicit().await.ok_or("no Advertise")?;
    assert_eq!(lifetimes_of(&renewed, old_gua), Some((3600, 7200)));

    // Until the client renews it keeps the withdrawn GUA as a preferred source address and
    // its IPv6 traffic is black-holed: T1 bounds that outage after a renumber.
    let t1 = ia_na_t1(&adv);
    assert!(
        t1 > 0 && t1 <= 300,
        "T1 must be finite and capped at 5 min, got {t1}"
    );

    // Bind the lease (Request), as the client does after the Advertise.
    let bound = h
        .exchange(
            Dhcpv6PacketBuilder::request(duid.clone(), server_duid.clone())
                .with_ia_na(1, Some(old_gua))
                .build(),
        )
        .await
        .ok_or("no Reply to Request")?;
    assert!(lifetimes_of(&bound, old_gua).is_some(), "lease bound");

    // Recorded as granted: only the ULA is infinite. The GUA took the ULA's expiry, so the
    // address of a withdrawn prefix stayed leased for good once the client changed its IAID.
    settle().await;
    let mac = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let recorded = || {
        let mut leases: Vec<(Ipv6Addr, u32, bool)> = ctx.with_state(|s| {
            s.devices[&mac]
                .v6
                .iter()
                .filter_map(|v| match v {
                    IPv6State::Dynamic(l) => Some((l.ip, l.iaid, l.expires == u32::MAX)),
                    _ => None,
                })
                .collect()
        });
        leases.sort_unstable();
        leases
    };
    assert_eq!(recorded(), [(old_gua, 1, false), (ula, 1, true)]);

    // The same host asks again under another IAID: the addresses move to it.
    h.exchange(
        Dhcpv6PacketBuilder::request(duid.clone(), server_duid.clone())
            .with_ia_na(2, Some(old_gua))
            .build(),
    )
    .await
    .ok_or("no Reply to Request")?;
    settle().await;
    assert_eq!(recorded(), [(old_gua, 2, false), (ula, 2, true)]);

    // The ISP delegates a new prefix; at T1 the client renews the address it holds.
    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:50a9:f300::1");
    settle().await;
    let reply = h
        .exchange(
            Dhcpv6PacketBuilder::renew(duid, server_duid)
                .with_ia_na(2, Some(old_gua))
                .build(),
        )
        .await
        .ok_or("no Reply to Renew")?;
    assert_eq!(
        lifetimes_of(&reply, old_gua),
        Some((0, 0)),
        "old GUA withdrawn: {:?}",
        ia_na_addrs(&reply)
    );
    assert!(
        lifetimes_of(&reply, new_gua).is_some_and(|(p, _)| p > 0),
        "same suffix on the new GUA: {:?}",
        ia_na_addrs(&reply)
    );

    h.stop().await
}

/// Owner's desktop (`NetworkManager`): DUID-UUID (no MAC inside), a stable-privacy link-local
/// (not EUI-64), a static host registered by MAC only, and a Rapid Commit Solicit. The Reply
/// granted `::1057:cafe` but recorded no binding, so every Renew got `NoBinding` and every
/// Rebind was ignored: the client stayed on a withdrawn GUA until its valid lifetime ran out.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_rapid_commit_reply_is_a_binding() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let cfg = create_test_v6_config();
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:50e2:7d00::1");

    let client_mac = MacAddr([0xbc, 0xfc, 0xe7, 0x8a, 0xa9, 0x73]);
    let client_ll: Ipv6Addr = "fe80::415:21a7:cd05:c6f9".parse()?;
    // Static suffix registered by MAC only (no DUID yet).
    let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
        mac: client_mac,
        update: Box::new(CliHostUpdate {
            hostname: Some("archie".to_string()).into(),
            duid: None.into(),
            v4_static: None.into(),
            v6_suffix: Some(Ipv6AddrOrSuffix::Suffix("::1057:cafe".parse()?)).into(),
            boot_file: None.into(),
            class: None.into(),
            origin: Origin::Static,
        }),
    });
    // Discovery saw the client's link-local before it spoke DHCPv6.
    let _ = ctx.apply(DeviceUpdate::NdpSeen {
        mac: client_mac,
        ip: client_ll,
        is_active: true,
    });

    // DUID-UUID (type 4).
    let mut duid_bytes = vec![0x00, 0x04];
    duid_bytes.extend_from_slice(&[
        0x5e, 0x22, 0x6b, 0xc2, 0xab, 0xe4, 0x5c, 0x01, 0x4f, 0xbf, 0x23, 0xa8, 0xdd, 0x61, 0x2a,
        0x24,
    ]);
    let duid = Duid::new(duid_bytes);
    const IAID: u32 = 0x1609_2fc9;

    let h = V6Harness::start(ctx.clone(), cfg)
        .await?
        .with_src(SocketAddr::new(IpAddr::V6(client_ll), 546));

    let ula: Ipv6Addr = "fd97:f00d:cafe:3731::1057:cafe".parse()?;
    let old_gua: Ipv6Addr = "2804:bdc:50e2:7d00::1057:cafe".parse()?;
    let new_gua: Ipv6Addr = "2804:bdc:5071:9400::1057:cafe".parse()?;

    let rc = h
        .exchange(
            Dhcpv6PacketBuilder::solicit(duid.clone())
                .with_ia_na(IAID, None)
                .with_rapid_commit(true)
                .build(),
        )
        .await
        .ok_or("no Reply to the Rapid Commit Solicit")?;
    assert_eq!(rc.msg_type(), MessageTypeV6::Reply);
    // RFC 8415 §18.3.1: a Reply that commits the Solicit carries the Rapid Commit option.
    assert!(
        rc.opts().get(OptionCodeV6::RapidCommit).is_some(),
        "the Rapid Commit Reply must echo the option"
    );
    let server_duid = server_duid_of(&rc)?;
    let granted: Vec<_> = ia_na_addrs(&rc).into_iter().map(|(a, _, _)| a).collect();
    assert!(
        granted.contains(&ula) && granted.contains(&old_gua),
        "{granted:?}"
    );
    settle().await;

    // T1, same prefix: the server must know the binding it just granted.
    let renew = h
        .exchange(
            Dhcpv6PacketBuilder::renew(duid.clone(), server_duid)
                .with_ia_na(IAID, Some(old_gua))
                .build(),
        )
        .await
        .ok_or("no Reply to Renew")?;
    assert_eq!(
        status_code(&renew),
        None,
        "Renew answered with a status: {renew:?}"
    );
    assert!(
        lifetimes_of(&renew, old_gua).is_some_and(|(p, _)| p > 0),
        "binding renewed: {:?}",
        ia_na_addrs(&renew)
    );

    // The ISP renumbers; past T2 the client rebinds (multicast, no Server ID).
    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:5071:9400::1");
    settle().await;
    let rebind = h
        .exchange(
            Dhcpv6PacketBuilder::rebind(duid)
                .with_ia_na(IAID, Some(old_gua))
                .build(),
        )
        .await
        .ok_or("Rebind for a binding we granted was ignored")?;
    assert_eq!(
        lifetimes_of(&rebind, old_gua),
        Some((0, 0)),
        "{:?}",
        ia_na_addrs(&rebind)
    );
    assert!(
        lifetimes_of(&rebind, new_gua).is_some_and(|(p, _)| p > 0),
        "{:?}",
        ia_na_addrs(&rebind)
    );

    h.stop().await
}

/// A dynamic GUA lease follows the delegated prefix (RFC 8415 §18.3.1/§18.3.4) and records the
/// lifetime the client was given:
/// - the GUA is capped by the delegated prefix (7200 s, not the configured 86400 s) and the state
///   records how long the client holds that address (RFC 8415: lifetimes are per address);
/// - a renumbering sends nothing unsolicited (RFC 8415 §18.2.11: clients discard an
///   unauthenticated Reconfigure and `NetworkManager` never sends Reconfigure Accept);
/// - the lease is sticky per IAID only while its prefix is still served: on the Renew after a
///   renumber the old GUA comes back with zero lifetimes and an address on the current GUA is
///   granted (the owner's phone kept renewing a prefix three PDs old with full lifetimes).
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_dynamic_lease_follows_renumbered_gua() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    const IAID: u32 = 7;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let client_mac = MacAddr([0x54, 0x44, 0xa3, 0x46, 0xc2, 0x94]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let h = start_v6_gua(&ctx, LAN, server_mac).await?;
    let duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0x54, 0x44, 0xa3, 0x46, 0xc2, 0x94,
    ]);
    let old_prefix = Ipv6Prefix::from_addr("2804:bdc:5090:5600::".parse()?);
    let new_prefix = Ipv6Prefix::from_addr("2804:bdc:5071:9400::".parse()?);

    let adv = h
        .exchange(
            Dhcpv6PacketBuilder::solicit(duid.clone())
                .with_ia_na(IAID, None)
                .build(),
        )
        .await
        .ok_or("no Advertise")?;
    let server_duid = server_duid_of(&adv)?;
    let (old_gua, _, offered_valid) = ia_na_addrs(&adv)
        .into_iter()
        .find(|(a, _, _)| old_prefix.matches(a))
        .ok_or("no GUA offered")?;
    let bound = h
        .exchange(
            Dhcpv6PacketBuilder::request(duid.clone(), server_duid.clone())
                .with_ia_na(IAID, Some(old_gua))
                .build(),
        )
        .await
        .ok_or("no Reply to Request")?;
    let (_, given) = lifetimes_of(&bound, old_gua).ok_or("GUA bound")?;
    assert_eq!(given, offered_valid);
    assert!(
        given < 86_400,
        "the delegated prefix caps the lease: {given}"
    );
    settle().await;
    let recorded = recorded_v6_lease_secs(&ctx, &client_mac, old_gua).ok_or("lease recorded")?;
    assert!(
        recorded <= u64::from(given) && recorded + 10 >= u64::from(given),
        "state records a {recorded}s lease, the client holds the address for {given}s"
    );

    // Neighbour discovery knows the client's link-local, as on a real LAN.
    let _ = ctx.apply(DeviceUpdate::NdpSeen {
        mac: client_mac,
        ip: "fe80::5644:a3ff:fe46:c294".parse()?,
        is_active: true,
    });

    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:5071:9400::1");
    assert!(
        timeout(Duration::from_millis(300), h.handle.recv_payload())
            .await
            .is_err(),
        "the server must not send anything on a renumbering"
    );

    let reply = h
        .exchange(
            Dhcpv6PacketBuilder::renew(duid, server_duid)
                .with_ia_na(IAID, Some(old_gua))
                .build(),
        )
        .await
        .ok_or("no Reply to Renew")?;
    assert_eq!(
        lifetimes_of(&reply, old_gua),
        Some((0, 0)),
        "withdrawn GUA must come back with zero lifetimes: {:?}",
        ia_na_addrs(&reply)
    );
    assert!(
        ia_na_addrs(&reply)
            .iter()
            .any(|(a, p, _)| new_prefix.matches(a) && *p > 0),
        "an address on the current GUA: {:?}",
        ia_na_addrs(&reply)
    );

    h.stop().await
}

/// RFC 8415 §18.3.8: a Decline gives back the addresses it names. One IA held a ULA and a GUA;
/// declining the GUA dropped the whole IA from the state, the healthy ULA with it, so the
/// client's next Renew of the ULA got NoBinding.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_decline_of_one_address_keeps_the_others() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    const IAID: u32 = 7;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let client_mac = MacAddr([0x54, 0x44, 0xa3, 0x46, 0xc2, 0x94]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let h = start_v6_gua(&ctx, LAN, server_mac).await?;
    let duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0x54, 0x44, 0xa3, 0x46, 0xc2, 0x94,
    ]);
    let gua_prefix = Ipv6Prefix::from_addr("2804:bdc:5090:5600::".parse()?);

    let adv = h
        .exchange(
            Dhcpv6PacketBuilder::solicit(duid.clone())
                .with_ia_na(IAID, None)
                .build(),
        )
        .await
        .ok_or("no Advertise")?;
    let server_duid = server_duid_of(&adv)?;
    let bound = h
        .exchange(
            Dhcpv6PacketBuilder::request(duid.clone(), server_duid.clone())
                .with_ia_na(IAID, None)
                .build(),
        )
        .await
        .ok_or("no Reply to Request")?;
    let addrs: Vec<Ipv6Addr> = ia_na_addrs(&bound).into_iter().map(|(a, _, _)| a).collect();
    let gua = *addrs
        .iter()
        .find(|a| gua_prefix.matches(a))
        .ok_or("GUA bound")?;
    let ula = *addrs
        .iter()
        .find(|a| !gua_prefix.matches(a))
        .ok_or("ULA bound")?;
    settle().await;
    assert!(recorded_v6_lease_secs(&ctx, &client_mac, gua).is_some());
    assert!(recorded_v6_lease_secs(&ctx, &client_mac, ula).is_some());

    h.exchange(
        Dhcpv6PacketBuilder::decline(duid.clone(), server_duid.clone())
            .with_ia_na(IAID, Some(gua))
            .build(),
    )
    .await
    .ok_or("no Reply to Decline")?;
    settle().await;
    assert!(
        recorded_v6_lease_secs(&ctx, &client_mac, gua).is_none(),
        "the declined GUA leaves the binding"
    );
    assert!(
        recorded_v6_lease_secs(&ctx, &client_mac, ula).is_some(),
        "the ULA of the same IA stays bound"
    );

    let renewed = h
        .exchange(
            Dhcpv6PacketBuilder::renew(duid, server_duid)
                .with_ia_na(IAID, Some(ula))
                .build(),
        )
        .await
        .ok_or("no Reply to Renew")?;
    assert!(
        lifetimes_of(&renewed, ula).is_some_and(|(p, _)| p > 0),
        "the ULA renews: {:?}",
        ia_na_addrs(&renewed)
    );

    h.stop().await
}

/// A lease active when the service starts protects its address only while it lasts. Startup
/// reserved every then-active address for good, so each restart shrank the pool.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_lease_active_at_start_is_not_reserved_forever() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let holder = MacAddr([0x02, 0, 0, 0, 0, 0xa1]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let taken: Ipv6Addr = "2804:bdc:5090:5600::250".parse()?;
    let _ = ctx.apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
        mac: Some(holder),
        duid: Duid::new(vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 0xa1]),
        iaid: 1,
        addrs: iter::once((taken, SystemTime::now() + Duration::from_hours(1))).collect(),
    })));
    let h = start_v6_gua(&ctx, LAN, server_mac).await?;
    let asks_for_taken = || {
        Dhcpv6PacketBuilder::solicit(Duid::new(vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 0xb2]))
            .with_ia_na(1, Some(taken))
            .build()
    };
    let offered = |adv: &MessageV6| -> Vec<Ipv6Addr> {
        ia_na_addrs(adv).into_iter().map(|(a, _, _)| a).collect()
    };

    let adv = h.exchange(asks_for_taken()).await.ok_or("no Advertise")?;
    assert!(
        !offered(&adv).contains(&taken),
        "held by another client: {:?}",
        offered(&adv)
    );

    let _ = ctx.apply(DeviceUpdate::LeaseReleased {
        mac: holder,
        target: LeaseTarget::V6 { iaid: 1 },
    });
    let adv = h.exchange(asks_for_taken()).await.ok_or("no Advertise")?;
    assert!(
        offered(&adv).contains(&taken),
        "free again once the lease is gone: {:?}",
        offered(&adv)
    );

    h.stop().await
}

/// RFC 8415 §18.3.1: an Advertise binds nothing; the binding exists once the server answers a
/// Request (or a Rapid Commit Solicit) with a Reply. The service recorded the IA's last binding
/// on every Advertise: a client that released its address and solicited again (and may take
/// another server's offer) got the released lease back in the state, with a fresh expiry.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_advertise_is_not_a_lease() -> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    const IAID: u32 = 7;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let client_mac = MacAddr([0x54, 0x44, 0xa3, 0x46, 0xc2, 0x94]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let h = start_v6_gua(&ctx, LAN, server_mac).await?;
    let duid = Duid::new(vec![
        0x00, 0x03, 0x00, 0x01, 0x54, 0x44, 0xa3, 0x46, 0xc2, 0x94,
    ]);
    let solicit = || {
        Dhcpv6PacketBuilder::solicit(duid.clone())
            .with_ia_na(IAID, None)
            .build()
    };

    // A client that never bound gets no lease from an Advertise.
    let adv = h.exchange(solicit()).await.ok_or("no Advertise")?;
    assert_eq!(adv.msg_type(), MessageTypeV6::Advertise);
    let server_duid = server_duid_of(&adv)?;
    let (ip, _, _) = *ia_na_addrs(&adv).first().ok_or("addresses offered")?;
    settle().await;
    assert_eq!(recorded_v6_lease_secs(&ctx, &client_mac, ip), None);

    // Bound by Request/Reply, then released: the client gives back every address of the IA.
    let reply = h
        .exchange(
            Dhcpv6PacketBuilder::request(duid.clone(), server_duid.clone())
                .with_ia_na(IAID, Some(ip))
                .build(),
        )
        .await
        .ok_or("no Reply to Request")?;
    let bound: Vec<Ipv6Addr> = ia_na_addrs(&reply).into_iter().map(|(a, _, _)| a).collect();
    settle().await;
    for &a in &bound {
        assert!(
            recorded_v6_lease_secs(&ctx, &client_mac, a).is_some(),
            "bound {a}"
        );
    }
    let mut release =
        Dhcpv6PacketBuilder::release(duid.clone(), server_duid).with_ia_na(IAID, None);
    for &a in &bound {
        release = release.with_more_addr(a);
    }
    h.exchange(release.build())
        .await
        .ok_or("no Reply to Release")?;
    settle().await;
    for &a in &bound {
        assert_eq!(
            recorded_v6_lease_secs(&ctx, &client_mac, a),
            None,
            "released {a}"
        );
    }

    // Soliciting again only gets an offer: the released lease must not come back.
    let adv = h.exchange(solicit()).await.ok_or("no Advertise")?;
    assert_eq!(adv.msg_type(), MessageTypeV6::Advertise);
    settle().await;
    for (offered, _, _) in ia_na_addrs(&adv) {
        assert_eq!(
            recorded_v6_lease_secs(&ctx, &client_mac, offered),
            None,
            "an Advertise must not record a lease for {offered}"
        );
    }

    h.stop().await
}

/// A `[dhcp.v6]` without `dns` announces the nearest resolver in option 23, as DHCPv4 does:
/// with `[dns] enabled = false`, the ISP's IPv6 resolvers from the live `PPPoE` session (the
/// RDNSS of its RAs; never the IPv4 ones); with the local DNS on, this router; while that DNS
/// is not serving (a restart), none — a client keeps what it gets for the whole lease, and the
/// ISP's would take it out of the local names and filters.
#[tokio::test(start_paused = true)]
async fn test_dhcpv6_dns_falls_back_to_the_isp_only_when_local_dns_is_off()
-> Result<(), Box<dyn Error>> {
    const LAN: u32 = 1;
    let server_mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let (ctx, _bus) = init_test_context_with_interface(LAN, "lan0", server_mac);
    let cfg = Dhcpv6Config {
        dns_servers: Vec::new(),
        ..create_test_v6_config()
    };
    assert!(cfg.local_dns, "built with the DNS server");
    ctx.update_dhcp_v6_pools(cfg.pools.clone());
    set_lan_gua(&ctx, LAN, server_mac, "2804:bdc:50e2:7d00::1");
    // The router's own address on the LAN: its ULA, else its GUA.
    let lan = ctx.get_interface_state(LAN);
    let router = lan.ula.or(lan.gua).ok_or("no LAN address")?;
    let dns_on = DnsListenConfig::default();
    let dns_off = DnsListenConfig {
        enabled: false,
        ..DnsListenConfig::default()
    };
    ctx.update_dns_listen(dns_off.clone());
    let isp: Ipv6Addr = "2804:14d:1:0:181:213:132:2".parse()?;
    ctx.set_pppoe_status(Some(PppoeStatusResponse {
        enabled: true,
        state: PppoeSessionState::Connected,
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(200, 175, 5, 139)), IpAddr::V6(isp)],
        ..Default::default()
    }));
    let h = V6Harness::start(ctx.clone(), cfg)
        .await?
        .with_src(SocketAddr::new(
            IpAddr::V6("fe80::415:21a7:cd05:c6f9".parse()?),
            546,
        ));
    let duid = Duid::new(vec![0x00, 0x03, 0x00, 0x01, 0x02, 0, 0, 0, 0, 0x23]);
    let announced = || async {
        let adv = h
            .exchange(
                Dhcpv6PacketBuilder::solicit(duid.clone())
                    .with_ia_na(1, None)
                    .build(),
            )
            .await?;
        match adv.opts().get(OptionCodeV6::DomainNameServers) {
            Some(Dhcpv6Option::DomainNameServers(servers)) => Some(servers.clone()),
            _ => Some(Vec::new()),
        }
    };

    assert_eq!(
        announced().await,
        Some(vec![isp]),
        "DNS off: the ISP's IPv6 ones"
    );

    ctx.update_dns_listen(dns_on);
    ctx.set_service_state(ServiceId::Dns, ServiceState::Online);
    assert_eq!(
        announced().await,
        Some(vec![router]),
        "DNS serving: this router"
    );

    ctx.set_service_state(ServiceId::Dns, ServiceState::Starting);
    assert_eq!(announced().await, Some(Vec::new()), "DNS restarting: none");

    ctx.update_dns_listen(dns_off);
    ctx.set_pppoe_status(None);
    assert_eq!(
        announced().await,
        Some(Vec::new()),
        "DNS off, WAN down: none"
    );

    h.stop().await
}

// ---------------------------------------------------------------------------
// Both
// ---------------------------------------------------------------------------

/// Enabled with no pool, a DHCP server has nothing to serve: it settles as dormant (system
/// readiness must not wait on it) and serves once a pool is added. It used to stay `Starting`.
#[tokio::test(start_paused = true)]
async fn dhcp_without_pools_settles_dormant_and_serves_once_a_pool_appears()
-> Result<(), Box<dyn Error>> {
    let (ctx, _bus) = init_test_context_with_interface(1, "lan0", MacAddr([0xAA; 6]));
    let (v4_cfg, v6_cfg) = (create_test_v4_config(), create_test_v6_config());
    let (_h4, t4) = Dhcpv4Transport::inert();
    let (_h6, t6) = Dhcpv6Transport::inert();
    let mut v4 = Dhcpv4Service::with_transport(v4_cfg.clone(), ctx.clone(), t4);
    let mut v6 = Dhcpv6Service::with_transport(v6_cfg.clone(), ctx.clone(), t6);
    let (c4, c6) = (ctx.clone(), ctx.clone());
    let s4 = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Dhcp4, c4.clone());
        v4.serve(&c4, &h).await
    });
    let s6 = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Dhcp6, c6.clone());
        v6.serve(&c6, &h).await
    });

    wait_for_state(&ctx, ServiceId::Dhcp4, ServiceState::Inactive).await?;
    wait_for_state(&ctx, ServiceId::Dhcp6, ServiceState::Inactive).await?;

    ctx.update_dhcp_v4_pools(v4_cfg.pools.clone());
    ctx.update_dhcp_v6_pools(v6_cfg.pools.clone());
    wait_for_state(&ctx, ServiceId::Dhcp4, ServiceState::Online).await?;
    wait_for_state(&ctx, ServiceId::Dhcp6, ServiceState::Online).await?;

    s4.abort();
    s6.abort();
    Ok(())
}
