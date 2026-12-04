use crate::bus::{
    DeviceEvent, EventBus, EventVec, FirewallEvent, LanforgeEvent, NetworkChange, SystemEvent,
};
use crate::context::ConfigPatch;
use crate::context::LanforgeContext;
use crate::context::state::State;
use crate::error::CoreError;
use crate::service::ServiceHandle;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::firewall::{DynamicPortRequest, FirewallConfig, L4Protocol};
use lanforge_types::system::{Cap, ServiceId, ServiceState, SystemStatus};
use lanforge_types::update::DeviceUpdate;
use std::iter;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::task::yield_now;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_core_state_concurrency_stress() {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(bus, state, None);

    let mut write_tasks = Vec::new();
    for t_idx in 0u8..10 {
        let ctx = ctx.clone();
        write_tasks.push(tokio::spawn(async move {
            for i in 0u8..20 {
                let mac_bytes = [0x00, 0x11, 0x22, 0x33, t_idx, i];
                let mac = MacAddr(mac_bytes);
                let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
                    mac,
                    hostname: format!("host-{t_idx}-{i}"),
                });
                yield_now().await;
            }
        }));
    }

    let mut read_tasks = Vec::new();
    for _ in 0..10 {
        let ctx = ctx.clone();
        read_tasks.push(tokio::spawn(async move {
            for _ in 0..20 {
                ctx.with_state(|s| {
                    let _ = s.devices.len();
                });
                let _ = ctx.get_device(&MacAddr([0x00, 0x11, 0x22, 0x33, 0, 0]));
                yield_now().await;
            }
        }));
    }

    for t in write_tasks {
        t.await.unwrap();
    }
    for t in read_tasks {
        t.await.unwrap();
    }

    // Verify all 200 devices were added
    let count = ctx.with_state(|s| s.devices.len());
    assert_eq!(count, 200);
}

#[tokio::test]
async fn wait_for_service_ready_and_shutdown_abort() {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, None);

    // 1. When already online, wait_for_service returns Ok(()) immediately
    ctx.set_service_state(ServiceId::Dns, ServiceState::Online);
    assert!(ctx.wait_for_service(ServiceId::Dns).await.is_ok());

    // 2. When not online, it waits for ServiceReady event
    let ctx_clone = ctx.clone();
    let wait_handle = tokio::spawn(async move { ctx_clone.wait_for_service(ServiceId::Db).await });
    yield_now().await;
    ctx.set_service_state(ServiceId::Db, ServiceState::Online);
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::ServiceReady {
        id: ServiceId::Db,
    }));
    assert!(wait_handle.await.unwrap().is_ok());

    // 3. If context is already terminated, wait_for_service immediately fails with Shutdown
    ctx.terminate();
    assert!(matches!(
        ctx.wait_for_service(ServiceId::Db).await,
        Err(CoreError::Shutdown)
    ));

    // 4. If waiting and shutdown is signaled on the bus, wait terminates with Shutdown
    ctx.reset_lifecycle();
    let ctx_clone = ctx.clone();
    let wait_handle = tokio::spawn(async move { ctx_clone.wait_for_service(ServiceId::Db).await });
    yield_now().await;
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    assert!(matches!(
        wait_handle.await.unwrap(),
        Err(CoreError::Shutdown)
    ));
}

#[tokio::test]
async fn service_handle_stream_and_ready_idempotency() {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, None);
    let mut rx = bus.subscribe_system();

    let ctrl = ServiceHandle::new(ServiceId::Dns, ctx.clone());
    assert_eq!(ctrl.id(), ServiceId::Dns);

    ctrl.ready();
    assert_eq!(ctx.get_service_state(ServiceId::Dns), ServiceState::Online);
    let mut ready_count = 0;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev.event, LanforgeEvent::System(SystemEvent::ServiceReady { id }) if id == ServiceId::Dns)
        {
            ready_count += 1;
        }
    }
    assert_eq!(ready_count, 1);

    ctrl.ready();
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev.event, LanforgeEvent::System(SystemEvent::ServiceReady { id }) if id == ServiceId::Dns)
        {
            ready_count += 1;
        }
    }
    assert_eq!(ready_count, 1, "ServiceHandle::ready must be idempotent");

    let mut handle = ctx.service_handle();
    let _ = handle.publish(LanforgeEvent::System(SystemEvent::SystemReady));
    let next = handle.next_event().await;
    assert!(matches!(
        next.unwrap().event,
        LanforgeEvent::System(SystemEvent::SystemReady)
    ));

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    assert!(handle.next_event().await.is_none());
}

#[test]
fn context_capabilities_ports_and_firewall_tx() {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, None);

    // 1. Server capabilities matrix
    ctx.set_compiled_caps(smallvec::smallvec![
        Cap::Dns,
        Cap::DhcpV4,
        Cap::DhcpV6,
        Cap::Http,
    ]);
    ctx.set_status(SystemStatus {
        dns_enabled: true,
        dhcp_v4_enabled: false,
        dhcp_v6_enabled: false,
        http_enabled: true,
        ..Default::default()
    });
    let caps = ctx.server_capabilities();
    assert!(caps.enabled.contains(&Cap::Dns));
    assert!(caps.enabled.contains(&Cap::Http));
    assert!(!caps.enabled.contains(&Cap::DhcpV4));
    assert!(!caps.enabled.contains(&Cap::DhcpV6));

    // 2. Dynamic port registration and deduplication
    let mut rx = bus.subscribe_firewall();
    ctx.register_service_port(DynamicPortRequest {
        service: "webui".to_string(),
        zone: "internal".to_string(),
        comment: Some("WebUI port".to_string()),
        port: 80,
        protocol: L4Protocol::Tcp,
    });
    let ev = rx.try_recv().unwrap();
    assert!(matches!(
        ev.event,
        LanforgeEvent::Firewall(FirewallEvent::PortOpenRequested(ref req)) if req.port == 80 && req.service == "webui"
    ));
    ctx.register_service_port(DynamicPortRequest {
        service: "webui".to_string(),
        zone: "internal".to_string(),
        comment: Some("WebUI port".to_string()),
        port: 80,
        protocol: L4Protocol::Tcp,
    });
    assert_eq!(ctx.registered_service_ports().len(), 1);
    ctx.release_service_port("webui", 80, L4Protocol::Tcp);
    assert_eq!(ctx.registered_service_ports().len(), 0);
    let ev = rx.try_recv().unwrap();
    assert!(matches!(
        ev.event,
        LanforgeEvent::Firewall(FirewallEvent::PortReleaseRequested { port, .. }) if port == 80
    ));

    // 3. Firewall transaction lifecycle
    let report = ctx.stage_firewall_transaction(FirewallConfig::default());
    assert!(report.valid);
    let tx_id = report.tx_id.expect("Expected transaction ID");
    assert_eq!(ctx.get_staged_firewall_transaction().unwrap().tx_id, tx_id);
    let deadline = Instant::now() + Duration::from_secs(60);
    ctx.set_firewall_transaction_rollback(&tx_id, deadline);
    assert_eq!(
        ctx.get_staged_firewall_transaction()
            .and_then(|tx| tx.auto_rollback_deadline),
        Some(deadline)
    );
    assert!(
        ctx.clear_staged_firewall_transaction(Some(&tx_id))
            .is_some()
    );
    assert!(ctx.get_staged_firewall_transaction().is_none());
}

/// A service's uptime runs while it serves (Online, Active, Degraded) and stops when it
/// leaves; going Online → Degraded keeps counting. Nothing ever set the start before, so
/// every banner showed uptime 0.
#[test]
fn service_uptime_follows_the_serving_states() {
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    ctx.set_service_state(ServiceId::Dns, ServiceState::Starting);
    assert_eq!(ctx.get_service_uptime(ServiceId::Dns), 0);

    ctx.set_service_state(ServiceId::Dns, ServiceState::Online);
    ctx.inner
        .runtime
        .backdate_service_start(ServiceId::Dns, Duration::from_secs(5));
    assert!(ctx.get_service_uptime(ServiceId::Dns) >= 5);

    ctx.set_service_state(ServiceId::Dns, ServiceState::Degraded);
    assert!(
        ctx.get_service_uptime(ServiceId::Dns) >= 5,
        "degraded still serves"
    );

    ctx.set_service_state(ServiceId::Dns, ServiceState::Inactive);
    assert_eq!(ctx.get_service_uptime(ServiceId::Dns), 0);
}

fn hint(ctx: &LanforgeContext, mac: MacAddr, name: &str) -> EventVec {
    ctx.apply_with_events(DeviceUpdate::DhcpHostnameHint {
        mac,
        hostname: name.to_string(),
    })
}

fn refused_by(events: &EventVec) -> Option<MacAddr> {
    events.iter().find_map(|e| match e {
        LanforgeEvent::Device(DeviceEvent::NetworkUpdate { change, .. }) => match &**change {
            NetworkChange::HostnameRefused { holder, .. } => Some(*holder),
            _ => None,
        },
        _ => None,
    })
}

fn hostname_of(ctx: &LanforgeContext, mac: MacAddr) -> String {
    ctx.get_device(&mac)
        .map_or_else(String::new, |d| d.hostname.name.clone())
}

fn resolved(ctx: &LanforgeContext, name: &str) -> Option<MacAddr> {
    ctx.resolve_device(&name.parse().unwrap())
}

/// A port forward to `dev:<name>`, through the entry point the API and reload use.
fn forward_to(ctx: &LanforgeContext, names: &[&str]) {
    use lanforge_types::network::firewall::PortForwardRule;

    let mut fw = FirewallConfig::default();
    for (i, name) in names.iter().enumerate() {
        fw.port_forwards.push(PortForwardRule {
            comment: None,
            src_zone: "external".to_string(),
            internal_ip: format!("dev:{name}").parse().unwrap(),
            external_port: 8000 + u16::try_from(i).unwrap(),
            internal_port: 8000 + u16::try_from(i).unwrap(),
            protocol: L4Protocol::Tcp,
            enable_hairpin: false,
            family: None,
        });
    }
    let _ = ctx.apply_config(ConfigPatch::new().with_firewall(fw));
}

const SERVER: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
const INTRUDER: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);

fn new_ctx() -> LanforgeContext {
    LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None)
}

/// A banner sums the counters of every socket its service registered; a stop, dormancy or
/// failure drops them, a pause keeps them (the sockets survive a pause).
#[test]
fn banner_transport_sums_the_registered_counters() {
    use lanforge_types::network::snapshot::TransportMetrics;
    use lanforge_types::system::ServiceId;

    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    ctx.register_service(ServiceId::Dns, "DNS Server", &[], None);
    let transport = |ctx: &LanforgeContext| ctx.service_banners()[0].transport;
    assert_eq!(transport(&ctx), None, "nothing registered, nothing shown");

    let (v4, v6) = (
        Arc::new(TransportMetrics::new()),
        Arc::new(TransportMetrics::new()),
    );
    v4.record_rx(100);
    v6.record_rx(60);
    v6.record_tx(80);
    ctx.set_service_transports(ServiceId::Dns, vec![v4, Arc::clone(&v6)]);
    let sum = transport(&ctx).unwrap();
    assert_eq!((sum.rx_packets, sum.rx_bytes, sum.tx_bytes), (2, 160, 80));

    v6.record_rx(40);
    assert_eq!(
        transport(&ctx).unwrap().rx_bytes,
        200,
        "live counters, not a copy"
    );

    ctx.set_service_state(ServiceId::Dns, ServiceState::Paused);
    assert!(transport(&ctx).is_some());
    ctx.set_service_state(ServiceId::Dns, ServiceState::Error);
    assert_eq!(transport(&ctx), None);
}

/// Name bindings for port forwards, DNS rewrites, DNS fallback names, and restored redb
/// bindings hold against competing announcers; unbound names follow the latest announcer.
#[test]
fn name_bindings_forward_rewrite_fallback_and_restored() {
    use lanforge_types::network::dns::DnsRecordType;
    use lanforge_types::network::dns::adblock::{RewriteAnswer, RewriteRule};

    // Unbound names follow whoever announces them.
    let ctx = new_ctx();
    let _ = hint(&ctx, SERVER, "pixel");
    let events = hint(&ctx, INTRUDER, "pixel");
    assert_eq!(refused_by(&events), None);
    assert_eq!(hostname_of(&ctx, INTRUDER), "pixel");
    assert_eq!(resolved(&ctx, "pixel"), Some(INTRUDER));
    assert!(ctx.name_bindings().is_empty());

    // Port forward binds existing announcer and refuses others across DHCP/mDNS renewals.
    let ctx = new_ctx();
    let _ = hint(&ctx, SERVER, "servidor");
    forward_to(&ctx, &["servidor"]);
    assert_eq!(ctx.name_bindings().get("servidor"), Some(&SERVER));
    let events = hint(&ctx, INTRUDER, "Servidor");
    assert_eq!(refused_by(&events), Some(SERVER), "{events:?}");
    assert_eq!(resolved(&ctx, "servidor"), Some(SERVER));
    assert_ne!(hostname_of(&ctx, INTRUDER).to_lowercase(), "servidor");
    assert_eq!(ctx.read().bound_device("servidor"), Some(SERVER));
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, "servidor")), None);
    let _ = ctx.apply(DeviceUpdate::MdnsHostnameHint {
        mac: INTRUDER,
        hostname: "servidor".to_string(),
    });
    assert_eq!(resolved(&ctx, "servidor"), Some(SERVER));
    assert_eq!(refused_by(&hint(&ctx, SERVER, "servidor")), None);

    // Name referenced before announcement binds its first announcer.
    let ctx = new_ctx();
    forward_to(&ctx, &["servidor"]);
    assert!(ctx.name_bindings().is_empty());
    let _ = hint(&ctx, SERVER, "servidor");
    assert_eq!(ctx.name_bindings().get("servidor"), Some(&SERVER));
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, "servidor")), Some(SERVER));

    // DNS rewrite to `dev:<name>` binds like a forward.
    let ctx = new_ctx();
    let _ = hint(&ctx, SERVER, "pixie");
    let _ = ctx.apply_config(ConfigPatch::new().with_dns_rewrites(vec![RewriteRule {
        id: None,
        domain: "*.eonteam.xyz".to_string(),
        rtype: DnsRecordType::Device,
        answer: "dev:pixie".parse::<RewriteAnswer>().unwrap(),
    }]));
    assert_eq!(ctx.name_bindings().get("pixie"), Some(&SERVER));
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, "pixie")), Some(SERVER));

    // Restored bindings from redb hold before any announcement.
    let ctx = new_ctx();
    ctx.restore_name_bindings(iter::once(("servidor".to_string(), SERVER)).collect());
    forward_to(&ctx, &["servidor"]);
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, "servidor")), Some(SERVER));

    // DNS fallback name (`dev:<fallback>`) binds like a hostname.
    let ctx = new_ctx();
    let _ = hint(&ctx, SERVER, "servidor");
    let fallback = ctx.get_device(&SERVER).unwrap().dns_fallback.clone();
    forward_to(&ctx, &[&fallback]);
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, &fallback)), Some(SERVER));
}

/// Dropping the last reference or deleting the bound device frees the name for new announcers.
#[test]
fn name_bindings_release_on_unreference_and_device_delete() {
    let ctx = new_ctx();
    let _ = hint(&ctx, SERVER, "servidor");
    forward_to(&ctx, &["servidor"]);
    forward_to(&ctx, &[]);
    assert!(ctx.name_bindings().is_empty());
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, "servidor")), None);
    assert_eq!(resolved(&ctx, "servidor"), Some(INTRUDER));

    let ctx = new_ctx();
    let _ = hint(&ctx, SERVER, "servidor");
    forward_to(&ctx, &["servidor"]);
    let _ = ctx.apply(DeviceUpdate::HostRemoved { mac: SERVER });
    assert!(ctx.name_bindings().is_empty());
    assert_eq!(refused_by(&hint(&ctx, INTRUDER, "servidor")), None);
    assert_eq!(ctx.name_bindings().get("servidor"), Some(&INTRUDER));
}

/// Static host names are preferred over announcers, never bound, and stay indexed even when an
/// announcer drops the shared name or announces the same name.
#[test]
fn static_host_names_resist_binding_hijack_and_shared_drop() {
    use lanforge_types::device::StaticHost;
    use lanforge_types::identifiers::DeviceIdentifier;

    let nas = MacAddr([2, 0, 0, 0, 5, 1]);
    let static_nas = || {
        vec![StaticHost {
            mac: nas,
            hostname: "NAS".to_string(),
            v4: None,
            v6: None,
            boot_file: None,
        }]
    };

    // Preferred over dynamic announcer + not bound by forward.
    let ctx = new_ctx();
    let _ = hint(&ctx, INTRUDER, "nas");
    assert_eq!(ctx.apply_static_hosts(&static_nas()), Vec::<String>::new());
    assert_eq!(ctx.resolve_device(&"nas".parse().unwrap()), Some(nas));
    assert_eq!(ctx.resolve_device(&DeviceIdentifier::Mac(nas)), Some(nas));
    assert_eq!(ctx.resolve_device(&"printer".parse().unwrap()), None);
    forward_to(&ctx, &["nas"]);
    assert!(ctx.name_bindings().is_empty());

    // Announcer dropping shared name keeps static host indexed.
    assert_eq!(ctx.get_by_hostname("nas").map(|d| d.mac), Some(nas));
    let _ = hint(&ctx, INTRUDER, "tablet");
    assert_eq!(ctx.get_by_hostname("nas").map(|d| d.mac), Some(nas));

    // Announcer claiming static host's DNS name cannot take the DNS index, even after rebuild.
    let _ = hint(&ctx, INTRUDER, "NAS");
    let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
        mac: INTRUDER,
        ip: Ipv4Addr::new(192, 168, 1, 66),
        expires: SystemTime::now() + Duration::from_hours(1),
    });
    assert_eq!(ctx.get_by_hostname("nas").map(|d| d.mac), Some(nas));
    ctx.with_state_mut(State::rebuild_indices);
    assert_eq!(ctx.get_by_hostname("nas").map(|d| d.mac), Some(nas));
}

/// The spare copy caught up with what the last write changed, compared field by field with the
/// published state.
fn assert_spare_matches(ctx: &LanforgeContext, step: &str) {
    let published = ctx.read();
    let spare = ctx
        .inner
        .writer
        .lock()
        .caught_up_spare(&published)
        .expect("a spare copy");
    assert_eq!(*spare.devices, *published.devices, "{step}: devices");
    assert_eq!(
        *spare.indices.duid_index, *published.indices.duid_index,
        "{step}: duid index"
    );
    assert_eq!(
        *spare.indices.name_index, *published.indices.name_index,
        "{step}: name index"
    );
    assert_eq!(
        *spare.indices.ip_index, *published.indices.ip_index,
        "{step}: ip index"
    );
    assert_eq!(
        *spare.interfaces, *published.interfaces,
        "{step}: interfaces"
    );
    assert_eq!(
        *spare.transient_hosts, *published.transient_hosts,
        "{step}: transient hosts"
    );
    assert_eq!(
        *spare.static_registry, *published.static_registry,
        "{step}: static registry"
    );
    assert_eq!(
        *spare.name_references, *published.name_references,
        "{step}: name references"
    );
    assert_eq!(
        *spare.name_bindings, *published.name_bindings,
        "{step}: name bindings"
    );
    assert_eq!(
        *spare.hostname_refusals, *published.hostname_refusals,
        "{step}: hostname refusals"
    );
    assert_eq!(
        *spare.linked_addresses, *published.linked_addresses,
        "{step}: linked addresses"
    );
    assert_eq!(
        spare.indexing_enabled, published.indexing_enabled,
        "{step}: indexing flag"
    );
}

type WriteStep = (&'static str, Box<dyn Fn(&LanforgeContext)>);

/// One write of each kind, through the entry points services and the API use.
#[expect(
    clippy::too_many_lines,
    reason = "one write per tracked field, listed together"
)]
fn every_kind_of_write() -> Vec<WriteStep> {
    use lanforge_types::device::{StaticHost, TransientOrigin};
    use lanforge_types::identifiers::Duid;
    use lanforge_types::network::{Hostname, HostnameOrigin};
    use lanforge_types::update::{InterfaceState, TransientHostUpdate};
    use std::net::{IpAddr, Ipv6Addr};

    let lease = |ip: u8| DeviceUpdate::V4LeaseGranted {
        mac: SERVER,
        ip: Ipv4Addr::new(192, 168, 1, ip),
        expires: SystemTime::now() + Duration::from_hours(1),
    };
    let tailnet = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7));
    vec![
        ("lease", Box::new(move |c| assert!(c.apply(lease(10))))),
        (
            "hostname",
            Box::new(|c| assert!(!hint(c, SERVER, "servidor").is_empty())),
        ),
        (
            "duid",
            Box::new(|c| {
                let _ = c.apply(DeviceUpdate::DuidAssociated {
                    mac: Some(SERVER),
                    duid: Duid::new(vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
                    iaid: 1,
                });
            }),
        ),
        (
            "ndp",
            Box::new(|c| {
                let _ = c.apply(DeviceUpdate::NdpSeen {
                    mac: SERVER,
                    ip: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    is_active: true,
                });
                assert!(c.with_state(|s| !s.devices[&SERVER].v6.is_empty()));
            }),
        ),
        ("forward binds", Box::new(|c| forward_to(c, &["servidor"]))),
        (
            "refusal",
            Box::new(|c| assert_eq!(refused_by(&hint(c, INTRUDER, "servidor")), Some(SERVER))),
        ),
        (
            "transient host",
            Box::new(move |c| {
                let _ = c.apply(DeviceUpdate::TransientHostResolved(Box::new(
                    TransientHostUpdate {
                        ip: tailnet,
                        hostname: Hostname::new("archie".to_string(), HostnameOrigin::Static),
                        origin: TransientOrigin::Tailscale,
                    },
                )));
            }),
        ),
        (
            "linked",
            Box::new(|c| {
                assert!(c.apply(DeviceUpdate::LinkedAddressesSet {
                    mac: SERVER,
                    addresses: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9))],
                }));
            }),
        ),
        (
            "interfaces",
            Box::new(|c| {
                let _ = c.apply(DeviceUpdate::InterfaceIpsChanged {
                    ifindex: 2,
                    state: Box::new(InterfaceState {
                        gua: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1)),
                        ..InterfaceState::default()
                    }),
                });
            }),
        ),
        (
            "static host",
            Box::new(|c| {
                let nas = StaticHost {
                    mac: MacAddr([2, 0, 0, 0, 5, 1]),
                    hostname: "nas".to_string(),
                    v4: Some(Ipv4Addr::new(192, 168, 1, 5)),
                    v6: None,
                    boot_file: None,
                };
                assert_eq!(c.apply_static_hosts(&[nas]), Vec::<String>::new());
            }),
        ),
        (
            "address change",
            Box::new(move |c| assert!(c.apply(lease(11)))),
        ),
        (
            "device removed",
            Box::new(|c| assert!(c.apply(DeviceUpdate::HostRemoved { mac: SERVER }))),
        ),
        ("forward dropped", Box::new(|c| forward_to(c, &[]))),
        (
            "rebuild",
            Box::new(|c| c.with_state_mut(State::rebuild_indices)),
        ),
        ("indexing off", Box::new(|c| c.set_indexing_enabled(false))),
        ("reset", Box::new(LanforgeContext::reset)),
    ]
}

/// A write edits the writer's spare copy and the copy it replaces catches up by copying only
/// what changed: after every kind of write, the caught-up spare equals the published state.
#[test]
fn writer_spare_catches_up_after_every_kind_of_write() {
    let ctx = new_ctx();
    for (step, write) in &every_kind_of_write() {
        write(&ctx);
        assert_spare_matches(&ctx, step);
    }
    // The sequence really moved data through every tracked field.
    assert!(ctx.read().devices.is_empty(), "reset clears");
}

/// A reader holding a published copy across writes keeps it unchanged and never blocks the
/// writer: when the spare is still held, the write copies the published state instead.
#[test]
fn writer_never_waits_on_a_reader_holding_the_spare() {
    let ctx = new_ctx();
    let lease = |ip: u8| DeviceUpdate::V4LeaseGranted {
        mac: SERVER,
        ip: Ipv4Addr::new(192, 168, 1, ip),
        expires: SystemTime::now() + Duration::from_hours(1),
    };
    let v4 = |state: &State| state.devices.get(&SERVER).and_then(|d| d.v4.ip());

    assert!(ctx.apply(lease(10)));
    let held = ctx.read();
    assert!(ctx.apply(lease(20)), "edits the unheld spare");
    assert!(ctx.apply(lease(30)), "the spare is the held copy");
    assert_eq!(v4(&held), Some(Ipv4Addr::new(192, 168, 1, 10)));
    assert_eq!(ctx.with_state(v4), Some(Ipv4Addr::new(192, 168, 1, 30)));
    drop(held);
    assert_spare_matches(&ctx, "after the held copy");
    assert!(ctx.apply(lease(40)));
    assert_spare_matches(&ctx, "back on the spare");
}
