#![cfg(test)]

use crate::bus::{
    AdminChange, DeviceEvent, DnsEvent, EventBus, FirewallEvent, LanforgeEvent, NetworkEvent,
    PppoeEvent, SharedEvent, StorageEvent, SystemEvent, TrafficEvent,
};
use crate::context::LanforgeContext;
use crate::context::state::State;
use lanforge_types::config::DomainSet;
use lanforge_types::device::Origin;
use lanforge_types::events::PppoeSessionUp;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::firewall::L4Protocol;
use lanforge_types::update::{CliHostUpdate, DeviceUpdate, FieldUpdate};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn make_bus() -> Arc<EventBus> {
    Arc::new(EventBus::new())
}

#[test]
fn device_discovered_published_only_once() {
    let bus = make_bus();
    let mut rx = bus.subscribe();
    let ctx = LanforgeContext::new(Arc::clone(&bus), State::new(), None);

    let mac = MacAddr::parse("aa:bb:cc:dd:ee:ff").unwrap();
    let ip: Ipv4Addr = "192.168.0.10".parse().unwrap();
    let expires = SystemTime::now() + Duration::from_hours(1);

    let _ = ctx.apply(DeviceUpdate::V4LeaseGranted { mac, ip, expires });

    let mut events = vec![];
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(
        events.iter().any(|e: &SharedEvent| matches!(
            e.event,
            LanforgeEvent::Device(DeviceEvent::Discovered { .. })
        )),
        "Must publish DeviceDiscovered for a newly observed device"
    );
    assert!(
        events.iter().any(|e: &SharedEvent| matches!(
            e.event,
            LanforgeEvent::Device(DeviceEvent::NetworkUpdate { .. })
        )),
        "Must publish DeviceUpdated/NetworkUpdate"
    );

    let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
        mac,
        ip: "192.168.0.11".parse().unwrap(),
        expires,
    });

    let mut second_events = vec![];
    while let Ok(ev) = rx.try_recv() {
        second_events.push(ev);
    }
    assert!(
        !second_events.iter().any(|e: &SharedEvent| matches!(
            e.event,
            LanforgeEvent::Device(DeviceEvent::Discovered { .. })
        )),
        "Already known device must not generate DeviceDiscovered"
    );
}

#[test]
fn cli_host_update_publishes_events() {
    let bus = make_bus();
    let ctx = LanforgeContext::new(Arc::clone(&bus), State::new(), None);
    let mut rx = bus.subscribe();

    let mac = MacAddr::parse("aa:bb:cc:dd:ee:ff").unwrap();

    let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
        mac,
        update: Box::new(CliHostUpdate {
            hostname: FieldUpdate::Set("cli-host".to_string()),
            duid: FieldUpdate::NoChange,
            v4_static: FieldUpdate::NoChange,
            v6_suffix: FieldUpdate::NoChange,
            origin: Origin::Static,
            boot_file: FieldUpdate::NoChange,
            dns_fallback: FieldUpdate::NoChange,
            class: FieldUpdate::NoChange,
        }),
    });

    let mut events = vec![];
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }

    assert!(
        events.iter().any(|e| matches!(
            &e.event,
            LanforgeEvent::Device(DeviceEvent::AdminUpdate {
                change,
                ..
            }) if matches!(**change, AdminChange::HostnameChanged { ref hostname } if hostname == "cli-host")
        )),
        "Must publish HostnameChanged"
    );

    let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
        mac,
        update: Box::new(CliHostUpdate {
            hostname: FieldUpdate::NoChange,
            duid: FieldUpdate::NoChange,
            v4_static: FieldUpdate::Set("1.2.3.4".parse().unwrap()),
            v6_suffix: FieldUpdate::NoChange,
            origin: Origin::Static,
            boot_file: FieldUpdate::NoChange,
            dns_fallback: FieldUpdate::NoChange,
            class: FieldUpdate::NoChange,
        }),
    });

    let mut events = vec![];
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }

    assert!(
        events.iter().any(|e| matches!(
            &e.event,
            LanforgeEvent::Device(DeviceEvent::AdminUpdate {
                change,
                ..
            }) if matches!(**change, AdminChange::V4StaticChanged { ip: Some(ref ip) } if *ip == "1.2.3.4".parse::<Ipv4Addr>().unwrap())
        )),
        "Must publish V4StaticChanged"
    );
}

#[test]
fn topic_routing_and_shutdown_isolation() {
    macro_rules! expect {
        ($rx:expr, $pat:pat $(if $guard:expr)?) => {
            assert!(matches!(&$rx.try_recv().unwrap().event, $pat $(if $guard)?));
        };
    }

    let bus = make_bus();
    let mut sys_rx = bus.subscribe_system();
    let mut net_rx = bus.subscribe_network();
    let mut dev_rx = bus.subscribe_device();
    let mut dns_rx = bus.subscribe_dns();
    let mut pppoe_rx = bus.subscribe_pppoe();
    let mut fw_rx = bus.subscribe_firewall();
    let mut trf_rx = bus.subscribe_traffic();
    let mut stg_rx = bus.subscribe_storage();
    let mut global_rx = bus.subscribe();

    // 1. DNS event -> DNS and Global only
    let _ = bus.publish(LanforgeEvent::Dns(DnsEvent::CacheFlush));
    expect!(dns_rx, LanforgeEvent::Dns(DnsEvent::CacheFlush));
    expect!(global_rx, LanforgeEvent::Dns(DnsEvent::CacheFlush));
    assert!(net_rx.try_recv().is_err());

    // 2. Network event -> Network and Global only
    let _ = bus.publish(LanforgeEvent::Network(NetworkEvent::InterfaceUpdated {
        ifindex: 2,
    }));
    expect!(
        net_rx,
        LanforgeEvent::Network(NetworkEvent::InterfaceUpdated { ifindex: 2 })
    );
    expect!(
        global_rx,
        LanforgeEvent::Network(NetworkEvent::InterfaceUpdated { ifindex: 2 })
    );
    assert!(dns_rx.try_recv().is_err());

    // 3. ConfigChanged -> system only
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::ConfigChanged {
        sections: DomainSet::DHCP_V4_POOLS | DomainSet::RA_SERVER,
    }));
    expect!(
        sys_rx,
        LanforgeEvent::System(SystemEvent::ConfigChanged { .. })
    );
    assert!(net_rx.try_recv().is_err());
    assert!(dev_rx.try_recv().is_err());
    assert!(dns_rx.try_recv().is_err());

    // 4. PPPoE SessionUp -> pppoe AND dns (plus global)
    let pppoe_details = PppoeSessionUp {
        interface: "ppp0".to_string(),
        ac_mac: None,
        ac_name: None,
        session_id: 42,
        mru: 1492,
        ipv4: Some("100.64.0.1".parse().unwrap()),
        ipv4_peer: Some("100.64.0.254".parse().unwrap()),
        dns: vec!["1.1.1.1".parse().unwrap()],
        ipv6_link_local: true,
    };
    let _ = bus.publish(LanforgeEvent::Pppoe(PppoeEvent::SessionUp(Box::new(
        pppoe_details,
    ))));
    expect!(pppoe_rx, LanforgeEvent::Pppoe(PppoeEvent::SessionUp(_)));
    expect!(dns_rx, LanforgeEvent::Pppoe(PppoeEvent::SessionUp(_)));
    assert!(net_rx.try_recv().is_err());
    assert!(fw_rx.try_recv().is_err());

    // 5. FirewallEvent -> firewall only
    let _ = bus.publish(LanforgeEvent::Firewall(
        FirewallEvent::PortReleaseRequested {
            service: "test".to_string(),
            port: 8080,
            protocol: L4Protocol::Tcp,
        },
    ));
    expect!(
        fw_rx,
        LanforgeEvent::Firewall(FirewallEvent::PortReleaseRequested { .. })
    );
    assert!(sys_rx.try_recv().is_err());
    assert!(net_rx.try_recv().is_err());

    // 6. TrafficEvent -> traffic only
    let _ = bus.publish(LanforgeEvent::Traffic(Box::new(
        TrafficEvent::RulesetChanged,
    )));
    expect!(trf_rx, LanforgeEvent::Traffic(t) if matches!(**t, TrafficEvent::RulesetChanged));
    assert!(fw_rx.try_recv().is_err());
    assert!(sys_rx.try_recv().is_err());

    // 7. StorageEvent -> storage only
    let _ = bus.publish(LanforgeEvent::Storage(StorageEvent::DbLogClean));
    expect!(stg_rx, LanforgeEvent::Storage(StorageEvent::DbLogClean));
    assert!(sys_rx.try_recv().is_err());
    assert!(dev_rx.try_recv().is_err());

    // 8. System Shutdown -> every topic receiver gets it
    while global_rx.try_recv().is_ok() {}
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    expect!(dns_rx, LanforgeEvent::System(SystemEvent::Shutdown));
    expect!(net_rx, LanforgeEvent::System(SystemEvent::Shutdown));
    expect!(global_rx, LanforgeEvent::System(SystemEvent::Shutdown));
}
