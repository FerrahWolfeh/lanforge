//! `apply_static_hosts`: the device table follows `[hosts]`.

use std::iter;
use std::slice;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::bus::EventBus;
use crate::context::LanforgeContext;
use crate::context::state::State;
use lanforge_types::device::{
    HostnameOrigin, IPv4State, IPv6State, Ipv6AddrOrSuffix, Origin, StaticHost,
};
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::update::{CliHostUpdate, DeviceUpdate, FieldUpdate, V6LeaseUpdate};

fn ctx() -> LanforgeContext {
    LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None)
}

fn host(mac: &str, name: &str, v4: &str) -> StaticHost {
    StaticHost {
        mac: MacAddr::parse(mac).unwrap(),
        hostname: name.into(),
        v4: Some(v4.parse().unwrap()),
        v6: Ipv6AddrOrSuffix::parse("::501"),
        boot_file: Some("pxelinux.0".into()),
    }
}

#[test]
fn listed_hosts_are_reserved_exactly() {
    let ctx = ctx();
    let hosts = vec![
        host("04:d9:f5:0a:25:94", "solarium", "192.168.0.128"),
        host("bc:fc:e7:8a:a9:73", "archie", "192.168.0.2"),
    ];
    assert!(ctx.apply_static_hosts(&hosts).is_empty());
    let mut live = ctx.static_hosts();
    live.sort_by_key(|h| h.hostname.clone());
    let mut want = hosts.clone();
    want.sort_by_key(|h| h.hostname.clone());
    assert_eq!(live, want);

    // A changed field is applied; an unchanged host is left alone.
    let mut changed = hosts.clone();
    changed[0].v4 = Some("192.168.0.129".parse().unwrap());
    changed[0].boot_file = None;
    let _ = ctx.apply_static_hosts(&changed);
    let dev = ctx.get_device(&changed[0].mac).unwrap();
    assert_eq!(dev.v4, IPv4State::Static("192.168.0.129".parse().unwrap()));
    assert_eq!(dev.boot_file, None);

    // A host listed without `v4` keeps the address it leased: it has no reservation to clear,
    // and dropping the lease freed an address the client still uses.
    let leased = "192.168.1.40".parse().unwrap();
    let mut no_v4 = host("c0:4e:30:2e:62:e8", "be220", "192.168.0.3");
    no_v4.v4 = None;
    let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
        mac: no_v4.mac,
        ip: leased,
        expires: SystemTime::now() + Duration::from_hours(1),
    });
    assert!(matches!(
        ctx.get_device(&no_v4.mac).unwrap().v4,
        IPv4State::Dynamic(_)
    ));
    changed.push(no_v4.clone());
    let _ = ctx.apply_static_hosts(&changed);
    let dev = ctx.get_device(&no_v4.mac).unwrap();
    assert_eq!(dev.origin, Origin::Static);
    assert!(
        matches!(dev.v4, IPv4State::Dynamic(ref l) if l.ip == leased),
        "the lease must survive, got {:?}",
        dev.v4
    );
    assert_eq!(ctx.get_mac_by_ip(leased.into()), Some(no_v4.mac));
}

/// A host left out of `[hosts]` is a discovered device again: no reservation, a name DHCP
/// may replace, its dynamic lease and history kept.
#[test]
fn a_host_left_out_becomes_a_discovered_device_again() {
    let ctx = ctx();
    let solarium = host("04:d9:f5:0a:25:94", "solarium", "192.168.0.128");
    let _ = ctx.apply_static_hosts(slice::from_ref(&solarium));
    let _ = ctx.apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
        mac: Some(solarium.mac),
        duid: Duid::new(vec![1, 2, 3]),
        iaid: 7,
        ips: iter::once("fd97:f00d:cafe:3731::77".parse().unwrap()).collect(),
        expires: SystemTime::now() + Duration::from_hours(1),
    })));

    let _ = ctx.apply_static_hosts(&[]);

    let dev = ctx.get_device(&solarium.mac).expect("the device stays");
    assert_eq!(dev.origin, Origin::Dynamic);
    assert!(!matches!(dev.v4, IPv4State::Static(_)));
    assert!(!dev.v6.iter().any(|s| matches!(s, IPv6State::Static(..))));
    assert!(
        dev.v6.iter().any(|s| matches!(s, IPv6State::Dynamic(_))),
        "lease kept"
    );
    assert_eq!(dev.boot_file, None);
    assert_eq!(dev.hostname.name, "solarium");
    assert_ne!(dev.hostname.origin, HostnameOrigin::Static);
    assert!(ctx.static_hosts().is_empty());
}

#[test]
fn the_router_itself_is_not_made_a_static_host() {
    let ctx = ctx();
    let router = host("84:47:09:85:d2:12", "pixie", "192.168.3.1");
    let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
        mac: router.mac,
        update: Box::new(CliHostUpdate {
            hostname: FieldUpdate::Set("pixie".into()),
            duid: FieldUpdate::NoChange,
            v4_static: router.v4.into(),
            v6_suffix: FieldUpdate::NoChange,
            boot_file: FieldUpdate::NoChange,
            dns_fallback: FieldUpdate::NoChange,
            class: FieldUpdate::NoChange,
            origin: Origin::System,
        }),
    });
    let issues = ctx.apply_static_hosts(slice::from_ref(&router));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(ctx.get_device(&router.mac).unwrap().origin, Origin::System);
}
