//! The interfaces observer: the snapshot reports the real carrier (IFF_LOWER_UP), not the admin
//! flag, and the LAN addresses the context tracks never stay stale.

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use std::net::Ipv4Addr;
use std::sync::Arc;

use lanforge_core::bus::EventBus;
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_types::system::ServiceId;
use lanforge_types::update::DeviceUpdate;
use netlink_sys::SocketAddr;
use rtnetlink::packet_core::NetlinkMessage;
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::link::LinkMessage;
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout};

use crate::synthetic::interfaces::InterfacesService;

fn ip(args: &str) {
    let ok = Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "ip {args}");
}

fn carrier(name: &str) -> bool {
    InterfacesService::scan_interfaces(1)
        .find_by_name(name)
        .unwrap_or_else(|| panic!("{name} missing from the snapshot"))
        .carrier
}

/// A port that is administratively up but has no link partner (cable out, ONT off) has no
/// carrier: a veth whose peer is down is exactly that.
#[test]
#[ignore = "needs CAP_NET_ADMIN (run inside `unshare -rn`)"]
fn an_admin_up_port_without_link_has_no_carrier() {
    ip("link add lfwan type veth peer name lfont");
    ip("link set lfwan up");
    assert!(!carrier("lfwan"), "admin up, peer down: no carrier");

    ip("link set lfont up");
    // The kernel flips the carrier asynchronously once both ends are up.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !carrier("lfwan") {
        assert!(Instant::now() < deadline, "carrier never came up");
        thread::sleep(Duration::from_millis(20));
    }

    ip("link set lfont down");
    assert!(!carrier("lfwan"), "peer down again: carrier lost");
    ip("link del lfwan");
}

/// The LAN addresses (`interface_ips`, what RA and DHCP serve) are read when the observer starts
/// and again after it missed netlink notifications, whether the neighbour monitor runs or not.
/// Reads the loopback interface, which needs no privilege.
#[tokio::test]
async fn lan_addresses_are_read_at_start_and_after_missed_notifications() {
    const LO: u32 = 1;
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let (conn, rtnl, _) = rtnetlink::new_connection().unwrap();
    tokio::spawn(conn);
    let (tx, rx) = broadcast::channel(1);
    let mut observer = InterfacesService::new(String::new(), rx, rtnl, vec![LO]);
    let observer_ctx = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Interfaces, ctx.clone());
    let task = tokio::spawn(async move { observer.serve(&observer_ctx, &h).await });
    let loopback = Some((Ipv4Addr::LOCALHOST, 8));
    let read_back = || async {
        timeout(Duration::from_secs(2), async {
            while ctx.get_interface_state(LO).v4 != loopback {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    };
    assert!(read_back().await.is_ok(), "read at start");

    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex: LO,
        state: Box::default(),
    });
    assert_eq!(ctx.get_interface_state(LO).v4, None, "cleared");
    // Two notifications into a one-slot channel: the observer misses one (`Lagged`).
    let link = NetlinkMessage::from(RouteNetlinkMessage::NewLink(LinkMessage::default()));
    for _ in 0..2 {
        tx.send((link.clone(), SocketAddr::new(0, 0))).unwrap();
    }
    assert!(
        read_back().await.is_ok(),
        "read again after missed notifications"
    );
    task.abort();
}
