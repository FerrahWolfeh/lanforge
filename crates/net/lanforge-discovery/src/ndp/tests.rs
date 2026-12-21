use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use lanforge_core::bus::{DeviceEvent, EventBus, LanforgeEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::NeighborEvent;
use lanforge_types::update::DeviceUpdate;
use netlink_packet_core::{NetlinkHeader, NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::{
    AddressFamily, RouteNetlinkMessage,
    neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourHeader, NeighbourMessage, NeighbourState,
    },
};
use tokio::sync::{broadcast, mpsc};
use tokio::time::{sleep, timeout};

use crate::ndp::config::MonitorConfig;
use crate::ndp::utils::{extract_neigh_info, parse_neighbor_msg};
use crate::ndp::{DiscoveryService, IfNameCache};

fn create_test_discovery_service(
    ctx: LanforgeContext,
    target_ifindexes: Vec<u32>,
) -> DiscoveryService {
    let (conn, handle, _) = rtnetlink::new_connection().unwrap();
    tokio::spawn(conn);
    let (_tx, messages) = broadcast::channel(16);
    let cfg = MonitorConfig {
        enabled: true,
        ping_enabled: false,
        ping_interval_secs: 60,
        batch_interval_ms: 50,
        ..Default::default()
    };
    DiscoveryService::new(cfg, handle, messages, target_ifindexes, ctx)
}

fn mock_neigh_msg(
    state: NeighbourState,
    ip: IpAddr,
    mac: Option<[u8; 6]>,
    is_delete: bool,
) -> NetlinkMessage<RouteNetlinkMessage> {
    let addr = match ip {
        IpAddr::V6(a) => NeighbourAddress::Inet6(a),
        IpAddr::V4(a) => NeighbourAddress::Inet(a),
    };
    let mut attributes = vec![NeighbourAttribute::Destination(addr)];
    if let Some(m) = mac {
        attributes.push(NeighbourAttribute::LinkLayerAddress(m.to_vec()));
    }

    let header = NeighbourHeader {
        family: AddressFamily::Inet6,
        ifindex: 2,
        state,
        ..Default::default()
    };

    let mut neigh = NeighbourMessage::default();
    neigh.header = header;
    neigh.attributes = attributes;

    let payload = if is_delete {
        RouteNetlinkMessage::DelNeighbour(neigh)
    } else {
        RouteNetlinkMessage::NewNeighbour(neigh)
    };

    NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::InnerMessage(payload),
    )
}

/// The kernel's neighbour table is the only discovery input: which entries become devices, which
/// are dropped, and how liveness is derived. Garbage MACs (zero, multicast) must never become
/// devices; a deletion carries no MAC and must still be reported.
#[test]
fn netlink_neighbour_messages_map_to_events() {
    let ip: IpAddr = "fe80::1".parse().unwrap();
    let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let event = |state, mac: Option<[u8; 6]>, delete| {
        extract_neigh_info(&mock_neigh_msg(state, ip, mac, delete))
    };

    let added = |is_active| NeighborEvent::Added {
        ip,
        mac: MacAddr(mac),
        ifindex: 2,
        is_active,
    };
    assert_eq!(
        event(NeighbourState::Reachable, Some(mac), false),
        Some(added(true))
    );
    assert_eq!(
        event(NeighbourState::Permanent, Some(mac), false),
        Some(added(true))
    );
    assert_eq!(
        event(NeighbourState::Stale, Some(mac), false),
        Some(added(false))
    );
    assert_eq!(
        event(NeighbourState::Failed, Some(mac), false),
        Some(NeighborEvent::Failed { ip, ifindex: 2 })
    );
    assert_eq!(
        event(NeighbourState::Failed, None, true),
        Some(NeighborEvent::Deleted { ip, ifindex: 2 })
    );
    assert_eq!(event(NeighbourState::Incomplete, Some(mac), false), None);
    assert_eq!(
        event(NeighbourState::Reachable, None, false),
        None,
        "no MAC"
    );
    assert_eq!(
        event(NeighbourState::Reachable, Some([0; 6]), false),
        None,
        "zero MAC"
    );
    assert_eq!(
        event(
            NeighbourState::Reachable,
            Some([0x33, 0x33, 0, 0, 0, 1]),
            false
        ),
        None,
        "multicast MAC"
    );

    // The dump path (`parse_neighbor_msg`) applies the same filters, and has no `Failed` event.
    let dump = |state, mac: [u8; 6]| {
        let mut msg = NeighbourMessage::default();
        msg.header.state = state;
        msg.header.family = AddressFamily::Inet6;
        msg.header.ifindex = 2;
        msg.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet6("fe80::1".parse().unwrap())),
            NeighbourAttribute::LinkLayerAddress(mac.to_vec()),
        ];
        parse_neighbor_msg(msg)
    };
    assert_eq!(dump(NeighbourState::Reachable, mac), Some(added(true)));
    assert_eq!(dump(NeighbourState::Stale, mac), Some(added(false)));
    assert_eq!(dump(NeighbourState::Failed, mac), None);
    assert_eq!(dump(NeighbourState::Incomplete, mac), None);
    assert_eq!(dump(NeighbourState::Reachable, [0; 6]), None);
    assert_eq!(
        dump(NeighbourState::Reachable, [0x01, 0, 0x5e, 0, 0, 1]),
        None
    );
}

/// Neighbour events are batched: flushed at 50 entries (one `NeighborBatchSummary` for the new
/// devices), or earlier when a non-`Added` event arrives, so ordering against it is kept.
#[tokio::test]
async fn neighbour_events_are_batched_and_flushed_in_order() {
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let mut dev_rx = ctx.bus().subscribe_device();
    let service = create_test_discovery_service(ctx.clone(), vec![2]);
    let mut ifname_cache = IfNameCache::new();
    let mut pending = Vec::new();
    let mut feed = |event: &NeighborEvent, pending: &mut Vec<_>| {
        service.process_neighbor_event(event, &mut ifname_cache, &ctx, pending, None, None);
    };
    let added = |i: u8| NeighborEvent::Added {
        mac: MacAddr([0xAA, 0xBB, 0, 0, 0, i]),
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, i)),
        is_active: true,
        ifindex: 2,
    };

    for i in 1..=49 {
        feed(&added(i), &mut pending);
    }
    assert_eq!(pending.len(), 49, "below the threshold nothing is flushed");
    assert_eq!(ctx.with_state(|s| s.devices.len()), 0);

    feed(&added(50), &mut pending);
    assert!(pending.is_empty(), "the 50th entry flushes the batch");
    assert_eq!(ctx.with_state(|s| s.devices.len()), 50);
    let mut summary = None;
    while let Ok(timed) = dev_rx.try_recv() {
        if let LanforgeEvent::Device(DeviceEvent::NeighborBatchSummary { total, new, .. }) =
            timed.event
        {
            summary = Some((total, new));
        }
    }
    assert_eq!(summary, Some((50, 50)), "one summary for the new devices");

    for i in 51..=55 {
        feed(&added(i), &mut pending);
    }
    assert_eq!(pending.len(), 5);
    feed(
        &NeighborEvent::Failed {
            ip: "192.168.1.99".parse().unwrap(),
            ifindex: 2,
        },
        &mut pending,
    );
    assert!(
        pending.is_empty(),
        "a non-Added event flushes the pending batch first"
    );
    assert_eq!(ctx.with_state(|s| s.devices.len()), 55);
}

/// Real time: staleness is judged against the wall clock, so a paused tokio clock never pings.
/// The ping sweep belongs to the serving instance (and survives `ping_interval_secs = 0`). It was a detached task: a stopped Discovery
/// kept pinging (and holding its raw sockets), and every restart added one more sweep.
#[tokio::test]
async fn stop_ends_the_ping_sweep() {
    use crate::ping::IcmpPinger;
    use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
    use lanforge_types::system::ServiceId;
    use std::time::Duration;

    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac: MacAddr([0x02, 0, 0, 0, 0, 0x42]),
        ip: Ipv4Addr::new(10, 0, 0, 42),
        is_active: true,
    });
    assert_eq!(ctx.with_state(|s| s.devices.len()), 1);

    let (conn, handle, _) = rtnetlink::new_connection().unwrap();
    tokio::spawn(conn);
    let (_netlink_tx, messages) = broadcast::channel(16);
    let cfg = MonitorConfig {
        enabled: true,
        ping_enabled: true,
        // 0 is taken as the 1 s minimum; it panicked the sweep.
        ping_interval_secs: 0,
        batch_interval_ms: 50,
        ..Default::default()
    };
    let (wire, pinger) = IcmpPinger::inert();
    let mut service = DiscoveryService::new(cfg, handle, messages, vec![], ctx.clone())
        .with_pinger(Arc::new(pinger));

    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let h = ServiceHandle::with_command_channel(ServiceId::Discovery, ctx.clone(), cmd_rx);
    let ctx_serve = ctx.clone();
    let serve = tokio::spawn(async move { service.serve(&ctx_serve, &h).await });

    // The device goes unseen for a sweep interval, so the sweep pings it.
    timeout(Duration::from_secs(3), wire.recv_reply())
        .await
        .expect("the sweep pings the stale device")
        .expect("ping on the wire");

    timeout(Duration::from_secs(1), cmd_tx.send(ServiceCommand::Stop))
        .await
        .expect("command accepted")
        .expect("alive");
    timeout(Duration::from_secs(2), serve)
        .await
        .expect("serve returns on Stop")
        .expect("join")
        .expect("serve ok");
    while wire.try_recv_reply().is_some() {}

    timeout(Duration::from_secs(5), sleep(Duration::from_millis(2500)))
        .await
        .expect("sleep");
    assert!(
        wire.try_recv_reply().is_none(),
        "a stopped Discovery still pings"
    );
}

/// An idle LAN must not wake the serving loop: the batch flush is a deadline armed by the first
/// pending entry. It was a free-running 100 ms `interval`, ten wake-ups a second forever.
#[tokio::test(start_paused = true)]
async fn idle_serve_never_wakes_and_flushes_a_batch_at_its_deadline() {
    use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
    use lanforge_types::system::ServiceId;
    use std::future::{Future, poll_fn};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let (conn, handle, _) = rtnetlink::new_connection().unwrap();
    tokio::spawn(conn);
    let (netlink_tx, messages) = broadcast::channel(16);
    let cfg = MonitorConfig {
        enabled: true,
        ping_enabled: false,
        batch_interval_ms: 50,
        ..Default::default()
    };
    let mut service = DiscoveryService::new(cfg, handle, messages, vec![2], ctx.clone());

    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let h = ServiceHandle::with_command_channel(ServiceId::Discovery, ctx.clone(), cmd_rx);
    let ctx_serve = ctx.clone();
    let mut serve = Box::pin(async move { service.serve(&ctx_serve, &h).await });
    let polls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&polls);
    let serve = tokio::spawn(poll_fn(move |cx| {
        counter.fetch_add(1, Ordering::Relaxed);
        serve.as_mut().poll(cx)
    }));

    sleep(Duration::from_secs(10)).await;
    let idle_polls = polls.load(Ordering::Relaxed);
    assert!(
        idle_polls <= 2,
        "idle serve woke {idle_polls} times in 10 s"
    );

    let mac = [0x02, 0, 0, 0, 0, 0x10];
    let msg = mock_neigh_msg(
        NeighbourState::Reachable,
        "192.168.1.10".parse().unwrap(),
        Some(mac),
        false,
    );
    netlink_tx
        .send((msg, netlink_sys::SocketAddr::new(0, 0)))
        .unwrap();
    sleep(Duration::from_millis(10)).await;
    assert_eq!(
        ctx.with_state(|s| s.devices.len()),
        0,
        "the entry waits for its batch deadline"
    );
    sleep(Duration::from_millis(50)).await;
    assert!(
        ctx.with_state(|s| s.devices.contains_key(&MacAddr(mac))),
        "the batch is flushed at its deadline"
    );

    let before = polls.load(Ordering::Relaxed);
    sleep(Duration::from_secs(10)).await;
    let after = polls.load(Ordering::Relaxed);
    assert_eq!(after, before, "a flushed batch leaves no timer behind");

    cmd_tx.send(ServiceCommand::Stop).await.unwrap();
    serve.await.expect("join").expect("serve ok");
}
