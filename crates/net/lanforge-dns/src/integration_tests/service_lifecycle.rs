//! Run lifecycle of the real, socket-bound `DnsService`: what a stop, a restart, a failed bind
//! or a live listen change leaves behind. Each test is a regression of a bug that took DNS (and
//! with it the LAN) down: leaked listeners, lost counters, a restart that cannot rebind :53.

use super::common::{
    DnsPacketBuilder, ServiceRun, bounded, free_port, init_test_context, listen_on, mock_config,
    start_bound_dns,
};
use crate::config::DnsConfig;
use crate::server::DnsContext;
use crate::server::service::DnsService;
use lanforge_core::context::{ConfigPatch, LanforgeContext};
use lanforge_types::DnsListenConfig;
use lanforge_types::network::ListenConfig;
use lanforge_types::network::dns::upstream::{UpstreamMode, UpstreamTarget};
use lanforge_types::network::dns::{DnsRecordType, DnsRequest, DnsResponse};
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::snapshot::{TransportSnapshot, WanSnapshot, WanState};
use lanforge_types::system::{DegradedReason, ServiceId, ServiceState, StateDetail};
use smallvec::smallvec;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket as TokioUdpSocket};
use tokio::time::{sleep, timeout};

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// A silent UDP upstream (never answers) and the target pointing at it.
async fn silent_upstream() -> (TokioUdpSocket, UpstreamTarget) {
    let sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = format!("udp://{}", sock.local_addr().unwrap())
        .parse::<UpstreamTarget>()
        .unwrap();
    (sock, target)
}

/// Stopping must release every socket right away, also while upstream queries are in flight:
/// accept tasks and the UDP cache-miss children used to be detached `tokio::spawn`s that held
/// the sockets, so a restart could not rebind the port until every query timed out.
#[tokio::test]
async fn stop_releases_tcp_and_udp_with_upstream_queries_in_flight() {
    let (silent, target) = silent_upstream().await;
    let ctx = init_test_context();
    ctx.update_dns_upstreams(vec![target]);
    let addr = loopback(free_port());

    for round in 0..2 {
        let run = start_bound_dns(&ctx, addr).await;
        let client = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        for name in ["a.example.org", "b.example.org", "c.example.org"] {
            let query = DnsPacketBuilder::query(name, DnsRecordType::A).build_bytes();
            client.send_to(&query, addr).await.unwrap();
        }
        let mut probe = [0u8; 64];
        bounded(silent.recv_from(&mut probe)).await.unwrap(); // a miss is in flight

        run.stop().await;
        assert!(
            TcpListener::bind(addr).is_ok(),
            "round {round}: TCP {addr} still held"
        );
        assert!(
            UdpSocket::bind(addr).is_ok(),
            "round {round}: UDP {addr} still held"
        );
    }
}

/// A new listen port from the live config (`WebUI`) ends this run and the next one binds the
/// new port; the old one is released. The static `[dns]` value is not what gets bound.
#[tokio::test]
async fn live_listen_change_restarts_dns_on_the_new_port() {
    let ctx = init_test_context();
    let (old, new, stat) = (
        loopback(free_port()),
        loopback(free_port()),
        loopback(free_port()),
    );
    let _ = stat; // the static port is never bound; it only has to stay free
    let run = start_bound_dns(&ctx, old).await;
    assert!(TcpListener::bind(old).is_err(), "live port is bound");
    assert!(TcpListener::bind(stat).is_ok(), "static port is not");

    listen_on(&ctx, new);
    run.finished()
        .await
        .expect("a listener change ends this run cleanly");
    assert!(TcpListener::bind(old).is_ok(), "old port released");

    // The supervisor starts a fresh instance: it binds the new port.
    let run = start_bound_dns(&ctx, new).await;
    assert!(TcpListener::bind(new).is_err(), "new port is bound");
    run.stop().await;
}

/// Internal callers (API, db worker) hold the same `DnsHandle` across a DNS restart: a request
/// sent while no instance is serving waits and is answered by the next one, instead of failing
/// on the closed channel of the instance that stopped.
#[tokio::test]
async fn dns_requests_wait_through_a_restart() {
    let ctx = init_test_context();
    let addr = loopback(free_port());
    let run = start_bound_dns(&ctx, addr).await;
    let handle = ctx.dns_handle().expect("DNS handle registered");
    assert!(matches!(
        bounded(handle.send_request(DnsRequest::Stats)).await,
        Ok(DnsResponse::Stats(_))
    ));
    run.stop().await;

    // Restart window: the request is sent while nothing serves the queue.
    let pending = tokio::spawn(async move { handle.send_request(DnsRequest::Stats).await });
    sleep(Duration::from_millis(100)).await;
    assert!(
        !pending.is_finished(),
        "the request waits instead of failing"
    );

    let run = start_bound_dns(&ctx, addr).await;
    let answer = bounded(pending).await.expect("join");
    assert!(
        matches!(answer, Ok(DnsResponse::Stats(_))),
        "{:?}",
        answer.err()
    );

    // A daemon shutdown has no next instance: a request fails at once instead of holding its
    // sender (the DB worker's last flush) for the whole request timeout.
    ctx.terminate();
    run.stop().await;
    let handle = ctx.dns_handle().expect("DNS handle registered");
    let answer = timeout(
        Duration::from_secs(1),
        handle.send_request(DnsRequest::Stats),
    )
    .await
    .expect("a request after a daemon shutdown fails at once");
    assert!(answer.is_err(), "{answer:?}");
}

/// `DnsHandle` requests were served one at a time: a diagnostic query stuck on a silent
/// upstream held up every other request (stats, adblock toggles, cache) for its whole timeout,
/// freezing the `WebUI`'s DNS pages.
#[tokio::test]
async fn slow_handle_request_does_not_block_others() {
    let (silent, target) = silent_upstream().await;
    let ctx = init_test_context();
    ctx.update_dns_upstreams(vec![target]);
    let run = start_bound_dns(&ctx, loopback(free_port())).await;
    let handle = ctx.dns_handle().expect("DNS handle registered");

    let slow_handle = handle.clone();
    let slow = tokio::spawn(async move {
        slow_handle
            .send_request(DnsRequest::Query {
                name: "stuck.example.org".into(),
                qtype: DnsRecordType::A,
            })
            .await
    });
    let mut probe = [0u8; 64];
    bounded(silent.recv_from(&mut probe)).await.unwrap(); // the diagnostic query is in flight

    let stats = timeout(
        Duration::from_millis(500),
        handle.send_request(DnsRequest::Stats),
    )
    .await
    .expect("Stats must not wait behind a slow query");
    assert!(matches!(stats, Ok(DnsResponse::Stats(_))));

    slow.abort();
    run.stop().await;
}

/// An idle DNS-over-TCP connection is closed by the server (RFC 7766 §6.2.3). It used to stay
/// open forever, one task and one fd each: a misbehaving client could exhaust the daemon's fds.
#[tokio::test]
async fn idle_tcp_connection_is_closed() {
    let ctx = init_test_context();
    let addr = loopback(free_port());
    let run = start_bound_dns(&ctx, addr).await;

    let mut idle = TcpStream::connect(addr).await.expect("connect");
    let mut byte = [0u8; 1];
    let read = bounded(idle.read(&mut byte)).await;
    assert_eq!(read.expect("clean close"), 0, "EOF from the server");

    run.stop().await;
}

/// A listen address that cannot be bound fails the run, and the sockets already bound for the
/// other addresses go with it. Their workers used to stay alive, detached, so every retry by the
/// supervisor failed with "address in use" on the first address and DNS never came back (e.g. a
/// v6 listen address not yet on the interface at boot).
#[tokio::test]
async fn failed_bind_releases_the_addresses_already_bound() {
    let ctx = init_test_context();
    let first = loopback(free_port());
    let taken = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("blocker socket");
    let second = taken.local_addr().expect("blocker addr");
    ctx.update_dns_listen(DnsListenConfig {
        enabled: true,
        listen: ListenConfig::Multiple(vec![first, second]),
        ..DnsListenConfig::default()
    });
    let run = ServiceRun::spawn(&ctx);
    let res = run.finished().await;
    assert!(res.is_err(), "the second address cannot be bound");

    sleep(Duration::from_millis(50)).await;
    let rebind = UdpSocket::bind(first);
    assert!(rebind.is_ok(), "UDP {first} still held: {:?}", rebind.err());
}

/// The supervisor builds a new `DnsService` per run. Each instance used to seed its counters
/// from the snapshot loaded at boot, so a restart dropped every query counted since boot (and
/// the db worker persisted the smaller value over the stored one). The engine `DoH` reaches
/// through the context is published only while a run serves: `DoH` used to keep answering
/// through a stopped DNS, and the stopped run's cache and filter stayed in memory.
#[tokio::test]
async fn restart_keeps_lifetime_counters_and_withdraws_the_engine() {
    async fn total_requests(ctx: &LanforgeContext) -> u64 {
        let handle = ctx.dns_handle().expect("DNS handle registered");
        match bounded(handle.send_request(DnsRequest::LifetimeStats)).await {
            Ok(DnsResponse::LifetimeStats(s)) => s.total_requests,
            other => panic!("unexpected answer: {:?}", other.err()),
        }
    }

    let ctx = init_test_context();
    let addr = loopback(free_port());
    let run = start_bound_dns(&ctx, addr).await;
    assert!(
        ctx.get_shared::<DnsContext>().is_some(),
        "published while serving"
    );

    // A dotless name is answered locally (NXDOMAIN): no upstream needed.
    let client = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = DnsPacketBuilder::query("nosuchhost", DnsRecordType::A).build_bytes();
    client.send_to(&query, addr).await.unwrap();
    let mut buf = [0u8; 512];
    bounded(client.recv_from(&mut buf)).await.unwrap();
    let before = total_requests(&ctx).await;
    assert!(before >= 1, "the query was counted");

    run.stop().await;
    assert!(
        ctx.get_shared::<DnsContext>().is_none(),
        "a stopped run's engine is still published"
    );

    let run = start_bound_dns(&ctx, addr).await;
    let after = total_requests(&ctx).await;
    assert!(
        after >= before,
        "lifetime total went back from {before} to {after} after a restart"
    );
    run.stop().await;
}

/// The live config is the only source of the upstream mode. `Sequential` is both the default
/// and a valid admin choice: the service used to read it as "unset" and fall back to the
/// static `[dns] upstream_mode`, so a `WebUI` choice of Sequential flipped back on a DNS restart.
#[tokio::test]
async fn upstream_mode_comes_from_the_live_config() {
    let ctx = init_test_context();
    ctx.apply_config(ConfigPatch::new().with_dns_upstream_mode(UpstreamMode::Sequential));
    let cfg = DnsConfig {
        upstream_mode: UpstreamMode::Parallel,
        ..mock_config()
    };
    let service = DnsService::new(cfg, ctx.clone());

    let dns_ctx = bounded(service.init_dns_context())
        .await
        .expect("dns context");
    assert_eq!(dns_ctx.recursive.mode(), UpstreamMode::Sequential);
}

/// The status banner counts the messages served over TCP, not only the UDP datagrams. (It
/// used to count UDP sockets only.)
#[tokio::test]
async fn banner_counts_tcp_queries() {
    let ctx = init_test_context();
    ctx.register_service(ServiceId::Dns, "DNS", &[], None);
    let addr = loopback(free_port());
    let run = start_bound_dns(&ctx, addr).await;

    let query = DnsPacketBuilder::query("router.lan", DnsRecordType::A).build_bytes();
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let len = u16::try_from(query.len()).unwrap().to_be_bytes();
    stream.write_all(&len).await.unwrap();
    stream.write_all(&query).await.unwrap();
    let mut resp_len = [0u8; 2];
    bounded(stream.read_exact(&mut resp_len))
        .await
        .expect("read");
    let resp_len = usize::from(u16::from_be_bytes(resp_len));
    let mut resp = vec![0u8; resp_len];
    bounded(stream.read_exact(&mut resp)).await.unwrap();

    let counters: TransportSnapshot = ctx
        .service_banners()
        .into_iter()
        .find(|b| b.id == ServiceId::Dns)
        .and_then(|b| b.transport)
        .expect("DNS registered its counters");
    assert_eq!(counters.rx_packets, 1, "{counters:?}");
    assert_eq!(counters.rx_bytes, query.len() as u64, "{counters:?}");
    assert_eq!(counters.tx_packets, 1, "{counters:?}");
    assert_eq!(counters.tx_bytes, resp_len as u64, "{counters:?}");

    run.stop().await;
}

async fn wait_for(ctx: &LanforgeContext, state: ServiceState, detail: Option<StateDetail>) {
    timeout(Duration::from_secs(2), async {
        while ctx.get_service_state(ServiceId::Dns) != state
            || ctx.get_service_detail(ServiceId::Dns) != detail
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {state:?} / {detail:?}, got {:?} / {:?}",
            ctx.get_service_state(ServiceId::Dns),
            ctx.get_service_detail(ServiceId::Dns)
        )
    });
}

fn wan(state: WanState, generation: u64) -> WanSnapshot {
    WanSnapshot {
        state,
        ifname: (state == WanState::Up).then(|| "ppp0".into()),
        generation,
        ..Default::default()
    }
}

/// The service reports its upstreams as reachable only while the WAN is up, from the start: it
/// used to report `Online` at start and only follow later WAN changes, so a DNS started
/// without internet looked healthy. Without a configured WAN there is nothing to judge.
#[tokio::test]
async fn wan_state_at_start_decides_online_or_degraded() {
    const UNREACHABLE: Option<StateDetail> =
        Some(StateDetail::Degraded(DegradedReason::UpstreamUnreachable));
    let pppoe = PppoeConfig {
        enabled: true,
        wan_iface: "wan0".into(),
        ..Default::default()
    };

    // (WAN configured, WAN state at start, expected at start)
    for (configured, at_start, expected) in [
        (true, WanState::Down, (ServiceState::Degraded, UNREACHABLE)),
        (true, WanState::Up, (ServiceState::Online, None)),
        (false, WanState::Down, (ServiceState::Online, None)),
    ] {
        let ctx = init_test_context();
        listen_on(&ctx, loopback(free_port()));
        if configured {
            ctx.update_pppoe_config(pppoe.clone());
        }
        ctx.set_wan_snapshot(wan(at_start, 1));
        let run = ServiceRun::spawn(&ctx);

        wait_for(&ctx, expected.0, expected.1).await;
        if configured && at_start == WanState::Down {
            ctx.set_wan_snapshot(wan(WanState::Up, 2));
            wait_for(&ctx, ServiceState::Online, None).await;
        }
        run.stop().await;
    }
}

/// A listener that cannot bind (TCP/53, `DoT`, `DoQ`) degrades the service with the typed bind
/// error, and the WAN coming up does not clear it. Only the UDP sockets are fatal. Regression:
/// the failure was only logged and the service reported `Online` while serving UDP alone.
#[tokio::test]
async fn a_taken_tcp_port_degrades_the_service() {
    let ctx = init_test_context();
    let (_held, port) = tcp_taken_port();
    let addr = loopback(port);
    listen_on(&ctx, addr);
    let run = ServiceRun::spawn(&ctx);

    wait_for_degraded(&ctx).await;
    assert!(
        detail(&ctx).contains(&format!("tcp listener: address in use: {addr}")),
        "{}",
        detail(&ctx)
    );

    // The WAN coming up clears an upstream problem, not a listener that never bound.
    ctx.set_wan_snapshot(WanSnapshot {
        state: WanState::Up,
        ifindex: Some(9),
        ifname: Some("ppp0".into()),
        v4: Some((Ipv4Addr::new(203, 0, 113, 2), 32)),
        v6_prefixes: smallvec![],
        generation: 7,
    });
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
        ctx.get_service_state(ServiceId::Dns),
        ServiceState::Degraded
    );
    assert!(detail(&ctx).contains("tcp listener"), "{}", detail(&ctx));

    run.stop().await;

    // The same for UDP/53 taken over IPv4 only: `[::]` still binds, and answers just IPv6.
    // Regression: `Online`, with no DNS for any IPv4 client.
    let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("ephemeral port");
    let port = held.local_addr().expect("bound").port();
    let ctx = init_test_context();
    listen_on(&ctx, SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)));
    let run = ServiceRun::spawn(&ctx);
    wait_for_degraded(&ctx).await;
    assert!(
        detail(&ctx).contains("no answers over IPv4"),
        "{}",
        detail(&ctx)
    );
    run.stop().await;
}

#[cfg(feature = "dot")]
#[tokio::test]
async fn a_taken_dot_port_degrades_the_service() {
    use super::common::tls::self_signed;

    let ctx = init_test_context();
    let cert = self_signed();
    let (_held, dot_port) = tcp_taken_port();
    let dot = loopback(dot_port);
    ctx.update_dns_listen(DnsListenConfig {
        enabled: true,
        listen: ListenConfig::Single(loopback(free_port())),
        dot_listen: Some(dot),
        dot_enabled: true,
        tls_cert: Some(cert.cert_pem.clone()),
        tls_key: Some(cert.key_pem.clone()),
        ..DnsListenConfig::default()
    });
    let run = ServiceRun::spawn(&ctx);

    wait_for_degraded(&ctx).await;
    assert!(
        detail(&ctx).contains(&format!("DoT listener: address in use: {dot}")),
        "{}",
        detail(&ctx)
    );
    run.stop().await;
}

/// A loopback port whose TCP side is held by the returned listener while its UDP side is free.
fn tcp_taken_port() -> (TcpListener, u16) {
    loop {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("ephemeral port");
        let port = held.local_addr().expect("bound").port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return (held, port);
        }
    }
}

async fn wait_for_degraded(ctx: &LanforgeContext) {
    timeout(Duration::from_secs(2), async {
        while ctx.get_service_state(ServiceId::Dns) != ServiceState::Degraded {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not degraded: {:?}", detail(ctx)));
}

fn detail(ctx: &LanforgeContext) -> String {
    ctx.get_service_detail(ServiceId::Dns)
        .map(|d| d.to_string())
        .unwrap_or_default()
}
