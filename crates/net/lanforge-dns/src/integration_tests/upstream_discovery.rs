//! Which upstreams DNS ends up forwarding to, and how it finds them: the resolvers the ISP
//! announced over `PPPoE` when none are configured, and upstreams given by host name
//! (`udp://resolver.example:<port>`), looked up through the bootstrap resolvers
//! (`[dns] bootstrap`), never through the system resolver.
//!
//! The ISP resolvers used to be learned only from the `SessionUp` event, so a DNS restart with
//! the session already up, a lagged `PPPoE` topic, or removing the custom upstreams left the LAN
//! with no upstream at all until the next `PPPoE` reconnect.

use super::common::{
    DnsPacketBuilder, MockUpstreamServer, bounded, init_test_context, mock_config,
    mock_dns_context, process_query_test, wait_for_service_online,
};
use crate::config::DnsConfig;
use crate::resolver::UpstreamManager;
use crate::server::service::DnsService;
use lanforge_core::bus::{LanforgeEvent, PppoeEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_types::DnsListenConfig;
use lanforge_types::events::pppoe::PppoeSessionUp;
use lanforge_types::network::QueryResult;
use lanforge_types::network::dns::upstream::{UpstreamAddr, UpstreamProtocol, UpstreamTarget};
use lanforge_types::network::dns::{
    DnsRecordType, DnsRequest, DnsResponse, UpstreamHealthSnapshot,
};
use lanforge_types::system::{PppoeSessionState, PppoeStatusResponse, ServiceId};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const ISP_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53));

fn connected_status() -> PppoeStatusResponse {
    PppoeStatusResponse {
        enabled: true,
        state: PppoeSessionState::Connected,
        interface: Some("ppp0".into()),
        dns_servers: vec![ISP_DNS],
        ..Default::default()
    }
}

async fn start_dns(ctx: &LanforgeContext) -> JoinHandle<()> {
    let (_handle, mut service) = DnsService::inert(
        DnsConfig {
            enabled: true,
            ..mock_config()
        },
        ctx.clone(),
    );
    let ctx_service = ctx.clone();
    let task = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Dns, ctx_service.clone());
        let _ = service.serve(&ctx_service, &h).await;
    });
    bounded(wait_for_service_online(ctx, ServiceId::Dns)).await;
    task
}

async fn upstreams(ctx: &LanforgeContext) -> Vec<UpstreamHealthSnapshot> {
    let dns = ctx.dns_handle().expect("DNS handle registered");
    match bounded(dns.send_request(DnsRequest::Upstreams))
        .await
        .unwrap()
    {
        DnsResponse::Upstreams(snaps) => snaps,
        other => panic!("unexpected response {other:?}"),
    }
}

async fn upstream_addrs(ctx: &LanforgeContext) -> Vec<SocketAddr> {
    upstreams(ctx).await.into_iter().map(|s| s.target).collect()
}

async fn wait_upstreams(ctx: &LanforgeContext, want: &[SocketAddr]) {
    timeout(Duration::from_secs(3), async {
        while upstream_addrs(ctx).await != want {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("DNS upstreams never became {want:?}"));
}

fn isp() -> SocketAddr {
    SocketAddr::new(ISP_DNS, 53)
}

/// `lanforge service restart dns` (or a crash restart) while `PPPoE` is up gets no `SessionUp`.
#[tokio::test]
async fn dns_started_with_pppoe_up_uses_the_isp_resolvers() {
    let ctx = init_test_context();
    ctx.set_pppoe_status(Some(connected_status()));
    start_dns(&ctx).await;
    wait_upstreams(&ctx, &[isp()]).await;
}

/// A `SessionUp` lost to a lagged `PPPoE` topic must not leave DNS without upstreams.
#[tokio::test]
async fn dns_resyncs_isp_resolvers_after_a_lagged_bus() {
    let ctx = init_test_context();
    start_dns(&ctx).await;
    assert!(upstream_addrs(&ctx).await.is_empty());

    ctx.set_pppoe_status(Some(connected_status()));
    let up = PppoeSessionUp {
        interface: "ppp0".into(),
        ac_mac: None,
        ac_name: None,
        session_id: 1,
        mru: 1492,
        ipv4: None,
        ipv4_peer: None,
        dns: vec![ISP_DNS],
        ipv6_link_local: false,
    };
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::Pppoe(PppoeEvent::SessionUp(Box::new(up))));
    for attempt in 0..1000 {
        let _ = ctx
            .bus()
            .publish(LanforgeEvent::Pppoe(PppoeEvent::Reconnecting {
                attempt,
                next_retry_secs: 0,
            }));
    }
    wait_upstreams(&ctx, &[isp()]).await;
}

/// Removing the last custom upstream falls back to the ISP resolvers instead of nothing.
#[tokio::test]
async fn removing_custom_upstreams_falls_back_to_the_isp_resolvers() {
    let ctx = init_test_context();
    let custom = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53);
    ctx.update_dns_upstreams(vec![UpstreamTarget {
        addr: UpstreamAddr::Ip(custom),
        protocol: UpstreamProtocol::Udp,
        hostname: None,
        path: None,
        domain: None,
    }]);
    ctx.set_pppoe_status(Some(connected_status()));
    start_dns(&ctx).await;
    wait_upstreams(&ctx, &[custom]).await;

    ctx.update_dns_upstreams(Vec::new());
    wait_upstreams(&ctx, &[isp()]).await;
}

/// The ISP's IPv6 resolvers arrive after `SessionUp` (RA RDNSS): `DnsServersChanged` makes DNS
/// re-derive its upstreams from the status, and their withdrawal takes them away again.
#[tokio::test]
async fn isp_ipv6_resolvers_learned_after_session_up_become_upstreams() {
    let ctx = init_test_context();
    ctx.set_pppoe_status(Some(connected_status()));
    start_dns(&ctx).await;
    wait_upstreams(&ctx, &[isp()]).await;

    let v6: IpAddr = "2001:db8::53".parse().unwrap();
    let announce = |servers: Vec<IpAddr>| {
        ctx.set_pppoe_status(Some(PppoeStatusResponse {
            dns_servers: servers.clone(),
            ..connected_status()
        }));
        let _ = ctx
            .bus()
            .publish(LanforgeEvent::Pppoe(PppoeEvent::DnsServersChanged {
                servers,
            }));
    };
    announce(vec![ISP_DNS, v6]);
    wait_upstreams(&ctx, &[isp(), SocketAddr::new(v6, 53)]).await;

    announce(vec![ISP_DNS]);
    wait_upstreams(&ctx, &[isp()]).await;
}

const NAME: &str = "resolver.example";

/// A bootstrap resolver that knows `NAME` at 127.0.0.1.
async fn bootstrap_server() -> MockUpstreamServer {
    MockUpstreamServer::spawn(HashMap::from([(
        NAME.to_string(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )]))
    .await
}

fn set_bootstrap(ctx: &LanforgeContext, servers: Vec<SocketAddr>) {
    ctx.update_dns_listen(DnsListenConfig {
        bootstrap: servers,
        ..ctx.get_dns_listen()
    });
}

/// Waits until the one upstream is `NAME` at `want`.
async fn wait_named_upstream(ctx: &LanforgeContext, want: SocketAddr) {
    timeout(Duration::from_secs(3), async {
        loop {
            let snaps = upstreams(ctx).await;
            if let [snap] = snaps.as_slice()
                && snap.target == want
                && snap.host_name.as_deref() == Some(NAME)
            {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("DNS never forwarded to {NAME} at {want}"));
}

#[tokio::test]
async fn a_named_upstream_is_looked_up_through_the_bootstrap_resolvers() {
    let ctx = init_test_context();
    let boot = bootstrap_server().await;
    let upstream = MockUpstreamServer::spawn(HashMap::new()).await;
    set_bootstrap(&ctx, vec![boot.addr]);
    let target: UpstreamTarget = format!("udp://{NAME}:{}", upstream.addr.port())
        .parse()
        .unwrap();
    ctx.update_dns_upstreams(vec![target]);

    let _dns = start_dns(&ctx).await;
    wait_named_upstream(&ctx, upstream.addr).await;
}

/// Bootstrap unreachable when DNS starts (before `PPPoE` is up, or a wrong `bootstrap`): the
/// name is left out, and fixing `bootstrap` brings it in place, without restarting DNS.
#[tokio::test]
async fn a_bootstrap_change_looks_the_names_up_again_in_place() {
    let ctx = init_test_context();
    let boot = bootstrap_server().await;
    let upstream = MockUpstreamServer::spawn(HashMap::new()).await;
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    set_bootstrap(&ctx, vec![silent.local_addr().unwrap()]);
    let target: UpstreamTarget = format!("udp://{NAME}:{}", upstream.addr.port())
        .parse()
        .unwrap();
    ctx.update_dns_upstreams(vec![target]);

    let dns = start_dns(&ctx).await;
    assert!(upstreams(&ctx).await.is_empty());

    set_bootstrap(&ctx, vec![boot.addr]);
    wait_named_upstream(&ctx, upstream.addr).await;
    assert!(!dns.is_finished(), "a bootstrap change restarted DNS");
}

/// The query log names the upstream that answered, as configured: by host name for a named
/// one, and none for an answer from the cache.
#[tokio::test]
async fn the_query_log_names_the_upstream_that_answered() {
    let upstream = MockUpstreamServer::spawn(HashMap::from([(
        "www.example.com".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))],
    )]))
    .await;
    let dns_ctx = mock_dns_context(init_test_context(), mock_config()).await;
    let target: UpstreamTarget = format!("udp://{NAME}:{}", upstream.addr.port())
        .parse()
        .unwrap();
    let mgr = UpstreamManager::new(&target, upstream.addr, Arc::clone(&dns_ctx.cache))
        .await
        .unwrap();
    dns_ctx.recursive.replace_upstreams(vec![mgr]);

    let query = DnsPacketBuilder::query("www.example.com", DnsRecordType::A).build_bytes();
    for _ in 0..2 {
        let mut resp = Vec::new();
        bounded(process_query_test(
            &query,
            &dns_ctx,
            "192.168.1.50".parse().unwrap(),
            &mut resp,
        ))
        .await
        .unwrap();
    }

    let logged: Vec<_> = dns_ctx
        .query_log
        .as_ref()
        .unwrap()
        .get_recent(2)
        .into_iter()
        .map(|e| (e.result, e.upstream.as_deref().map(str::to_string)))
        .collect();
    let named = format!("udp://{NAME}:{}", upstream.addr.port());
    assert!(
        logged.contains(&(QueryResult::Forwarded, Some(named))),
        "{logged:?}"
    );
    assert!(logged.contains(&(QueryResult::Cached, None)), "{logged:?}");
}
