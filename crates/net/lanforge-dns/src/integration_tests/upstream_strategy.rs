//! How queries are spread over the upstreams: sequential hedging, parallel races, per-upstream
//! accounting, and coalescing of identical in-flight queries.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::common::{
    bounded, init_test_context, mock_config, mock_dns_context, process_query_test,
};

use crate::resolver::recursive::{DnsCache, UpstreamManager, UpstreamMode, UpstreamStrategy};
use lanforge_dns_wire::{WireDecoder, WireEncoder};
use lanforge_types::network::dns::upstream::UpstreamTarget;
use lanforge_types::network::dns::{
    DnsClass, DnsMessage, DnsQuestion, DnsRecordType, DnsResponseCode, QueryResult, UpstreamStatus,
};
use tokio::net::UdpSocket;
use tokio::time::sleep;

/// A local UDP upstream answering every query with `rcode` after `delay` (`None` = never
/// answers), and the number of queries it received.
async fn upstream_with(
    delay: Option<Duration>,
    rcode: DnsResponseCode,
    cache: Arc<DnsCache>,
) -> (Arc<UpstreamManager>, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, client)) = sock.recv_from(&mut buf).await {
            counted.fetch_add(1, Ordering::SeqCst);
            let Some(delay) = delay else { continue }; // keep the socket open, never answer
            let Some(msg) = WireDecoder::new(&buf[..n]).decode_message() else {
                continue;
            };
            let mut resp = DnsMessage::new();
            resp.header.id = msg.header.id;
            resp.header.qr = true;
            resp.header.rd = msg.header.rd;
            resp.header.ra = true;
            resp.header.rcode = rcode;
            resp.header.qdcount = 1;
            resp.questions = msg.questions;
            let bytes = WireEncoder::new().encode_message(&resp).to_vec();
            let sock = Arc::clone(&sock);
            tokio::spawn(async move {
                sleep(delay).await;
                let _ = sock.send_to(&bytes, client).await;
            });
        }
    });
    let target = format!("udp://{addr}").parse::<UpstreamTarget>().unwrap();
    let mgr = UpstreamManager::new(&target, target.addr.ip().unwrap(), cache)
        .await
        .unwrap();
    (mgr, hits)
}

async fn upstream(delay: Option<Duration>) -> Arc<UpstreamManager> {
    upstream_with(
        delay,
        DnsResponseCode::NoError,
        Arc::new(DnsCache::new(100, 30, None)),
    )
    .await
    .0
}

fn query(i: usize) -> Vec<u8> {
    let mut q = DnsMessage::new();
    q.header.id = u16::try_from(i % 60000).unwrap();
    q.header.rd = true;
    q.header.qdcount = 1;
    q.questions.push(DnsQuestion {
        name: Arc::from(format!("q{i}.example.com")),
        qtype: DnsRecordType::A,
        qclass: DnsClass::IN,
    });
    WireEncoder::new().encode_message(&q).to_vec()
}

/// A mute first upstream in sequential mode: each query waited the hedge delay (400 ms) and
/// went to the next one, the abandoned attempt was never counted, so the mute upstream stayed
/// "healthy" and first forever. Unanswered abandoned attempts now count as failures: it
/// degrades, drops out of the order, and queries stop paying the hedge delay.
#[tokio::test(flavor = "multi_thread")]
async fn a_mute_first_upstream_degrades_and_stops_costing_the_hedge_delay() {
    let mute = upstream(None).await;
    let fast = upstream(Some(Duration::from_millis(5))).await;
    let strategy = UpstreamStrategy::new(UpstreamMode::Sequential, vec![Arc::clone(&mute), fast]);

    // The first query is hedged to the fast upstream after the hedge delay, not the full
    // upstream timeout.
    let start = Instant::now();
    bounded(strategy.resolve(&query(0))).await.unwrap();
    let first = start.elapsed();
    assert!(
        (Duration::from_millis(350)..Duration::from_millis(1200)).contains(&first),
        "hedged after the hedge delay, took {first:?}"
    );
    for i in 1..6 {
        bounded(strategy.resolve(&query(i))).await.unwrap();
    }
    // The abandoned attempts expire; the next query that reaches the mute upstream counts them.
    sleep(Duration::from_millis(3200)).await;
    bounded(strategy.resolve(&query(6))).await.unwrap();

    let snaps = strategy.snapshots();
    let snap = snaps.iter().find(|s| s.target == mute.addr).unwrap();
    assert!(snap.total_failures >= 5, "{snap:?}");
    assert_eq!(snap.status, UpstreamStatus::Degraded, "{snap:?}");

    let start = Instant::now();
    bounded(strategy.resolve(&query(7))).await.unwrap();
    let took = start.elapsed();
    assert!(
        took < Duration::from_millis(200),
        "still waits for the mute upstream: {took:?}"
    );
}

/// Sent / won / failed per upstream, `n` distinct queries through `mode`.
async fn counts(mode: UpstreamMode, delays: &[Option<Duration>], n: usize) -> Vec<(u64, u64, u64)> {
    let mut mgrs = Vec::new();
    for d in delays {
        mgrs.push(upstream(*d).await);
    }
    let strategy = UpstreamStrategy::new(mode, mgrs.clone());
    for i in 0..n {
        bounded(strategy.resolve(&query(i))).await.unwrap();
    }
    // Late answers of the losers arrive after the winner.
    sleep(Duration::from_millis(800)).await;
    let snaps = strategy.snapshots();
    mgrs.iter()
        .map(|m| {
            let s = snaps.iter().find(|s| s.target == m.addr).unwrap();
            (s.total_queries, s.total_wins, s.total_failures)
        })
        .collect()
}

/// Each resolved query has exactly one winner, and "queries" counts what was sent: a late
/// answer from a race loser is an answer, not a query won. (Before, the counters only counted
/// answers: in parallel mode every upstream showed every query, in sequential a slow first
/// upstream looked like it answered them all.)
#[tokio::test(flavor = "multi_thread")]
async fn every_query_has_one_winner_and_queries_count_what_was_sent() {
    let fast = Some(Duration::from_millis(5));
    let slow = Some(Duration::from_millis(600));
    let wins = |c: &[(u64, u64, u64)]| c.iter().map(|x| x.1).sum::<u64>();

    let c = counts(UpstreamMode::Sequential, &[fast, fast, fast], 20).await;
    assert_eq!(
        c,
        vec![(20, 20, 0), (0, 0, 0), (0, 0, 0)],
        "sequential: all on the first"
    );

    // 600 ms > the first hedge delay (400 ms): the next upstream is asked too and wins until
    // the first one's RTT stretches the delay.
    let c = counts(UpstreamMode::Sequential, &[slow, fast], 6).await;
    assert_eq!(wins(&c), 6, "{c:?}");
    assert_eq!(c[0].0, 6, "every query was sent to the first: {c:?}");
    assert!(c[0].1 < 6, "the first lost some races: {c:?}");
    assert_eq!(
        c[1].0, c[1].1,
        "the second is only asked when it then wins: {c:?}"
    );

    let c = counts(UpstreamMode::Parallel, &[fast, fast, fast], 20).await;
    assert!(c.iter().all(|x| x.0 == 20), "parallel sends to all: {c:?}");
    assert_eq!(wins(&c), 20, "{c:?}");
}

/// An upstream that answers SERVFAIL or REFUSED is broken or refuses us, not authoritative for
/// the name: the query goes to the next one (RFC 1034 5.3.3). The first such answer used to
/// count as the result, so one failing resolver failed every query.
#[tokio::test(flavor = "multi_thread")]
async fn a_servfail_or_refused_answer_moves_on_to_the_next_upstream() {
    for mode in [UpstreamMode::Sequential, UpstreamMode::Parallel] {
        for rcode in [DnsResponseCode::ServFail, DnsResponseCode::Refused] {
            let cache = Arc::new(DnsCache::new(100, 30, None));
            let (failing, _) =
                upstream_with(Some(Duration::from_millis(5)), rcode, Arc::clone(&cache)).await;
            let (good, good_hits) = upstream_with(
                Some(Duration::from_millis(50)),
                DnsResponseCode::NoError,
                cache,
            )
            .await;
            let strategy = UpstreamStrategy::new(mode, vec![failing, good]);
            let resolved = bounded(strategy.resolve(&query(0))).await.unwrap();
            let msg = WireDecoder::new(&resolved.data).decode_message().unwrap();
            assert_eq!(
                msg.header.rcode,
                DnsResponseCode::NoError,
                "{mode:?} {rcode:?}"
            );
            assert_eq!(good_hits.load(Ordering::SeqCst), 1, "{mode:?} {rcode:?}");
        }
    }
}

/// A backup the sequential order never needed has no evidence: "untested", not "healthy"
/// (the owner's `::1001` showed 0 queries and "healthy").
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_never_asked_is_untested_not_healthy() {
    let first = upstream(Some(Duration::from_millis(5))).await;
    let backup = upstream(Some(Duration::from_millis(5))).await;
    let strategy = UpstreamStrategy::new(
        UpstreamMode::Sequential,
        vec![Arc::clone(&first), Arc::clone(&backup)],
    );
    bounded(strategy.resolve(&query(0))).await.unwrap();
    let snaps = strategy.snapshots();
    let status =
        |m: &Arc<UpstreamManager>| snaps.iter().find(|s| s.target == m.addr).unwrap().status;
    assert_eq!(status(&first), UpstreamStatus::Healthy);
    assert_eq!(status(&backup), UpstreamStatus::Untested);
}

/// Identical queries in flight share one upstream query. Through the whole pipeline: every
/// caller gets its own transaction ID back, the upstream sees one packet, the follower counts
/// as `Coalesced` (not a cache hit, not a miss) and the three log entries share a batch id.
#[tokio::test]
async fn concurrent_identical_queries_share_one_upstream_query() {
    let dns_ctx = mock_dns_context(init_test_context(), mock_config()).await;
    // Slow enough for the followers to join the in-flight query.
    let (mgr, hits) = upstream_with(
        Some(Duration::from_millis(150)),
        DnsResponseCode::NoError,
        Arc::clone(&dns_ctx.cache),
    )
    .await;
    dns_ctx.recursive.replace_upstreams(vec![mgr]);

    let make_query = |id: u16| {
        let mut q = DnsMessage::new();
        q.header.id = id;
        q.header.rd = true;
        q.header.qdcount = 1;
        // Each caller spells the name its own way (DNS 0x20).
        let name = match id % 3 {
            0 => "pipeline-coalesce.example.com",
            1 => "Pipeline-Coalesce.example.com",
            _ => "PIPELINE-COALESCE.EXAMPLE.COM",
        };
        q.questions.push(DnsQuestion {
            name: Arc::from(name),
            qtype: DnsRecordType::A,
            qclass: DnsClass::IN,
        });
        WireEncoder::new().encode_message(&q).to_vec()
    };
    let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
    let run_one = |id: u16| {
        let dns_ctx = &dns_ctx;
        async move {
            let mut resp = Vec::new();
            let ok = process_query_test(&make_query(id), dns_ctx, src_ip, &mut resp).await;
            (ok, resp)
        }
    };

    let results =
        bounded(async { tokio::join!(run_one(2001), run_one(2002), run_one(2003)) }).await;
    for (result, id) in [results.0, results.1, results.2].into_iter().zip(2001u16..) {
        assert!(result.0.unwrap());
        assert_eq!(&result.1[..2], &id.to_be_bytes(), "ID patched per caller");
        let asked = make_query(id);
        let qname = 12..asked.len() - 4;
        assert_eq!(result.1[qname.clone()], asked[qname], "its spelling echoed");
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "one packet hit the upstream"
    );
    assert_eq!(dns_ctx.stats.resolved_total.load(Ordering::Relaxed), 3);
    assert_eq!(dns_ctx.stats.cache_misses.load(Ordering::Relaxed), 1);
    assert_eq!(dns_ctx.stats.recursions.load(Ordering::Relaxed), 1);
    assert_eq!(dns_ctx.stats.cache_hits.load(Ordering::Relaxed), 0);

    let entries = dns_ctx
        .query_log
        .as_ref()
        .expect("query log")
        .get_recent(10);
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.result == QueryResult::Coalesced)
            .count(),
        2,
        "two followers"
    );
    let batch = entries[0].coalesce_id;
    assert!(batch.is_some(), "batch id in the log");
    assert!(entries.iter().all(|e| e.coalesce_id == batch));
}
