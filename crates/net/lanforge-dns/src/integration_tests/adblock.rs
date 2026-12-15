//! The adblock manager and the serving pipeline: list download/compile lifecycle, failure and
//! restart behaviour, pause/toggle semantics and the blocked-answer rules.

#![cfg(feature = "adblock")]

use super::common::{
    DnsPacketBuilder, init_test_context, mock_config, mock_dns_context, parse_response,
    process_query_test, recv_bounded, start_inert_dns,
};
use crate::config::DnsConfig;
use crate::resolver::filter::DiskBlocklist;
use crate::resolver::filter::manifest::AdblockManifest;
use crate::resolver::recursive::UpstreamManager;
use crate::server::DnsContext;
use crate::server::worker::spawn_adblock_manager;
use lanforge_core::bus::{DnsEvent, LanforgeEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_transport::InertHandle;
use lanforge_types::network::dns::adblock::{
    AdblockDbConfig, AdblockSourceFormat, AdblockUrlKind, BlockingMode, TimeOfDay,
};
use lanforge_types::network::dns::{
    AdblockUrlEntry, DnsMessage, DnsRecordType, DnsRequest, DnsResponse, DnsResponseCode,
    QueryResult,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

const RULES: &str = "||ads.example.com^\n||tracker.example.net^\n";
const HOSTS_BODY: &str = "# StevenBlack-style hosts\n127.0.0.1 localhost\n0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net # inline comment\n0.0.0.0 telemetry.example.org\n";

/// A list host. Every request is counted (one request = one download pass for one source);
/// it answers 503 while `online` is false, 304 to a conditional request and 200 + `ETag`
/// otherwise.
struct ListServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    online: Arc<AtomicBool>,
}

impl ListServer {
    async fn spawn(body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let online = Arc::new(AtomicBool::new(true));
        let (counter, up) = (Arc::clone(&hits), Arc::clone(&online));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (counter, up) = (Arc::clone(&counter), Arc::clone(&up));
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    counter.fetch_add(1, Ordering::SeqCst);
                    let resp = if !up.load(Ordering::SeqCst) {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else if req.contains("if-none-match") {
                        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });
        Self { port, hits, online }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn source(&self, id: i64, path: &str, format: AdblockSourceFormat) -> AdblockUrlEntry {
        AdblockUrlEntry {
            id: Some(id),
            name: Some(path.to_string()),
            url: format!("http://127.0.0.1:{}/{path}", self.port),
            kind: AdblockUrlKind::Blocklist,
            format,
        }
    }
}

fn enabled() -> AdblockDbConfig {
    AdblockDbConfig {
        enabled: true,
        ..Default::default()
    }
}

fn adblock_cfg(cache_dir: &Path, on: bool) -> DnsConfig {
    DnsConfig {
        enabled: true,
        adblock_enabled: on,
        adblock_cache_dir: Some(cache_dir.to_str().unwrap().to_string()),
        ..mock_config()
    }
}

/// A DNS context with adblock enabled on `cache_dir` for `sources`, no service running.
async fn adblock_ctx(
    cache_dir: &Path,
    sources: Vec<AdblockUrlEntry>,
) -> (LanforgeContext, Arc<DnsContext>) {
    let ctx = init_test_context();
    ctx.update_dns_adblock_urls(sources);
    ctx.update_dns_adblock(enabled());
    let dns_ctx = Arc::new(mock_dns_context(ctx.clone(), adblock_cfg(cache_dir, true)).await);
    (ctx, dns_ctx)
}

/// Polls `cond` until it holds or `limit` passes; returns whether it held.
async fn until(limit: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while !cond() {
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(20)).await;
    }
    true
}

/// Time for a negative assertion ("nothing was re-fetched") to have had its chance to fail.
async fn settle() {
    sleep(Duration::from_millis(150)).await;
}

const CLIENT: &str = "192.168.1.100:54326";

async fn ask(handle: &InertHandle<SocketAddr>, name: &str) -> DnsMessage {
    let query = DnsPacketBuilder::query(name, DnsRecordType::A).build_bytes();
    handle.inject(query, CLIENT.parse().unwrap()).await;
    parse_response(&recv_bounded(handle).await).expect("valid DNS message")
}

/// Asks until the answer's rcode is `want` (the change under test applies asynchronously).
async fn ask_until(
    handle: &InertHandle<SocketAddr>,
    name: &str,
    want: DnsResponseCode,
) -> DnsMessage {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let resp = ask(handle, name).await;
        if resp.header.rcode == want {
            return resp;
        }
        assert!(
            Instant::now() < deadline,
            "never answered {want:?}, last: {:?}",
            resp.header.rcode
        );
        sleep(Duration::from_millis(50)).await;
    }
}

/// Adblock compiled in but disabled at start is inert; enabling it on the fly downloads and
/// compiles the list; the blocking mode and an off toggle apply without a restart. The status
/// carries the configured refresh time (the `WebUI` settings dialog reads it there).
#[tokio::test(flavor = "multi_thread")]
async fn adblock_service_lifecycle_and_rebuild() {
    let server =
        ListServer::spawn("# Some comment\r\nads.example.com\r\ntracking.example.com\r\n").await;
    let temp_dir = tempfile::tempdir().unwrap();
    let ctx = init_test_context();
    let refresh_time = TimeOfDay::new(4, 30).unwrap();
    ctx.update_dns_adblock(AdblockDbConfig {
        enabled: false,
        refresh_time,
        ..Default::default()
    });
    let handle = start_inert_dns(&ctx, adblock_cfg(temp_dir.path(), false)).await;

    let reply = timeout(
        Duration::from_secs(2),
        ctx.dns_handle()
            .expect("DNS handle")
            .send_request(DnsRequest::AdblockStatus),
    )
    .await
    .expect("status in time");
    let Ok(DnsResponse::AdblockStatus(status)) = reply else {
        panic!("expected an adblock status, got {reply:?}");
    };
    assert_eq!(status.refresh_time, refresh_time);

    // Disabled: nothing is blocked (ServFail, there are no upstreams).
    let resp = ask(&handle, "ads.example.com").await;
    assert_eq!(resp.header.rcode, DnsResponseCode::ServFail);

    // Enable on the fly with one source.
    ctx.update_dns_adblock_urls(vec![server.source(
        1,
        "blocklist.txt",
        AdblockSourceFormat::Auto,
    )]);
    ctx.update_dns_adblock(AdblockDbConfig {
        enabled: true,
        blocking_mode: BlockingMode::NullIp,
        ..Default::default()
    });
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::Dns(DnsEvent::AdblockToggle {
            enabled: true,
            duration_secs: None,
        }));
    let fst = temp_dir.path().join("adblock/sources/1.block.fst");
    assert!(
        until(Duration::from_secs(5), || fst.exists()).await,
        "the worker builds the FST when enabled"
    );

    // NullIp answers 0.0.0.0 (NoError with an answer).
    let resp = ask_until(&handle, "ads.example.com", DnsResponseCode::NoError).await;
    assert!(!resp.answers.is_empty());

    // Another blocking mode applies in place.
    ctx.update_dns_adblock(AdblockDbConfig {
        enabled: true,
        blocking_mode: BlockingMode::Refused,
        ..Default::default()
    });
    let _ = ctx.bus().publish(LanforgeEvent::Dns(DnsEvent::CacheFlush));
    ask_until(&handle, "ads.example.com", DnsResponseCode::Refused).await;

    // Off at runtime.
    ctx.update_dns_adblock(AdblockDbConfig {
        enabled: false,
        ..Default::default()
    });
    let bus = ctx.bus();
    let _ = bus.publish(LanforgeEvent::Dns(DnsEvent::AdblockToggle {
        enabled: false,
        duration_secs: None,
    }));
    let _ = bus.publish(LanforgeEvent::Dns(DnsEvent::CacheFlush));
    ask_until(&handle, "ads.example.com", DnsResponseCode::ServFail).await;

    ctx.terminate();
}

/// A failed download must not wipe the compiled list already in memory: the blocklist keeps
/// serving and the query pipeline still blocks.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_download_keeps_the_compiled_list() {
    let server = ListServer::spawn(RULES).await;
    server.online.store(false, Ordering::SeqCst);
    let temp_dir = tempfile::tempdir().unwrap();
    let sources_dir = temp_dir.path().join("adblock").join("sources");
    fs::create_dir_all(&sources_dir).unwrap();
    // A compiled list for source 1 is already on disk.
    let initial: HashSet<String> = ["ads.example.com".to_string()].into();
    DiskBlocklist::build(initial, &sources_dir.join("1.block.fst"), 50000).unwrap();

    let (_ctx, dns_ctx) = adblock_ctx(
        temp_dir.path(),
        vec![server.source(1, "list.txt", AdblockSourceFormat::Auto)],
    )
    .await;
    let filter = dns_ctx.filter.clone().unwrap();
    let manager = spawn_adblock_manager(Arc::clone(&dns_ctx));

    // Wait until the first (failing) pass has really run before asserting anything.
    assert!(until(Duration::from_secs(5), || server.hits() >= 1).await);
    settle().await;
    assert!(
        filter.should_block("ads.example.com"),
        "the failed pass cleared the list"
    );

    let data = DnsPacketBuilder::query("ads.example.com", DnsRecordType::A).build_bytes();
    let mut resp_buf = Vec::new();
    let has_resp = process_query_test(&data, &dns_ctx, "127.0.0.1".parse().unwrap(), &mut resp_buf)
        .await
        .unwrap();
    assert!(has_resp);
    let resp = parse_response(&resp_buf).unwrap();
    assert_eq!(resp.header.rcode, DnsResponseCode::NXDomain);
    assert!(resp.answers.is_empty());

    manager.abort();
}

/// "Adblock blocks nothing after restart": the compiled cache on disk is older than the
/// freshness threshold and the list host answers 304, so nothing is recompiled; the compiled
/// lists must still be loaded into memory.
#[tokio::test(flavor = "multi_thread")]
async fn restart_with_stale_cache_and_304_still_blocks() {
    let server = ListServer::spawn(HOSTS_BODY).await;
    let temp_dir = tempfile::tempdir().unwrap();
    let sources = vec![server.source(1, "hosts", AdblockSourceFormat::Auto)];

    // Cold start: download, compile, load.
    let (_ctx, dns_ctx) = adblock_ctx(temp_dir.path(), sources.clone()).await;
    let filter = dns_ctx.filter.clone().unwrap();
    let manager = spawn_adblock_manager(Arc::clone(&dns_ctx));
    assert!(
        until(Duration::from_secs(10), || filter
            .should_block("ads.example.com"))
        .await,
        "cold start should block ads.example.com"
    );
    manager.abort();
    assert!(temp_dir.path().join("adblock/sources/1.block.fst").exists());

    // Age the compiled cache beyond the freshness threshold (a daemon restarted later).
    let manifest_path = temp_dir.path().join("adblock/manifest.json");
    let mut manifest = AdblockManifest::load_or_default(&manifest_path);
    assert!(
        manifest.merged_blocks >= 3,
        "the manifest records the loaded blocks"
    );
    manifest.last_merge = 1;
    manifest.save_atomic(&manifest_path).unwrap();

    // Restart: the host answers 304, the fingerprint is unchanged.
    let (_ctx, dns_ctx) = adblock_ctx(temp_dir.path(), sources).await;
    let filter = dns_ctx.filter.clone().unwrap();
    let manager = spawn_adblock_manager(Arc::clone(&dns_ctx));
    assert!(
        until(Duration::from_secs(5), || filter
            .should_block("ads.example.com"))
        .await,
        "stale cache + 304 must still load the compiled blocklist"
    );
    // Hosts entries are exact-only: the parent domain stays clean.
    assert!(!filter.should_block("example.com"));
    manager.abort();
}

/// Boot log: the stale-list refresh ran before `PPPoE` was up, failed to resolve the list host
/// and slept a 5 min backoff although upstreams appeared seconds later. A failed pass must
/// retry as soon as the DNS server gets upstreams.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_refresh_retries_when_upstreams_appear() {
    let server = ListServer::spawn(RULES).await;
    server.online.store(false, Ordering::SeqCst);
    let temp_dir = tempfile::tempdir().unwrap();
    let (_ctx, dns_ctx) = adblock_ctx(
        temp_dir.path(),
        vec![server.source(1, "list.txt", AdblockSourceFormat::Adblock)],
    )
    .await;
    assert!(dns_ctx.recursive.is_empty(), "boot: no upstreams yet");
    let filter = dns_ctx.filter.clone().expect("adblock filter");
    let manager = spawn_adblock_manager(Arc::clone(&dns_ctx));

    assert!(until(Duration::from_secs(10), || server.hits() > 0).await);
    settle().await;
    assert_eq!(server.hits(), 1, "the first pass tried once and failed");
    assert_eq!(filter.blocklist_size(), 0);

    // PPPoE comes up: the list host resolves now and the DNS service installs upstreams.
    server.online.store(true, Ordering::SeqCst);
    let upstream = super::common::MockUpstreamServer::spawn(HashMap::new()).await;
    let mgr = UpstreamManager::new(
        &upstream.target(),
        upstream.target().addr.ip().unwrap(),
        Arc::clone(&dns_ctx.cache),
    )
    .await
    .expect("upstream manager");
    dns_ctx.recursive.replace_upstreams(vec![mgr]);

    assert!(
        until(Duration::from_secs(5), || filter.blocklist_size() > 0).await,
        "the retry must follow the upstreams, not the 5 min backoff (hits: {})",
        server.hits()
    );
    manager.abort();
}

/// A toggle, a pause or a schedule change only flips state: none of them may re-download the
/// source lists (each pass is one HTTP request per source plus a full cache flush). Only a
/// change of the source list needs a pass.
#[tokio::test(flavor = "multi_thread")]
async fn toggle_and_pause_do_not_refetch_lists() {
    let server = ListServer::spawn(RULES).await;
    let temp_dir = tempfile::tempdir().unwrap();
    let a = server.source(1, "a.txt", AdblockSourceFormat::Adblock);
    let (ctx, dns_ctx) = adblock_ctx(temp_dir.path(), vec![a.clone()]).await;
    let filter = dns_ctx.filter.clone().expect("adblock filter");
    let manager = spawn_adblock_manager(Arc::clone(&dns_ctx));

    assert!(until(Duration::from_secs(10), || filter.blocklist_size() > 0).await);
    settle().await;
    assert_eq!(server.hits(), 1, "the initial pass fetched the source once");

    let bus = ctx.bus();
    let toggle = |enabled: bool, duration_secs: Option<u64>| {
        let _ = bus.publish(LanforgeEvent::Dns(DnsEvent::AdblockToggle {
            enabled,
            duration_secs,
        }));
    };

    // WebUI 30 s pause, then resume (as the DNS service applies it, the filter flips too).
    filter.set_enabled(false);
    toggle(false, Some(30));
    settle().await;
    filter.set_enabled(true);
    toggle(true, None);
    settle().await;
    assert_eq!(server.hits(), 1, "pause/resume must not re-download");

    // Permanent off/on: the API writes the config and publishes the toggle.
    ctx.update_dns_adblock(AdblockDbConfig {
        enabled: false,
        ..enabled()
    });
    filter.set_enabled(false);
    toggle(false, None);
    settle().await;
    ctx.update_dns_adblock(enabled());
    filter.set_enabled(true);
    toggle(true, None);
    settle().await;
    assert_eq!(server.hits(), 1, "off/on must not re-download");

    // A new daily refresh time only reschedules.
    ctx.update_dns_adblock(AdblockDbConfig {
        refresh_time: TimeOfDay {
            hour: 4,
            minute: 30,
        },
        ..enabled()
    });
    settle().await;
    assert_eq!(server.hits(), 1, "a schedule change must not re-download");
    assert!(filter.blocklist_size() > 0 && filter.is_enabled());

    // A new source list is the one change that needs a download pass.
    ctx.update_dns_adblock_urls(vec![
        a,
        server.source(2, "b.txt", AdblockSourceFormat::Adblock),
    ]);
    assert!(until(Duration::from_secs(10), || server.hits() >= 3).await);
    settle().await;
    assert_eq!(server.hits(), 3, "one fetch per configured source");

    manager.abort();
}

/// A temporary pause is not a disable: the filter re-enables itself lazily when the pause ends,
/// with no event. A worker that reached its schedule (or started) during a pause parked in the
/// "disabled" wait, which only a toggle or config change ends: lists stopped refreshing.
/// Loading the list must also leave the pause itself untouched (no auto-enable mid-pause).
#[tokio::test(flavor = "multi_thread")]
async fn lists_refresh_during_a_pause() {
    let server = ListServer::spawn(RULES).await;
    let temp_dir = tempfile::tempdir().unwrap();
    let (_ctx, dns_ctx) = adblock_ctx(
        temp_dir.path(),
        vec![server.source(1, "a.txt", AdblockSourceFormat::Adblock)],
    )
    .await;
    let filter = dns_ctx.filter.clone().expect("adblock filter");

    // Paused for 30 s (as the DNS service applies a WebUI pause).
    let until_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 30;
    filter
        .timer
        .disabled_until
        .store(until_secs, Ordering::SeqCst);
    filter.set_enabled(false);

    let manager = spawn_adblock_manager(Arc::clone(&dns_ctx));
    assert!(
        until(Duration::from_secs(5), || server.hits() >= 1).await,
        "lists refresh while paused"
    );
    // The download is only the first half: wait for the compiled list to be installed (where
    // the worker decides about auto-enabling) before judging the pause.
    assert!(
        until(Duration::from_secs(5), || filter.blocklist_size() > 0).await,
        "the refreshed list is installed during the pause"
    );
    assert_eq!(server.hits(), 1);
    assert!(!filter.is_enabled(), "the pause itself is untouched");

    manager.abort();
}

/// A blocked name answers what was asked: NXDOMAIN, or an address only to an address query
/// (any other type is NODATA), the negative answers with an SOA so clients cache them.
#[tokio::test]
async fn blocked_answers_fit_the_query_type() {
    use DnsRecordType::{A, AAAA, HTTPS};
    use DnsResponseCode::{NXDomain, NoError};

    let mut cfg = mock_config();
    cfg.adblock_enabled = true;
    let dns_ctx = mock_dns_context(init_test_context(), cfg).await;
    let filter = dns_ctx.filter.as_ref().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let domains: HashSet<String> = ["ads.com".to_string()].into();
    filter.replace_blocklist(
        DiskBlocklist::build(domains, &dir.path().join("blocklist.rkyv"), 100).unwrap(),
    );
    filter.set_enabled(true);
    let ask = async |qtype| {
        let data = DnsPacketBuilder::query("ads.com", qtype).build_bytes();
        let mut resp = Vec::new();
        process_query_test(&data, &dns_ctx, "127.0.0.1".parse().unwrap(), &mut resp)
            .await
            .unwrap();
        let msg = parse_response(&resp).unwrap();
        let soa = msg
            .authorities
            .iter()
            .any(|r| r.rtype == DnsRecordType::SOA);
        let types: Vec<_> = msg.answers.iter().map(|r| r.rtype).collect();
        (msg.header.rcode, types, soa)
    };

    filter.replace_config(BlockingMode::NxDomain, None, None);
    assert_eq!(ask(A).await, (NXDomain, vec![], true));
    for mode in [BlockingMode::NullIp, BlockingMode::CustomIp] {
        filter.replace_config(mode, None, None);
        assert_eq!(ask(A).await, (NoError, vec![A], false), "{mode:?}");
        assert_eq!(ask(AAAA).await, (NoError, vec![AAAA], false), "{mode:?}");
        assert_eq!(ask(HTTPS).await, (NoError, vec![], true), "{mode:?}");
    }
}

/// Blocked answers are never cached (a block must lift the moment the filter turns off).
#[tokio::test]
async fn blocked_answers_are_not_cached() {
    let mut cfg = mock_config();
    cfg.adblock_enabled = true;
    let dns_ctx = mock_dns_context(init_test_context(), cfg).await;
    let filter = dns_ctx.filter.as_ref().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let domains: HashSet<String> = ["ads.com".to_string()].into();
    filter.replace_blocklist(
        DiskBlocklist::build(domains, &dir.path().join("blocklist.rkyv"), 100).unwrap(),
    );
    filter.set_enabled(true);

    let data = DnsPacketBuilder::query("ads.com", DnsRecordType::A)
        .with_id(0x1111)
        .build_bytes();
    let client = "127.0.0.1".parse().unwrap();
    for expected in [1, 2] {
        let mut resp = Vec::new();
        assert!(
            process_query_test(&data, &dns_ctx, client, &mut resp)
                .await
                .unwrap()
        );
        assert_eq!(dns_ctx.stats.snapshot().blocked_queries, expected);
    }
    assert_eq!(
        dns_ctx.query_log.as_ref().unwrap().get_recent(1)[0].result,
        QueryResult::Blocked
    );
    assert_eq!(dns_ctx.stats.snapshot().cache_hits, 0);

    // Unblocked at once: the query must not be served from a stale block entry (it goes
    // upstream, and the test context has none).
    filter.set_enabled(false);
    let mut resp = Vec::new();
    assert!(
        process_query_test(&data, &dns_ctx, client, &mut resp)
            .await
            .is_err()
    );
}
