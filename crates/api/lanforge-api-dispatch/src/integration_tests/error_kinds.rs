//! Bad input maps to `Rejected` / `NotFound`, never to a server `Error` (HTTP 5xx).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::sync::{mpsc, oneshot};
use tokio::task::yield_now;

use crate::ClientContext;
use lanforge_api::api::{Response, SetupPayload};
use lanforge_core::bus::EventBus;
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::dns_handle::DnsHandle;
use lanforge_core::context::state::State;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_core::setup::PendingSetup;
use lanforge_db::config::DatabaseConfig;
use lanforge_db::worker::DbWorker;
use lanforge_db::{LanforgeDb, LogDb};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::upstream::UpstreamProtocol;
use lanforge_types::network::dns::{DnsRequest, DnsResponse};
use lanforge_types::network::firewall::{FirewallCommitRequest, FirewallConfig};
use lanforge_types::system::ServiceId;

fn client_of(ctx: LanforgeContext) -> ClientContext {
    ClientContext {
        current_gua: None,
        uptime_secs: 10,
        ctx,
        active_clients: Arc::new(AtomicUsize::new(0)),
    }
}

fn test_client() -> ClientContext {
    client_of(LanforgeContext::new(
        Arc::new(EventBus::new()),
        State::new(),
        None,
    ))
}

/// A client whose database worker is serving (users, tokens and setup need the storage handle).
async fn test_client_with_storage() -> ClientContext {
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let db = Arc::new(
        LanforgeDb::open(&DatabaseConfig {
            state_path: "memory".to_string(),
            ..Default::default()
        })
        .unwrap(),
    );
    let log_db = Arc::new(LogDb::open_in_memory());
    let mut worker = DbWorker::new(DatabaseConfig::default(), ctx.clone(), db, log_db);
    let ctx_worker = ctx.clone();
    tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Db, ctx_worker.clone());
        let _ = worker.serve(&ctx_worker, &h).await;
    });
    while ctx.storage_handle().is_none() {
        yield_now().await;
    }
    client_of(ctx)
}

fn assert_not_found(resp: &Response, what: &str) {
    assert!(
        matches!(resp, Response::NotFound { .. }),
        "{what}: expected NotFound, got {resp:?}"
    );
}

fn assert_rejected(resp: &Response, contains: &str, what: &str) {
    assert!(
        matches!(resp, Response::Rejected { error } if error.contains(contains)),
        "{what}: expected Rejected containing {contains:?}, got {resp:?}"
    );
}

/// A target that does not exist is `NotFound`, whichever handler looks it up.
#[tokio::test]
async fn a_missing_target_is_not_found() {
    let client = test_client();
    let mac = MacAddr::parse("02:00:00:00:00:99").unwrap();
    let upstream: SocketAddr = "192.0.2.1:53".parse().unwrap();

    assert_not_found(&client.handle_pppoe_config().await, "pppoe config");
    assert_not_found(&client.handle_whois("unknown-host".into()).await, "whois");
    assert_not_found(&client.handle_wol("unknown-host".into()).await, "wol");
    assert_not_found(&client.handle_purge(mac).await, "purge");
    assert_not_found(&client.handle_device_rules(mac).await, "device rules");
    assert_not_found(
        &client.handle_dns_rewrite_remove(999_999).await,
        "rewrite remove",
    );
    assert_not_found(
        &client
            .handle_dns_upstream_remove(upstream, UpstreamProtocol::Udp, None)
            .await,
        "upstream remove",
    );
    #[cfg(feature = "adblock")]
    assert_not_found(
        &client
            .handle_dns_adblock_url_remove("https://example.invalid/missing.txt".into())
            .await,
        "adblock url remove",
    );

    let commit = |tx_id: &str| FirewallCommitRequest {
        tx_id: tx_id.to_string(),
        auto_rollback_secs: None,
    };
    assert_not_found(
        &client.handle_firewall_commit(commit("missing-tx")).await,
        "firewall commit",
    );
    assert_not_found(
        &client.handle_firewall_confirm("missing-tx".into()).await,
        "firewall confirm",
    );
    assert_not_found(
        &client.handle_firewall_abort("missing-tx".into()).await,
        "firewall abort",
    );
}

/// A commit naming another transaction than the staged one is refused, not applied.
#[tokio::test]
async fn firewall_commit_of_another_tx_is_rejected() {
    let client = test_client();
    let report = match client
        .handle_firewall_propose(FirewallConfig::default())
        .await
    {
        Response::FirewallValidation(r) => r,
        other => panic!("expected FirewallValidation, got {other:?}"),
    };
    assert_ne!(report.tx_id.as_deref(), Some("wrong-tx"));

    let resp = client
        .handle_firewall_commit(FirewallCommitRequest {
            tx_id: "wrong-tx".to_string(),
            auto_rollback_secs: None,
        })
        .await;
    assert!(matches!(resp, Response::Rejected { .. }), "{resp:?}");
}

/// A service that is not running (disabled, or not up yet) is `Unavailable` (HTTP 503), not a
/// server fault.
#[tokio::test]
async fn a_service_that_is_not_running_is_unavailable() {
    let client = test_client();
    let unavailable = |resp: Response, what: &str| {
        assert!(
            matches!(resp, Response::Unavailable { .. }),
            "{what}: {resp:?}"
        );
    };

    unavailable(
        client.handle_dns_query("example.com".into(), None).await,
        "dns query",
    );
    unavailable(
        client.handle_dns_cache_dump(None, None, None, None).await,
        "dns cache",
    );
    unavailable(client.handle_dns_cache_stats_ext().await, "dns cache stats");
    unavailable(
        client.handle_ak_renew("token".into()).await,
        "storage (tokens)",
    );
    unavailable(client.handle_db_reset().await, "storage (db reset)");
}

/// With a DNS handle that refuses the question, the caller's input was bad (`Rejected`).
#[tokio::test]
async fn dns_query_parse_error_is_rejected() {
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let client = client_of(ctx.clone());

    let (tx, mut rx) = mpsc::channel::<(DnsRequest, oneshot::Sender<DnsResponse>)>(4);
    tokio::spawn(async move {
        if let Some((DnsRequest::Query { .. }, reply)) = rx.recv().await {
            let _ = reply.send(DnsResponse::Query(Err(
                "Failed to parse query question".to_string()
            )));
        }
    });
    ctx.set_dns_handle(DnsHandle::new(tx));

    let bad = client.handle_dns_query("bad..query".into(), None).await;
    assert_rejected(&bad, "Failed to parse query question", "dns query");
}

fn valid_setup_payload() -> SetupPayload {
    SetupPayload {
        admin_username: "admin".to_string(),
        admin_password: "correct-horse-battery".to_string(),
        lan_iface: "lan0".to_string(),
        lan_ip: Ipv4Addr::new(192, 168, 1, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        domain_name: "lan".to_string(),
        dhcp_enabled: true,
        dhcp_pool_start: Ipv4Addr::new(192, 168, 1, 100),
        dhcp_pool_end: Ipv4Addr::new(192, 168, 1, 200),
        dhcp_router: None,
        dhcp_v6_enabled: false,
        dhcp_v6_pool_range: None,
        ra: None,
        upstream_dns: vec![],
        adblock_enabled: false,
        adblock_sources: vec![],
        wan: None,
        firewall_mode: None,
    }
}

/// Users, tokens and first-run setup refuse bad input before touching the store.
#[tokio::test]
async fn bad_user_token_and_setup_input_is_refused() {
    let client = test_client_with_storage().await;
    client.ctx.provide_shared(Arc::new(PendingSetup::default()));

    let mut payload = valid_setup_payload();
    payload.admin_username = "   ".to_string();
    assert!(matches!(
        client.handle_setup(payload).await,
        Response::Rejected { .. }
    ));
    let mut payload = valid_setup_payload();
    payload.admin_password = "short".to_string();
    assert!(matches!(
        client.handle_setup(payload).await,
        Response::Rejected { .. }
    ));

    client.ctx.set_recovery_mode(true);
    assert!(matches!(
        client.handle_setup(valid_setup_payload()).await,
        Response::Rejected { .. }
    ));

    let resp = client.handle_ak_renew("no-such-token".into()).await;
    assert!(
        matches!(&resp, Response::NotFound { error } if error.contains("not found")),
        "ak renew: {resp:?}"
    );

    let create = |name: &str, password: &str, role: Option<&str>| {
        client.handle_user_create(name.into(), password.into(), role.map(Into::into))
    };
    assert_rejected(
        &create("   ", "longenough", None).await,
        "empty",
        "empty name",
    );
    assert_rejected(
        &create("alice", "short", None).await,
        "8 characters",
        "short password",
    );
    assert!(
        matches!(
            create("alice", "longenough", Some("superuser")).await,
            Response::Rejected { .. }
        ),
        "invalid role"
    );
    assert_rejected(
        &client
            .handle_user_passwd("alice".into(), "short".into())
            .await,
        "8 characters",
        "passwd",
    );

    let created = create("alice", "longenough", None).await;
    assert!(matches!(created, Response::User(_)), "{created:?}");
    assert_rejected(
        &client.handle_user_delete("alice".into()).await,
        "last remaining",
        "delete last user",
    );
}
