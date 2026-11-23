// Entry-point contract tests for `lanforge-http`.
//
// Uses `tower::ServiceExt::oneshot` to drive the Axum router directly —
// no TCP port is bound, so tests are hermetic and instantaneous.
// Each test function covers a logical group of scenarios in a grid table,
// reducing boilerplate while maximising coverage of the API contract.
#![cfg(feature = "server")]
use std::fs;
use std::io::Read;
use std::time::Duration;
use std::{sync::Arc, time::Instant};

use crate::server::api_router;
use crate::{auth::AuthManager, config::HttpConfig, server::AppState};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use lanforge_core::bus::{DnsEvent, EventBus, LanforgeEvent};
use lanforge_core::context::{LanforgeContext, state::State as CoreState};
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_db::worker::DbWorker;
use lanforge_db::{UserStore, config::DatabaseConfig, engine::LanforgeDb, log_engine::LogDb, redb};
use lanforge_types::build::BuildInfo;
use lanforge_types::events::{FirewallEvent, SystemEvent, TimedEvent};
use lanforge_types::network::dns::{DnsRecordType, QueryLogEntry, QueryResult, TransportProtocol};
use lanforge_types::network::traffic::{
    InterfaceThroughputPoint, InterfaceTrafficStats, TrafficHistorySample, TrafficTelemetryResponse,
};
use lanforge_types::system::ServiceId;
use lanforge_types::{
    auth::{ApiScope, ApiScopes, UserRole},
    network::firewall::FirewallConfig,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::timeout;
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// TestApp harness
// ---------------------------------------------------------------------------

struct TestApp {
    router: Router,
    /// JWT bearer token, stored here once acquired via login.
    token: Option<String>,
    /// Elevation token sent with every request once `elevate` ran.
    elevation: Option<String>,
}

/// The `/api` routes as the real `HttpService` mounts them (`api_router`, layers included),
/// without `/metrics`, `/boot` and the WebUI.
fn build_router(state: AppState) -> Router {
    Router::new()
        .nest("/api", api_router(&state))
        .with_state(state)
}

pub(super) async fn make_state(with_auth: bool) -> AppState {
    let bus = Arc::new(EventBus::new());
    let table = CoreState::new();
    let db = Arc::new(
        LanforgeDb::open(&DatabaseConfig {
            config_path: "memory".to_string(),
            ..Default::default()
        })
        .unwrap(),
    );
    let api_db = Arc::new(db.redb().clone());
    let log_db = Arc::new(LogDb::open_in_memory());
    let ctx = LanforgeContext::new(bus, table, None);

    let mut worker = DbWorker::new(
        DatabaseConfig::default(),
        ctx.clone(),
        Arc::clone(&db),
        Arc::clone(&log_db),
    );
    let ctx_worker = ctx.clone();
    tokio::spawn(async move {
        let h_worker = ServiceHandle::new(ServiceId::Db, ctx_worker.clone());
        let _ = worker.serve(&ctx_worker, &h_worker).await;
    });

    AppState {
        cfg: Arc::new(HttpConfig {
            auth_password_hash: if with_auth {
                Some(lanforge_crypto::hash_password("testpass"))
            } else {
                None
            },
            allow_plaintext_http: true,
            ..Default::default()
        }),
        ctx,
        db: api_db,
        log_db,
        auth: Arc::new(AuthManager::new()),
        start_time: Instant::now(),
    }
}

impl TestApp {
    /// Build an app with authentication **disabled** (no password hash set).
    /// All requests pass through the middleware unchecked.
    async fn no_auth() -> Self {
        Self {
            router: build_router(make_state(false).await),
            token: None,
            elevation: None,
        }
    }

    /// Build an app with authentication **enabled**, then immediately perform
    /// a login call to acquire a JWT stored for all subsequent helper calls.
    async fn with_auth() -> Self {
        let state = make_state(true).await;
        let router = build_router(state);

        let login_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"password": "testpass"})).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            login_res.status(),
            StatusCode::OK,
            "TestApp login failed during setup"
        );
        let bytes = login_res.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let token = body
            .get("data")
            .and_then(|d| d.get("token"))
            .or_else(|| body.get("token"))
            .and_then(Value::as_str)
            .unwrap()
            .to_string();

        Self {
            router,
            token: Some(token),
            elevation: None,
        }
    }

    /// Re-authenticates with the password: sensitive actions (users, token creation) need it.
    async fn elevate(&mut self) {
        let (status, body) = self
            .post("/api/v1/auth/elevate", &json!({"password": "testpass"}))
            .await;
        assert_eq!(status, StatusCode::OK, "elevation failed: {body}");
        self.elevation = Some(
            body["data"]["elevation_token"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    /// Core dispatcher: build a request and drive it through the router.
    /// Returns `(status_code, parsed_json_body)`.
    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        authed: bool,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");

        if authed && let Some(token) = &self.token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if authed && let Some(elevation) = &self.elevation {
            builder = builder.header("x-lanforge-elevation", elevation);
        }

        let req = builder.body(Body::from(body.unwrap_or_default())).unwrap();

        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.call("GET", path, None, true).await
    }

    async fn get_raw(&self, path: &str) -> (StatusCode, String, HeaderMap) {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(token) = &self.token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = builder.body(Body::empty()).unwrap();
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).to_string();
        (status, text, headers)
    }

    async fn post<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("POST", path, Some(serde_json::to_vec(body).unwrap()), true)
            .await
    }

    /// POST without an Authorization header — used to probe auth walls.
    async fn post_no_token<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("POST", path, Some(serde_json::to_vec(body).unwrap()), false)
            .await
    }

    /// GET without an Authorization header — used to probe auth walls.
    async fn get_no_token(&self, path: &str) -> (StatusCode, Value) {
        self.call("GET", path, None, false).await
    }

    async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.call("DELETE", path, None, true).await
    }

    async fn put<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("PUT", path, Some(serde_json::to_vec(body).unwrap()), true)
            .await
    }

    async fn delete_with<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call(
            "DELETE",
            path,
            Some(serde_json::to_vec(body).unwrap()),
            true,
        )
        .await
    }

    async fn patch<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("PATCH", path, Some(serde_json::to_vec(body).unwrap()), true)
            .await
    }
}

// ---------------------------------------------------------------------------
// Group 0 — Smoke: read-only endpoints return 200 on an empty database
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_smoke_read_endpoints() {
    let app = TestApp::no_auth().await;

    // (description, path)
    let cases = [
        ("status", "/api/v1/status"),
        ("service_banners", "/api/v1/service_banners"),
        ("hosts empty", "/api/v1/hosts"),
        ("dns/rewrites", "/api/v1/dns/rewrites"),
        ("dns/upstreams", "/api/v1/dns/upstreams"),
        ("dns/stats", "/api/v1/dns/stats"),
        ("devices", "/api/v1/devices"),
        ("db/stats", "/api/v1/db/stats"),
        ("traffic/status", "/api/v1/traffic/status"),
        ("traffic/config", "/api/v1/traffic/config"),
        ("traffic/telemetry", "/api/v1/traffic/telemetry"),
    ];

    for (desc, path) in cases {
        let (status, _) = app.get(path).await;
        assert_eq!(status, StatusCode::OK, "Smoke GET failed: {desc} ({path})");
    }
}

// ---------------------------------------------------------------------------
// Group 1 — Authentication middleware contract
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_auth_middleware_contract() {
    // App with auth enabled but no token acquired yet.
    let state = make_state(true).await;
    let router = build_router(state);
    let unauthed_app = TestApp {
        router,
        token: None,
        elevation: None,
    };

    // Grid: (description, expected_status)
    // These calls all hit `/api/v1/status` without a valid token.
    let wall_cases: &[(&str, &str, StatusCode)] = &[
        (
            "no Authorization header",
            "/api/v1/status",
            StatusCode::UNAUTHORIZED,
        ),
        ("bad token", "/api/v1/status", StatusCode::UNAUTHORIZED),
        (
            "service_banners with no token",
            "/api/v1/service_banners",
            StatusCode::UNAUTHORIZED,
        ),
    ];

    // No-token calls
    for (desc, path, expected) in wall_cases {
        let (status, _) = unauthed_app.get_no_token(path).await;
        assert_eq!(status, *expected, "Auth wall failed: {desc}");
    }

    // Bad token (not a valid JWT)
    let bad_token_req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header(header::AUTHORIZATION, "Bearer this.is.garbage")
        .body(Body::empty())
        .unwrap();
    let res = unauthed_app
        .router
        .clone()
        .oneshot(bad_token_req)
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "Bad token should be rejected"
    );

    // Login grid
    let authed_app = TestApp::with_auth().await;

    // Correct login: 200 + body contains "token"
    let (status, body) = authed_app
        .post_no_token("/api/auth/login", &json!({"password": "testpass"}))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Correct password login should succeed"
    );
    assert!(
        body["data"]["token"].is_string() || body["token"].is_string(),
        "Login response should include token field"
    );

    // Wrong password: 401
    let (status, _) = authed_app
        .post_no_token("/api/auth/login", &json!({"password": "wrongpassword"}))
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Wrong password should be rejected"
    );

    // /api/v1/auth/validate is always public (excluded by middleware)
    let validate_req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/validate")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({"token": "any-value"})).unwrap(),
        ))
        .unwrap();
    let res = authed_app
        .router
        .clone()
        .oneshot(validate_req)
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "validate endpoint should be public"
    );

    // Token generation needs re-authentication, then works for the admin
    let (status, _) = authed_app
        .post("/api/v1/auth/tokens", &json!({"name": "test-token"}))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "token creation needs elevation"
    );
    let mut authed_app = authed_app;
    authed_app.elevate().await;
    let (status, body) = authed_app
        .post("/api/v1/auth/tokens", &json!({"name": "test-token"}))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Authenticated admin should be able to generate tokens"
    );
    assert!(
        body["data"]["token"]
            .as_str()
            .unwrap()
            .starts_with("lf_ak_")
    );

    // Unauthenticated token generation must return 401 Unauthorized
    let (status, _) = unauthed_app
        .post("/api/v1/auth/tokens", &json!({"name": "test-token"}))
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Unauthenticated token generation must be rejected"
    );

    // With a valid token, protected endpoints should be accessible
    let (status, _) = authed_app.get("/api/v1/status").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Valid JWT token should allow access"
    );
}

/// Contract change: the session token is no longer accepted in the query string (it leaks into
/// proxy/access logs and browser history). The `Authorization` header still beats a stale
/// session cookie left in the browser.
#[tokio::test]
async fn an_authorization_header_wins_over_a_stale_session_cookie() {
    let app = TestApp::with_auth().await;
    let token = app.token.clone().unwrap();
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, "lanforge_session=stale.session.cookie")
        .body(Body::empty())
        .unwrap();
    let res = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_query_string_token_is_rejected() {
    let app = TestApp::with_auth().await;
    let token = app.token.clone().unwrap();
    for param in ["token", "access_token"] {
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/status?{param}={token}"))
            .body(Body::empty())
            .unwrap();
        let res = app.router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "?{param}= must not authenticate"
        );
    }
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let res = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_auth_persistence_unavailable_contract() {
    let bus = Arc::new(EventBus::new());
    let table = CoreState::new();
    let db = Arc::new(
        LanforgeDb::open(&DatabaseConfig {
            config_path: "memory".to_string(),
            ..Default::default()
        })
        .unwrap(),
    );
    let api_db = Arc::new(db.redb().clone());
    let log_db = Arc::new(LogDb::open_in_memory());
    let ctx = LanforgeContext::new(bus, table, None);

    let state = AppState {
        cfg: Arc::new(HttpConfig {
            auth_password_hash: Some(lanforge_crypto::hash_password("testpass")),
            allow_plaintext_http: true,
            ..Default::default()
        }),
        ctx,
        db: api_db,
        log_db,
        auth: Arc::new(AuthManager::new()),
        start_time: Instant::now(),
    };

    let router = build_router(state);

    // 1. Initial valid login to obtain a JWT session token
    let login_req = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({"password": "testpass"})).unwrap(),
        ))
        .unwrap();
    let res = router.clone().oneshot(login_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let valid_jwt = body["data"]["token"].as_str().unwrap().to_string();

    // 2. Corrupt TABLE_USERS with non-postcard garbage bytes
    const TABLE_USERS: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("users");
    {
        let write_txn = db.redb().begin_write().unwrap();
        let mut table = write_txn.open_table(TABLE_USERS).unwrap();
        table.insert("corrupt_admin", &[0xff, 0xff][..]).unwrap();
        drop(table);
        write_txn.commit().unwrap();
    }

    // 3. Password login for corrupted user must return 503 Service Unavailable ("persistence unavailable")
    let corrupt_login_req = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "username": "corrupt_admin",
                "password": "anypassword"
            }))
            .unwrap(),
        ))
        .unwrap();
    let res = router.clone().oneshot(corrupt_login_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("persistence unavailable"),
        "Expected 'persistence unavailable' error message, got: {body:?}"
    );

    // 4. Corrupt TABLE_API_TOKENS with non-postcard garbage bytes
    const TABLE_API_TOKENS: redb::TableDefinition<&str, &[u8]> =
        redb::TableDefinition::new("api_tokens");
    {
        let write_txn = db.redb().begin_write().unwrap();
        let mut table = write_txn.open_table(TABLE_API_TOKENS).unwrap();
        // Tokens are keyed by their SHA-256 digest (hex of "corrupt_token_key").
        table
            .insert(
                "a898428a3c33583455beed9cc410f60bc5bb998f916a19d60f7debb733bb66eb",
                &[0xff, 0xff][..],
            )
            .unwrap();
        drop(table);
        write_txn.commit().unwrap();
    }

    // 5. API token login with corrupted token must return 503 Service Unavailable ("persistence unavailable")
    let corrupt_token_login_req = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "token": "corrupt_token_key"
            }))
            .unwrap(),
        ))
        .unwrap();
    let res = router
        .clone()
        .oneshot(corrupt_token_login_req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("persistence unavailable"),
        "Expected 'persistence unavailable' error message, got: {body:?}"
    );

    // 6. Accessing protected endpoint with corrupted token via Authorization header returns 503
    let middleware_req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header(header::AUTHORIZATION, "Bearer corrupt_token_key")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(middleware_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("persistence unavailable"),
        "Expected 'persistence unavailable' error message, got: {body:?}"
    );

    // 7. Request with valid pre-existing JWT session token succeeds without querying DB (200 OK)
    let jwt_req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(jwt_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Group 2 — Hosts CRUD contract
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_hosts_contract() {
    let app = TestApp::no_auth().await;

    // --- Happy path: add → verify → patch → delete → verify gone ---
    let mac = "aa:bb:cc:dd:ee:01";
    let host = json!({
        "mac": mac,
        "hostname": "contract-host",
        "v4_fixed": "192.168.5.50",
        "v6_suffix": null,
        "origin": "Static"
    });

    // Add
    let (status, _) = app.post("/api/v1/hosts", &host).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "host_add happy path");

    // List — should contain exactly our host
    let (status, body) = app.get("/api/v1/hosts").await;
    assert_eq!(status, StatusCode::OK);
    let hosts = &body["data"]["hosts"];
    assert_eq!(
        hosts.as_array().map(|a| a.len()),
        Some(1),
        "should have 1 host after add"
    );
    assert_eq!(hosts[0]["hostname"], "contract-host");

    // Patch hostname (valid field)
    let patch = json!({"field": "hostname", "value": "contract-host-renamed"});
    let (status, _) = app.patch(&format!("/api/v1/hosts/{mac}"), &patch).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "patch hostname happy path");

    // Verify rename
    let (_, body) = app.get("/api/v1/hosts").await;
    assert_eq!(
        body["data"]["hosts"][0]["hostname"],
        "contract-host-renamed"
    );

    // Delete
    let (status, _) = app.delete(&format!("/api/v1/hosts/{mac}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "host_remove happy path");

    // List — should be empty
    let (_, body) = app.get("/api/v1/hosts").await;
    assert_eq!(
        body["data"]["hosts"].as_array().map(|a| a.len()),
        Some(0),
        "host list should be empty after remove"
    );

    // --- Validation guardrails (negative grid) ---
    // (description, body, expected_status)
    let guardrail_cases: &[(&str, Value, StatusCode)] = &[
        (
            "empty body → missing required fields",
            json!({}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "malformed MAC address",
            json!({
                "mac": "not-a-mac",
                "hostname": "test",
                "origin": "Static"
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "invalid IPv4 syntax",
            json!({
                "mac": "aa:bb:cc:dd:ee:02",
                "hostname": "test",
                "v4_fixed": "999.999.999.999",
                "origin": "Static"
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ];

    for (desc, body, expected) in guardrail_cases {
        let (status, _) = app.post("/api/v1/hosts", body).await;
        assert_eq!(status, *expected, "Hosts guardrail: {desc}");
    }

    // Verify optional origin and hostname defaults (e.g. from WebUI)
    let host_minimal = json!({
        "mac": "aa:bb:cc:dd:ee:04"
    });
    let (status, _) = app.post("/api/v1/hosts", &host_minimal).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "host_add with minimal fields (no hostname, no origin) should succeed"
    );

    // --- Edge cases that reach dispatch ---
    // Re-add a host so we can patch it
    let mac2 = "aa:bb:cc:dd:ee:03";
    app.post(
        "/api/v1/hosts",
        &json!({"mac": mac2, "hostname": "edge-host", "origin": "Static"}),
    )
    .await;

    let edge_cases: &[(&str, Value, StatusCode)] = &[
        (
            "patch with invalid IP — refused (it used to be ignored and still pin the host)",
            json!({"field": "v4_static", "value": "not-an-ip"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "patch with unknown field — refused",
            json!({"field": "nonexistent_field", "value": "anything"}),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (desc, body, expected) in edge_cases {
        let (status, _) = app.patch(&format!("/api/v1/hosts/{mac2}"), body).await;
        assert_eq!(status, *expected, "Hosts edge case: {desc}");
    }

    // Remove non-existent MAC — silent 204 (SQLite deletes 0 rows, ctx.apply is no-op)
    let (status, _) = app.delete("/api/v1/hosts/de:ad:be:ef:00:ff").await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "Remove non-existent MAC should silently succeed"
    );
}

// ---------------------------------------------------------------------------
// Group 3 — DNS Rewrites contract
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_dns_rewrites_contract() {
    let app = TestApp::no_auth().await;

    // --- Happy path: add A record → list → remove by id → list empty ---
    let rewrite = json!({
        "domain": "test.lan",
        "rtype": "A",
        "answer": "10.0.0.1"
    });

    let (status, _) = app.post("/api/v1/dns/rewrites", &rewrite).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "rewrite_add happy path");

    let (status, body) = app.get("/api/v1/dns/rewrites").await;
    assert_eq!(status, StatusCode::OK);
    let rewrites = &body["data"]["rewrites"];
    assert_eq!(rewrites.as_array().map(|a| a.len()), Some(1));
    assert_eq!(rewrites[0]["domain"], "test.lan");
    let rule_id = rewrites[0]["id"]
        .as_i64()
        .expect("rule id must be an integer");

    // Remove by ID
    let (status, _) = app.delete(&format!("/api/v1/dns/rewrites/{rule_id}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "rewrite_remove happy path");

    let (_, body) = app.get("/api/v1/dns/rewrites").await;
    assert_eq!(
        body["data"]["rewrites"].as_array().map(|a| a.len()),
        Some(0),
        "rewrites should be empty after remove"
    );

    // --- Bulk: add two, then clear all ---
    app.post(
        "/api/v1/dns/rewrites",
        &json!({"domain": "one.lan", "rtype": "A", "answer": "1.1.1.1"}),
    )
    .await;
    app.post(
        "/api/v1/dns/rewrites",
        &json!({"domain": "two.lan", "rtype": "A", "answer": "2.2.2.2"}),
    )
    .await;
    let (_, body) = app.get("/api/v1/dns/rewrites").await;
    assert_eq!(
        body["data"]["rewrites"].as_array().map(|a| a.len()),
        Some(2)
    );

    let (status, _) = app.delete("/api/v1/dns/rewrites").await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "rewrite_clear should succeed"
    );

    let (_, body) = app.get("/api/v1/dns/rewrites").await;
    assert_eq!(
        body["data"]["rewrites"].as_array().map(|a| a.len()),
        Some(0)
    );

    // --- dev: dynamic rewrite (the WebUI sends rtype DEVICE) ---
    let (status, _) = app
        .post(
            "/api/v1/dns/rewrites",
            &json!({"domain": "dynamic.lan", "rtype": "DEVICE", "answer": "dev:testhost"}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "dev: rewrite should be accepted"
    );
    app.delete("/api/v1/dns/rewrites").await; // clean up

    // A device answer is not a CNAME: refused (today a 500, like every refused change), not
    // stored.
    let (status, _) = app
        .post(
            "/api/v1/dns/rewrites",
            &json!({"domain": "dynamic.lan", "rtype": "CNAME", "answer": "dev:testhost"}),
        )
        .await;
    assert!(
        status.is_client_error() || status.is_server_error(),
        "CNAME rtype with a dev: answer must be refused, got {status}"
    );
    let (_, body) = app.get("/api/v1/dns/rewrites").await;
    assert_eq!(
        body["data"]["rewrites"].as_array().map(|a| a.len()),
        Some(0)
    );

    // --- Validation guardrails (negative grid) ---
    // (description, body, ideal_expected_status)
    //
    // Note: the ideal contract for invalid input is 400 Bad Request.
    // Currently `handle_rewrite_add` maps answer parse failures to HttpError::Generic → 500.
    // The test asserts the IDEAL expected status (400), serving as a spec for future correction.
    let guardrail_cases: &[(&str, Value, StatusCode)] = &[
        (
            "missing domain field → 422 from Axum JSON rejection",
            json!({"rtype": "A", "answer": "1.2.3.4"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "empty body → 422",
            json!({}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "invalid answer string (ideal: 400 Bad Request)",
            json!({"domain": "bad.lan", "rtype": "A", "answer": ":::invalid:::"}),
            StatusCode::BAD_REQUEST,
        ),
    ];

    for (desc, body, expected) in guardrail_cases {
        let (status, _) = app.post("/api/v1/dns/rewrites", body).await;
        assert_eq!(status, *expected, "DNS rewrites guardrail: {desc}");
    }

    // Removing an unknown rule is an error, never a success that removed nothing.
    let (status, _) = app.delete("/api/v1/dns/rewrites/99999").await;
    assert!(
        !status.is_success(),
        "removing an unknown rewrite id must fail, got {status}"
    );
}

/// The `WebUI` reads JSON numbers as doubles: a 63-bit content-hash id comes back rounded, so it
/// removes by the rule's content instead.
#[tokio::test]
async fn test_dns_rewrite_remove_works_for_a_javascript_client() {
    let app = TestApp::no_auth().await;
    for rule in [
        json!({"domain": "nas.lan", "rtype": "A", "answer": "192.168.1.10"}),
        json!({"domain": "tv.lan", "rtype": "DEVICE", "answer": "dev:tv|192.168.1.20"}),
    ] {
        let (status, _) = app.post("/api/v1/dns/rewrites", &rule).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let (_, body) = app.get("/api/v1/dns/rewrites").await;
    let listed = body["data"]["rewrites"].as_array().unwrap().clone();
    assert_eq!(listed.len(), 2);

    // What a JavaScript client holds after `JSON.parse`.
    let exact = listed[0]["id"].as_i64().unwrap();
    let seen_by_js = listed[0]["id"].as_f64().unwrap();
    assert_ne!(format!("{seen_by_js:.0}"), exact.to_string());
    let (status, _) = app
        .delete(&format!("/api/v1/dns/rewrites/{seen_by_js:.0}"))
        .await;
    assert!(
        !status.is_success(),
        "a rounded id must not report a removal, got {status}"
    );

    // By content, as listed (the `id` sent along is ignored).
    for rule in &listed {
        let (status, body) = app.delete_with("/api/v1/dns/rewrites/rule", rule).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "remove {rule}: {body}");
    }
    let (_, body) = app.get("/api/v1/dns/rewrites").await;
    assert_eq!(body["data"]["rewrites"].as_array().map(Vec::len), Some(0));

    let (status, _) = app
        .delete_with("/api/v1/dns/rewrites/rule", &listed[0])
        .await;
    assert!(
        !status.is_success(),
        "removing it twice must fail, got {status}"
    );
}

/// The WebUI sends every field: a `null` blocking address clears it; a field left out (the CLI
/// sets one at a time) keeps it.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn adblock_config_null_clears_a_blocking_address_and_absent_keeps_it() {
    let app = TestApp::no_auth().await;
    let set = |body: Value| {
        let app = &app;
        async move {
            let (status, reply) = app.post("/api/v1/dns/adblock/config", &body).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{reply}");
        }
    };
    let addresses = || async {
        let (_, body) = app.get("/api/v1/system/config").await;
        let cfg = &body["data"]["dns_adblock_config"];
        (cfg["blocking_ip_v4"].clone(), cfg["blocking_ip_v6"].clone())
    };

    set(json!({
        "blocking_mode": "custom_ip",
        "blocking_ip_v4": "192.0.2.1",
        "blocking_ip_v6": "2001:db8::1",
    }))
    .await;
    set(json!({"blocking_mode": "custom_ip"})).await;
    assert_eq!(
        addresses().await,
        (json!("192.0.2.1"), json!("2001:db8::1"))
    );

    set(json!({
        "blocking_mode": "custom_ip",
        "blocking_ip_v4": null,
        "blocking_ip_v6": "2001:db8::1",
    }))
    .await;
    assert_eq!(addresses().await, (Value::Null, json!("2001:db8::1")));
}

/// Manual adblock rules are disabled and removed by their text, as the listing gives it.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn test_adblock_rule_by_text_works_for_a_javascript_client() {
    let app = TestApp::no_auth().await;
    let (status, body) = app
        .post(
            "/api/v1/dns/adblock/rules",
            &json!({"domain": "track.example", "action": "block"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let listed = |body: &Value| body["data"]["rules"].as_array().unwrap().clone();
    let (_, body) = app.get("/api/v1/dns/adblock/rules").await;
    let rules = listed(&body);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["domain"], "||track.example^");

    let seen_by_js = rules[0]["id"].as_f64().unwrap();
    let (status, _) = app
        .delete(&format!("/api/v1/dns/adblock/rules/{seen_by_js:.0}"))
        .await;
    assert!(
        !status.is_success(),
        "a rounded id matches no rule, got {status}"
    );

    let (status, body) = app
        .put(
            "/api/v1/dns/adblock/rules/status",
            &json!({"rule": "||track.example^", "enabled": false}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, body) = app.get("/api/v1/dns/adblock/rules").await;
    assert_eq!(listed(&body)[0]["enabled"], false);

    let (status, body) = app
        .delete_with(
            "/api/v1/dns/adblock/rules",
            &json!({"rule": "||track.example^"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, body) = app.get("/api/v1/dns/adblock/rules").await;
    assert!(listed(&body).is_empty());
}

/// `GET /dns/adblock/check?client=<ip>`: a client that is not an address is bad input (4xx),
/// never a server error; a valid one is accepted.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn test_adblock_check_client_contract() {
    let app = TestApp::no_auth().await;
    let (status, body) = app
        .get("/api/v1/dns/adblock/check?domain=ads.example&client=192.168.1.50")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["domain"], "ads.example");
    let (status, _) = app
        .get("/api/v1/dns/adblock/check?domain=ads.example&client=not-an-ip")
        .await;
    assert!(status.is_client_error(), "got {status}");
}

/// The adblock groups routes the `WebUI` uses: list, create, rules of a group, a device's
/// groups. Bad input is a 4xx, never a 500.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn test_adblock_groups_contract() {
    let app = TestApp::no_auth().await;
    let (status, body) = app.get("/api/v1/dns/adblock/groups").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data"]["groups"].as_array().unwrap().is_empty());
    assert!(body["data"]["bypass"].as_array().unwrap().is_empty());

    let (status, body) = app
        .post("/api/v1/dns/adblock/groups", &json!({"name": "kids"}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = app
        .post("/api/v1/dns/adblock/groups", &json!({"name": "bad name"}))
        .await;
    assert!(status.is_client_error(), "got {status}");
    let (status, body) = app
        .post(
            "/api/v1/dns/adblock/rules?group=kids",
            &json!({"domain": "games.example", "action": "block"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = app.get("/api/v1/dns/adblock/rules?group=kids").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["rules"][0]["domain"], "||games.example^");
    let (status, _) = app.get("/api/v1/dns/adblock/rules?group=nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = app
        .put(
            "/api/v1/dns/adblock/groups/kids",
            &json!({"lists": [], "clients": ["192.168.1.64/28"]}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, body) = app.get("/api/v1/dns/adblock/groups").await;
    assert_eq!(body["data"]["groups"][0]["name"], "kids");
    assert_eq!(
        body["data"]["groups"][0]["clients"][0]["selector"],
        "192.168.1.64/28"
    );
    assert_eq!(body["data"]["groups"][0]["block_rules"], 1);
    let (status, _) = app
        .put(
            "/api/v1/dns/adblock/groups/kids",
            &json!({"clients": ["not a client"]}),
        )
        .await;
    assert!(status.is_client_error(), "got {status}");

    // An unknown device is a 404; a path that is not a MAC a 4xx.
    let (status, _) = app
        .put(
            "/api/v1/dns/adblock/devices/aa:bb:cc:dd:ee:ff",
            &json!({"groups": ["kids"]}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = app
        .put("/api/v1/dns/adblock/devices/nope", &json!({"groups": []}))
        .await;
    assert!(status.is_client_error(), "got {status}");

    // The incremental routes (the CLI's): one member in, one out; what is not there is a 404.
    let (status, body) = app
        .patch(
            "/api/v1/dns/adblock/groups/kids",
            &json!({"add_clients": ["dev:tablet"], "remove_clients": ["192.168.1.64/28"]}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, body) = app.get("/api/v1/dns/adblock/groups").await;
    assert_eq!(
        body["data"]["groups"][0]["clients"][0]["selector"],
        "dev:tablet"
    );
    let (status, _) = app
        .patch(
            "/api/v1/dns/adblock/groups/kids",
            &json!({"remove_clients": ["10.9.9.9"]}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = app
        .patch("/api/v1/dns/adblock/groups/nope", &json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = app
        .patch("/api/v1/dns/adblock/bypass", &json!({"add": ["10.0.0.7"]}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, body) = app.get("/api/v1/dns/adblock/groups").await;
    assert_eq!(body["data"]["bypass"][0]["selector"], "10.0.0.7");
    let (status, _) = app
        .patch(
            "/api/v1/dns/adblock/bypass",
            &json!({"add": ["not a client"]}),
        )
        .await;
    assert!(status.is_client_error(), "got {status}");
    let (status, _) = app
        .patch(
            "/api/v1/dns/adblock/devices/aa:bb:cc:dd:ee:ff",
            &json!({"join": ["kids"]}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = app.get("/api/v1/dns/adblock/allowlist?group=kids").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = app.get("/api/v1/dns/adblock/allowlist?group=nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = app.delete("/api/v1/dns/adblock/groups/kids").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

// ---------------------------------------------------------------------------
// Group 4 — DNS Upstreams contract
// ---------------------------------------------------------------------------

/// Bad input to the reverse resolver routes is the client's fault (400), never a 500.
#[tokio::test]
async fn test_dns_reverse_resolvers_refuse_bad_input() {
    let app = TestApp::no_auth().await;
    let base = "/api/v1/dns/reverse-resolvers";

    let (status, _) = app
        .post(
            &format!("{base}?subnet=100.64.0.0%2F10&resolver_uri=100.100.100.100"),
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "a valid entry is added");

    let cases = [
        (
            "subnet=not-a-subnet&resolver_uri=100.100.100.100",
            "bad subnet",
        ),
        (
            "subnet=100.64.0.0%2F10&resolver_uri=ftp%3A%2F%2Fx",
            "bad resolver URI",
        ),
        (
            "subnet=100.64.0.0%2F10&resolver_uri=tls%3A%2F%2Fdns.google",
            "host name",
        ),
    ];
    for (query, desc) in cases {
        let (status, _) = app.post(&format!("{base}?{query}"), &json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "add with {desc}");
    }
    let (status, _) = app.delete(&format!("{base}?subnet=not-a-subnet")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "remove with a bad subnet");
}

#[tokio::test]
async fn test_dns_upstreams_contract() {
    let app = TestApp::no_auth().await;

    // --- Happy path: add → list → remove ---
    // Upstreams are added/removed via query params (not JSON body)
    // The colon in the IP:Port must be URL-encoded as %3A in query params.
    let add_path = "/api/v1/dns/upstreams?addr=9.9.9.9%3A53&protocol=udp";
    let (status, _) = app.post(add_path, &json!({})).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "dns_upstream_add happy path"
    );

    let (status, body) = app.get("/api/v1/dns/upstreams").await;
    assert_eq!(status, StatusCode::OK);
    let upstreams = &body["data"]["upstreams"];
    assert_eq!(
        upstreams.as_array().map(|a| a.len()),
        Some(1),
        "should have 1 upstream after addition"
    );

    let remove_path = "/api/v1/dns/upstreams?addr=9.9.9.9%3A53&protocol=udp";
    let (status, _) = app.delete(remove_path).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "dns_upstream_remove happy path"
    );

    let (_, body) = app.get("/api/v1/dns/upstreams").await;
    assert_eq!(
        body["data"]["upstreams"].as_array().map(|a| a.len()),
        Some(0)
    );

    // --- Guardrails ---
    let guardrail_cases: &[(&str, &str, StatusCode)] = &[
        (
            "missing addr param → 400",
            "/api/v1/dns/upstreams?protocol=udp",
            StatusCode::BAD_REQUEST,
        ),
        (
            "missing protocol param → 400",
            "/api/v1/dns/upstreams?addr=1.1.1.1%3A53",
            StatusCode::BAD_REQUEST,
        ),
        (
            "invalid addr format → 400",
            "/api/v1/dns/upstreams?addr=not-an-addr&protocol=udp",
            StatusCode::BAD_REQUEST,
        ),
    ];

    for (desc, path, expected) in guardrail_cases {
        let (status, _) = app.post(path, &json!({})).await;
        assert_eq!(status, *expected, "DNS upstreams guardrail: {desc}");
    }

    // --- Preset: one PUT replaces the default upstreams ---
    let (status, body) = app
        .put(
            "/api/v1/dns/upstreams",
            &json!({"upstreams": ["9.9.9.9", "[2620:fe::fe]:53"]}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "preset: {body}");
    let (_, body) = app.get("/api/v1/dns/upstreams").await;
    assert_eq!(
        body["data"]["upstreams"].as_array().map(|a| a.len()),
        Some(2),
        "{body}"
    );

    // A refused change is the caller's (400) and says why; nothing changes.
    let (status, body) = app
        .put("/api/v1/dns/upstreams", &json!({"upstreams": []}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("configuration file")),
        "{body}"
    );
    let (_, body) = app.get("/api/v1/dns/upstreams").await;
    assert_eq!(
        body["data"]["upstreams"].as_array().map(|a| a.len()),
        Some(2)
    );

    // Removing an upstream that is not there: 404.
    let (status, _) = app
        .delete("/api/v1/dns/upstreams?addr=8.8.8.8%3A53&protocol=udp")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The live DNS log carries how many identical queries a folded line stands for: the WebUI
/// shows "×N" from it, and every live line used to read as one query.
#[tokio::test]
async fn the_live_dns_log_carries_repeats() {
    let state = make_state(false).await;
    let ctx = state.ctx.clone();
    let router = build_router(state);
    let req = Request::builder()
        .uri("/api/v1/dns/logs?follow=true")
        .body(Body::empty())
        .unwrap();
    let res = router.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let _ = ctx
        .bus()
        .publish(LanforgeEvent::Dns(DnsEvent::QueryResolved(Arc::new(
            QueryLogEntry {
                timestamp: 1_794_000_000,
                src_ip: "192.168.1.61".parse().unwrap(),
                domain: Arc::from("a.example"),
                upstream_us: 0,
                qtype: DnsRecordType::A,
                result: QueryResult::Forwarded,
                cached: false,
                src_mac: None,
                answer: None,
                protocol: TransportProtocol::Udp,
                filter: None,
                coalesce_id: None,
                repeats: 29,
                upstream: None,
            },
        ))));

    let mut body = res.into_body();
    let frame = timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("a live line")
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(frame.data_ref().unwrap()).to_string();
    let json: Value = serde_json::from_str(text.trim().trim_start_matches("data:").trim()).unwrap();
    assert_eq!(json["domain"], "a.example");
    assert_eq!(json["repeats"], 29, "{json}");
    assert_eq!(
        json["event"]["Dns"]["QueryResolved"]["repeats"], 29,
        "{json}"
    );
}

// ---------------------------------------------------------------------------
// Group 5 — System Config import/export contract
// ---------------------------------------------------------------------------

/// The TOML export is the daemon's config file as it is on disk (comments included), through
/// both routes; it used to be rendered from the live values, dropping what they do not carry.
#[tokio::test]
async fn toml_export_is_the_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lanforge.toml");
    let text = "# the admin's note\n[system]\niface = \"lan0\"\n";
    fs::write(&path, text).unwrap();
    let state = make_state(false).await;
    state.ctx.set_config_path(&path);
    let app = TestApp {
        router: build_router(state),
        token: None,
        elevation: None,
    };

    for route in ["/api/v1/config?format=toml", "/api/v1/config/toml"] {
        let (status, body, headers) = app.get_raw(route).await;
        assert_eq!(status, StatusCode::OK, "{route}");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(body, text, "{route}");
    }
}

#[tokio::test]
async fn test_system_config_contract() {
    let app = TestApp::no_auth().await;

    // --- Export empty state ---
    let (status, body) = app.get("/api/v1/config").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "config export on empty DB should succeed"
    );
    assert_eq!(body["data"]["hosts"].as_array().map(|a| a.len()), Some(0));
    assert_eq!(
        body["data"]["dns_rewrites"].as_array().map(|a| a.len()),
        Some(0)
    );

    // --- Import with overwrite=true ---
    let config = json!({
        "hosts": [{
            "mac": "cc:dd:ee:ff:00:01",
            "hostname": "config-host",
            "v4_fixed": "10.0.1.1",
            "v6_suffix": null,
            "origin": "Static"
        }],
        "dns_rewrites": [{
            "domain": "config.lan",
            "rtype": "A",
            "answer": { "a": "10.0.1.1" }
        }],
        "dns_upstreams": [],
        "dns_adblock_config": {
            "enabled": false,
            "blocking_mode": "null_ip",
            "blocking_ip_v4": null,
            "blocking_ip_v6": null,
            "refresh_time": { "hour": 3, "minute": 0 }
        },
        "dns_adblock_urls": [],
        "dns_allowlist": [],
        "overwrite": true
    });

    let (status, _) = app.post("/api/v1/config", &config).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "config import overwrite=true should succeed"
    );

    // Export again and verify imported data is present
    let (status, body) = app.get("/api/v1/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["hosts"].as_array().map(|a| a.len()), Some(1));
    assert_eq!(body["data"]["hosts"][0]["hostname"], "config-host");
    assert_eq!(
        body["data"]["dns_rewrites"].as_array().map(|a| a.len()),
        Some(1)
    );
    assert_eq!(body["data"]["dns_rewrites"][0]["domain"], "config.lan");

    // --- Merge semantics (overwrite=false) ---
    // Add a second host via import without overwriting
    let merge_config = json!({
        "hosts": [{
            "mac": "cc:dd:ee:ff:00:02",
            "hostname": "merged-host",
            "v4_fixed": null,
            "v6_suffix": null,
            "origin": "Static"
        }],
        "dns_rewrites": [],
        "dns_upstreams": [],
        "dns_adblock_config": {
            "enabled": false,
            "blocking_mode": "null_ip",
            "blocking_ip_v4": null,
            "blocking_ip_v6": null,
            "refresh_time": { "hour": 3, "minute": 0 }
        },
        "dns_adblock_urls": [],
        "dns_allowlist": [],
        "overwrite": false
    });
    let (status, _) = app.post("/api/v1/config", &merge_config).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "config import overwrite=false should succeed"
    );

    let (_, body) = app.get("/api/v1/config").await;
    assert_eq!(
        body["data"]["hosts"].as_array().map(|a| a.len()),
        Some(2),
        "merge import should add to existing hosts, not replace"
    );

    // Overwrite=true clears back to 1
    let overwrite_one = json!({
        "hosts": [{
            "mac": "cc:dd:ee:ff:00:03",
            "hostname": "only-host",
            "v4_fixed": null,
            "v6_suffix": null,
            "origin": "Static"
        }],
        "dns_rewrites": [],
        "dns_upstreams": [],
        "dns_adblock_config": {
            "enabled": false,
            "blocking_mode": "null_ip",
            "blocking_ip_v4": null,
            "blocking_ip_v6": null,
            "refresh_time": { "hour": 3, "minute": 0 }
        },
        "dns_adblock_urls": [],
        "dns_allowlist": [],
        "overwrite": true
    });
    app.post("/api/v1/config", &overwrite_one).await;

    let (_, body) = app.get("/api/v1/config").await;
    assert_eq!(
        body["data"]["hosts"].as_array().map(|a| a.len()),
        Some(1),
        "overwrite=true should wipe previous hosts"
    );
    assert_eq!(body["data"]["hosts"][0]["hostname"], "only-host");

    // No config file (memory only): the TOML export has nothing to hand out.
    let (toml_status, _, _) = app.get_raw("/api/v1/config?format=toml").await;
    assert_eq!(toml_status, StatusCode::NOT_FOUND);

    // --- Malformed import bodies (guardrails) ---
    let guardrail_cases: &[(&str, Value, StatusCode)] = &[
        (
            "non-object body → 422",
            json!("not-an-object"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "empty body → 422",
            json!({}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "array instead of object → 422",
            json!([{"mac": "aa:bb:cc:dd:ee:ff"}]),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ];

    for (desc, body, expected) in guardrail_cases {
        let (status, _) = app.post("/api/v1/config", body).await;
        assert_eq!(status, *expected, "System config guardrail: {desc}");
    }
}

// ---------------------------------------------------------------------------
// Group 6 — DB maintenance & DNS cache operations
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_db_and_cache_operations() {
    let app = TestApp::no_auth().await;

    // (description, method, path, expected_status)
    let cases: &[(&str, &str, &str, StatusCode)] = &[
        (
            "db/prune",
            "POST",
            "/api/v1/db/prune",
            StatusCode::NO_CONTENT,
        ),
        (
            "db/log-clean",
            "POST",
            "/api/v1/db/log-clean",
            StatusCode::NO_CONTENT,
        ),
        ("db/stats", "GET", "/api/v1/db/stats", StatusCode::OK),
        (
            "dns/cache dump",
            "GET",
            "/api/v1/dns/cache",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            "dns/cache flush",
            "DELETE",
            "/api/v1/dns/cache",
            StatusCode::NO_CONTENT,
        ),
        (
            "dns/cache stats",
            "GET",
            "/api/v1/dns/cache/stats",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ];

    for (desc, method, path, expected) in cases {
        let (status, _) = app.call(method, path, None, true).await;
        assert_eq!(status, *expected, "DB/cache op: {desc}");
    }

    // db/reset without X-Confirm header → 400 (server-side guard)
    let (status, body) = app.delete("/api/v1/db").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "db/reset without X-Confirm should return 400"
    );
    assert!(body["error"].is_string(), "error field should be present");
}

#[tokio::test]
async fn test_firewall_contract() {
    let app = TestApp::with_auth().await;

    // 1. GET /api/v1/firewall/status
    let (status, body) = app.get("/api/v1/firewall/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["table"], "lanforge");
    assert_eq!(body["data"]["enabled"], true);

    // 2. GET /api/v1/firewall/config
    let (status, body) = app.get("/api/v1/firewall/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["table_name"], "lanforge");
    assert!(body["data"]["zones"].is_array());

    // 3. POST /api/v1/firewall/config
    let mut config: FirewallConfig = serde_json::from_value(body["data"].clone()).unwrap();
    config.flow_offload = false;
    let (status, body) = app.post("/api/v1/firewall/config", &config).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["data"]["message"]
            .as_str()
            .unwrap()
            .contains("updated")
    );

    // Verify config was updated
    let (status, body) = app.get("/api/v1/firewall/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["flow_offload"], false);

    // 4. POST /api/v1/firewall/reload
    let (status, body) = app.post("/api/v1/firewall/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["message"].as_str().unwrap().contains("reload"));
}

#[tokio::test]
async fn test_firewall_transactional_handshake_contract() {
    use lanforge_types::network::firewall::{L4Protocol, PortForwardRule};
    use std::net::Ipv4Addr;

    let app = TestApp::with_auth().await;

    // Fetch baseline config
    let (status, body) = app.get("/api/v1/firewall/config").await;
    assert_eq!(status, StatusCode::OK);
    let mut candidate: FirewallConfig = serde_json::from_value(body["data"].clone()).unwrap();

    // 1. Propose invalid candidate (collision on port 8443)
    let mut invalid_candidate = candidate.clone();
    invalid_candidate.port_forwards.push(PortForwardRule {
        comment: Some("Rule 1".into()),
        src_zone: "external".into(),
        internal_ip: Ipv4Addr::new(192, 168, 1, 50).into(),
        external_port: 8443,
        internal_port: 8443,
        protocol: L4Protocol::Tcp,
        enable_hairpin: true,
        family: None,
    });
    invalid_candidate.port_forwards.push(PortForwardRule {
        comment: Some("Rule 2 colliding".into()),
        src_zone: "external".into(),
        internal_ip: Ipv4Addr::new(192, 168, 1, 60).into(),
        external_port: 8443,
        internal_port: 8443,
        protocol: L4Protocol::Tcp,
        enable_hairpin: true,
        family: None,
    });

    let (status, body) = app
        .post("/api/v1/firewall/propose", &invalid_candidate)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["valid"], false);
    assert!(body["data"]["tx_id"].is_null());
    assert!(!body["data"]["errors"].as_array().unwrap().is_empty());

    // 2. Propose valid candidate
    candidate.flow_offload = true;
    candidate.port_forwards.push(PortForwardRule {
        comment: Some("Plex Server".into()),
        src_zone: "external".into(),
        internal_ip: Ipv4Addr::new(192, 168, 1, 100).into(),
        external_port: 32400,
        internal_port: 32400,
        protocol: L4Protocol::Tcp,
        enable_hairpin: true,
        family: None,
    });

    let (status, body) = app.post("/api/v1/firewall/propose", &candidate).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["valid"], true);
    let tx_id = body["data"]["tx_id"]
        .as_str()
        .expect("tx_id must be present")
        .to_string();
    assert!(!body["data"]["diff_summary"].as_array().unwrap().is_empty());

    // 3. Commit with auto-rollback window
    let commit_req = json!({
        "tx_id": tx_id,
        "auto_rollback_secs": 30
    });
    let (status, body) = app.post("/api/v1/firewall/commit", &commit_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["success"], true);
    assert_eq!(body["data"]["auto_rollback_active"], true);

    // 4. Confirm transaction
    let confirm_req = json!({ "tx_id": tx_id });
    let (status, body) = app.post("/api/v1/firewall/confirm", &confirm_req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["data"]["message"]
            .as_str()
            .unwrap()
            .contains("confirmed")
    );

    // 5. Verify config has the new port forward
    let (status, body) = app.get("/api/v1/firewall/config").await;
    assert_eq!(status, StatusCode::OK);
    let updated_config: FirewallConfig = serde_json::from_value(body["data"].clone()).unwrap();
    assert!(
        updated_config
            .port_forwards
            .iter()
            .any(|pf| pf.external_port == 32400)
    );
}

#[tokio::test]
async fn test_users_contract() {
    let mut app = TestApp::with_auth().await;
    app.elevate().await;

    // 1. List users
    let (status, body) = app.get("/api/v1/users").await;
    assert_eq!(status, StatusCode::OK);
    // body is {"data": {"users": [...]}}
    let users = body["data"]["users"]
        .as_array()
        .expect("users array in data");
    assert!(!users.is_empty(), "default admin user should exist");
    assert_eq!(users[0]["username"], "admin");

    // 2. Create user
    let new_user = json!({
        "username": "operator1",
        "password": "secretpassword",
        "role": "operator"
    });
    let (status, body) = app.post("/api/v1/users", &new_user).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["user"]["username"], "operator1");

    // 3. List users again
    let (status, body) = app.get("/api/v1/users").await;
    assert_eq!(status, StatusCode::OK);
    let users = body["data"]["users"].as_array().unwrap();
    assert_eq!(users.len(), 2);

    // 4. Delete user
    let (status, _) = app.delete("/api/v1/users/operator1").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn test_traffic_telemetry_contract() {
    let app = TestApp::no_auth().await;

    let (status, body) = app.get("/api/v1/traffic/telemetry").await;
    assert_eq!(status, StatusCode::OK);

    let data = &body["data"];
    assert!(
        data["timestamp"].as_u64().is_some(),
        "timestamp must be present"
    );
    assert!(
        data["interfaces"].as_array().is_some(),
        "interfaces must be a list"
    );
}

/// `?since=<ts>` returns only the history samples newer than `ts`: the dashboard polls every
/// 2.5 s and must not download the whole 240-sample ring each time. Everything outside
/// `history` stays complete.
#[tokio::test]
async fn test_traffic_telemetry_since_returns_newer_history_only() {
    let state = make_state(false).await;
    let sample = |timestamp| TrafficHistorySample {
        timestamp,
        interfaces: vec![InterfaceThroughputPoint {
            interface: "lan0".to_string(),
            rx_rate_bps: timestamp,
            tx_rate_bps: 0,
        }],
    };
    state.ctx.set_traffic_telemetry(TrafficTelemetryResponse {
        timestamp: 130,
        interfaces: vec![InterfaceTrafficStats {
            interface: "lan0".to_string(),
            ..Default::default()
        }],
        history: vec![sample(100), sample(110), sample(120), sample(130)],
        wan_interface: Some("ppp0".to_string()),
        ..Default::default()
    });
    let app = TestApp {
        router: build_router(state),
        token: None,
        elevation: None,
    };
    let stamps = |body: &Value| -> Vec<u64> {
        body["data"]["history"]
            .as_array()
            .expect("history must be a list")
            .iter()
            .map(|s| s["timestamp"].as_u64().expect("sample timestamp"))
            .collect()
    };

    let cases: &[(&str, &[u64])] = &[
        ("/api/v1/traffic/telemetry", &[100, 110, 120, 130]),
        ("/api/v1/traffic/telemetry?since=110", &[120, 130]),
        ("/api/v1/traffic/telemetry?since=130", &[]),
        ("/api/v1/traffic/telemetry?since=0", &[100, 110, 120, 130]),
    ];
    for (path, expected) in cases {
        let (status, body) = app.get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(stamps(&body), *expected, "{path}");
        assert_eq!(body["data"]["interfaces"][0]["interface"], "lan0", "{path}");
        assert_eq!(body["data"]["wan_interface"], "ppp0", "{path}");
    }

    let (status, _) = app.get("/api/v1/traffic/telemetry?since=soon").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a non-numeric since is bad input"
    );
}

/// JSON answers of 1 KiB or more go gzip-compressed to a client that takes gzip (RFC 9110
/// §8.4, §12.5.3), with `Vary: Accept-Encoding`; small ones, clients that refuse gzip or send
/// no `Accept-Encoding`, and the SSE stream get the plain body.
#[tokio::test]
async fn test_api_json_is_gzipped_for_clients_that_accept_it() {
    let state = make_state(false).await;
    state.ctx.set_traffic_telemetry(TrafficTelemetryResponse {
        history: (0..100)
            .map(|timestamp| TrafficHistorySample {
                timestamp,
                interfaces: vec![InterfaceThroughputPoint {
                    interface: "lan0".to_string(),
                    rx_rate_bps: timestamp,
                    tx_rate_bps: 0,
                }],
            })
            .collect(),
        ..Default::default()
    });
    let router = build_router(state);
    let fetch = |path: &'static str, accept: Option<&'static str>| {
        let router = router.clone();
        async move {
            let mut builder = Request::builder().method("GET").uri(path);
            if let Some(accept) = accept {
                builder = builder.header(header::ACCEPT_ENCODING, accept);
            }
            let res = router
                .oneshot(builder.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let headers = res.headers().clone();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (headers, bytes)
        }
    };
    let encoding = |headers: &HeaderMap| {
        headers
            .get(header::CONTENT_ENCODING)
            .map(|v| v.to_str().unwrap().to_string())
    };
    let telemetry = "/api/v1/traffic/telemetry";

    let (plain_headers, plain) = fetch(telemetry, None).await;
    assert_eq!(encoding(&plain_headers), None, "no Accept-Encoding: plain");
    assert!(
        plain.len() >= 1024,
        "the fixture must be over the threshold"
    );
    let plain_json: Value = serde_json::from_slice(&plain).unwrap();

    let (headers, body) = fetch(telemetry, Some("gzip, deflate, br, zstd")).await;
    assert_eq!(encoding(&headers).as_deref(), Some("gzip"));
    assert_eq!(
        headers.get(header::VARY).unwrap(),
        "accept-encoding",
        "the representation depends on Accept-Encoding"
    );
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert!(body.len() < plain.len());
    let mut unzipped = Vec::new();
    GzDecoder::new(&body[..])
        .read_to_end(&mut unzipped)
        .expect("a gzip body");
    assert_eq!(
        serde_json::from_slice::<Value>(&unzipped).unwrap(),
        plain_json
    );

    for accept in ["gzip;q=0", "identity", "br"] {
        let (headers, body) = fetch(telemetry, Some(accept)).await;
        assert_eq!(encoding(&headers), None, "{accept}: plain");
        assert_eq!(body, plain, "{accept}: the same body");
    }

    let (headers, body) = fetch("/api/v1/db/stats", Some("gzip")).await;
    assert!(body.len() < 1024, "db/stats is a small answer");
    assert_eq!(encoding(&headers), None, "a small answer stays plain");
}

#[tokio::test]
async fn test_events_contract() {
    let state = make_state(false).await;
    let ev1 = TimedEvent::new(LanforgeEvent::System(SystemEvent::SystemReady));
    let ev2 = TimedEvent::new(LanforgeEvent::Firewall(FirewallEvent::RulesetFlushed));
    let mut buf = Vec::new();
    state
        .log_db
        .record_logs_batch(&[ev1, ev2], &mut buf)
        .unwrap();

    let router = build_router(state);
    let app = TestApp {
        router,
        token: None,
        elevation: None,
    };

    // 1. GET /api/v1/events (REST fallback)
    let (status, body) = app.get("/api/v1/events").await;
    assert_eq!(status, StatusCode::OK);
    let data = body["data"].as_array().expect("data array");
    assert_eq!(data.len(), 2);
    assert_eq!(body["meta"]["total"], 2);

    // Verify fields
    assert!(data[0]["timestamp_ms"].as_u64().is_some());
    assert!(data[0]["topic"].as_str().is_some());
    assert!(data[0]["kind"].as_str().is_some());

    // 2. GET /api/v1/events/history with filter
    let (status, body) = app.get("/api/v1/events/history?filter=system").await;
    assert_eq!(status, StatusCode::OK);
    let data = body["data"].as_array().expect("data array");
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["topic"], "system");

    // 3. GET /api/v1/events/history with limit
    let (status, body) = app.get("/api/v1/events/history?limit=1").await;
    assert_eq!(status, StatusCode::OK);
    let data = body["data"].as_array().expect("data array");
    assert_eq!(data.len(), 1);
}

// ---------------------------------------------------------------------------
// D-11 — authentication fails closed when the user table cannot be read
// ---------------------------------------------------------------------------

/// State with no password hash and **no storage worker**: a setup request that slips past
/// the HTTP gate reaches the dispatcher and fails there with 400, never touching files.
fn bare_state(db: &Arc<LanforgeDb>) -> AppState {
    AppState {
        cfg: Arc::new(HttpConfig {
            auth_password_hash: None,
            allow_plaintext_http: true,
            ..Default::default()
        }),
        ctx: LanforgeContext::new(Arc::new(EventBus::new()), CoreState::new(), None),
        db: Arc::new(db.redb().clone()),
        log_db: Arc::new(LogDb::open_in_memory()),
        auth: Arc::new(AuthManager::new()),
        start_time: Instant::now(),
    }
}

fn in_memory_db() -> Arc<LanforgeDb> {
    Arc::new(
        LanforgeDb::open(&DatabaseConfig {
            config_path: "memory".to_string(),
            ..Default::default()
        })
        .unwrap(),
    )
}

/// Replaces a table with one of the wrong key/value types: every open of it then errors.
fn break_table(db: &LanforgeDb, name: &str) {
    let txn = db.redb().begin_write().unwrap();
    txn.delete_table(redb::TableDefinition::<&str, &[u8]>::new(name))
        .unwrap();
    txn.open_table(redb::TableDefinition::<u64, u64>::new(name))
        .unwrap();
    txn.commit().unwrap();
}

fn setup_request() -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/system/setup")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "admin_username": "intruder",
                "admin_password": "intruder-password",
                "lan_iface": "lan0",
                "lan_ip": "192.168.1.1",
                "domain_name": "lan",
                "dhcp_enabled": true,
                "dhcp_pool_start": "192.168.1.100",
                "dhcp_pool_end": "192.168.1.200",
                "adblock_enabled": false,
                "wan": null
            }))
            .unwrap(),
        ))
        .unwrap()
}

async fn auth_status_required(router: &Router) -> bool {
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    body["data"]["auth_required"].as_bool().unwrap()
}

#[tokio::test]
async fn test_auth_fails_closed_when_user_table_unreadable() {
    let db = in_memory_db();
    break_table(&db, "users");
    break_table(&db, "meta");
    let router = build_router(bare_state(&db));

    // A protected endpoint without any token: 503, never served unauthenticated.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    assert!(auth_status_required(&router).await);

    // First-run setup must not reopen because the user table cannot be read.
    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn test_recovery_mode_requires_auth_and_locks_setup() {
    // Recovery mode: the persistent DB did not open, an empty in-memory one stands in.
    let db = in_memory_db();
    let state = bare_state(&db);
    state.ctx.set_recovery_mode(true);
    let router = build_router(state);

    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    assert!(auth_status_required(&router).await);

    // No hash file and the real users unreachable: login says why instead of "invalid".
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"password": "anything"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// change-password — only the session's own user, only with the current password
// ---------------------------------------------------------------------------

const ADMIN_PASSWORD: &str = "correct-horse";

/// Auth-enabled state with an `admin` user and a valid session token for it.
fn state_with_admin(db: &Arc<LanforgeDb>) -> (AppState, String) {
    let state = bare_state(db);
    state
        .db
        .create_user(
            "admin",
            &lanforge_crypto::hash_password(ADMIN_PASSWORD),
            UserRole::Admin,
            0,
        )
        .unwrap();
    let session = state.auth.generate_token("admin", "admin", 0).unwrap();
    (state, session)
}

async fn change_password(router: &Router, token: &str, body: Value) -> StatusCode {
    router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/change-password")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

fn admin_password_is(db: &LanforgeDb, password: &str) -> bool {
    let user = db.redb().get_user_by_username("admin").unwrap().unwrap();
    lanforge_crypto::verify_password(&user.password_hash, password)
}

#[tokio::test]
async fn test_change_password_requires_the_current_password() {
    let db = in_memory_db();
    let (state, session) = state_with_admin(&db);
    let router = build_router(state);

    // A stolen session alone must not be enough to take the account over.
    let status = change_password(&router, &session, json!({"new_password": "attacker-pw"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(admin_password_is(&db, ADMIN_PASSWORD));

    // A wrong current password is refused with 403, not 401: a 401 logs the WebUI out.
    let status = change_password(
        &router,
        &session,
        json!({"current_password": "wrong", "new_password": "attacker-pw"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(admin_password_is(&db, ADMIN_PASSWORD));

    // The field name the WebUI sends.
    let status = change_password(
        &router,
        &session,
        json!({"current_password": ADMIN_PASSWORD, "new_password": "new-secret-1"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_password_is(&db, "new-secret-1"));
}

#[tokio::test]
async fn test_api_token_cannot_change_a_user_password() {
    let db = in_memory_db();
    let (state, _session) = state_with_admin(&db);
    // A token's name is not a username: one named "admin" must not act as the admin user.
    state
        .db
        .store_api_token(
            "monitoring-token",
            "admin",
            &ApiScopes::from_slice(&[ApiScope::Monitoring]),
            None,
            0,
        )
        .unwrap();
    let router = build_router(state);

    let status = change_password(
        &router,
        "monitoring-token",
        json!({"current_password": ADMIN_PASSWORD, "new_password": "attacker-pw"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(admin_password_is(&db, ADMIN_PASSWORD));
}

#[tokio::test]
async fn test_change_password_db_error_is_unavailable() {
    let db = in_memory_db();
    let (state, session) = state_with_admin(&db);
    state.auth.set_has_users(true);
    break_table(&db, "users");
    let router = build_router(state);

    let status = change_password(
        &router,
        &session,
        json!({"current_password": ADMIN_PASSWORD, "new_password": "new-secret-1"}),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

// ---------------------------------------------------------------------------
// Authorization — roles, token scopes and re-authentication are enforced
// ---------------------------------------------------------------------------

/// Full state (with storage worker) holding an admin and a viewer, plus a monitoring token
/// named "admin" (a token name is not a user).
async fn authz_app() -> Router {
    let state = make_state(false).await;
    for (name, role) in [("admin", UserRole::Admin), ("viewer", UserRole::Viewer)] {
        state
            .db
            .create_user(
                name,
                &lanforge_crypto::hash_password(ADMIN_PASSWORD),
                role,
                0,
            )
            .unwrap();
    }
    state
        .db
        .store_api_token(
            "lf_ak_monitoring",
            "admin",
            &ApiScopes::from_slice(&[ApiScope::Monitoring]),
            None,
            0,
        )
        .unwrap();
    build_router(state)
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    token: &str,
    elevation: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(e) = elevation {
        builder = builder.header("x-lanforge-elevation", e);
    }
    let res = router
        .clone()
        .oneshot(
            builder
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn login(router: &Router, body: Value) -> (StatusCode, String) {
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let token = body["data"]["token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (status, token)
}

async fn elevate(router: &Router, session: &str, password: &str) -> (StatusCode, String) {
    let (status, body) = send(
        router,
        "POST",
        "/api/v1/auth/elevate",
        session,
        None,
        json!({ "password": password }),
    )
    .await;
    let token = body["data"]["elevation_token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (status, token)
}

#[tokio::test]
async fn test_viewer_cannot_write_or_read_secrets() {
    let router = authz_app().await;
    let (_, viewer) = login(
        &router,
        json!({"username": "viewer", "password": ADMIN_PASSWORD}),
    )
    .await;
    assert!(!viewer.is_empty());

    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/devices",
        &viewer,
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Elevation proves who you are, it does not add permissions.
    let (status, elevation) = elevate(&router, &viewer, ADMIN_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    for (method, uri, body) in [
        (
            "PUT",
            "/api/v1/users/admin/password",
            json!({"password": "taken-over"}),
        ),
        (
            "POST",
            "/api/v1/users",
            json!({"username": "x", "password": "xxxxxxxx", "role": "admin"}),
        ),
        (
            "POST",
            "/api/v1/auth/tokens",
            json!({"name": "mine", "scopes": ["admin"]}),
        ),
        ("POST", "/api/v1/system/shutdown", json!(null)),
        ("GET", "/api/v1/pppoe/config", json!(null)),
        ("GET", "/api/v1/system/config/toml", json!(null)),
    ] {
        let (status, _) = send(&router, method, uri, &viewer, Some(&elevation), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer {method} {uri}");
    }
}

/// The WebUI hides what the server would refuse from `/auth/me` `permissions`, so they must
/// be exactly what the role (session) or the scopes (token login) grant.
#[tokio::test]
async fn test_me_lists_the_permissions_the_server_grants() {
    let router = authz_app().await;
    let permissions = |body: &Value| -> Vec<String> {
        body["data"]["permissions"]
            .as_array()
            .expect("permissions array")
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect()
    };

    let (_, viewer) = login(
        &router,
        json!({"username": "viewer", "password": ADMIN_PASSWORD}),
    )
    .await;
    let (status, body) = send(
        &router,
        "GET",
        "/api/v1/auth/me",
        &viewer,
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(permissions(&body), ["authenticated", "read", "dns_query"]);

    let (_, admin) = login(
        &router,
        json!({"username": "admin", "password": ADMIN_PASSWORD}),
    )
    .await;
    let (_, body) = send(&router, "GET", "/api/v1/auth/me", &admin, None, json!(null)).await;
    assert_eq!(
        permissions(&body),
        [
            "authenticated",
            "read",
            "dns_query",
            "device_write",
            "dns_write",
            "diagnostics",
            "upstream_write",
            "config_write",
            "admin"
        ]
    );

    // A session from a token login carries the token's scopes, not the name's role.
    let (_, session) = login(&router, json!({"token": "lf_ak_monitoring"})).await;
    let (_, body) = send(
        &router,
        "GET",
        "/api/v1/auth/me",
        &session,
        None,
        json!(null),
    )
    .await;
    assert_eq!(permissions(&body), ["authenticated", "read"]);
}

#[tokio::test]
async fn test_monitoring_token_is_read_only_even_after_login() {
    let router = authz_app().await;

    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/status",
        "lf_ak_monitoring",
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (method, uri) in [
        ("POST", "/api/v1/auth/tokens"),
        ("PUT", "/api/v1/users/admin/password"),
        ("POST", "/api/v1/firewall/config"),
        ("GET", "/api/v1/pppoe/config"),
    ] {
        let (status, _) = send(
            &router,
            method,
            uri,
            "lf_ak_monitoring",
            None,
            json!({"name": "x", "password": "taken-over"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "token {method} {uri}");
    }

    // Logging in with the token must not mint an admin session.
    let (status, session) = login(&router, json!({"token": "lf_ak_monitoring"})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(
        &router,
        "POST",
        "/api/v1/auth/tokens",
        &session,
        None,
        json!({"name": "escalated", "scopes": ["admin"]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/pppoe/config",
        &session,
        None,
        json!(null),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "token login must keep the token's scopes"
    );
    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/auth/me",
        &session,
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn test_admin_needs_reauthentication_for_account_changes() {
    let router = authz_app().await;
    let (_, admin) = login(
        &router,
        json!({"username": "admin", "password": ADMIN_PASSWORD}),
    )
    .await;
    let reset = json!({"password": "new-viewer-pw"});

    // A session alone (e.g. stolen) cannot reset a password.
    let (status, _) = send(
        &router,
        "PUT",
        "/api/v1/users/viewer/password",
        &admin,
        None,
        reset.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = elevate(&router, &admin, "wrong-password").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another user's elevation token does not count.
    let (_, viewer) = login(
        &router,
        json!({"username": "viewer", "password": ADMIN_PASSWORD}),
    )
    .await;
    let (_, viewer_elevation) = elevate(&router, &viewer, ADMIN_PASSWORD).await;
    let (status, _) = send(
        &router,
        "PUT",
        "/api/v1/users/viewer/password",
        &admin,
        Some(&viewer_elevation),
        reset.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An elevation token is not a session.
    let (status, elevation) = elevate(&router, &admin, ADMIN_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/status",
        &elevation,
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(
        &router,
        "PUT",
        "/api/v1/users/viewer/password",
        &admin,
        Some(&elevation),
        reset,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Session revocation — a password change, reset or user deletion ends sessions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_password_change_ends_other_sessions() {
    let router = authz_app().await;
    let creds = json!({"username": "admin", "password": ADMIN_PASSWORD});
    let (_, stolen) = login(&router, creds.clone()).await;
    let (_, mine) = login(&router, creds).await;

    let (status, body) = send(
        &router,
        "POST",
        "/api/v1/auth/change-password",
        &mine,
        None,
        json!({"current_password": ADMIN_PASSWORD, "new_password": "brand-new-pw"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let renewed = body["data"]["token"].as_str().unwrap().to_string();

    let (status, _) = send(&router, "GET", "/api/v1/status", &stolen, None, json!(null)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "old sessions must end");
    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/status",
        &renewed,
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the changer keeps a session");
}

#[tokio::test]
async fn test_admin_reset_and_delete_end_the_users_sessions() {
    let router = authz_app().await;
    let (_, admin) = login(
        &router,
        json!({"username": "admin", "password": ADMIN_PASSWORD}),
    )
    .await;
    let (_, elevation) = elevate(&router, &admin, ADMIN_PASSWORD).await;
    let (_, viewer) = login(
        &router,
        json!({"username": "viewer", "password": ADMIN_PASSWORD}),
    )
    .await;

    let (status, _) = send(
        &router,
        "PUT",
        "/api/v1/users/viewer/password",
        &admin,
        Some(&elevation),
        json!({"password": "reset-by-admin"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&router, "GET", "/api/v1/status", &viewer, None, json!(null)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "reset must end the session"
    );

    let (_, viewer) = login(
        &router,
        json!({"username": "viewer", "password": "reset-by-admin"}),
    )
    .await;
    let (status, _) = send(
        &router,
        "DELETE",
        "/api/v1/users/viewer",
        &admin,
        Some(&elevation),
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&router, "GET", "/api/v1/status", &viewer, None, json!(null)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a deleted user is signed out"
    );
}

/// Password guessing is throttled per client: after its free failures a client gets 429 with
/// `Retry-After` even for the right password, while another client still logs in.
#[tokio::test]
async fn test_login_guessing_is_throttled_per_client() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    let router = build_router(make_state(true).await);
    let login = |from: &str, password: &str| {
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({"password": password})).unwrap(),
            ))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(from.parse::<SocketAddr>().unwrap()));
        router.clone().oneshot(req)
    };

    for _ in 0..6 {
        let res = login("192.0.2.66:40000", "guess").await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = login("192.0.2.66:40001", "testpass").await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().contains_key(header::RETRY_AFTER));

    let res = login("192.0.2.10:40000", "testpass").await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

/// Every API answer names the daemon's build, a refused one too: the CLI compares it with its
/// own before it reads anything else.
#[tokio::test]
async fn every_answer_names_the_daemon_build() {
    let open = TestApp::no_auth().await;
    let (status, _, headers) = open.get_raw("/api/v1/status").await;
    assert_eq!(status, StatusCode::OK);
    let token = headers[lanforge_api::BUILD_HEADER].to_str().unwrap();
    assert_eq!(
        BuildInfo::parse(token).map(|b| b.version),
        Some(env!("CARGO_PKG_VERSION").to_string())
    );

    let locked = TestApp {
        router: build_router(make_state(true).await),
        token: None,
        elevation: None,
    };
    let (status, _, headers) = locked.get_raw("/api/v1/status").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(lanforge_api::BUILD_HEADER));
}

/// A backup holds password hashes and token digests: only an admin reads one or restores one.
/// A refused restore is a client error naming why; a valid one is applied in place.
#[tokio::test]
async fn test_backup_contract() {
    let state = make_state(false).await;
    for (name, role) in [("admin", UserRole::Admin), ("viewer", UserRole::Viewer)] {
        state
            .db
            .create_user(
                name,
                &lanforge_crypto::hash_password(ADMIN_PASSWORD),
                role,
                0,
            )
            .unwrap();
    }
    state
        .db
        .store_api_token(
            "lf_ak_monitoring",
            "admin",
            &ApiScopes::from_slice(&[ApiScope::Monitoring]),
            None,
            0,
        )
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("lanforge.toml");
    fs::write(&config, "[system]\nsearch_domains = [\"home\"]\n").unwrap();
    state.ctx.set_config_path(&config);
    state.ctx.set_config_writable(true);
    let router = build_router(state);
    let session = |name: &'static str| {
        let router = router.clone();
        async move {
            login(
                &router,
                json!({"username": name, "password": ADMIN_PASSWORD}),
            )
            .await
            .1
        }
    };
    let (admin, viewer) = (session("admin").await, session("viewer").await);

    for (who, token) in [
        ("viewer", &viewer),
        ("monitoring token", &"lf_ak_monitoring".to_string()),
    ] {
        let (status, _) = send(
            &router,
            "GET",
            "/api/v1/system/backup",
            token,
            None,
            json!(null),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who} reads a backup");
        let (status, _) = send(
            &router,
            "POST",
            "/api/v1/system/restore",
            token,
            None,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who} restores");
    }

    let (status, body) = send(
        &router,
        "GET",
        "/api/v1/system/backup",
        &admin,
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["files"][0]["name"], "lanforge.toml");
    assert_eq!(body["data"]["users"].as_array().map(Vec::len), Some(2));
    let digest = body["data"]["api_tokens"][0]["token"].as_str().unwrap();
    assert_eq!(digest.len(), 64, "tokens are digests in a backup");

    let mut refused = body["data"].clone();
    refused["files"][0]["content"] = json!("[system\nbroken");
    let (status, err) = send(
        &router,
        "POST",
        "/api/v1/system/restore",
        &admin,
        None,
        refused,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert!(
        err["error"].as_str().unwrap().contains("lanforge.toml"),
        "{err}"
    );
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        "[system]\nsearch_domains = [\"home\"]\n",
        "a refused restore writes nothing"
    );

    let mut applied = body["data"].clone();
    applied["files"][0]["content"] = json!("[system]\nsearch_domains = [\"restored\"]\n");
    let (status, ok) = send(
        &router,
        "POST",
        "/api/v1/system/restore",
        &admin,
        None,
        applied,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ok}");
    assert!(fs::read_to_string(&config).unwrap().contains("restored"));
}

/// The log filter over HTTP: anyone signed in reads it; an operator (or a `config_write`
/// token) raises it up to `debug`; only an admin turns on `trace`, and always with a time
/// limit. Malformed filters are client errors.
#[tokio::test]
async fn test_log_level_contract() {
    use lanforge_core::logging::LogLevels;
    use lanforge_types::auth::{ApiScope, ApiScopes, UserRole};

    let state = make_state(false).await;
    for (name, role) in [
        ("admin", UserRole::Admin),
        ("operator", UserRole::Operator),
        ("viewer", UserRole::Viewer),
    ] {
        state
            .db
            .create_user(
                name,
                &lanforge_crypto::hash_password(ADMIN_PASSWORD),
                role,
                0,
            )
            .unwrap();
    }
    state
        .db
        .store_api_token(
            "lf_ak_config",
            "admin",
            &ApiScopes::from_slice(&[ApiScope::ConfigWrite]),
            None,
            0,
        )
        .unwrap();
    state
        .ctx
        .provide_shared(Arc::new(LogLevels::new(None, |_| {})));
    let router = build_router(state);
    let session = |name: &'static str| {
        let router = router.clone();
        async move {
            login(
                &router,
                json!({"username": name, "password": ADMIN_PASSWORD}),
            )
            .await
            .1
        }
    };
    let (admin, operator, viewer) = (
        session("admin").await,
        session("operator").await,
        session("viewer").await,
    );
    let uri = "/api/v1/system/log-level";
    let put = |filter: Value, duration: Value| json!({"filter": filter, "duration_secs": duration});

    let (status, body) = send(&router, "GET", uri, &viewer, None, json!(null)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["active"], "info");
    assert_eq!(body["data"]["source"], "default");

    for (who, token, filter, duration, want) in [
        (
            "viewer",
            &viewer,
            json!("debug"),
            json!(null),
            StatusCode::FORBIDDEN,
        ),
        (
            "operator",
            &operator,
            json!("debug"),
            json!(null),
            StatusCode::OK,
        ),
        (
            "operator",
            &operator,
            json!("trace"),
            json!(600),
            StatusCode::FORBIDDEN,
        ),
        (
            "operator",
            &operator,
            json!("info,lanforge_dns=trace"),
            json!(600),
            StatusCode::FORBIDDEN,
        ),
        (
            "token",
            &"lf_ak_config".to_string(),
            json!("trace-all"),
            json!(600),
            StatusCode::FORBIDDEN,
        ),
        (
            "token",
            &"lf_ak_config".to_string(),
            json!("debug-all"),
            json!(600),
            StatusCode::OK,
        ),
        (
            "admin",
            &admin,
            json!("trace"),
            json!(null),
            StatusCode::BAD_REQUEST,
        ),
        (
            "admin",
            &admin,
            json!("trace"),
            json!(7200),
            StatusCode::BAD_REQUEST,
        ),
        ("admin", &admin, json!("trace"), json!(600), StatusCode::OK),
    ] {
        let (status, body) = send(
            &router,
            "PUT",
            uri,
            token,
            None,
            put(filter.clone(), duration.clone()),
        )
        .await;
        assert_eq!(status, want, "{who} {filter} {duration}: {body}");
    }
    let (_, body) = send(&router, "GET", uri, &viewer, None, json!(null)).await;
    assert_eq!(body["data"]["active"], "trace");
    assert_eq!(body["data"]["source"], "temporary");
    assert_eq!(body["data"]["saved"], "debug");
    assert_eq!(body["data"]["expires_in_secs"], 600);

    // Back to RUST_LOG.
    let (status, body) = send(
        &router,
        "PUT",
        uri,
        &operator,
        None,
        put(json!(null), json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["source"], "default");
    assert_eq!(body["data"]["saved"], Value::Null);

    let (status, _) = send(
        &router,
        "PUT",
        uri,
        &admin,
        None,
        put(json!("loud"), json!(null)),
    )
    .await;
    assert!(status.is_client_error(), "{status}");
}

#[tokio::test]
async fn test_setup_http_maps_rejected_to_400_and_error_to_500() {
    use lanforge_core::service::{AsyncService, ServiceHandle};
    use lanforge_db::LogDb;
    use lanforge_db::config::DatabaseConfig;
    use lanforge_db::worker::DbWorker;
    use lanforge_types::system::ServiceId;
    use tokio::task::yield_now;

    // 1. Without a storage worker, handle_setup returns Response::Error -> HTTP 500.
    let db = in_memory_db();
    let state = bare_state(&db);
    let router = build_router(state);
    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // 2. With a storage worker, invalid input returns Response::Rejected -> HTTP 400.
    let db2 = in_memory_db();
    let state2 = bare_state(&db2);
    let log_db = Arc::new(LogDb::open_in_memory());
    let mut worker = DbWorker::new(
        DatabaseConfig::default(),
        state2.ctx.clone(),
        Arc::clone(&db2),
        log_db,
    );
    let ctx_worker = state2.ctx.clone();
    tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Db, ctx_worker.clone());
        let _ = worker.serve(&ctx_worker, &h).await;
    });
    while state2.ctx.storage_handle().is_none() {
        yield_now().await;
    }
    let router2 = build_router(state2);
    let bad_req = Request::builder()
        .method("POST")
        .uri("/api/v1/system/setup")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "admin_username": "   ",
                "admin_password": "short",
                "lan_iface": "lan0",
                "lan_ip": "192.168.1.1",
                "domain_name": "lan",
                "dhcp_enabled": true,
                "dhcp_pool_start": "192.168.1.100",
                "dhcp_pool_end": "192.168.1.200",
                "adblock_enabled": false,
                "wan": null
            }))
            .unwrap(),
        ))
        .unwrap();
    let res2 = router2.oneshot(bad_req).await.unwrap();
    assert_eq!(res2.status(), StatusCode::BAD_REQUEST);
}
