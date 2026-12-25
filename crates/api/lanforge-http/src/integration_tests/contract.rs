// Entry-point contract tests for `lanforge-http`.
//
// Uses `tower::ServiceExt::oneshot` to drive the Axum router directly: no TCP port is bound, so
// tests are hermetic and instantaneous. They pin what only this crate owns: auth, authorization
// and session boundaries, status-code mapping, JSON shapes and the workarounds for JavaScript
// numbers, gzip and SSE. CRUD semantics are tested once, in `lanforge-api-dispatch`.
#![cfg(feature = "server")]
use std::fs;
use std::io::Read;
use std::sync::OnceLock;
use std::time::Duration;
use std::{sync::Arc, time::Instant};

use crate::server::api_router;
use crate::{auth::AuthManager, config::HttpConfig, server::AppState};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
    middleware::map_request,
};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use lanforge_api::api::DnsQueryLogEntry;
use lanforge_core::bus::{DnsEvent, EventBus, LanforgeEvent};
use lanforge_core::context::{LanforgeContext, state::State as CoreState};
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_core::setup::PendingSetup;
use lanforge_db::worker::DbWorker;
use lanforge_db::{
    DatabaseStore, UserStore, config::DatabaseConfig, engine::LanforgeDb, log_engine::LogDb, redb,
};
use lanforge_types::auth::{ApiScope, ApiScopes, UserRole};
use lanforge_types::build::BuildInfo;
use lanforge_types::events::{FirewallEvent, SystemEvent, TimedEvent};
use lanforge_types::network::dns::{DnsRecordType, QueryLogEntry, QueryResult, TransportProtocol};
use lanforge_types::network::traffic::{
    InterfaceThroughputPoint, InterfaceTrafficStats, TrafficHistorySample, TrafficTelemetryResponse,
};
use lanforge_types::system::ServiceId;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::timeout;
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The one password every fixture user has.
const PASSWORD: &str = "correct-horse";

/// Argon2id is deliberately expensive: hash the fixture password once per test binary, not once
/// per test. Verifying it (a real login or elevation) still costs one hash each, so tests mint
/// sessions directly unless the login itself is what they pin.
fn password_hash() -> String {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| lanforge_crypto::hash_password(PASSWORD))
        .clone()
}

/// An app whose requests are made by a signed-in, re-authenticated admin.
struct TestApp {
    router: Router,
}

/// The `/api` routes as the real `HttpService` mounts them (`api_router`, layers included),
/// without `/metrics`, `/boot` and the WebUI.
fn build_router(state: AppState) -> Router {
    Router::new()
        .nest("/api", api_router(&state))
        .with_state(state)
}

/// [`build_router`] for tests about something else than access: every request carries the
/// credentials of an `admin` it creates.
fn admin_router(state: AppState) -> Router {
    let admin = state
        .db
        .create_user("admin", "unused", UserRole::Admin, 0)
        .unwrap();
    let session = state
        .auth
        .generate_token(&admin.username, "admin", admin.updated_at)
        .unwrap();
    let elevation = state
        .auth
        .generate_elevation_token(&admin.username, "admin")
        .unwrap();
    build_router(state).layer(map_request(move |mut req: Request<Body>| {
        let headers = req.headers_mut();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {session}").parse().unwrap(),
        );
        headers.insert("x-lanforge-elevation", elevation.parse().unwrap());
        async move { req }
    }))
}

pub(super) async fn make_state(with_auth: bool) -> AppState {
    let bus = Arc::new(EventBus::new());
    let table = CoreState::new();
    let db = in_memory_db();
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
            auth_password_hash: with_auth.then(password_hash),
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
    async fn as_admin() -> Self {
        Self::new(make_state(false).await)
    }

    fn new(state: AppState) -> Self {
        Self {
            router: admin_router(state),
        }
    }

    /// Core dispatcher: build a request and drive it through the router.
    /// Returns `(status_code, parsed_json_body)`.
    async fn call(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.unwrap_or_default()))
            .unwrap();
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
        self.call("GET", path, None).await
    }

    async fn get_raw(&self, path: &str) -> (StatusCode, String, HeaderMap) {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).to_string();
        (status, text, headers)
    }

    async fn post<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("POST", path, Some(serde_json::to_vec(body).unwrap()))
            .await
    }

    async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.call("DELETE", path, None).await
    }

    async fn put<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("PUT", path, Some(serde_json::to_vec(body).unwrap()))
            .await
    }

    async fn delete_with<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("DELETE", path, Some(serde_json::to_vec(body).unwrap()))
            .await
    }

    async fn patch<T: Serialize>(&self, path: &str, body: &T) -> (StatusCode, Value) {
        self.call("PATCH", path, Some(serde_json::to_vec(body).unwrap()))
            .await
    }
}

/// Status of one request, with an optional bearer token.
async fn status_of(router: &Router, method: &str, uri: &str, bearer: Option<&str>) -> StatusCode {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    router
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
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

/// A router over the full state (with storage worker) from `rbac_state`: an admin, an operator
/// and a viewer, plus a monitoring and a `config_write` token. Both tokens are *named* "admin":
/// a token name is not a user and must never act as one. Sessions are minted, not logged in.
struct Rig {
    router: Router,
    auth: Arc<AuthManager>,
    db: Arc<dyn DatabaseStore>,
}

async fn rbac_state() -> AppState {
    let state = make_state(false).await;
    for (name, role) in [
        ("admin", UserRole::Admin),
        ("operator", UserRole::Operator),
        ("viewer", UserRole::Viewer),
    ] {
        state
            .db
            .create_user(name, &password_hash(), role, 0)
            .unwrap();
    }
    for (raw, scope) in [
        ("lf_ak_monitoring", ApiScope::Monitoring),
        ("lf_ak_config", ApiScope::ConfigWrite),
    ] {
        state
            .db
            .store_api_token(raw, "admin", &ApiScopes::from_slice(&[scope]), None, 0)
            .unwrap();
    }
    state
}

impl Rig {
    async fn new() -> Self {
        Self::over(rbac_state().await)
    }

    fn over(state: AppState) -> Self {
        let (auth, db) = (Arc::clone(&state.auth), Arc::clone(&state.db));
        Self {
            router: build_router(state),
            auth,
            db,
        }
    }

    /// A session token for `name` as its user row stands now (a password change moves it).
    fn session(&self, name: &str) -> String {
        let user = self.db.get_user_by_username(name).unwrap().unwrap();
        self.auth
            .generate_token(&user.username, user.role.as_str(), user.updated_at)
            .unwrap()
    }
}

// ---------------------------------------------------------------------------
// Authentication middleware
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_auth_middleware_contract() {
    let router = build_router(make_state(true).await);

    // Without credentials, or with garbage, nothing protected is served.
    for uri in ["/api/v1/status", "/api/v1/service_banners"] {
        assert_eq!(
            status_of(&router, "GET", uri, None).await,
            StatusCode::UNAUTHORIZED,
            "{uri} without credentials"
        );
    }
    assert_eq!(
        status_of(&router, "GET", "/api/v1/status", Some("this.is.garbage")).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status_of(&router, "POST", "/api/v1/auth/tokens", None).await,
        StatusCode::UNAUTHORIZED,
        "token creation without a session"
    );

    let (status, _) = login(&router, json!({"password": "wrongpassword"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, session) = login(&router, json!({"password": PASSWORD})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!session.is_empty(), "the login answer carries the token");
    assert_eq!(
        status_of(&router, "GET", "/api/v1/status", Some(&session)).await,
        StatusCode::OK
    );

    // The session token is not accepted in the query string (it leaks into proxy/access logs
    // and browser history).
    for param in ["token", "access_token"] {
        assert_eq!(
            status_of(
                &router,
                "GET",
                &format!("/api/v1/status?{param}={session}"),
                None
            )
            .await,
            StatusCode::UNAUTHORIZED,
            "?{param}= must not authenticate"
        );
    }

    // The `Authorization` header beats a stale session cookie left in the browser.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .header(header::COOKIE, "lanforge_session=stale.session.cookie")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // `validate` is public.
    let (status, _) = send(
        &router,
        "POST",
        "/api/v1/auth/validate",
        "",
        None,
        json!({"token": "any-value"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Minting a token needs re-authentication, then works for the admin.
    let tokens = "/api/v1/auth/tokens";
    let (status, _) = send(
        &router,
        "POST",
        tokens,
        &session,
        None,
        json!({"name": "t"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "token creation needs elevation"
    );
    let (status, elevation) = elevate(&router, &session, PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        &router,
        "POST",
        tokens,
        &session,
        Some(&elevation),
        json!({"name": "t"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["data"]["token"]
            .as_str()
            .unwrap()
            .starts_with("lf_ak_")
    );

    // Logout is public and clears the session cookie (`Max-Age=0`), both spellings of it.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/logout")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cookies: Vec<_> = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|c| c.to_str().unwrap())
        .collect();
    for name in ["session=", "lanforge_session="] {
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with(name) && c.contains("Max-Age=0")),
            "{name} must be cleared: {cookies:?}"
        );
    }
}

/// Auth state with an `admin` user and a session token for it, over a database without a
/// storage worker.
fn state_with_admin(db: &Arc<LanforgeDb>) -> (AppState, String) {
    let state = bare_state(db);
    state
        .db
        .create_user("admin", &password_hash(), UserRole::Admin, 0)
        .unwrap();
    let session = state.auth.generate_token("admin", "admin", 0).unwrap();
    (state, session)
}

/// Authentication fails closed: a user store that cannot be read is a 503, never "no users,
/// so open"; recovery mode never reopens setup; one corrupt row only hurts who it belongs to.
#[tokio::test]
async fn test_auth_fails_closed_when_the_user_store_is_unreadable() {
    // The whole user table is unreadable.
    let db = in_memory_db();
    break_table(&db, "users");
    break_table(&db, "meta");
    let state = bare_state(&db);
    state.ctx.provide_shared(Arc::new(PendingSetup::default()));
    let router = build_router(state);
    assert_eq!(
        status_of(&router, "GET", "/api/v1/status", None).await,
        StatusCode::UNAUTHORIZED,
        "never served unauthenticated"
    );
    assert!(auth_status_required(&router).await);
    // First-run setup must not reopen because the user table cannot be read.
    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Recovery mode: the persistent DB did not open, an empty in-memory one stands in.
    let db = in_memory_db();
    let state = bare_state(&db);
    state.ctx.provide_shared(Arc::new(PendingSetup::default()));
    state.ctx.set_recovery_mode(true);
    let router = build_router(state);
    assert_eq!(
        status_of(&router, "GET", "/api/v1/status", None).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(auth_status_required(&router).await);
    // No hash file and the real users unreachable: login says why instead of "invalid".
    let (status, _) = login(&router, json!({"password": "anything"})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // One corrupt user row and one corrupt token row.
    let db = in_memory_db();
    let (state, session) = state_with_admin(&db);
    let router = build_router(state);
    let unavailable = |what: &'static str, status: StatusCode, body: Value| {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}: {body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.contains("persistence unavailable")),
            "{what}: {body}"
        );
    };
    {
        let txn = db.redb().begin_write().unwrap();
        let mut table = txn
            .open_table(redb::TableDefinition::<&str, &[u8]>::new("users"))
            .unwrap();
        table.insert("corrupt_admin", &[0xff, 0xff][..]).unwrap();
        drop(table);
        txn.commit().unwrap();
    }
    let login_as = |body: Value| send(&router, "POST", "/api/v1/auth/login", "", None, body);
    let (status, body) = login_as(json!({"username": "corrupt_admin", "password": "x"})).await;
    unavailable("password login of the corrupt user", status, body);

    {
        let txn = db.redb().begin_write().unwrap();
        let mut table = txn
            .open_table(redb::TableDefinition::<&str, &[u8]>::new("api_tokens"))
            .unwrap();
        // Tokens are keyed by their SHA-256 digest (hex of "corrupt_token_key").
        table
            .insert(
                "a898428a3c33583455beed9cc410f60bc5bb998f916a19d60f7debb733bb66eb",
                &[0xff, 0xff][..],
            )
            .unwrap();
        drop(table);
        txn.commit().unwrap();
    }
    let (status, body) = login_as(json!({"token": "corrupt_token_key"})).await;
    unavailable("token login of the corrupt token", status, body);
    let (status, body) = send(
        &router,
        "GET",
        "/api/v1/status",
        "corrupt_token_key",
        None,
        json!(null),
    )
    .await;
    unavailable("bearer of the corrupt token", status, body);

    // A session reads only its own user row: the corrupt rows of others do not touch it.
    assert_eq!(
        status_of(&router, "GET", "/api/v1/status", Some(&session)).await,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------
// change-password: only the session's own user, only with the current password
// ---------------------------------------------------------------------------

async fn change_password(router: &Router, token: &str, body: Value) -> StatusCode {
    send(
        router,
        "POST",
        "/api/v1/auth/change-password",
        token,
        None,
        body,
    )
    .await
    .0
}

fn admin_hash(db: &LanforgeDb) -> String {
    db.redb()
        .get_user_by_username("admin")
        .unwrap()
        .unwrap()
        .password_hash
}

#[tokio::test]
async fn test_change_password_contract() {
    let db = in_memory_db();
    let (state, session) = state_with_admin(&db);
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
    let before = admin_hash(&db);

    // A stolen session alone must not be enough to take the account over.
    let status = change_password(&router, &session, json!({"new_password": "attacker-pw"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A wrong current password is 403, not 401: a 401 logs the WebUI out.
    let status = change_password(
        &router,
        &session,
        json!({"current_password": "wrong", "new_password": "attacker-pw"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let status = change_password(
        &router,
        "monitoring-token",
        json!({"current_password": PASSWORD, "new_password": "attacker-pw"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(admin_hash(&db), before, "every refusal left the password");

    // The field names the WebUI sends.
    let status = change_password(
        &router,
        &session,
        json!({"current_password": PASSWORD, "new_password": "new-secret-1"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(lanforge_crypto::verify_password(
        &admin_hash(&db),
        "new-secret-1"
    ));

    // A user table that cannot be written is unavailable, not a wrong password.
    let db = in_memory_db();
    let (state, session) = state_with_admin(&db);
    break_table(&db, "users");
    let router = build_router(state);
    let status = change_password(
        &router,
        &session,
        json!({"current_password": PASSWORD, "new_password": "new-secret-1"}),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

// ---------------------------------------------------------------------------
// Authorization: roles, token scopes, re-authentication, session revocation
// ---------------------------------------------------------------------------

/// The WebUI hides what the server would refuse from `/auth/me` `permissions`, so they must be
/// exactly what the role (session) or the scopes (token login) grant; and what a role or scope
/// does not grant is refused, elevation or not.
#[tokio::test]
async fn test_roles_and_scopes_are_enforced() {
    let rig = Rig::new().await;
    let router = &rig.router;
    let (viewer, admin) = (rig.session("viewer"), rig.session("admin"));
    let permissions = |body: &Value| -> Vec<String> {
        body["data"]["permissions"]
            .as_array()
            .expect("permissions array")
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect()
    };
    let me = |token: &str| {
        let token = token.to_string();
        async move { send(router, "GET", "/api/v1/auth/me", &token, None, json!(null)).await }
    };

    let (status, body) = me(&viewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(permissions(&body), ["authenticated", "read", "dns_query"]);
    let (_, body) = me(&admin).await;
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

    // What no viewer may do. A backup holds password hashes and token digests: admin only.
    // Elevation proves who you are, it does not add permissions.
    let (status, elevation) = elevate(router, &viewer, PASSWORD).await;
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
        ("GET", "/api/v1/system/backup", json!(null)),
        ("POST", "/api/v1/system/restore", json!({})),
    ] {
        let (status, _) = send(router, method, uri, &viewer, Some(&elevation), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer {method} {uri}");
    }

    // A monitoring token reads, and is refused everything else.
    let monitoring = "lf_ak_monitoring";
    let (status, _) = send(
        router,
        "GET",
        "/api/v1/status",
        monitoring,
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
        ("GET", "/api/v1/system/backup"),
        ("POST", "/api/v1/system/restore"),
    ] {
        let body = json!({"name": "x", "password": "taken-over"});
        let (status, _) = send(router, method, uri, monitoring, None, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "token {method} {uri}");
    }

    // Logging in with the token must not mint an admin session: the session keeps the token's
    // scopes, not the role of the user the token is named after.
    let (status, session) = login(router, json!({"token": monitoring})).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = me(&session).await;
    assert_eq!(permissions(&body), ["authenticated", "read"]);
    for (method, uri) in [
        ("POST", "/api/v1/auth/tokens"),
        ("GET", "/api/v1/pppoe/config"),
    ] {
        let (status, _) = send(
            router,
            method,
            uri,
            &session,
            None,
            json!({"name": "escalated", "scopes": ["admin"]}),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "token session {method} {uri}"
        );
    }
}

#[tokio::test]
async fn test_admin_needs_reauthentication_for_account_changes() {
    let rig = Rig::new().await;
    let router = &rig.router;
    let (admin, viewer) = (rig.session("admin"), rig.session("viewer"));
    let reset = json!({"password": "new-viewer-pw"});
    let put = |elevation: Option<&str>| {
        let elevation = elevation.map(str::to_string);
        let (admin, reset) = (admin.clone(), reset.clone());
        async move {
            send(
                router,
                "PUT",
                "/api/v1/users/viewer/password",
                &admin,
                elevation.as_deref(),
                reset,
            )
            .await
        }
    };

    // A session alone (e.g. stolen) cannot reset a password.
    assert_eq!(put(None).await.0, StatusCode::FORBIDDEN);
    let (status, _) = elevate(router, &admin, "wrong-password").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another user's elevation token does not count.
    let (_, viewer_elevation) = elevate(router, &viewer, PASSWORD).await;
    assert_eq!(put(Some(&viewer_elevation)).await.0, StatusCode::FORBIDDEN);

    // An elevation token is not a session.
    let (status, elevation) = elevate(router, &admin, PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        status_of(router, "GET", "/api/v1/status", Some(&elevation)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(put(Some(&elevation)).await.0, StatusCode::OK);
}

/// A password change, an admin's reset and a user deletion each end the sessions they made
/// stale; the one who changed its own password keeps a session.
#[tokio::test]
async fn test_password_changes_and_deletions_end_sessions() {
    let rig = Rig::new().await;
    let router = &rig.router;
    let old_admin = rig.session("admin");

    let (status, body) = send(
        router,
        "POST",
        "/api/v1/auth/change-password",
        &old_admin,
        None,
        json!({"current_password": PASSWORD, "new_password": "brand-new-pw"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let admin = body["data"]["token"].as_str().unwrap().to_string();
    assert_eq!(
        status_of(router, "GET", "/api/v1/status", Some(&old_admin)).await,
        StatusCode::UNAUTHORIZED,
        "old sessions must end"
    );
    assert_eq!(
        status_of(router, "GET", "/api/v1/status", Some(&admin)).await,
        StatusCode::OK,
        "the changer keeps a session"
    );

    let (status, elevation) = elevate(router, &admin, "brand-new-pw").await;
    assert_eq!(status, StatusCode::OK);
    let viewer = rig.session("viewer");
    let (status, _) = send(
        router,
        "PUT",
        "/api/v1/users/viewer/password",
        &admin,
        Some(&elevation),
        json!({"password": "reset-by-admin"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        status_of(router, "GET", "/api/v1/status", Some(&viewer)).await,
        StatusCode::UNAUTHORIZED,
        "a reset must end the session"
    );

    let viewer = rig.session("viewer");
    let (status, _) = send(
        router,
        "DELETE",
        "/api/v1/users/viewer",
        &admin,
        Some(&elevation),
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        status_of(router, "GET", "/api/v1/status", Some(&viewer)).await,
        StatusCode::UNAUTHORIZED,
        "a deleted user is signed out"
    );
}

// ---------------------------------------------------------------------------
// Bad input is a 4xx on the wire, never a 500
// ---------------------------------------------------------------------------

/// One table over the routes the WebUI and the CLI hit with input that can be wrong: a body
/// serde refuses is 422, a refused change (`Response::Rejected`) is 400, what is not there 404.
#[tokio::test]
async fn test_bad_input_maps_to_4xx_never_500() {
    let app = TestApp::as_admin().await;
    let reverse = "/api/v1/dns/reverse-resolvers";
    let (status, _) = app
        .post(
            &format!("{reverse}?subnet=100.64.0.0%2F10&resolver_uri=100.100.100.100"),
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "a valid entry is added");
    let (status, _) = app
        .post("/api/v1/hosts", &json!({"mac": "aa:bb:cc:dd:ee:03"}))
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "origin and hostname default"
    );

    let host = "/api/v1/hosts/aa:bb:cc:dd:ee:03";
    let malformed_mac = json!({"mac": "not-a-mac"});
    let bad_v4 = json!({"mac": "aa:bb:cc:dd:ee:02", "v4_fixed": "999.999.999.999"});
    let bad_answer = json!({"domain": "bad.lan", "rtype": "A", "answer": ":::invalid:::"});
    let dev_cname = json!({"domain": "dyn.lan", "rtype": "CNAME", "answer": "dev:testhost"});
    let patch = |field: &str, value: &str| json!({"field": field, "value": value});
    let none = json!(null);
    let cases: Vec<(&str, String, Value, StatusCode)> = vec![
        (
            "POST",
            "/api/v1/hosts".into(),
            json!({}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/hosts".into(),
            malformed_mac,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/hosts".into(),
            bad_v4,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/dns/rewrites".into(),
            json!({}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/dns/rewrites".into(),
            json!({"rtype": "A", "answer": "1.2.3.4"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/dns/rewrites".into(),
            bad_answer,
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/dns/rewrites".into(),
            dev_cname,
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/dns/upstreams?protocol=udp".into(),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/dns/upstreams?addr=1.1.1.1%3A53".into(),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/dns/upstreams?addr=not-an-addr&protocol=udp".into(),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "DELETE",
            "/api/v1/dns/upstreams?addr=8.8.8.8%3A53&protocol=udp".into(),
            none.clone(),
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            format!("{reverse}?subnet=not-a-subnet&resolver_uri=100.100.100.100"),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            format!("{reverse}?subnet=100.64.0.0%2F10&resolver_uri=ftp%3A%2F%2Fx"),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            format!("{reverse}?subnet=100.64.0.0%2F10&resolver_uri=tls%3A%2F%2Fdns.google"),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "DELETE",
            format!("{reverse}?subnet=not-a-subnet"),
            none.clone(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/config".into(),
            json!("not-an-object"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/config".into(),
            json!({}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/config".into(),
            json!([{"mac": "aa:bb:cc:dd:ee:ff"}]),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "DELETE",
            "/api/v1/db".into(),
            none.clone(),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (method, uri, body, want) in cases {
        let bytes = (!body.is_null()).then(|| serde_json::to_vec(&body).unwrap());
        let (status, reply) = app.call(method, &uri, bytes).await;
        assert_eq!(status, want, "{method} {uri} {body}: {reply}");
    }

    // A patch of a host that exists: an unparsable value or an unknown field is refused (it
    // used to be ignored and still pin the host).
    for (field, value) in [
        ("v4_static", "not-an-ip"),
        ("nonexistent_field", "anything"),
    ] {
        let (status, _) = app.patch(host, &patch(field, value)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "patch {field}");
    }

    // A preset without upstreams is refused, says to use the file, and changes nothing.
    let (status, body) = app
        .put("/api/v1/dns/upstreams", &json!({"upstreams": ["9.9.9.9"]}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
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

    #[cfg(feature = "adblock")]
    {
        let groups = "/api/v1/dns/adblock/groups";
        let (status, _) = app.post(groups, &json!({"name": "kids"})).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let cases: Vec<(&str, &str, Value, StatusCode)> = vec![
            (
                "GET",
                "/api/v1/dns/adblock/check?domain=ads.example&client=not-an-ip",
                none.clone(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "POST",
                groups,
                json!({"name": "bad name"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "PUT",
                "/api/v1/dns/adblock/groups/kids",
                json!({"clients": ["not a client"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "PATCH",
                "/api/v1/dns/adblock/bypass",
                json!({"add": ["not a client"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "GET",
                "/api/v1/dns/adblock/rules?group=nope",
                none.clone(),
                StatusCode::NOT_FOUND,
            ),
            (
                "GET",
                "/api/v1/dns/adblock/allowlist?group=nope",
                none.clone(),
                StatusCode::NOT_FOUND,
            ),
            (
                "PATCH",
                "/api/v1/dns/adblock/groups/nope",
                json!({}),
                StatusCode::NOT_FOUND,
            ),
            (
                "PUT",
                "/api/v1/dns/adblock/devices/aa:bb:cc:dd:ee:ff",
                json!({"groups": ["kids"]}),
                StatusCode::NOT_FOUND,
            ),
            (
                "PUT",
                "/api/v1/dns/adblock/devices/nope",
                json!({"groups": []}),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (method, uri, body, want) in cases {
            let bytes = (!body.is_null()).then(|| serde_json::to_vec(&body).unwrap());
            let (status, reply) = app.call(method, uri, bytes).await;
            assert_eq!(status, want, "{method} {uri} {body}: {reply}");
        }
    }
}

/// A service that is not running (here: no DNS engine) is a 503 the client can retry, not a 500.
#[tokio::test]
async fn a_service_that_is_not_running_is_a_503() {
    let app = TestApp::as_admin().await;
    for uri in ["/api/v1/dns/cache", "/api/v1/dns/cache/stats"] {
        let (status, body) = app.get(uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
    }
}

/// The `WebUI` reads JSON numbers as doubles: a 63-bit content-hash id comes back rounded, so it
/// removes by the rule's content instead.
#[tokio::test]
async fn test_dns_rewrite_remove_works_for_a_javascript_client() {
    let app = TestApp::as_admin().await;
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
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a rounded id must not report a removal"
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
    assert_eq!(status, StatusCode::NOT_FOUND, "removing it twice must fail");
}

/// The WebUI sends every field: a `null` blocking address clears it; a field left out (the CLI
/// sets one at a time) keeps it.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn adblock_config_null_clears_a_blocking_address_and_absent_keeps_it() {
    let app = TestApp::as_admin().await;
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
    let app = TestApp::as_admin().await;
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

    // Rule ids are 63-bit hashes: as JSON numbers they reached JS rounded, so they are strings,
    // in the rules listing and in the allowlist alike.
    assert!(rules[0]["id"].is_string(), "{}", rules[0]);
    let (status, body) = app
        .post(
            "/api/v1/dns/adblock/rules",
            &json!({"domain": "ok.example", "action": "allow"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, body) = app.get("/api/v1/dns/adblock/allowlist").await;
    let allowed = &body["data"]["allowlist"][0];
    assert_eq!(allowed["domain"], "ok.example");
    assert!(allowed["id"].is_string(), "{allowed}");
    let (status, body) = app
        .delete_with(
            "/api/v1/dns/adblock/rules",
            &json!({"rule": "@@||ok.example^"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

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

/// The live DNS log carries how many identical queries a folded line stands for: the WebUI
/// shows "×N" from it, and every live line used to read as one query.
#[tokio::test]
async fn the_live_dns_log_carries_repeats() {
    let state = make_state(false).await;
    let ctx = state.ctx.clone();
    let router = admin_router(state);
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
    // Each line is a `DnsQueryLogEntry`, as the history endpoint lists them: the WebUI and the
    // remote CLI read it as one.
    let entry: DnsQueryLogEntry = serde_json::from_value(json.clone()).expect("a query log entry");
    assert_eq!(&*entry.domain, "a.example");
    assert_eq!(entry.repeats, 29, "{json}");
}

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
    let app = TestApp::new(state);

    for route in ["/api/v1/config?format=toml", "/api/v1/config/toml"] {
        let (status, body, headers) = app.get_raw(route).await;
        assert_eq!(status, StatusCode::OK, "{route}");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(body, text, "{route}");
    }

    // No config file (memory only): the TOML export has nothing to hand out.
    let (toml_status, _, _) = TestApp::as_admin()
        .await
        .get_raw("/api/v1/config?format=toml")
        .await;
    assert_eq!(toml_status, StatusCode::NOT_FOUND);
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
    let app = TestApp::new(state);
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
    let router = admin_router(state);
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
        .record_logs_batch(&[Arc::new(ev1), Arc::new(ev2)], &mut buf)
        .unwrap();

    let app = TestApp::new(state);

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
            state_path: "memory".to_string(),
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
    let res = login("192.0.2.66:40001", PASSWORD).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().contains_key(header::RETRY_AFTER));

    let res = login("192.0.2.10:40000", PASSWORD).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

/// Every API answer names the daemon's build, a refused one too: the CLI compares it with its
/// own before it reads anything else.
#[tokio::test]
async fn every_answer_names_the_daemon_build() {
    let open = TestApp::as_admin().await;
    let (status, _, headers) = open.get_raw("/api/v1/status").await;
    assert_eq!(status, StatusCode::OK);
    let token = headers[lanforge_api::BUILD_HEADER].to_str().unwrap();
    assert_eq!(
        BuildInfo::parse(token).map(|b| b.version),
        Some(env!("CARGO_PKG_VERSION").to_string())
    );

    let locked = TestApp {
        router: build_router(make_state(true).await),
    };
    let (status, _, headers) = locked.get_raw("/api/v1/status").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(lanforge_api::BUILD_HEADER));
}

/// The log filter over HTTP: anyone signed in reads it; an operator (or a `config_write`
/// token) raises it up to `debug`; only an admin turns on `trace`, and always with a time
/// limit. Malformed filters are client errors.
#[tokio::test]
async fn test_log_level_contract() {
    use lanforge_core::logging::LogLevels;

    let state = rbac_state().await;
    state
        .ctx
        .provide_shared(Arc::new(LogLevels::new(None, |_| {})));
    let rig = Rig::over(state);
    let router = &rig.router;
    let (admin, operator, viewer) = (
        rig.session("admin"),
        rig.session("operator"),
        rig.session("viewer"),
    );
    let uri = "/api/v1/system/log-level";
    let put = |filter: Value, duration: Value| json!({"filter": filter, "duration_secs": duration});

    let (status, body) = send(router, "GET", uri, &viewer, None, json!(null)).await;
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
            router,
            "PUT",
            uri,
            token,
            None,
            put(filter.clone(), duration.clone()),
        )
        .await;
        assert_eq!(status, want, "{who} {filter} {duration}: {body}");
    }
    let (_, body) = send(router, "GET", uri, &viewer, None, json!(null)).await;
    assert_eq!(body["data"]["active"], "trace");
    assert_eq!(body["data"]["source"], "temporary");
    assert_eq!(body["data"]["saved"], "debug");
    assert_eq!(body["data"]["expires_in_secs"], 600);

    // Back to RUST_LOG.
    let (status, body) = send(
        router,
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
        router,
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
async fn setup_over_http_is_open_only_to_a_new_machine() {
    use lanforge_core::service::{AsyncService, ServiceHandle};
    use lanforge_db::LogDb;
    use lanforge_db::config::DatabaseConfig;
    use lanforge_db::worker::DbWorker;
    use lanforge_types::system::ServiceId;
    use tokio::task::yield_now;

    // 1. Without a storage worker, handle_setup returns Response::Unavailable -> HTTP 503.
    let db = in_memory_db();
    let state = bare_state(&db);
    let pending = Arc::new(PendingSetup::default());
    state.ctx.provide_shared(Arc::clone(&pending));
    let router = build_router(state.clone());
    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Without a user, the rest of the API is still closed.
    assert_eq!(
        status_of(&router, "GET", "/api/v1/status", None).await,
        StatusCode::UNAUTHORIZED
    );
    // A stranger on the network must not replace an existing administrator, nor set up a
    // machine that is not waiting for it.
    let user = state.db.create_user("owner", "hash", UserRole::Admin, 0);
    user.unwrap();
    let res = router.clone().oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let state = bare_state(&in_memory_db());
    let res = build_router(state).oneshot(setup_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 2. With a storage worker, invalid input returns Response::Rejected -> HTTP 400.
    let db2 = in_memory_db();
    let state2 = bare_state(&db2);
    state2.ctx.provide_shared(pending);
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
