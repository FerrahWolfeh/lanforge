use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{self, SET_COOKIE},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use lanforge_api::api::{
    BackupBundle, HttpDataResponse, Response as ApiResponse, SetLogLevelRequest, SystemConfigExport,
};
use lanforge_api_dispatch::ClientContext;
use lanforge_core::setup::PendingSetup;
use lanforge_types::logging::LogLevel;
use lanforge_types::system::{ServiceAction, SetupPayload};
use serde::Deserialize;
use ts_rs::TS;

use crate::auth::AuthenticatedUser;
use crate::authz::{self, Permission};
use crate::error::HttpError;
use crate::routes::auth::{REMEMBER_ME_TTL_SECS, issue_session};
use crate::routes::create_client_ctx;
use crate::server::AppState;

#[derive(Debug, Deserialize, TS)]
#[ts(optional_fields = nullable)]
pub struct ServiceControlPayload {
    pub action: ServiceAction,
}

#[derive(Debug, Deserialize)]
pub struct ConfigExportQuery {
    #[serde(default)]
    pub format: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/status", get(handle_status))
        .route("/capabilities", get(handle_capabilities))
        .route("/setup-status", get(handle_setup_status))
        .route("/setup", post(handle_setup))
        .route("/service_banners", get(handle_service_banners))
        .route("/memory", get(handle_memory))
        .route("/service/{id}/control", post(handle_service_control))
        .route("/service/{id}/stop-impact", get(handle_service_stop_impact))
        .route(
            "/log-level",
            get(handle_log_level).put(handle_set_log_level),
        )
        .route("/reload", post(handle_reload))
        .route("/shutdown", post(handle_shutdown))
        .route(
            "/config",
            get(handle_export_config).post(handle_import_config),
        )
        .route("/config/toml", get(handle_export_config_toml))
        .route("/backup", get(handle_backup))
        .route(
            "/restore",
            post(handle_restore).layer(DefaultBodyLimit::max(RESTORE_MAX_BYTES)),
        )
}

/// A restore carries the config files and the redb state in one body.
const RESTORE_MAX_BYTES: usize = 32 << 20;

async fn handle_status(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_status().await, Status)
}

async fn handle_capabilities(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    (
        StatusCode::OK,
        Json(HttpDataResponse {
            data: ctx.server_capabilities(),
        }),
    )
}

async fn handle_service_banners(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_service_banners().await, ServiceBanners)
}

async fn handle_memory(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_memory().await, Memory)
}

async fn handle_reload(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_reload().await, Success => NoContent)
}

async fn handle_shutdown(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_shutdown().await, Success => NoContent)
}

async fn handle_export_config(
    State(state): State<AppState>,
    Query(params): Query<ConfigExportQuery>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    if params.format.as_deref() == Some("toml") {
        return config_toml_download(&ctx);
    }
    crate::http_response!(ctx.handle_system_config_export().await, SystemConfig)
}

async fn handle_backup(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_backup().await, Backup)
}

async fn handle_restore(
    State(state): State<AppState>,
    Json(bundle): Json<BackupBundle>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_restore(bundle).await, Success)
}

async fn handle_export_config_toml(State(state): State<AppState>) -> impl IntoResponse {
    config_toml_download(&create_client_ctx(&state))
}

/// The config file as a download; no file to read is a 404, not an invented one.
fn config_toml_download(ctx: &ClientContext) -> Response {
    match ctx.export_system_config_toml() {
        Ok(toml_str) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"lanforge.toml\"",
                ),
            ],
            toml_str,
        )
            .into_response(),
        Err(e) => (StatusCode::NOT_FOUND, e).into_response(),
    }
}

async fn handle_import_config(
    State(state): State<AppState>,
    Json(config): Json<SystemConfigExport>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(
        ctx.handle_system_config_import(config).await,
        SystemConfigImport
    )
}

async fn handle_service_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<ServiceControlPayload>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(
        ctx.handle_service_control(id, payload.action).await,
        Success => NoContent
    )
}

async fn handle_service_stop_impact(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_service_stop_impact(id).await, ServiceStopImpact)
}

async fn handle_setup_status(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_setup_status().await, SetupStatus)
}

async fn handle_setup(
    State(state): State<AppState>,
    Json(payload): Json<SetupPayload>,
) -> impl IntoResponse {
    let forbidden = |error: &str| {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response()
    };
    if state.ctx.get_shared::<PendingSetup>().is_none() || state.ctx.is_recovery_mode() {
        return forbidden("Lanforge is already set up. This endpoint is locked.");
    }
    // Nobody is logged in here: this route may create the first administrator, never touch an
    // existing one. The control socket (root) may. Fails closed on an unreadable user table.
    match state.db.count_users() {
        Ok(0) => {}
        Ok(_) => {
            return forbidden(
                "This machine already has an administrator. Run `sudo lanforge setup` on it.",
            );
        }
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "persistence unavailable" })),
            )
                .into_response();
        }
    }

    let ctx = create_client_ctx(&state);
    let username = payload.admin_username.clone();
    let res = ctx.handle_setup(payload).await;

    match res {
        ApiResponse::Setup(mut setup_res) => {
            // Setup stores the name trimmed and lowercased.
            let token = match state
                .db
                .get_user_by_username(&username.trim().to_lowercase())
            {
                Ok(Some(admin)) => {
                    issue_session(&state, &admin, REMEMBER_ME_TTL_SECS).unwrap_or_default()
                }
                _ => String::new(),
            };
            setup_res.token.clone_from(&token);

            let cookie_header = format!(
                "session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={REMEMBER_ME_TTL_SECS}"
            );
            let mut headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&cookie_header) {
                headers.insert(SET_COOKIE, v);
            }

            (
                StatusCode::OK,
                headers,
                Json(HttpDataResponse { data: setup_res }),
            )
                .into_response()
        }
        ApiResponse::Rejected { error } => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
        ApiResponse::NotFound { error } => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
        ApiResponse::Unavailable { error } => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
        ApiResponse::Error { error } => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Unexpected setup response" })),
        )
            .into_response(),
    }
}

async fn handle_log_level(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_log_level(), LogLevel)
}

/// `trace` floods the journal and wears a small board's storage: only an admin turns it on,
/// and the handler refuses it without a time limit. Without users (no authentication) there is
/// no caller to judge.
async fn handle_set_log_level(
    State(state): State<AppState>,
    user: Option<Extension<AuthenticatedUser>>,
    Json(req): Json<SetLogLevelRequest>,
) -> Response {
    let trace = req
        .filter
        .as_ref()
        .is_some_and(|f| f.max_level() == LogLevel::Trace);
    if trace
        && let Some(Extension(user)) = &user
        && !authz::grants(user, Permission::Admin)
    {
        return HttpError::Forbidden("Only an admin can turn on trace logging".into())
            .into_response();
    }
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_set_log_level(req), LogLevel)
}
