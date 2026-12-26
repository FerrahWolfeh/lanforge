use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use lanforge_api::api::{BackupBundle, HttpDataResponse, SetLogLevelRequest, SystemConfigExport};
use lanforge_api_dispatch::ClientContext;
use lanforge_types::logging::LogLevel;
use lanforge_types::system::ServiceAction;
use serde::Deserialize;
use ts_rs::TS;

use crate::auth::AuthenticatedUser;
use crate::authz::{self, Permission};
use crate::error::HttpError;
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
        .route("/service_banners", get(handle_service_banners))
        .route("/interfaces", get(handle_interfaces))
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

async fn handle_interfaces(State(state): State<AppState>) -> impl IntoResponse {
    Json(HttpDataResponse {
        data: create_client_ctx(&state).network_interfaces(),
    })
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
