use axum::{
    Json, Router,
    extract::{Query, State},
    http::header,
    response::IntoResponse,
    routing::{get, post},
};
use lanforge_api::api::Response;
use lanforge_types::network::firewall::{FirewallCommitRequest, FirewallConfig, RulesetFormat};
use serde::Deserialize;
use ts_rs::TS;

use crate::routes::{create_client_ctx, failure_to_http};
use crate::server::AppState;

#[derive(Deserialize, TS)]
#[ts(optional_fields = nullable)]
pub struct TxPayload {
    pub tx_id: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RulesetQuery {
    pub format: RulesetFormat,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/status", get(handle_status))
        .route("/config", get(handle_get_config).post(handle_update_config))
        .route("/reload", post(handle_reload))
        .route("/ruleset", get(handle_ruleset))
        .route("/propose", post(handle_propose))
        .route("/commit", post(handle_commit))
        .route("/confirm", post(handle_confirm))
        .route("/abort", post(handle_abort))
}

async fn handle_status(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_firewall_status().await, FirewallStatus)
}

async fn handle_get_config(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_firewall_config().await, FirewallConfig)
}

async fn handle_update_config(
    State(state): State<AppState>,
    Json(config): Json<FirewallConfig>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_update_firewall_config(config).await, Success)
}

async fn handle_reload(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_firewall_reload().await, Success)
}

async fn handle_ruleset(
    State(state): State<AppState>,
    Query(q): Query<RulesetQuery>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    // As `nft` printed it, not wrapped: `curl .../ruleset > before.nft` diffs as is.
    match ctx.handle_firewall_ruleset(q.format).await {
        Response::FirewallRuleset(ruleset) => {
            let content_type = match q.format {
                RulesetFormat::Nft => "text/plain; charset=utf-8",
                RulesetFormat::Json => "application/json",
            };
            ([(header::CONTENT_TYPE, content_type)], ruleset).into_response()
        }
        other => failure_to_http(other),
    }
}

async fn handle_propose(
    State(state): State<AppState>,
    Json(candidate): Json<FirewallConfig>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(
        ctx.handle_firewall_propose(candidate).await,
        FirewallValidation
    )
}

async fn handle_commit(
    State(state): State<AppState>,
    Json(req): Json<FirewallCommitRequest>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_firewall_commit(req).await, FirewallCommit)
}

async fn handle_confirm(
    State(state): State<AppState>,
    Json(payload): Json<TxPayload>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_firewall_confirm(payload.tx_id).await, Success)
}

async fn handle_abort(
    State(state): State<AppState>,
    Json(payload): Json<TxPayload>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_firewall_abort(payload.tx_id).await, Success)
}
