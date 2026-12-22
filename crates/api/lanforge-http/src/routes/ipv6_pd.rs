use axum::{Json, Router, extract::State, response::IntoResponse, routing::get};
use lanforge_types::network::ipv6_pd::Ipv6PdConfig;

use crate::routes::create_client_ctx;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/", get(handle_get).post(handle_update))
}

async fn handle_get(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_ipv6_pd().await, Ipv6Pd)
}

async fn handle_update(
    State(state): State<AppState>,
    Json(config): Json<Ipv6PdConfig>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_update_ipv6_pd(config).await, Success)
}
