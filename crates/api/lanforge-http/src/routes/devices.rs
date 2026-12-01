use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post, put},
};
use lanforge_api::api::{HttpPaginatedResponse, Response, group_devices};
use lanforge_types::identifiers::MacAddr;
use serde::Deserialize;
use std::net::IpAddr;
use ts_rs::TS;

use crate::routes::{create_client_ctx, failure_to_http};
use crate::server::AppState;

#[derive(Debug, Deserialize)]
pub struct DeviceListQuery {
    pub filter: Option<String>,
    pub sort: Option<String>,
    pub vendor: Option<String>,
    pub method: Option<String>,
    pub format: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub grouped: Option<bool>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(handle_list_devices))
        .route("/transient", get(handle_transient_devices))
        .route("/{target}", get(handle_whois).delete(handle_purge))
        .route("/{target}/wol", post(handle_wake))
        .route("/{mac}/dns", get(handle_device_dns))
        .route("/{mac}/rules", get(handle_device_rules))
        .route("/{mac}/linked", put(handle_linked_set))
}

async fn handle_list_devices(
    State(state): State<AppState>,
    Query(params): Query<DeviceListQuery>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    let res = ctx
        .handle_devices(
            params.filter,
            params.vendor,
            params.method.or(params.sort),
            params.format,
            params.limit,
            params.offset,
        )
        .await;

    match res {
        Response::Devices(devices_resp) => {
            if params.grouped.unwrap_or(false) {
                (
                    StatusCode::OK,
                    Json(HttpPaginatedResponse {
                        data: group_devices(&devices_resp.devices),
                        meta: devices_resp.meta,
                    }),
                )
                    .into_response()
            } else {
                (
                    StatusCode::OK,
                    Json(HttpPaginatedResponse {
                        data: devices_resp.devices,
                        meta: devices_resp.meta,
                    }),
                )
                    .into_response()
            }
        }
        other => failure_to_http(other),
    }
}

async fn handle_wake(
    State(state): State<AppState>,
    Path(target): Path<String>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_wol(target).await, Success => NoContent)
}

async fn handle_whois(
    State(state): State<AppState>,
    Path(target): Path<String>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_whois(target).await, Whois)
}

async fn handle_device_dns(
    State(state): State<AppState>,
    Path(mac): Path<MacAddr>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_device_dns(mac).await, DeviceDns)
}

async fn handle_device_rules(
    State(state): State<AppState>,
    Path(mac): Path<MacAddr>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_device_rules(mac).await, DeviceRules)
}

async fn handle_purge(
    State(state): State<AppState>,
    Path(target): Path<MacAddr>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_purge(target).await, Success => NoContent)
}

async fn handle_transient_devices(State(state): State<AppState>) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(ctx.handle_transient_host_list().await, TransientHosts)
}

#[derive(Debug, Deserialize, TS)]
#[ts(optional_fields = nullable)]
pub struct LinkedAddressesRequest {
    pub addresses: Vec<IpAddr>,
}

async fn handle_linked_set(
    State(state): State<AppState>,
    Path(mac): Path<MacAddr>,
    Json(payload): Json<LinkedAddressesRequest>,
) -> impl IntoResponse {
    let ctx = create_client_ctx(&state);
    crate::http_response!(
        ctx.handle_device_linked_addresses_set(mac, payload.addresses)
            .await,
        Success => NoContent
    )
}
