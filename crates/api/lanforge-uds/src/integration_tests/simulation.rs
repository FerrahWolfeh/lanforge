#[cfg(unix)]
use std::fs::metadata;
use std::sync::Arc;
use std::time::Duration;

use crate::config::ApiConfig;
use crate::server::ControlService;
use lanforge_api::rpc::{RpcRequest, RpcResponse};
use lanforge_core::bus::{EventBus, LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_types::system::ServiceId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

async fn init_test_context() -> LanforgeContext {
    let bus = Arc::new(EventBus::new());
    let table = State::new();
    LanforgeContext::new(bus, table, None)
}

#[tokio::test]
async fn dns_uds_simulation_basic() {
    let ctx = init_test_context().await;
    // A per-test directory: a fixed /tmp path collided between concurrent test runs.
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("control.sock");

    // 1. Setup config
    let api_cfg = ApiConfig {
        enabled: true,
        socket_path: socket_path.display().to_string(),
    };
    let cfg = Arc::new(api_cfg);

    // 2. Spawn UDS server control service
    let mut service = ControlService::new(cfg, ctx.clone());
    let ctrl = ServiceHandle::new(ServiceId::Uds, ctx.clone());
    let ctx_service = ctx.clone();

    let mut rx = ctx.bus().subscribe();

    let serve_handle = tokio::spawn(async move {
        service
            .serve(&ctx_service, &ctrl)
            .await
            .expect("Control API service failed");
    });

    // Wait for ServiceReady
    loop {
        let event = rx.recv().await.expect("Bus closed");
        if let LanforgeEvent::System(SystemEvent::ServiceReady { id }) = event.event
            && id == ServiceId::Uds
        {
            break;
        }
    }

    // 3. Verify permissions of the socket file (Unix only)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let md = metadata(&socket_path).expect("Socket file should exist");
        let mode = md.permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
    }

    // 4. Connect to socket and query
    let mut client = UnixStream::connect(&socket_path)
        .await
        .expect("Failed to connect to UDS");

    let req = RpcRequest::Status {};
    let payload = postcard::to_stdvec(&req).unwrap();
    let len = payload.len() as u32;
    client.write_all(&len.to_be_bytes()).await.unwrap();
    client.write_all(&payload).await.unwrap();
    client.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    client.read_exact(&mut len_buf).await.unwrap();
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    let mut resp_buf = vec![0u8; resp_len];
    client.read_exact(&mut resp_buf).await.unwrap();

    let resp: RpcResponse = postcard::from_bytes(&resp_buf).unwrap();
    assert!(matches!(resp, RpcResponse::Status(_)));

    // Cleanup
    drop(client);
    ctx.terminate();
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::System(SystemEvent::Shutdown));
    timeout(Duration::from_secs(2), serve_handle)
        .await
        .expect("serve exits on shutdown")
        .expect("join");
}
