//! A stopped TFTP server releases its port even with a transfer in flight, and its banner shows
//! the serving instance's socket counters until the service goes inactive.

use crate::TftpService;
use crate::config::TftpConfig;
use lanforge_core::bus::EventBus;
use lanforge_core::context::state::State;
use lanforge_core::context::{ConfigPatch, LanforgeContext};
use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
use lanforge_types::network::dhcp::TftpOptions;
use lanforge_types::system::{ServiceId, ServiceState};
use std::fs;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

/// Each request ran in a detached task holding a clone of the listening socket for the whole
/// transfer (retries included): after a stop the port stayed bound, and the restart failed with
/// "address in use" until the client gave up. The banner must count the serving sockets (the
/// old banner read a registration-time instance that never bound anything) and drop them once
/// the service is inactive.
#[tokio::test]
async fn stop_releases_the_port_and_the_banner_counts_the_serving_sockets() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("boot.bin"), vec![0xAB; 4096]).unwrap();
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    ctx.register_service(ServiceId::Tftp, "TFTP Server", &[], None);
    let cfg = TftpConfig {
        enabled: true,
        listen: "127.0.0.1:0".parse().unwrap(),
        root_dir: root.path().to_path_buf(),
        block_size: 512,
        timeout: 2,
        max_retries: 5,
    };
    // The live section is what the service serves.
    ctx.apply_config(ConfigPatch::default().with_tftp(TftpOptions {
        enabled: true,
        listen_addr: "127.0.0.1:0".into(),
        root_dir: cfg.root_dir.to_string_lossy().into_owned(),
        block_size: cfg.block_size,
        timeout: cfg.timeout,
        max_retries: cfg.max_retries,
    }));
    let mut service = TftpService::new(ctx.clone(), cfg);
    let probe = service.clone();
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let h = ServiceHandle::with_command_channel(ServiceId::Tftp, ctx.clone(), cmd_rx);
    let serving = ctx.clone();
    let serve = tokio::spawn(async move { service.serve(&serving, &h).await });

    let server: SocketAddr = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(bound) = probe.bound_addr() {
                return bound;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("TFTP bound")
    .parse()
    .unwrap();

    // Read request, first block received, never acknowledged: the transfer keeps retrying.
    let request = b"\x00\x01boot.bin\x00octet\x00";
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    timeout(Duration::from_secs(2), client.send_to(request, server))
        .await
        .expect("request sent")
        .unwrap();
    let mut buf = [0u8; 516];
    let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("first block")
        .unwrap();
    assert_eq!(&buf[..4], b"\x00\x03\x00\x01", "DATA block 1 ({n} bytes)");

    let transport = |ctx: &LanforgeContext| {
        ctx.service_banners()
            .into_iter()
            .find(|b| b.id == ServiceId::Tftp)
            .unwrap()
            .transport
    };
    let counters = transport(&ctx).expect("the serving instance registered its sockets");
    assert!(counters.rx_packets >= 1, "{counters:?}");
    assert!(counters.rx_bytes >= request.len() as u64, "{counters:?}");

    timeout(Duration::from_secs(2), cmd_tx.send(ServiceCommand::Stop))
        .await
        .expect("command sent")
        .expect("alive");
    timeout(Duration::from_secs(2), serve)
        .await
        .expect("serve returns on Stop")
        .expect("join")
        .expect("serve ok");

    let rebind = StdUdpSocket::bind(server);
    assert!(rebind.is_ok(), "{server} still held: {:?}", rebind.err());

    ctx.set_service_state(ServiceId::Tftp, ServiceState::Inactive);
    assert_eq!(transport(&ctx), None);
}
