//! Transfers follow the live `[tftp]` section and the TFTP RFCs (1350, 2347, 2348, 2349).

use crate::TftpService;
use crate::config::TftpConfig;
use lanforge_core::bus::{EventBus, LanforgeEvent, SystemEvent};
use lanforge_core::context::state::State;
use lanforge_core::context::{ConfigPatch, LanforgeContext};
use lanforge_core::error::CoreError;
use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
use lanforge_types::network::dhcp::TftpOptions;
use lanforge_types::system::ServiceId;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

struct Server {
    ctx: LanforgeContext,
    addr: SocketAddr,
    cmd_tx: mpsc::Sender<ServiceCommand>,
    serve: JoinHandle<Result<(), CoreError>>,
}

impl Server {
    /// A service built with the boot-time `boot` config while the live section says `live`, as
    /// the supervisor's factory does.
    async fn start(boot: TftpConfig, live: TftpOptions) -> Self {
        let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
        ctx.register_service(ServiceId::Tftp, "TFTP Server", &[], None);
        ctx.apply_config(ConfigPatch::default().with_tftp(live));
        let mut service = TftpService::new(ctx.clone(), boot);
        let probe = service.clone();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let h = ServiceHandle::with_command_channel(ServiceId::Tftp, ctx.clone(), cmd_rx);
        let serving = ctx.clone();
        let serve = tokio::spawn(async move { service.serve(&serving, &h).await });
        let addr = timeout(Duration::from_secs(2), async {
            loop {
                if let Some(bound) = probe.bound_addr() {
                    return bound;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("TFTP bound")
        .parse()
        .unwrap();
        Self {
            ctx,
            addr,
            cmd_tx,
            serve,
        }
    }

    async fn stop(self) {
        self.cmd_tx.send(ServiceCommand::Stop).await.unwrap();
        timeout(Duration::from_secs(2), self.serve)
            .await
            .expect("serve returns on Stop")
            .unwrap()
            .unwrap();
    }
}

fn live(root: &Path) -> TftpOptions {
    TftpOptions {
        enabled: true,
        listen_addr: "127.0.0.1:0".into(),
        root_dir: root.to_string_lossy().into_owned(),
        block_size: 512,
        timeout: 1,
        max_retries: 2,
    }
}

fn rrq(file: &str, options: &[(&str, &str)]) -> Vec<u8> {
    let mut p = vec![0, 1];
    for part in [file, "octet"]
        .into_iter()
        .chain(options.iter().flat_map(|(k, v)| [*k, *v]))
    {
        p.extend_from_slice(part.as_bytes());
        p.push(0);
    }
    p
}

async fn recv(client: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    let (n, from) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .expect("a reply")
        .unwrap();
    (buf[..n].to_vec(), from)
}

/// The service served the config read at boot (the factory's copy), so a TFTP enabled or
/// changed later through the API served the wrong root; and an in-place change (`Hot`) updated
/// only the service's own copy, never the one the transfers read. A lagged system bus ended
/// the service.
#[tokio::test]
async fn transfers_follow_the_live_section() {
    let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
    fs::write(dirs[1].path().join("live.bin"), b"live").unwrap();
    fs::write(dirs[2].path().join("moved.bin"), b"moved").unwrap();
    let boot = TftpConfig {
        enabled: true,
        listen: "127.0.0.1:0".parse().unwrap(),
        root_dir: dirs[0].path().to_path_buf(),
        ..TftpConfig::default()
    };
    let server = Server::start(boot, live(dirs[1].path())).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    client
        .send_to(&rrq("live.bin", &[]), server.addr)
        .await
        .unwrap();
    let (data, _) = recv(&client).await;
    assert_eq!(data, b"\x00\x03\x00\x01live", "served from the live root");

    server
        .ctx
        .apply_config(ConfigPatch::default().with_tftp(live(dirs[2].path())));
    sleep(Duration::from_millis(50)).await;
    // Far beyond the system topic's capacity, without yielding: the service's receiver lags,
    // which used to stop the server.
    for _ in 0..1000 {
        let _ = server
            .ctx
            .bus_ref()
            .publish(LanforgeEvent::System(SystemEvent::ServiceReady {
                id: ServiceId::Dns,
            }));
    }
    sleep(Duration::from_millis(50)).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&rrq("moved.bin", &[]), server.addr)
        .await
        .unwrap();
    let (data, _) = recv(&client).await;
    assert_eq!(
        data, b"\x00\x03\x00\x01moved",
        "a changed root reaches the next request"
    );

    server.stop().await;
}
