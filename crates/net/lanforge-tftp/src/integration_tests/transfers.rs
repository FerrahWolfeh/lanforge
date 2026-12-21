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

/// Reads a file's first DATA block, acknowledging an OACK first; returns the OACK's options.
async fn first_block(server: SocketAddr, options: &[(&str, &str)]) -> (Option<Vec<u8>>, Vec<u8>) {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&rrq("big.bin", options), server)
        .await
        .unwrap();
    let (mut reply, from) = recv(&client).await;
    let mut oack = None;
    if reply[..2] == [0, 6] {
        oack = Some(reply[2..].to_vec());
        client.send_to(&[0, 4, 0, 0], from).await.unwrap();
        reply = recv(&client).await.0;
    }
    assert_eq!(reply[..4], [0, 3, 0, 1], "DATA block 1: {reply:?}");
    (oack, reply[4..].to_vec())
}

/// RFC 1350 transfers use 512-octet blocks; RFC 2348 lets a client negotiate another size, which
/// the server may lower, never raise. A client without the option got `block_size` blocks, one
/// asking for 256 got 512, and `block_size = 0` sent empty blocks forever.
#[tokio::test]
async fn block_size_negotiation_follows_rfc_2348() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("big.bin"), vec![7u8; 3000]).unwrap();
    let mut opts = live(root.path());
    opts.block_size = 1024;
    let server = Server::start(TftpConfig::default(), opts.clone()).await;

    let (oack, data) = first_block(server.addr, &[]).await;
    assert_eq!(
        (oack, data.len()),
        (None, 512),
        "no option: RFC 1350 blocks"
    );

    for (asked, granted) in [("256", 256), ("4000", 1024)] {
        let (oack, data) = first_block(server.addr, &[("blksize", asked)]).await;
        assert_eq!(oack.unwrap(), format!("blksize\0{granted}\0").into_bytes());
        assert_eq!(data.len(), granted, "blksize {asked}");
    }
    // Outside RFC 2348's range: the option is left out of the OACK.
    let (oack, data) = first_block(server.addr, &[("blksize", "4")]).await;
    assert_eq!((oack, data.len()), (None, 512));

    opts.block_size = 0;
    server
        .ctx
        .apply_config(ConfigPatch::default().with_tftp(opts));
    sleep(Duration::from_millis(50)).await;
    let (_, data) = first_block(server.addr, &[]).await;
    assert_eq!(data.len(), 512, "block_size = 0 still sends whole blocks");

    server.stop().await;
}

async fn silent(socket: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = [0u8; 2048];
    timeout(wait, socket.recv_from(&mut buf))
        .await
        .ok()
        .map(|r| buf[..r.unwrap().0].to_vec())
}

/// A transfer resends a block only on a timeout, and only to its own peer:
/// - a duplicate ACK made it resend at once, doubling every later block (the Sorcerer's
///   Apprentice, RFC 1123 §4.2.3.1);
/// - any port's ACK counted, with no error 5 to the stranger (RFC 1350 §4);
/// - the client's ERROR was ignored and the block resent until the retries ran out;
/// - an ERROR sent to the server port was answered with another.
#[tokio::test]
async fn a_transfer_answers_only_its_peer_and_its_timeouts() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("big.bin"), vec![7u8; 3000]).unwrap();
    let server = Server::start(TftpConfig::default(), live(root.path())).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&rrq("big.bin", &[]), server.addr)
        .await
        .unwrap();
    let (data, session) = recv(&client).await;
    assert_eq!(data[..4], [0, 3, 0, 1]);

    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger.send_to(&[0, 4, 0, 1], session).await.unwrap();
    let (error, _) = recv(&stranger).await;
    assert_eq!(error[..4], [0, 5, 0, 5], "unknown transfer ID");

    client.send_to(&[0, 4, 0, 1], session).await.unwrap();
    let (data, _) = recv(&client).await;
    assert_eq!(
        data[..4],
        [0, 3, 0, 2],
        "the peer's ACK moves the transfer on"
    );
    client.send_to(&[0, 4, 0, 1], session).await.unwrap();
    assert_eq!(
        silent(&client, Duration::from_millis(300)).await,
        None,
        "a duplicate ACK is not answered"
    );
    let (data, _) = recv(&client).await;
    assert_eq!(data[..4], [0, 3, 0, 2], "the timeout resends");

    client
        .send_to(b"\x00\x05\x00\x00stop\x00", session)
        .await
        .unwrap();
    assert_eq!(
        silent(&client, Duration::from_millis(1500)).await,
        None,
        "the client's ERROR ends the transfer"
    );

    client
        .send_to(b"\x00\x02x\x00octet\x00", server.addr)
        .await
        .unwrap();
    let (error, _) = recv(&client).await;
    assert_eq!(error[..4], [0, 5, 0, 4], "a write request is refused");
    client
        .send_to(b"\x00\x05\x00\x00bye\x00", server.addr)
        .await
        .unwrap();
    assert_eq!(
        silent(&client, Duration::from_millis(300)).await,
        None,
        "an ERROR is never answered"
    );

    server.stop().await;
}
