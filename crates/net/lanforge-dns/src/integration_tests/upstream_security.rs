//! What an upstream answer or certificate is checked against.
//!
//! Plain UDP (RFC 5452): the source port of an upstream is fixed for its lifetime, so the query
//! ID must be unpredictable (§4.3), and an answer is accepted only when it repeats the question
//! asked (§9.1). Sequential IDs made a spoofed answer a matter of counting.
//!
//! Encrypted upstreams: without a TLS name (`tls://1.1.1.1`) the certificate must be checked
//! against the address itself (RFC 8310 §8.2, an IP SAN) and no SNI sent (RFC 6066 §3: no IP
//! literals); with one (`tls://name@ip`) that name is the SNI. A built-in fallback name made
//! every IP-only `DoT`/`DoQ` upstream fail its handshake.

use super::common::{DnsPacketBuilder, bounded};
use crate::resolver::UpstreamManager;
use crate::resolver::recursive::DnsCache;
use lanforge_dns_wire::{WireHeader, WireQuestion};
use lanforge_types::network::dns::DnsRecordType;
use lanforge_types::network::dns::upstream::{UpstreamProtocol, UpstreamTarget};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn manager(addr: SocketAddr) -> Arc<UpstreamManager> {
    let target = UpstreamTarget::at(addr, UpstreamProtocol::Udp, None);
    UpstreamManager::new(&target, addr, Arc::new(DnsCache::new(100, 30, None)))
        .await
        .expect("manager")
}

/// `query` turned into its (empty) answer.
fn answer(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] |= 0x80; // QR
    resp
}

fn query(name: &str) -> Vec<u8> {
    DnsPacketBuilder::query(name, DnsRecordType::A).build_bytes()
}

fn qname(msg: &[u8]) -> Vec<u8> {
    WireQuestion::parse(msg)
        .expect("question")
        .qname_raw()
        .to_vec()
}

#[tokio::test]
async fn upstream_query_ids_are_not_sequential() {
    const QUERIES: usize = 32;
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = upstream.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let mut ids = Vec::with_capacity(QUERIES);
        for _ in 0..QUERIES {
            let (len, from) = upstream.recv_from(&mut buf).await.expect("recv");
            ids.push(WireHeader::parse(&buf[..len]).expect("header").id());
            upstream
                .send_to(&answer(&buf[..len]), from)
                .await
                .expect("send");
        }
        ids
    });

    let mgr = manager(addr).await;
    for i in 0..QUERIES {
        timeout(
            Duration::from_secs(5),
            mgr.forward(&query(&format!("q{i}.example"))),
        )
        .await
        .expect("answered in time")
        .expect("answered");
    }
    let ids = bounded(server).await.expect("server");
    let steps = ids
        .windows(2)
        .filter(|w| w[1].wrapping_sub(w[0]) == 1)
        .count();
    // Random IDs make a +1 step a 1-in-65536 event.
    assert!(steps < 2, "IDs follow each other: {ids:?}");
}

#[tokio::test]
async fn answer_to_another_question_is_ignored() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = upstream.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, from) = upstream.recv_from(&mut buf).await.expect("recv");
        let real = &buf[..len];
        // An off-path guess that got port and ID right, for another name, arrives first.
        let mut forged = answer(&query("evil.example"));
        forged[..2].copy_from_slice(&real[..2]);
        upstream.send_to(&forged, from).await.expect("send forged");
        upstream
            .send_to(&answer(real), from)
            .await
            .expect("send real");
    });

    let mgr = manager(addr).await;
    let (resp, _, _) = timeout(Duration::from_secs(5), mgr.forward(&query("good.example")))
        .await
        .expect("answered in time")
        .expect("answered");
    assert_eq!(qname(&resp), qname(&query("good.example")));
}

#[tokio::test]
async fn answer_with_the_name_in_another_case_is_accepted() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = upstream.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, from) = upstream.recv_from(&mut buf).await.expect("recv");
        let mut resp = answer(&buf[..len]);
        resp[13..17].make_ascii_uppercase(); // "good" → "GOOD"
        upstream.send_to(&resp, from).await.expect("send");
    });

    let mgr = manager(addr).await;
    timeout(Duration::from_secs(5), mgr.forward(&query("good.example")))
        .await
        .expect("answered in time")
        .expect("answered");
}

#[cfg(any(feature = "dot", feature = "doq"))]
mod encrypted_name {
    use super::{
        Arc, DnsCache, DnsPacketBuilder, DnsRecordType, Duration, SocketAddr, UpstreamManager,
        UpstreamTarget, timeout,
    };
    use tokio::sync::oneshot;

    /// Forwards one query to `target` (served at `addr`) and returns the SNI the server saw.
    async fn forward_and_capture(
        target: &str,
        addr: SocketAddr,
        seen: oneshot::Receiver<Option<String>>,
    ) -> Option<String> {
        let target: UpstreamTarget = target.parse().expect("target");
        let cache = Arc::new(DnsCache::new(100, 30, None));
        let mgr = UpstreamManager::new(&target, addr, cache)
            .await
            .expect("manager");
        let query = DnsPacketBuilder::query("example.com", DnsRecordType::A).build_bytes();
        // The test server never completes the handshake: the query itself fails.
        let _ = timeout(Duration::from_secs(3), mgr.forward(&query)).await;
        timeout(Duration::from_secs(5), seen)
            .await
            .expect("the client reached the server")
            .expect("server reported")
    }

    #[cfg(feature = "dot")]
    mod dot {
        use super::forward_and_capture;
        use rustls::server::Acceptor;
        use std::net::{Ipv4Addr, SocketAddr};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;
        use tokio_rustls::LazyConfigAcceptor;

        /// A TCP listener that reads one `ClientHello` and reports its SNI.
        async fn hello_server() -> (SocketAddr, oneshot::Receiver<Option<String>>) {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let (tx, rx) = oneshot::channel();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                let start = LazyConfigAcceptor::new(Acceptor::default(), stream)
                    .await
                    .expect("client hello");
                let _ = tx.send(start.client_hello().server_name().map(str::to_string));
            });
            (addr, rx)
        }

        #[tokio::test]
        async fn ip_only_target_sends_no_foreign_name() {
            let (addr, seen) = hello_server().await;
            let sni = forward_and_capture(&format!("tls://{addr}"), addr, seen).await;
            assert_eq!(sni, None, "verified against the address, no SNI");
        }

        #[tokio::test]
        async fn tls_name_is_the_sni() {
            let (addr, seen) = hello_server().await;
            let sni = forward_and_capture(&format!("tls://dot.example@{addr}"), addr, seen).await;
            assert_eq!(sni.as_deref(), Some("dot.example"));
        }
    }

    #[cfg(feature = "doq")]
    mod doq {
        use super::forward_and_capture;
        use crate::integration_tests::common::tls::self_signed;
        use lanforge_crypto::tls::load_tls_config;
        use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use tokio::sync::oneshot;

        /// A `DoQ` endpoint that reports the SNI of the first handshake.
        fn hello_server() -> (quinn::Endpoint, oneshot::Receiver<Option<String>>) {
            let cert = self_signed();
            let mut tls = load_tls_config(&cert.cert_pem, &cert.key_pem).expect("server tls");
            tls.alpn_protocols = vec![b"doq".to_vec()];
            let server = quinn::ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(tls).expect("quic server"),
            ));
            let endpoint =
                quinn::Endpoint::server(server, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .expect("bind");
            let accept = endpoint.clone();
            let (tx, rx) = oneshot::channel();
            tokio::spawn(async move {
                let mut connecting = accept
                    .accept()
                    .await
                    .expect("incoming")
                    .accept()
                    .expect("connecting");
                let data = connecting.handshake_data().await.expect("handshake data");
                let data = data.downcast::<HandshakeData>().expect("rustls data");
                let _ = tx.send(data.server_name);
            });
            (endpoint, rx)
        }

        #[tokio::test]
        async fn ip_only_target_sends_no_foreign_name() {
            let (server, seen) = hello_server();
            let addr = server.local_addr().expect("addr");
            let sni = forward_and_capture(&format!("quic://{addr}"), addr, seen).await;
            assert_eq!(sni, None, "verified against the address, no SNI");
        }

        #[tokio::test]
        async fn tls_name_is_the_sni() {
            let (server, seen) = hello_server();
            let addr = server.local_addr().expect("addr");
            let sni = forward_and_capture(&format!("quic://doq.example@{addr}"), addr, seen).await;
            assert_eq!(sni.as_deref(), Some("doq.example"));
        }
    }
}
