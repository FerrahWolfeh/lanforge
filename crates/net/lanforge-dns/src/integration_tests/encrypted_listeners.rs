//! Encrypted listeners, `DoT` (RFC 7858) and `DoQ` (RFC 9250): they answer, own their
//! connections, and drop silent clients.
//!
//! Regressions: connections ran as detached tasks (they outlived a stop of the service and kept
//! the port), the TLS handshake and the query body had no timeout (a client that went quiet held
//! a task and a descriptor forever), an accept error retried without a pause, and `DoQ` queries
//! and answers were sent without the 2-byte length prefix of RFC 9250 §4.2.

#[cfg(feature = "dot")]
mod dot {
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::common::tls::{
        NAS_IP, RunningDns, SelfSigned, client_config, nas_query, self_signed,
    };
    use super::super::common::{bounded, extract_a, parse_response};
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream;

    async fn connect(dns: &RunningDns, cert: &SelfSigned) -> TlsStream<TcpStream> {
        let connector = TlsConnector::from(Arc::new(client_config(cert, b"")));
        let tcp = bounded(TcpStream::connect(dns.dot))
            .await
            .expect("DoT port open");
        bounded(connector.connect(ServerName::try_from("localhost").expect("name"), tcp))
            .await
            .expect("TLS handshake")
    }

    async fn ask(stream: &mut TlsStream<TcpStream>, query: &[u8]) -> Vec<u8> {
        let len = u16::try_from(query.len())
            .expect("small query")
            .to_be_bytes();
        bounded(stream.write_all(&len)).await.expect("write");
        bounded(stream.write_all(query)).await.expect("write");
        let mut len_buf = [0u8; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut len_buf))
            .await
            .expect("answer in time")
            .expect("read");
        let mut resp = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        bounded(stream.read_exact(&mut resp)).await.expect("read");
        resp
    }

    /// `true` once the server closed the connection (EOF or reset) within `within`.
    async fn closed_within<S: AsyncReadExt + Unpin>(stream: &mut S, within: Duration) -> bool {
        let mut byte = [0u8; 1];
        matches!(
            timeout(within, stream.read(&mut byte)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    #[tokio::test]
    async fn stop_closes_open_dot_sessions() {
        let cert = self_signed();
        let dns = RunningDns::start(&cert).await;

        let mut session = connect(&dns, &cert).await;
        let resp = ask(&mut session, &nas_query(0x4242)).await;
        let msg = parse_response(&resp).expect("valid answer");
        assert_eq!(msg.header.id, 0x4242);
        assert_eq!(extract_a(&msg), vec![NAS_IP]);

        // The session stays open; stopping DNS must end it now, not at the client's idle timeout.
        dns.stop().await;
        assert!(
            closed_within(&mut session, Duration::from_secs(1)).await,
            "a DoT session outlived the stopped service"
        );
    }

    #[tokio::test]
    async fn dot_closes_clients_that_go_quiet() {
        let cert = self_signed();
        let dns = RunningDns::start(&cert).await;

        // Never starts the TLS handshake.
        let mut silent = bounded(TcpStream::connect(dns.dot))
            .await
            .expect("DoT port open");
        // Sends a length prefix, then never the query.
        let mut stalled = connect(&dns, &cert).await;
        bounded(stalled.write_all(&[0, 40])).await.expect("write");
        bounded(stalled.flush()).await.expect("flush");

        // The idle bound is 300 ms under test; both checks run concurrently.
        let bound = Duration::from_secs(3);
        let (silent_closed, stalled_closed) = tokio::join!(
            closed_within(&mut silent, bound),
            closed_within(&mut stalled, bound)
        );
        assert!(
            silent_closed,
            "a client that never sent a ClientHello was kept open"
        );
        assert!(stalled_closed, "a client stuck mid-query was kept open");

        dns.stop().await;
    }
}

#[cfg(feature = "doq")]
mod doq {
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::common::tls::{
        NAS_IP, RunningDns, SelfSigned, client_config, nas_query, self_signed,
    };
    use super::super::common::{bounded, extract_a, parse_response};
    use futures::future::join_all;
    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{ClientConfig, Connection, Endpoint};
    use tokio::time::timeout;

    async fn connect(addr: SocketAddr, cert: &SelfSigned) -> (Endpoint, Connection) {
        let crypto = QuicClientConfig::try_from(client_config(cert, b"doq")).expect("quic crypto");
        let mut endpoint =
            Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("client endpoint");
        endpoint.set_default_client_config(ClientConfig::new(Arc::new(crypto)));
        let conn = timeout(
            Duration::from_secs(2),
            endpoint.connect(addr, "localhost").expect("connect"),
        )
        .await
        .expect("handshake in time")
        .expect("handshake");
        (endpoint, conn)
    }

    /// Sends `bytes` on a new stream, then FIN; returns everything the server sent back.
    async fn exchange(conn: &Connection, bytes: &[u8]) -> Vec<u8> {
        let (mut send, mut recv) = bounded(conn.open_bi()).await.expect("stream");
        bounded(send.write_all(bytes)).await.expect("write");
        send.finish().expect("finish");
        timeout(Duration::from_secs(2), recv.read_to_end(65_537))
            .await
            .expect("answer in time")
            .unwrap_or_default()
    }

    fn framed(message: &[u8]) -> Vec<u8> {
        let mut out = u16::try_from(message.len())
            .expect("small")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(message);
        out
    }

    #[tokio::test]
    async fn doq_answers_length_prefixed_queries() {
        let cert = self_signed();
        let dns = RunningDns::start(&cert).await;
        let (_endpoint, conn) = connect(dns.doq, &cert).await;

        // RFC 9250 §4.2: Message ID 0, 2-byte length prefix, one query per stream.
        let resp = exchange(&conn, &framed(&nas_query(0))).await;
        let (prefix, message) = resp.split_first_chunk::<2>().expect("framed answer");
        assert_eq!(
            usize::from(u16::from_be_bytes(*prefix)),
            message.len(),
            "answer must carry its length prefix"
        );
        let msg = parse_response(message).expect("valid answer");
        assert_eq!(msg.header.id, 0);
        assert_eq!(extract_a(&msg), vec![NAS_IP]);

        // Several streams on the same connection, concurrently.
        let query = framed(&nas_query(0));
        let answers = join_all((0..8).map(|_| exchange(&conn, &query))).await;
        assert!(
            answers.iter().all(|a| a.len() > 2),
            "every stream is answered"
        );

        dns.stop().await;
    }

    #[tokio::test]
    async fn doq_rejects_unframed_and_mismatched_streams() {
        let cert = self_signed();
        let dns = RunningDns::start(&cert).await;
        let (_endpoint, conn) = connect(dns.doq, &cert).await;

        // A bare message (the old non-RFC form) and a prefix that lies about the length.
        assert!(exchange(&conn, &nas_query(0)).await.is_empty());
        let mut lying = framed(&nas_query(0));
        lying[1] += 1;
        assert!(exchange(&conn, &lying).await.is_empty());

        // The connection survives a bad stream.
        assert!(exchange(&conn, &framed(&nas_query(0))).await.len() > 2);

        dns.stop().await;
    }

    #[tokio::test]
    async fn stop_closes_doq_connections_and_frees_the_port() {
        let cert = self_signed();
        let dns = RunningDns::start(&cert).await;
        let doq = dns.doq;
        let (_endpoint, conn) = connect(doq, &cert).await;
        assert!(exchange(&conn, &framed(&nas_query(0))).await.len() > 2);

        dns.stop().await;
        assert!(
            timeout(Duration::from_secs(1), conn.closed()).await.is_ok(),
            "a DoQ connection outlived the stopped service"
        );
        assert!(
            UdpSocket::bind(doq).is_ok(),
            "DoQ port {doq} still held after stop"
        );
    }
}
