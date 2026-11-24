//! Fixtures for the encrypted listeners: a self-signed `localhost` certificate and a running
//! DNS service with `DoT`/`DoQ` on loopback ports. Built only with
//! `dot` or `doq`; the test files reach it as `super::tls`.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use lanforge_core::context::LanforgeContext;
use lanforge_dns_wire::WireHeader;
use lanforge_types::DnsListenConfig;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::ListenConfig;
use lanforge_types::network::dns::DnsRecordType;
use lanforge_types::system::ServiceId;
#[cfg(feature = "ring")]
use rustls::crypto::ring;
use rustls::pki_types::CertificateDer;
use tokio::time::sleep;

use super::{
    DnsPacketBuilder, ServiceRun, bounded, init_test_context, register_test_device,
    wait_for_service_online,
};

/// The address the test device `nas.lan` resolves to.
pub const NAS_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);

pub struct SelfSigned {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: CertificateDer<'static>,
}

#[must_use]
pub fn self_signed() -> SelfSigned {
    #[cfg(feature = "ring")]
    let _ = ring::default_provider().install_default();
    #[cfg(all(feature = "aws-lc", not(feature = "ring")))]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("self-signed certificate");
    SelfSigned {
        cert_pem: certified.cert.pem(),
        key_pem: certified.signing_key.serialize_pem(),
        cert_der: certified.cert.der().clone(),
    }
}

/// A rustls client config that trusts only `cert`.
#[must_use]
pub fn client_config(cert: &SelfSigned, alpn: &[u8]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).expect("trust test cert");
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !alpn.is_empty() {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    config
}

pub use super::free_port;

pub struct RunningDns {
    pub ctx: LanforgeContext,
    pub dot: SocketAddr,
    pub doq: SocketAddr,
    run: ServiceRun,
}

impl RunningDns {
    /// Starts DNS with plain DNS, `DoT` and `DoQ` on fresh loopback ports and a device `nas`.
    pub async fn start(cert: &SelfSigned) -> Self {
        let ctx = init_test_context();
        register_test_device(&ctx, "nas", MacAddr([2, 0, 0, 0, 0, 0x50]), NAS_IP);
        let dot = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        let doq = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        ctx.update_dns_listen(DnsListenConfig {
            enabled: true,
            listen: ListenConfig::Single(SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()))),
            dot_listen: Some(dot),
            dot_enabled: true,
            doq_listen: Some(doq),
            doq_enabled: true,
            tls_cert: Some(cert.cert_pem.clone()),
            tls_key: Some(cert.key_pem.clone()),
            ..DnsListenConfig::default()
        });
        let run = ServiceRun::spawn(&ctx);
        bounded(wait_for_service_online(&ctx, ServiceId::Dns)).await;
        // Let the listeners bind.
        sleep(Duration::from_millis(100)).await;
        Self { ctx, dot, doq, run }
    }

    /// Sends `Stop` and waits for `serve` to return.
    pub async fn stop(self) {
        self.run.stop().await;
    }
}

/// An `A nas.lan` query with the given Message ID.
#[must_use]
pub fn nas_query(id: u16) -> Vec<u8> {
    let mut query = DnsPacketBuilder::query("nas.lan", DnsRecordType::A).build_bytes();
    WireHeader::patch_id(&mut query, id);
    query
}
