#![allow(dead_code)]

#[cfg(any(feature = "dot", feature = "doq"))]
pub mod tls;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::config::DnsConfig;
use crate::error::DnsError;
use crate::pipeline::{DnsPipelineRequest, Pipeline, middleware::*};
#[cfg(feature = "adblock")]
use crate::resolver::AdBlocker;
use crate::resolver::LocalResolver;
use crate::resolver::RewriteStore;
use crate::resolver::recursive::DnsCache;
use crate::resolver::recursive::UpstreamStrategy;
use crate::server::{CompiledIgnoreClients, DnsContext};
use crate::telemetry::QueryRing;
use crate::telemetry::stats::DnsStats;
use lanforge_core::bus::EventBus;
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::error::CoreError;
use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
use lanforge_dns_wire::{WireDecoder, WireEncoder, WireHeader, WireQuestion};
use lanforge_types::DnsListenConfig;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::ListenConfig;
use lanforge_types::network::dns::upstream::UpstreamTarget;
use lanforge_types::network::dns::{
    DnsClass, DnsMessage, DnsQuestion, DnsRData, DnsRecord, DnsRecordType, DnsResponseCode,
    TransportProtocol,
};
use lanforge_types::system::{ServiceId, ServiceState};
use lanforge_types::update::DeviceUpdate;
use parking_lot::Mutex;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

/// Initializes a fresh isolated `LanforgeContext` for integration testing.
#[must_use]
pub fn init_test_context() -> LanforgeContext {
    let bus = Arc::new(EventBus::new());
    let table = State::new();
    LanforgeContext::new(bus, table, None)
}

/// Cooperatively polls a service until its registered state is `ServiceState::Online`.
///
/// Times out after 2 seconds to avoid test hangs.
pub async fn wait_for_service_online(ctx: &LanforgeContext, service: ServiceId) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        if ctx.get_service_state(service) == ServiceState::Online {
            return;
        }
        sleep(Duration::from_millis(5)).await;
    }
    panic!("Service '{service:?}' did not reach Online state within 2 seconds");
}

/// Bounds a test `.await`: a hung step fails the test instead of freezing the suite.
pub async fn bounded<T>(fut: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(5), fut)
        .await
        .expect("step did not finish within 5 s")
}

/// A free loopback port for both TCP and UDP.
#[must_use]
pub fn free_port() -> u16 {
    loop {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .expect("ephemeral port");
        if StdUdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

/// One supervisor run of a real (socket-bound) `DnsService`, as the runner's factory builds it.
pub struct ServiceRun {
    pub cmd_tx: mpsc::Sender<ServiceCommand>,
    pub serve: JoinHandle<Result<(), CoreError>>,
}

impl ServiceRun {
    /// Spawns a fresh instance serving `ctx`'s live listen config.
    #[must_use]
    pub fn spawn(ctx: &LanforgeContext) -> Self {
        use crate::server::service::DnsService;
        let cfg = DnsConfig {
            enabled: true,
            ..mock_config()
        };
        let mut service = DnsService::new(cfg, ctx.clone());
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let h = ServiceHandle::with_command_channel(ServiceId::Dns, ctx.clone(), cmd_rx);
        let served = ctx.clone();
        let serve = tokio::spawn(async move { service.serve(&served, &h).await });
        Self { cmd_tx, serve }
    }

    /// `Stop`, then waits for `serve` to return `Ok`.
    pub async fn stop(self) {
        self.cmd_tx
            .send(ServiceCommand::Stop)
            .await
            .expect("service alive");
        self.finished().await.expect("serve ok");
    }

    /// Waits for `serve` to return on its own (or after a command) and yields its result.
    pub async fn finished(self) -> Result<(), CoreError> {
        timeout(Duration::from_secs(2), self.serve)
            .await
            .expect("serve must return")
            .expect("join")
    }
}

/// Points the live listen config at `addr` (enabled, plain DNS only).
pub fn listen_on(ctx: &LanforgeContext, addr: SocketAddr) {
    ctx.update_dns_listen(DnsListenConfig {
        enabled: true,
        listen: ListenConfig::Single(addr),
        ..DnsListenConfig::default()
    });
}

/// Runs DNS bound to `addr` and returns once it is `Online` and its TCP listener accepts.
pub async fn start_bound_dns(ctx: &LanforgeContext, addr: SocketAddr) -> ServiceRun {
    listen_on(ctx, addr);
    let run = ServiceRun::spawn(ctx);
    bounded(wait_for_service_online(ctx, ServiceId::Dns)).await;
    bounded(async {
        while TcpStream::connect(addr).await.is_err() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    run
}

/// Starts a DNS service on an inert transport, waits until it is online and returns the
/// transport handle. The service stops with `ctx.terminate()`.
pub async fn start_inert_dns(
    ctx: &LanforgeContext,
    cfg: DnsConfig,
) -> lanforge_transport::InertHandle<SocketAddr> {
    use crate::server::service::DnsService;
    use lanforge_core::service::{AsyncService, ServiceHandle};
    let (handle, mut service) = DnsService::inert(cfg, ctx.clone());
    let served = ctx.clone();
    tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Dns, served.clone());
        service
            .serve(&served, &h)
            .await
            .expect("DNS service failed");
    });
    wait_for_service_online(ctx, ServiceId::Dns).await;
    handle
}

/// Receives the next reply of an inert service, failing the test instead of hanging.
pub async fn recv_bounded(handle: &lanforge_transport::InertHandle<SocketAddr>) -> Vec<u8> {
    let (bytes, _) = timeout(Duration::from_secs(5), handle.recv_reply())
        .await
        .expect("no reply within 5 s")
        .expect("reply channel closed");
    bytes
}

#[must_use]
pub fn mock_config() -> DnsConfig {
    DnsConfig {
        search_domains: vec!["lan".to_string()],
        ..Default::default()
    }
}

pub async fn mock_dns_context(ctx: LanforgeContext, cfg: DnsConfig) -> DnsContext {
    let cfg_arc = Arc::new(cfg);
    let cache = Arc::new(DnsCache::new(cfg_arc.cache_size, 30, None));
    let recursive = Arc::new(UpstreamStrategy::new(cfg_arc.upstream_mode, Vec::new()));

    let rewrites = Arc::new(RewriteStore::new());
    if !cfg_arc.rewrites.is_empty() {
        rewrites.replace_rules(cfg_arc.rewrites.clone());
    }

    #[cfg(feature = "adblock")]
    let filter = {
        let adblocker = AdBlocker::new(cfg_arc.adblock_enabled);
        adblocker.replace_config(
            cfg_arc.blocking_mode,
            cfg_arc.blocking_ip_v4,
            cfg_arc.blocking_ip_v6,
        );
        Some(Arc::new(adblocker))
    };

    let mut pipeline = Pipeline::new();
    pipeline.push(RewriteMiddleware::new());
    pipeline.push(LocalResolverMiddleware::new());
    #[cfg(feature = "adblock")]
    pipeline.push(AdblockMiddleware::new());
    pipeline.push(CacheMiddleware::new());
    pipeline.push(UpstreamMiddleware::new());

    DnsContext {
        cfg: Arc::clone(&cfg_arc),
        stats: Arc::new(DnsStats::new()),
        bus: ctx.bus(),
        ctx: ctx.clone(),
        query_log: Some(Arc::new(QueryRing::new(100))),
        pipeline,
        streams: Arc::new(lanforge_transport::TransportMetrics::new()),
        local: LocalResolver::new(Arc::clone(&cfg_arc), ctx),
        recursive,
        cache,
        rewrites,
        #[cfg(feature = "adblock")]
        filter,
        reverse_attempts: Mutex::new(HashMap::new()),
        compiled_ignore_clients: CompiledIgnoreClients::compile(&cfg_arc.query_log.ignore_clients),
    }
}

pub fn register_test_device(ctx: &LanforgeContext, hostname: &str, mac: MacAddr, ip: Ipv4Addr) {
    let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
        mac,
        ip,
        expires: SystemTime::now() + Duration::from_secs(3600),
    });
    if !hostname.is_empty() {
        let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
            mac,
            hostname: hostname.to_string(),
        });
    }
}

pub async fn process_query_test(
    data: &[u8],
    ctx: &DnsContext,
    src_ip: IpAddr,
    resp: &mut Vec<u8>,
) -> Result<bool, DnsError> {
    let header = WireHeader::parse(data).ok_or(DnsError::WireParseError)?;
    let question = WireQuestion::parse(data).ok_or(DnsError::WireParseError)?;
    ctx.pipeline
        .run(
            ctx,
            DnsPipelineRequest::new(data, &header, &question, src_ip, TransportProtocol::Udp),
            resp,
        )
        .await?;
    Ok(!resp.is_empty())
}

/// Fluent builder for constructing synthetic DNS queries and messages.
#[derive(Debug, Clone)]
pub struct DnsPacketBuilder {
    id: u16,
    recursion_desired: bool,
    authentic_data: bool,
    checking_disabled: bool,
    questions: Vec<DnsQuestion>,
}

impl DnsPacketBuilder {
    /// Creates a query for a specified domain name and record type.
    #[must_use]
    pub fn query(name: &str, qtype: DnsRecordType) -> Self {
        Self {
            id: 0x1234,
            recursion_desired: true,
            authentic_data: false,
            checking_disabled: false,
            questions: vec![DnsQuestion {
                name: Arc::from(name),
                qtype,
                qclass: DnsClass::IN,
            }],
        }
    }

    /// Creates a reverse PTR query for a given IPv4 or IPv6 address.
    #[must_use]
    pub fn query_ptr(ip: IpAddr) -> Self {
        let ptr_name = match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                format!("{}.{}.{}.{}.in-addr.arpa", oct[3], oct[2], oct[1], oct[0])
            }
            IpAddr::V6(v6) => {
                let mut s = String::new();
                for seg in v6.octets().iter().rev() {
                    s.push_str(&format!("{:x}.{:x}.", seg & 0x0f, seg >> 4));
                }
                s.push_str("ip6.arpa");
                s
            }
        };
        Self::query(&ptr_name, DnsRecordType::PTR)
    }

    /// Sets the 16-bit DNS transaction ID.
    #[must_use]
    pub const fn with_id(mut self, id: u16) -> Self {
        self.id = id;
        self
    }

    /// Sets the Recursion Desired (RD) flag.
    #[must_use]
    pub const fn with_rd(mut self, rd: bool) -> Self {
        self.recursion_desired = rd;
        self
    }

    /// Sets the AD bit (as `dig` does by default: "I understand AD in the reply").
    #[must_use]
    pub const fn with_ad(mut self, ad: bool) -> Self {
        self.authentic_data = ad;
        self
    }

    /// Sets the CD (Checking Disabled) bit.
    #[must_use]
    pub const fn with_cd(mut self, cd: bool) -> Self {
        self.checking_disabled = cd;
        self
    }

    /// Appends an additional question to the query.
    #[must_use]
    pub fn add_question(mut self, name: &str, qtype: DnsRecordType) -> Self {
        self.questions.push(DnsQuestion {
            name: Arc::from(name),
            qtype,
            qclass: DnsClass::IN,
        });
        self
    }

    /// Compiles the structured `DnsMessage`.
    #[must_use]
    pub fn build_message(&self) -> DnsMessage {
        let mut msg = DnsMessage::new();
        msg.header.id = self.id;
        msg.header.rd = self.recursion_desired;
        msg.header.ad = self.authentic_data;
        msg.header.cd = self.checking_disabled;
        msg.header.qdcount = self.questions.len() as u16;
        msg.questions = self.questions.clone();
        msg
    }

    /// Encodes the message to wire bytes using `WireEncoder`.
    #[must_use]
    pub fn build_bytes(&self) -> Vec<u8> {
        let msg = self.build_message();
        let mut encoder = WireEncoder::new();
        encoder.encode_message(&msg)
    }
}

/// Decodes raw wire bytes into a `DnsMessage`.
#[must_use]
pub fn parse_response(buf: &[u8]) -> Option<DnsMessage> {
    let mut decoder = WireDecoder::new(buf);
    decoder.decode_message()
}

/// Extracts all IPv4 addresses from A records in the answer section.
#[must_use]
pub fn extract_a(msg: &DnsMessage) -> Vec<Ipv4Addr> {
    msg.answers
        .iter()
        .filter_map(|ans| {
            if let DnsRData::A(ip) = ans.rdata {
                Some(ip)
            } else {
                None
            }
        })
        .collect()
}

/// Extracts all IPv6 addresses from AAAA records in the answer section.
#[must_use]
pub fn extract_aaaa(msg: &DnsMessage) -> Vec<Ipv6Addr> {
    msg.answers
        .iter()
        .filter_map(|ans| {
            if let DnsRData::AAAA(ip) = ans.rdata {
                Some(ip)
            } else {
                None
            }
        })
        .collect()
}

/// Extracts all domain names from PTR records in the answer section.
#[must_use]
pub fn extract_ptr(msg: &DnsMessage) -> Vec<String> {
    msg.answers
        .iter()
        .filter_map(|ans| {
            if let DnsRData::PTR(ref name) = ans.rdata {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Ephemeral local UDP DNS server for testing upstream forwarding without internet access.
pub struct MockUpstreamServer {
    /// Socket address the mock upstream is bound to (on `127.0.0.1:0`).
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MockUpstreamServer {
    /// Spawns a mock upstream server responding to queries according to a record mapping.
    pub async fn spawn(records: HashMap<String, Vec<IpAddr>>) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind mock upstream socket");
        let addr = sock.local_addr().expect("Failed to query local address");
        let records = Arc::new(records);

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, client_addr)) = sock.recv_from(&mut buf).await {
                let mut decoder = WireDecoder::new(&buf[..n]);
                if let Some(req) = decoder.decode_message() {
                    let mut resp = DnsMessage::new();
                    resp.header.id = req.header.id;
                    resp.header.qr = true;
                    resp.header.rd = req.header.rd;
                    resp.header.ra = true;
                    resp.header.qdcount = req.questions.len() as u16;
                    resp.questions = req.questions.clone();

                    let mut matched = false;
                    for q in &req.questions {
                        let qname = q.name.trim_end_matches('.');
                        if let Some(ips) = records.get(qname) {
                            matched = true;
                            for ip in ips {
                                match ip {
                                    IpAddr::V4(v4) => {
                                        if q.qtype == DnsRecordType::A {
                                            resp.answers.push(DnsRecord {
                                                name: Arc::clone(&q.name),
                                                rtype: DnsRecordType::A,
                                                rclass: DnsClass::IN,
                                                ttl: 300,
                                                rdata: DnsRData::A(*v4),
                                            });
                                        }
                                    }
                                    IpAddr::V6(v6) => {
                                        if q.qtype == DnsRecordType::AAAA {
                                            resp.answers.push(DnsRecord {
                                                name: Arc::clone(&q.name),
                                                rtype: DnsRecordType::AAAA,
                                                rclass: DnsClass::IN,
                                                ttl: 300,
                                                rdata: DnsRData::AAAA(*v6),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !matched {
                        resp.header.rcode = DnsResponseCode::NXDomain;
                    }

                    resp.header.ancount = resp.answers.len() as u16;
                    let mut encoder = WireEncoder::new();
                    let resp_bytes = encoder.encode_message(&resp);
                    let _ = sock.send_to(&resp_bytes, client_addr).await;
                }
            }
        });

        Self { addr, task }
    }

    /// Generates an `UpstreamTarget` URI referencing this mock server.
    #[must_use]
    pub fn target(&self) -> UpstreamTarget {
        format!("udp://{}", self.addr)
            .parse()
            .expect("Failed to parse mock upstream target")
    }
}

impl Drop for MockUpstreamServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
