pub mod middleware;

use lanforge_dns_wire::{
    StackDomain, WireDecoder, WireEncoder, WireHeader, WireOptScanner, WireQuestion,
    WireResponseWriter,
};
use lanforge_types::device::TransientOrigin;
use lanforge_types::network::dns::TransportProtocol;
use lanforge_types::network::dns::{
    DnsClass, DnsMessage, DnsQuestion, DnsRData, DnsRecordType, FilterMatch,
};
use lanforge_types::network::{Hostname, HostnameOrigin};
use lanforge_types::update::{DeviceUpdate, TransientHostUpdate};

use crate::error::DnsError;
#[cfg(feature = "adblock")]
use crate::pipeline::middleware::AdblockMiddleware;
use crate::pipeline::middleware::{
    CacheMiddleware, LocalResolverMiddleware, RewriteMiddleware, UpstreamMiddleware,
};
use crate::resolver::recursive::UpstreamManager;
use crate::server::DnsContext;
use crate::utils::ip_to_arpa;
use lanforge_core::context::LanforgeContext;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Represents a DNS query request passing through the pipeline.
#[derive(Clone)]
pub struct DnsPipelineRequest<'a> {
    pub data: &'a [u8],
    pub header: &'a WireHeader<'a>,
    pub question: &'a WireQuestion<'a>,
    pub src_ip: IpAddr,
    pub protocol: TransportProtocol,
    pub domain: StackDomain,
    pub filter_match: Option<Box<FilterMatch>>,
}

impl<'a> DnsPipelineRequest<'a> {
    #[must_use]
    pub fn new(
        data: &'a [u8],
        header: &'a WireHeader<'a>,
        question: &'a WireQuestion<'a>,
        src_ip: IpAddr,
        protocol: TransportProtocol,
    ) -> Self {
        let domain = question.to_domain_lowercase_stack();
        Self {
            data,
            header,
            question,
            src_ip: src_ip.to_canonical(),
            protocol,
            domain,
            filter_match: None,
        }
    }
}

pub trait Middleware: Send + Sync {
    fn run_sync(
        &self,
        _ctx: &DnsContext,
        _req: &mut DnsPipelineRequest<'_>,
        _resp: &mut Vec<u8>,
    ) -> Result<bool, DnsError> {
        Ok(false)
    }
}

#[derive(Default)]
pub struct Pipeline {
    pub rewrite: RewriteMiddleware,
    pub local: LocalResolverMiddleware,
    #[cfg(feature = "adblock")]
    pub adblock: AdblockMiddleware,
    pub cache: CacheMiddleware,
    pub upstream: UpstreamMiddleware,
}

impl Pipeline {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Backwards compatibility helper for existing service/test configurations.
    pub fn push<M>(&mut self, _m: M) {}

    /// Runs synchronous middleware in-place (Rewrite -> Local -> Adblock -> Cache).
    ///
    /// Returns `Ok(true)` if the query was fully answered synchronously without network I/O.
    /// Returns `Ok(false)` on a cache miss that requires upstream recursive lookup.
    #[inline]
    pub fn run_sync(
        &self,
        ctx: &DnsContext,
        req: &mut DnsPipelineRequest<'_>,
        resp: &mut Vec<u8>,
    ) -> Result<bool, DnsError> {
        ctx.stats.inc_requests();
        ctx.stats.inc_protocol(req.protocol);

        // Only standard queries are served: NOTIFY, UPDATE and the like are not implemented
        // (RFC 1035 §4.1.1), never answered or cached as if they were queries.
        if req.header.opcode() != 0 {
            WireResponseWriter::write_error_response(
                req.data,
                req.question,
                4, // NOTIMP
                WireOptScanner::scan(req.data, req.header, req.question),
                !ctx.recursive.is_empty(),
                resp,
            );
            return Ok(true);
        }

        // Trigger reverse DNS lookup in the background if the client IP is configured
        handle_reverse_dns_trigger(ctx, req.src_ip);

        // 1. Rewrite
        if self.rewrite.run_sync(ctx, req, resp)? {
            return Ok(true);
        }

        // 2. Local
        if self.local.run_sync(ctx, req, resp)? {
            return Ok(true);
        }

        // 3. Adblock
        #[cfg(feature = "adblock")]
        if self.adblock.run_sync(ctx, req, resp)? {
            return Ok(true);
        }

        // 4. Cache
        if self.cache.run_sync(ctx, req, resp)? {
            return Ok(true);
        }

        Ok(false)
    }

    /// Runs the asynchronous recursive upstream resolver when `run_sync` returns `Ok(false)`.
    #[inline]
    pub async fn run_upstream(
        &self,
        ctx: &DnsContext,
        req: &DnsPipelineRequest<'_>,
        resp: &mut Vec<u8>,
    ) -> Result<bool, DnsError> {
        self.upstream.run(ctx, req, resp).await
    }

    /// Full pipeline execution combining synchronous fast-path with asynchronous upstream fallback.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn run(
        &self,
        ctx: &DnsContext,
        mut req: DnsPipelineRequest<'_>,
        resp: &mut Vec<u8>,
    ) -> Result<(), DnsError> {
        if self.run_sync(ctx, &mut req, resp)? {
            return Ok(());
        }
        self.run_upstream(ctx, &req, resp).await?;
        Ok(())
    }
}

fn classify_transient_origin(ip: IpAddr) -> TransientOrigin {
    match ip {
        IpAddr::V4(v4) => {
            // 100.64.0.0/10 (Tailscale CGNAT space: 100.64.0.0 - 100.127.255.255)
            if (u32::from(v4) & 0xFFC0_0000) == 0x6440_0000 {
                TransientOrigin::Tailscale
            } else {
                TransientOrigin::LocalPtr
            }
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            // fd7a:115c:a1e0::/48 (Tailscale IPv6 ULA)
            if octets[0..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0] {
                TransientOrigin::Tailscale
            } else {
                TransientOrigin::LocalPtr
            }
        }
    }
}

/// A client its reverse resolver did not name is asked about again after this long.
const REVERSE_RETRY: Duration = Duration::from_mins(5);
/// Attempts kept before the expired ones are swept.
const REVERSE_ATTEMPTS_SWEEP: usize = 1024;

fn handle_reverse_dns_trigger(ctx: &DnsContext, client_ip: IpAddr) {
    if let Some(resolver) = ctx.recursive.reverse_route(client_ip)
        && !ctx
            .local
            .ctx
            .with_state(|s| s.transient_hosts.contains_key(&client_ip))
        && claim_reverse_lookup(&ctx.reverse_attempts, client_ip, Instant::now())
    {
        let ctx_core = ctx.local.ctx.clone();
        tokio::spawn(async move {
            resolve_reverse_ptr_background(ctx_core, client_ip, resolver).await;
        });
    }
}

/// Whether a lookup of `ip` may start now: one per [`REVERSE_RETRY`] window, in flight or not.
fn claim_reverse_lookup(
    attempts: &Mutex<HashMap<IpAddr, Instant>>,
    ip: IpAddr,
    now: Instant,
) -> bool {
    let mut attempts = attempts.lock();
    let recent = |at: &Instant| now.duration_since(*at) < REVERSE_RETRY;
    if attempts.get(&ip).is_some_and(recent) {
        return false;
    }
    if attempts.len() >= REVERSE_ATTEMPTS_SWEEP {
        attempts.retain(|_, at| recent(at));
    }
    attempts.insert(ip, now);
    true
}

/// Names a client from its reverse resolver's PTR answer (a transient host).
async fn resolve_reverse_ptr_background(
    ctx_core: LanforgeContext,
    ip: IpAddr,
    mgr: Arc<UpstreamManager>,
) {
    let arpa_name = ip_to_arpa(ip);
    let mut query = DnsMessage::new();
    query.header.rd = true;
    query.header.qdcount = 1;
    query.questions.push(DnsQuestion {
        name: Arc::from(arpa_name),
        qtype: DnsRecordType::PTR,
        qclass: DnsClass::IN,
    });

    let mut encoder = WireEncoder::new();
    let wire_query = encoder.encode_message(&query);

    match mgr.forward(&wire_query).await {
        Ok((resp_bytes, _cached, _blocked)) => {
            let mut decoder = WireDecoder::new(&resp_bytes);
            if let Some(msg) = decoder.decode_message() {
                let mut resolved_name = None;
                for ans in msg.answers {
                    if let DnsRData::PTR(ptr_name) = ans.rdata {
                        resolved_name = Some(ptr_name.to_string());
                        break;
                    }
                }

                if let Some(name) = resolved_name {
                    // The raw host name: `archie.tailnet.ts.net.` names the client `archie`.
                    let name = name.split('.').next().unwrap_or_default().to_string();
                    if !name.is_empty() {
                        let origin = classify_transient_origin(ip);
                        let hostname = Hostname {
                            name,
                            origin: HostnameOrigin::Static,
                        };
                        let update =
                            DeviceUpdate::TransientHostResolved(Box::new(TransientHostUpdate {
                                ip,
                                hostname: hostname.clone(),
                                origin,
                            }));
                        if ctx_core.apply(update) {
                            tracing::info!(
                                "✅ DNS: Resolved transient host {} -> {}",
                                ip,
                                hostname.name
                            );
                        }
                    }
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "Reverse resolution failed for {} via resolver {}: {:?}",
                ip,
                mgr.target,
                e
            );
        }
    }
}
