pub mod service;
pub mod transport;
pub mod worker;

use crate::config::DnsConfig;
use crate::pipeline::Pipeline;
#[cfg(feature = "adblock")]
use crate::resolver::AdBlocker;
use crate::resolver::{
    LocalResolver, RewriteStore,
    recursive::{DnsCache, UpstreamStrategy},
};
use crate::telemetry::{DnsStats, QueryRing};
use lanforge_core::bus::{DnsEvent, EventBus, LanforgeEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_transport::TransportMetrics;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::{
    DnsRecordType, FilterMatch, QueryLogEntry, QueryResult, TransportProtocol,
};
use std::collections::HashMap;
use std::future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Shared, immutable service state for the DNS hot path.
pub struct DnsContext {
    pub cfg: Arc<DnsConfig>,
    pub stats: Arc<DnsStats>,
    pub bus: Arc<EventBus>,
    pub ctx: LanforgeContext,
    pub query_log: Option<Arc<QueryRing>>,
    pub pipeline: Pipeline,
    /// DNS messages over TCP, `DoT` and `DoQ` (one per query/answer, length prefix excluded):
    /// their listeners keep no per-socket counters, so the banner shows this beside the UDP ones.
    pub streams: Arc<TransportMetrics>,

    // Sub-components
    pub local: LocalResolver,
    pub recursive: Arc<UpstreamStrategy>,
    pub cache: Arc<DnsCache>,
    pub rewrites: Arc<RewriteStore>,
    #[cfg(feature = "adblock")]
    pub filter: Option<Arc<AdBlocker>>,

    /// When each client was last looked up through its reverse resolver.
    pub reverse_attempts: parking_lot::Mutex<HashMap<IpAddr, Instant>>,

    // Pre-compiled query log client ignore filters
    pub compiled_ignore_clients: CompiledIgnoreClients,
}

/// Pre-compiled ignore filter to eliminate string parsing and allocations on the DNS logging hot-path.
#[derive(Debug, Clone, Default)]
pub struct CompiledIgnoreClients {
    pub ips: smallvec::SmallVec<[IpAddr; 4]>,
    pub macs: smallvec::SmallVec<[MacAddr; 4]>,
    pub hostnames: smallvec::SmallVec<[String; 4]>,
}

impl CompiledIgnoreClients {
    #[must_use]
    pub fn compile(raw: &[String]) -> Self {
        let mut ips = smallvec::SmallVec::new();
        let mut macs = smallvec::SmallVec::new();
        let mut hostnames = smallvec::SmallVec::new();
        for item in raw {
            if let Ok(ip) = item.parse::<IpAddr>() {
                ips.push(ip);
            } else if let Some(mac) = MacAddr::parse(item) {
                macs.push(mac);
            } else {
                hostnames.push(item.to_ascii_lowercase());
            }
        }
        Self {
            ips,
            macs,
            hostnames,
        }
    }

    #[inline]
    #[must_use]
    pub fn matches(&self, ip: IpAddr, mac: Option<MacAddr>, hostname: Option<&str>) -> bool {
        if self.ips.contains(&ip) {
            return true;
        }
        if let Some(m) = mac
            && self.macs.contains(&m)
        {
            return true;
        }
        if let Some(host) = hostname
            && self.hostnames.iter().any(|h| h.eq_ignore_ascii_case(host))
        {
            return true;
        }
        false
    }
}

pub struct DnsLogEvent<'a> {
    pub src_ip: IpAddr,
    pub src_mac: Option<MacAddr>,
    pub domain: &'a str,
    pub qtype: DnsRecordType,
    pub result: QueryResult,
    pub upstream_us: u32,
    pub cached: bool,
    pub answer: Option<String>,
    pub protocol: TransportProtocol,
    pub filter: Option<Box<FilterMatch>>,
    pub coalesce_id: Option<u64>,
    /// The upstream that answered (`tls://dns.google`); `None` when none was asked.
    pub upstream: Option<Arc<str>>,
}

/// Checks if a domain matches an exact or wildcard pattern (e.g. `*.sonarr.tv`) without heap allocation.
#[must_use]
pub fn matches_domain_pattern(domain: &str, pattern: &str) -> bool {
    let d = domain.trim_end_matches('.');
    let p = pattern.trim_end_matches('.');
    if let Some(suffix) = p.strip_prefix("*.") {
        if d.eq_ignore_ascii_case(suffix) {
            return true;
        }
        if d.len() > suffix.len()
            && d.as_bytes().get(d.len().saturating_sub(suffix.len() + 1)) == Some(&b'.')
            && d[d.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            return true;
        }
        false
    } else {
        d.eq_ignore_ascii_case(p)
    }
}

impl DnsContext {
    pub fn record_log(&self, event: DnsLogEvent<'_>) {
        if self.query_log.is_none() {
            return;
        }

        // Check if device is configured to suppress DNS logging or matches ignore_clients (zero Device clones)
        let (mac, should_ignore) = self.ctx.with_state(|state| {
            let mac = event.src_mac.or_else(|| state.get_mac_by_ip(event.src_ip));
            let dev = mac.as_ref().and_then(|m| state.devices.get(m));

            if let Some(dev) = dev {
                if dev.ignore_dns_log {
                    return (mac, true);
                }
                if !dev.ignored_log_domains.is_empty() {
                    let domain = event.domain;
                    for pattern in &dev.ignored_log_domains {
                        if matches_domain_pattern(domain, pattern) {
                            return (mac, true);
                        }
                    }
                }
            }

            let hostname = dev.map(|d| d.hostname.name.as_str());
            if self
                .compiled_ignore_clients
                .matches(event.src_ip, mac, hostname)
            {
                return (mac, true);
            }

            (mac, false)
        });

        if should_ignore {
            return;
        }

        if let Some(log) = &self.query_log {
            let entry = QueryLogEntry {
                timestamp: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                src_ip: event.src_ip,
                // The root name has no labels; the log writes it as `.`, never blank.
                domain: Arc::from(if event.domain.is_empty() {
                    "."
                } else {
                    event.domain
                }),
                qtype: event.qtype,
                result: event.result,
                upstream_us: event.upstream_us,
                cached: event.cached,
                src_mac: mac,
                answer: event.answer,
                protocol: event.protocol,
                filter: event.filter,
                coalesce_id: event.coalesce_id,
                repeats: 1,
                upstream: event.upstream,
            };
            if let Some(entry) = log.admit(entry) {
                self.emit_log(log, entry);
            }
        }
    }

    /// Writes the folded-repeat lines whose window ended by `now` (see [`QueryRing::admit`]);
    /// returns whether windows are still open.
    pub fn flush_log_repeats(&self, now: u64) -> bool {
        let Some(log) = &self.query_log else {
            return false;
        };
        for entry in log.flush_repeats(now) {
            self.emit_log(log, entry);
        }
        log.repeats_open()
    }

    /// Resolves once a repeat window opens in the query log; never without a query log.
    pub async fn log_repeats_opened(&self) {
        match &self.query_log {
            Some(log) => log.repeats_opened().await,
            None => future::pending().await,
        }
    }

    /// Writes every folded-repeat line still open: called when the service stops.
    pub fn drain_log_repeats(&self) {
        if let Some(log) = &self.query_log {
            for entry in log.drain_repeats() {
                self.emit_log(log, entry);
            }
        }
    }

    fn emit_log(&self, log: &QueryRing, entry: QueryLogEntry) {
        log.push(entry.clone());
        let _ = self
            .bus
            .publish(LanforgeEvent::Dns(DnsEvent::QueryResolved(Arc::new(entry))));
    }
}
