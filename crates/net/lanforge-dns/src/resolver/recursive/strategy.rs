use crate::error::DnsError;
use crate::resolver::recursive::UpstreamManager;
use crate::resolver::recursive::cache::CacheKey;
use crate::utils::health::UpstreamStatus;
use crate::utils::parse_arpa_wire;
use dashmap::DashMap;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use lanforge_dns_wire::{WireDecoder, WireEncoder, WireHeader, WireQuestion, WireResponseWriter};
use lanforge_types::network::IpSubnet;
#[cfg(not(all(feature = "dot", feature = "doq", feature = "doh-upstream")))]
use lanforge_types::network::dns::upstream::UpstreamProtocol;
use lanforge_types::network::dns::{
    DnsClass, DnsMessage, DnsQuestion, DnsRecordType, UpstreamHealthSnapshot,
};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::broadcast::{self, Sender};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

pub use lanforge_types::network::dns::UpstreamMode;

/// Labels a DNS name can hold (RFC 1035 §2.3.4: 255 octets).
const MAX_LABELS: usize = 127;

static COALESCE_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

type InFlightTx = Sender<Result<(Vec<u8>, bool, bool, u64, Option<Arc<str>>), String>>;
type QueryResult = (
    Arc<UpstreamManager>,
    Result<(Vec<u8>, bool, bool), DnsError>,
);
type QueryFuture<'a> = Pin<Box<dyn Future<Output = QueryResult> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct Resolved {
    pub data: Vec<u8>,
    pub cached: bool,
    pub is_block: bool,
    /// Served from another in-flight query's upstream answer (no extra upstream I/O).
    pub coalesced: bool,
    /// In-flight batch correlation ID when query was coalesced or was a coalesce leader with followers.
    pub coalesce_id: Option<u64>,
    /// The upstream that answered ([`UpstreamManager::label`]); `None` for a cached answer.
    pub upstream: Option<Arc<str>>,
}

#[derive(Clone)]
pub struct ConditionalRoute {
    pub domain: String,
    pub labels: Vec<Vec<u8>>,
    pub tiers: Arc<[Vec<Arc<UpstreamManager>>]>,
}

/// A `[dns.reverse]` entry: the PTR names of the addresses in `subnet` go to `upstream`.
pub struct ReverseRoute {
    pub subnet: IpSubnet,
    pub upstream: Arc<UpstreamManager>,
}

fn group_by_tier(upstreams: Vec<Arc<UpstreamManager>>) -> Arc<[Vec<Arc<UpstreamManager>>]> {
    let max_tier = upstreams
        .iter()
        .map(|m| m.target.protocol.tier() as usize)
        .max()
        .unwrap_or(0);

    let mut tiers = vec![Vec::new(); max_tier + 1];
    for mgr in upstreams {
        tiers[mgr.target.protocol.tier() as usize].push(mgr);
    }
    Arc::from(tiers)
}

fn normalize_domain(d: &str) -> String {
    d.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn domain_to_labels(d: &str) -> Vec<Vec<u8>> {
    d.split('.')
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_ascii_lowercase())
        .collect()
}

fn hedge_delay(m: &UpstreamManager) -> Duration {
    match m.health.rtt_ewma_us.load(Ordering::Relaxed) {
        0 => Duration::from_millis(400),
        ewma => Duration::from_micros(u64::from(ewma) * 3)
            .clamp(Duration::from_millis(150), Duration::from_millis(1000)),
    }
}

pub struct UpstreamStrategy {
    mode: parking_lot::RwLock<UpstreamMode>,
    /// Upstreams grouped by protocol tier. Index 0 = tier 0 (TLS/QUIC), etc.
    tiers: parking_lot::RwLock<Arc<[Vec<Arc<UpstreamManager>>]>>,
    /// Conditional split-DNS domain routes sorted descending by label length.
    conditional_routes: parking_lot::RwLock<Arc<[Arc<ConditionalRoute>]>>,
    fallback_upstreams: parking_lot::RwLock<Arc<[Arc<UpstreamManager>]>>,
    /// Per-subnet reverse resolvers, most specific subnet first.
    reverse_routes: parking_lot::RwLock<Arc<[ReverseRoute]>>,
    pub rr_index: AtomicUsize,
    in_flight: DashMap<CacheKey, (InFlightTx, u64)>,
    /// Bumped on every `replace_upstreams`: wakes tasks waiting for upstreams to exist.
    upstreams_epoch: watch::Sender<u64>,
}

impl UpstreamStrategy {
    #[must_use]
    pub fn new(mode: UpstreamMode, upstreams: Vec<Arc<UpstreamManager>>) -> Self {
        let strategy = Self {
            mode: parking_lot::RwLock::new(mode),
            tiers: parking_lot::RwLock::new(Arc::from(Vec::<Vec<Arc<UpstreamManager>>>::new())),
            conditional_routes: parking_lot::RwLock::new(Arc::from(
                Vec::<Arc<ConditionalRoute>>::new(),
            )),
            fallback_upstreams: parking_lot::RwLock::new(Arc::from(
                Vec::<Arc<UpstreamManager>>::new(),
            )),
            reverse_routes: parking_lot::RwLock::new(Arc::from(Vec::<ReverseRoute>::new())),
            rr_index: AtomicUsize::new(0),
            in_flight: DashMap::new(),
            upstreams_epoch: watch::Sender::new(0),
        };
        strategy.replace_upstreams(upstreams);
        strategy
    }

    /// Changes on every upstream replacement (`PPPoE` up, config change, ...).
    pub fn watch_upstreams(&self) -> watch::Receiver<u64> {
        self.upstreams_epoch.subscribe()
    }

    pub fn mode(&self) -> UpstreamMode {
        *self.mode.read()
    }

    pub fn set_mode(&self, mode: UpstreamMode) {
        *self.mode.write() = mode;
    }

    pub fn replace_upstreams(&self, upstreams: Vec<Arc<UpstreamManager>>) {
        let mut global = Vec::new();
        let mut by_domain: HashMap<String, Vec<Arc<UpstreamManager>>> = HashMap::new();

        for mgr in upstreams {
            let domain_opt = mgr.target.domain.as_deref().map(normalize_domain);
            if let Some(domain) = domain_opt
                && !domain.is_empty()
            {
                by_domain.entry(domain).or_default().push(mgr);
            } else {
                global.push(mgr);
            }
        }

        *self.tiers.write() = group_by_tier(global);

        let mut routes = Vec::new();
        for (domain, mgrs) in by_domain {
            let labels = domain_to_labels(&domain);
            let tiers = group_by_tier(mgrs);
            routes.push(Arc::new(ConditionalRoute {
                domain,
                labels,
                tiers,
            }));
        }

        // Sort descending by number of labels (longest suffix match wins)
        routes.sort_by_key(|a| Reverse(a.labels.len()));
        *self.conditional_routes.write() = Arc::from(routes);
        self.upstreams_epoch.send_modify(|epoch| *epoch += 1);
    }

    /// Replaces the per-subnet reverse resolvers; the most specific subnet wins a lookup.
    pub fn replace_reverse_routes(&self, mut routes: Vec<ReverseRoute>) {
        routes.sort_by_key(|r| Reverse(r.subnet.prefix_len));
        *self.reverse_routes.write() = Arc::from(routes);
    }

    /// The per-subnet reverse resolvers, most specific subnet first.
    pub fn reverse_routes(&self) -> Arc<[ReverseRoute]> {
        Arc::clone(&*self.reverse_routes.read())
    }

    /// The reverse resolver of the most specific subnet holding `ip`.
    pub fn reverse_route(&self, ip: IpAddr) -> Option<Arc<UpstreamManager>> {
        self.reverse_routes
            .read()
            .iter()
            .find(|r| r.subnet.contains(ip))
            .map(|r| Arc::clone(&r.upstream))
    }

    /// Whether a configured route takes `question`: the reverse resolver of its PTR name's
    /// address, or a conditional domain route.
    pub fn routes(&self, question: &WireQuestion<'_>) -> bool {
        self.reverse_upstream(question).is_some() || self.find_conditional_route(question).is_some()
    }

    /// The reverse resolver of a PTR question's address.
    fn reverse_upstream(&self, question: &WireQuestion<'_>) -> Option<Arc<UpstreamManager>> {
        if question.qtype() != u16::from(DnsRecordType::PTR)
            || self.reverse_routes.read().is_empty()
        {
            return None;
        }
        parse_arpa_wire(question.labels()).and_then(|ip| self.reverse_route(ip))
    }

    pub fn replace_fallback_upstreams(&self, fallbacks: Vec<Arc<UpstreamManager>>) {
        *self.fallback_upstreams.write() = Arc::from(fallbacks);
    }

    /// Flat iterator of all upstreams (both global and domain-specific).
    pub fn all_upstreams(&self) -> impl Iterator<Item = Arc<UpstreamManager>> {
        let mut list = Vec::new();
        let tiers = Arc::clone(&*self.tiers.read());
        for tier in tiers.iter() {
            list.extend(tier.iter().cloned());
        }
        let conditionals = Arc::clone(&*self.conditional_routes.read());
        for route in conditionals.iter() {
            for tier in route.tiers.iter() {
                list.extend(tier.iter().cloned());
            }
        }
        list.into_iter()
    }

    /// Returns true if no upstreams are configured anywhere.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tiers.read().iter().all(|t| t.is_empty()) && self.conditional_routes.read().is_empty()
    }

    /// Returns true if default global upstreams are configured.
    #[must_use]
    pub fn has_global_upstreams(&self) -> bool {
        self.tiers.read().iter().any(|t| !t.is_empty())
    }

    pub fn snapshots(&self) -> Vec<UpstreamHealthSnapshot> {
        let mut snaps: Vec<_> = self
            .all_upstreams()
            .map(|m| {
                #[allow(unused_mut)]
                let mut snap =
                    m.health
                        .snapshot(m.addr, m.target.protocol, m.target.domain.clone());
                snap.host_name = m.target.host_name().map(str::to_string);

                #[cfg(not(feature = "dot"))]
                if m.target.protocol == UpstreamProtocol::Tls {
                    snap.status = UpstreamStatus::Disabled;
                }

                #[cfg(not(feature = "doq"))]
                if m.target.protocol == UpstreamProtocol::Quic {
                    snap.status = UpstreamStatus::Disabled;
                }

                #[cfg(not(feature = "doh-upstream"))]
                if m.target.protocol == UpstreamProtocol::Https {
                    snap.status = UpstreamStatus::Disabled;
                }

                snap
            })
            .collect();

        // Sort by tier, then by status (Healthy first)
        snaps.sort_by(|a, b| {
            a.protocol.tier().cmp(&b.protocol.tier()).then_with(|| {
                // Keep Healthy at top if possible
                let status_rank = |s: UpstreamStatus| match s {
                    UpstreamStatus::Healthy => 0,
                    UpstreamStatus::Idle => 1,
                    UpstreamStatus::Untested => 2,
                    UpstreamStatus::Degraded => 3,
                    UpstreamStatus::Disabled => 4,
                    UpstreamStatus::Unknown => 5,
                };
                status_rank(a.status).cmp(&status_rank(b.status))
            })
        });

        snaps
    }

    /// Finds the most specific matching conditional route for a query using zero allocations.
    fn find_conditional_route(&self, question: &WireQuestion<'_>) -> Option<Arc<ConditionalRoute>> {
        let routes = self.conditional_routes.read();
        if routes.is_empty() {
            return None;
        }

        // A name has at most 127 labels (255 octets); an `ip6.arpa` name alone has 34.
        let mut qlabels: [&[u8]; MAX_LABELS] = [b""; MAX_LABELS];
        let mut qcount = 0;
        for l in question.labels() {
            if qcount == MAX_LABELS {
                return None;
            }
            qlabels[qcount] = l;
            qcount += 1;
        }

        for route in routes.iter() {
            let rlen = route.labels.len();
            if qcount < rlen {
                continue;
            }
            let offset = qcount - rlen;
            let mut matched = true;
            for (i, expected) in route.labels.iter().enumerate() {
                if !qlabels[offset + i].eq_ignore_ascii_case(expected) {
                    matched = false;
                    break;
                }
            }
            if matched {
                return Some(Arc::clone(route));
            }
        }

        None
    }

    pub async fn resolve(&self, data: &[u8]) -> Result<Resolved, DnsError> {
        let header = WireHeader::parse(data).ok_or(DnsError::WireParseError)?;
        let question = WireQuestion::parse(data).ok_or(DnsError::WireParseError)?;
        self.resolve_with_parsed(data, &header, &question).await
    }

    pub async fn resolve_with_parsed(
        &self,
        data: &[u8],
        header: &WireHeader<'_>,
        question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        let key = CacheKey::for_query(data, question);

        let (mut rx, is_leader) = match self.in_flight.entry(key.clone()) {
            dashmap::Entry::Occupied(occ) => (Some(occ.get().0.subscribe()), false),
            dashmap::Entry::Vacant(vac) => {
                let batch_id = COALESCE_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
                let (tx, _) = broadcast::channel(16);
                vac.insert((tx, batch_id));
                (None, true)
            }
        };

        if let Some(ref mut rx) = rx {
            match rx.recv().await {
                Ok(Ok((mut data, cached, is_block, batch_id, upstream))) => {
                    if data.len() >= 2 {
                        let id_bytes = header.id().to_be_bytes();
                        data[0] = id_bytes[0];
                        data[1] = id_bytes[1];
                    }
                    WireResponseWriter::echo_qname(&mut data, question);
                    return Ok(Resolved {
                        data,
                        cached,
                        is_block,
                        coalesced: true,
                        coalesce_id: Some(batch_id),
                        upstream,
                    });
                }
                Ok(Err(e)) => return Err(DnsError::Generic(e)),
                Err(_) => {
                    // Leader task dropped/panicked, fall through to resolve_internal
                }
            }
        }

        struct InFlightGuard<'a> {
            in_flight: &'a DashMap<CacheKey, (InFlightTx, u64)>,
            key: Option<CacheKey>,
        }
        impl<'a> Drop for InFlightGuard<'a> {
            fn drop(&mut self) {
                if let Some(k) = self.key.take() {
                    self.in_flight.remove(&k);
                }
            }
        }

        let mut guard = InFlightGuard {
            in_flight: &self.in_flight,
            key: if is_leader { Some(key.clone()) } else { None },
        };

        let mut res = self.resolve_internal(data, header, question).await;

        guard.key = None;
        if let Some((_, (tx, batch_id))) = self.in_flight.remove(&key) {
            let followers = tx.receiver_count();
            if followers > 0
                && let Ok(ref mut r) = res
            {
                r.coalesce_id = Some(batch_id);
            }
            let _ = tx.send(
                res.as_ref()
                    .map(|r| {
                        (
                            r.data.clone(),
                            r.cached,
                            r.is_block,
                            batch_id,
                            r.upstream.clone(),
                        )
                    })
                    .map_err(|e| e.to_string()),
            );
        }

        res
    }

    async fn resolve_internal(
        &self,
        data: &[u8],
        header: &WireHeader<'_>,
        question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        // 1. A PTR name of an address in a `[dns.reverse]` subnet goes to its resolver.
        if let Some(upstream) = self.reverse_upstream(question) {
            return self
                .resolve_sequential(&[upstream], data, header, question)
                .await;
        }

        // 2. Check for matching conditional domain route (Split DNS)
        if let Some(route) = self.find_conditional_route(question) {
            let mut last_err = DnsError::Refused;
            for tier in route.tiers.iter() {
                if tier.is_empty() {
                    continue;
                }
                match self.resolve_tier(tier, data, header, question).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => last_err = e,
                }
            }
            return Err(last_err);
        }

        // 3. Fall back to global upstreams
        let mut last_err = DnsError::Refused;
        if !self.has_global_upstreams() {
            let fallbacks = Arc::clone(&*self.fallback_upstreams.read());
            if !fallbacks.is_empty() {
                return self
                    .resolve_sequential(&fallbacks, data, header, question)
                    .await;
            }
        }
        let tiers = Arc::clone(&*self.tiers.read());
        for tier in tiers.iter() {
            if tier.is_empty() {
                continue;
            }

            match self.resolve_tier(tier, data, header, question).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn resolve_tier(
        &self,
        tier: &[Arc<UpstreamManager>],
        data: &[u8],
        header: &WireHeader<'_>,
        question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        match self.mode() {
            UpstreamMode::Sequential => self.resolve_sequential(tier, data, header, question).await,
            UpstreamMode::Parallel => self.resolve_parallel(tier, data, header, question).await,
            UpstreamMode::Fastest => self.resolve_fastest(tier, data, header, question).await,
            UpstreamMode::RoundRobin => {
                self.resolve_round_robin(tier, data, header, question).await
            }
        }
    }

    async fn resolve_sequential(
        &self,
        tier: &[Arc<UpstreamManager>],
        data: &[u8],
        header: &WireHeader<'_>,
        question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        let mut available: Vec<_> = tier.iter().filter(|m| !m.health.is_degraded()).collect();
        if available.is_empty() {
            available = tier.iter().collect();
        }
        if available.is_empty() {
            return Err(DnsError::UpstreamTimeout);
        }

        if available.len() == 1 {
            let mgr = available[0];
            return match mgr.forward_with_parsed(data, header, question).await {
                Ok((data, cached, is_block)) => {
                    mgr.health.record_win();
                    Ok(Resolved {
                        data,
                        cached,
                        is_block,
                        coalesced: false,
                        coalesce_id: None,
                        upstream: (!cached).then(|| Arc::clone(&mgr.label)),
                    })
                }
                Err(e) => {
                    tracing::debug!(upstream = %mgr.addr, error = %e, "DNS upstream attempt failed");
                    Err(DnsError::Generic(format!("via {}: {e}", mgr.addr)))
                }
            };
        }

        let run_query = |mgr: &Arc<UpstreamManager>| -> QueryFuture<'_> {
            let mgr = Arc::clone(mgr);
            Box::pin(async move {
                let res = mgr.forward_with_parsed(data, header, question).await;
                (mgr, res)
            })
        };

        let mut futs = FuturesUnordered::new();
        let mut next_idx = 0;

        let first_mgr = available[next_idx];
        next_idx += 1;
        futs.push(run_query(first_mgr));

        let mut hedge_timer = Box::pin(sleep(hedge_delay(first_mgr)));
        let mut last_err = DnsError::UpstreamTimeout;

        while !futs.is_empty() || next_idx < available.len() {
            tokio::select! {
                res = futs.next(), if !futs.is_empty() => {
                    match res {
                        Some((mgr, Ok((data, cached, is_block)))) => {
                            mgr.health.record_win();
                            return Ok(Resolved {
                                data,
                                cached,
                                is_block,
                                coalesced: false,
                                coalesce_id: None,
                                upstream: (!cached).then(|| Arc::clone(&mgr.label)),
                            });
                        }
                        Some((mgr, Err(e))) => {
                            let addr = mgr.addr;
                            tracing::debug!(upstream = %addr, error = %e, "DNS upstream attempt failed");
                            last_err = DnsError::Generic(format!("via {addr}: {e}"));
                            if next_idx < available.len() {
                                let next_mgr = available[next_idx];
                                next_idx += 1;
                                futs.push(run_query(next_mgr));
                                if next_idx < available.len() {
                                    hedge_timer.as_mut().reset(Instant::now() + hedge_delay(next_mgr));
                                }
                            }
                        }
                        None => {}
                    }
                }
                _ = &mut hedge_timer, if next_idx < available.len() => {
                    let next_mgr = available[next_idx];
                    next_idx += 1;
                    futs.push(run_query(next_mgr));
                    if next_idx < available.len() {
                        hedge_timer.as_mut().reset(Instant::now() + hedge_delay(next_mgr));
                    }
                }
            }
        }

        Err(last_err)
    }

    async fn resolve_parallel(
        &self,
        tier: &[Arc<UpstreamManager>],
        data: &[u8],
        _header: &WireHeader<'_>,
        _question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        let mut set = JoinSet::new();

        let mut available: Vec<_> = tier.iter().filter(|m| !m.health.is_degraded()).collect();
        if available.is_empty() {
            available = tier.iter().collect();
        }

        let shared_data = bytes::Bytes::copy_from_slice(data);
        for mgr in available {
            let mgr = Arc::clone(mgr);
            let shared_data = shared_data.clone();
            set.spawn(async move {
                let addr = mgr.addr;
                let res = match (
                    WireHeader::parse(&shared_data),
                    WireQuestion::parse(&shared_data),
                ) {
                    (Some(header), Some(question)) => {
                        mgr.forward_with_parsed(&shared_data, &header, &question)
                            .await
                            .map_err(|e| {
                                tracing::debug!(upstream = %addr, error = %e, "DNS upstream attempt failed");
                                DnsError::Generic(format!("via {addr}: {e}"))
                            })
                    }
                    _ => Err(DnsError::WireParseError),
                };
                (mgr, res)
            });
        }

        let mut last_err = DnsError::UpstreamTimeout;
        while let Some(res) = set.join_next().await {
            match res {
                // Only the first answer is used (and counted as the win); the rest are aborted.
                Ok((mgr, Ok((data, cached, is_block)))) => {
                    mgr.health.record_win();
                    set.abort_all();
                    return Ok(Resolved {
                        data,
                        cached,
                        is_block,
                        coalesced: false,
                        coalesce_id: None,
                        upstream: (!cached).then(|| Arc::clone(&mgr.label)),
                    });
                }
                Ok((_, Err(e))) => last_err = e,
                Err(e) => {
                    last_err = DnsError::Generic(format!("Task panic: {e}"));
                }
            }
        }
        Err(last_err)
    }

    async fn resolve_fastest(
        &self,
        tier: &[Arc<UpstreamManager>],
        data: &[u8],
        header: &WireHeader<'_>,
        question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        let mut available: Vec<_> = tier
            .iter()
            .filter(|m| !m.health.is_degraded())
            .cloned()
            .collect();
        if available.is_empty() {
            available = tier.to_vec();
        }
        available.sort_by_key(|m| match m.health.rtt_ewma_us.load(Ordering::Relaxed) {
            0 => u32::MAX,
            v => v,
        });

        let mut last_err = DnsError::UpstreamTimeout;
        for mgr in available {
            match mgr.forward_with_parsed(data, header, question).await {
                Ok((data, cached, is_block)) => {
                    mgr.health.record_win();
                    return Ok(Resolved {
                        data,
                        cached,
                        is_block,
                        coalesced: false,
                        coalesce_id: None,
                        upstream: (!cached).then(|| Arc::clone(&mgr.label)),
                    });
                }
                Err(e) => {
                    tracing::debug!(upstream = %mgr.addr, error = %e, "DNS upstream attempt failed");
                    last_err = DnsError::Generic(format!("via {}: {e}", mgr.addr));
                }
            }
        }
        Err(last_err)
    }

    pub async fn resolve_round_robin(
        &self,
        tier: &[Arc<UpstreamManager>],
        data: &[u8],
        header: &WireHeader<'_>,
        question: &WireQuestion<'_>,
    ) -> Result<Resolved, DnsError> {
        let mut available: Vec<_> = tier.iter().filter(|m| !m.health.is_degraded()).collect();
        if available.is_empty() {
            available = tier.iter().collect();
        }

        let len = available.len();
        let start = self.rr_index.fetch_add(1, Ordering::Relaxed) % len;

        let mut last_err = DnsError::UpstreamTimeout;
        for i in 0..len {
            let idx = (start + i) % len;
            let mgr = available[idx];
            match mgr.forward_with_parsed(data, header, question).await {
                Ok((data, cached, is_block)) => {
                    mgr.health.record_win();
                    return Ok(Resolved {
                        data,
                        cached,
                        is_block,
                        coalesced: false,
                        coalesce_id: None,
                        upstream: (!cached).then(|| Arc::clone(&mgr.label)),
                    });
                }
                Err(e) => {
                    tracing::debug!(upstream = %mgr.addr, error = %e, "DNS upstream attempt failed");
                    last_err = DnsError::Generic(format!("via {}: {e}", mgr.addr));
                }
            }
        }
        Err(last_err)
    }

    /// Resolves a higher-level query message.
    pub async fn resolve_recursive(
        &self,
        name: &str,
        qtype: DnsRecordType,
    ) -> Result<DnsMessage, DnsError> {
        let mut query = DnsMessage::new();
        query.header.rd = true;
        query.header.qdcount = 1;
        query.questions.push(DnsQuestion {
            name: Arc::from(name),
            qtype,
            qclass: DnsClass::IN,
        });

        let mut encoder = WireEncoder::new();
        let wire_query = encoder.encode_message(&query);

        let res = self.resolve(&wire_query).await?;
        let mut decoder = WireDecoder::new(&res.data);
        decoder.decode_message().ok_or(DnsError::WireParseError)
    }
}
