use crate::config::DnsConfig;
use crate::pipeline::DnsPipelineRequest;
use crate::pipeline::Pipeline;
#[cfg(feature = "adblock")]
use crate::pipeline::middleware::AdblockMiddleware;
use crate::pipeline::middleware::{
    CacheMiddleware, LocalResolverMiddleware, RewriteMiddleware, UpstreamMiddleware,
};
#[cfg(feature = "adblock")]
use crate::resolver::AdBlocker;
#[cfg(feature = "adblock")]
use crate::resolver::filter::ClientLayers;
#[cfg(feature = "adblock")]
use crate::resolver::filter::manifest::AdblockManifest;
use crate::resolver::recursive::cache::CacheKey;
use crate::resolver::{
    LocalResolver, RewriteStore, bootstrap,
    recursive::{DnsCache, ReverseRoute, UpstreamManager, UpstreamStrategy},
};
#[cfg(feature = "doq")]
use crate::server::transport::doq;
#[cfg(feature = "dot")]
use crate::server::transport::dot::{bind_dot, run_dot_worker};
use crate::server::transport::net::{bind_tcp, bind_udp};
#[cfg(feature = "adblock")]
use crate::server::worker::adblock_sources;
#[cfg(feature = "adblock")]
use crate::server::worker::compute_next_refresh_target;
#[cfg(feature = "adblock")]
use crate::server::worker::spawn_adblock_manager;
use crate::server::worker::spawn_cache_handler;
use crate::server::worker::tcp::spawn_tcp_worker;
use crate::server::worker::udp::spawn_udp_worker;
use crate::server::{CompiledIgnoreClients, DnsContext};
use crate::telemetry::{DnsStats, DnsStatsSnapshot, QueryRing};
use futures::future::join_all;
use lanforge_core::bus::PppoeEvent;
use lanforge_core::bus::{DnsEvent, LanforgeEvent, SystemEvent};
#[cfg(feature = "adblock")]
use lanforge_core::context::ConfigSubscription;
use lanforge_core::context::LanforgeContext;
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, Condition, Edge, LanforgeService, RestartPolicy, RuntimeClass,
    ServiceCommand, ServiceHandle, ServiceSpec,
};
use lanforge_dns_wire::{WireDecoder, WireEncoder, WireHeader, WireQuestion};
use lanforge_transport::TransportMetrics;
#[cfg(feature = "adblock")]
use lanforge_types::config::AdblockRules;
use lanforge_types::config::{ChangeImpact, ConfigDomain, DnsListenConfig, SiteDomains};
use lanforge_types::network::DnsReverseResolver;
#[cfg(feature = "adblock")]
use lanforge_types::network::dns::adblock::AdblockPolicy;
use lanforge_types::network::dns::{
    AdblockCheckResponse, DnsAdblockSourcesResponse, DnsAdblockStatusResponse, DnsCacheEntry,
    DnsCacheResponse, DnsCacheStatsExtResponse, DnsClass, DnsLifetimeStats, DnsMessage,
    DnsQuestion, DnsRecordEntry, DnsRecordType, DnsRequest, DnsResponse, DnsStatsResponse,
    TransportProtocol,
    adblock::{AdblockDbConfig, RewriteRule},
    upstream::{UpstreamAddr, UpstreamMode, UpstreamProtocol, UpstreamTarget},
};
#[cfg(feature = "adblock")]
use lanforge_types::network::dns::{
    AdblockSourceMatch, AdblockSourceStatus, FilterMatch, FilterOrigin,
};
use lanforge_types::network::snapshot::WanSnapshot;
use lanforge_types::system::{
    DegradedReason, DormantReason, PppoeSessionState, ServiceId, ServiceState,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZero;
#[cfg(feature = "adblock")]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time;
#[cfg(feature = "adblock")]
use tracing::debug;
use tracing::{error, info, warn};

#[derive(Clone)]
pub struct DnsService {
    cfg: Arc<DnsConfig>,
    stats: Arc<DnsStats>,
    ctx: LanforgeContext,
    custom_transport: Option<lanforge_transport::UdpTransport>,
}

impl DnsService {
    /// Static identifier for the service.
    pub const SERVICE_ID: ServiceId = ServiceId::Dns;
    #[must_use]
    pub fn new(cfg: DnsConfig, ctx: LanforgeContext) -> Self {
        // The counters belong to the context (seeded from the stored lifetime totals at boot):
        // the supervisor builds a new instance for every run, and a restart must not drop what
        // was counted before it.
        let stats = ctx.get_shared::<DnsStats>().unwrap_or_else(|| {
            let stats = Arc::new(DnsStats::new());
            ctx.provide_shared(Arc::clone(&stats));
            stats
        });
        Self {
            cfg: Arc::new(cfg),
            stats,
            ctx,
            custom_transport: None,
        }
    }

    #[must_use]
    pub fn with_transport(
        cfg: DnsConfig,
        ctx: LanforgeContext,
        transport: lanforge_transport::UdpTransport,
    ) -> Self {
        let stats = Arc::new(DnsStats::with_lifetime(&DnsLifetimeStats::default()));
        ctx.provide_shared(Arc::clone(&stats));
        Self {
            cfg: Arc::new(cfg),
            stats,
            ctx,
            custom_transport: Some(transport),
        }
    }

    #[must_use]
    pub fn inert(
        cfg: DnsConfig,
        ctx: LanforgeContext,
    ) -> (lanforge_transport::InertHandle<SocketAddr>, Self) {
        let (handle, transport) = lanforge_transport::UdpTransport::inert();
        (handle, Self::with_transport(cfg, ctx, transport))
    }

    #[must_use]
    pub fn stats_snapshot(&self) -> DnsStatsSnapshot {
        self.stats.snapshot()
    }

    pub async fn init_dns_context(&self) -> Result<Arc<DnsContext>, CoreError> {
        let cache = Arc::new(DnsCache::new(
            self.cfg.cache_size,
            self.cfg.cache_min_ttl,
            Some(Arc::clone(&self.stats)),
        ));
        // Cache gauges describe this run's cache, not the lifetime totals.
        self.stats
            .cache_capacity
            .store(self.cfg.cache_size, Ordering::Relaxed);
        self.stats.cache_entries.store(0, Ordering::Relaxed);
        self.stats.cache_evictions.store(0, Ordering::Relaxed);
        let (resolved, _) = upstream_addrs(
            &effective_upstream_targets(&self.ctx),
            &self.ctx.get_dns_listen().bootstrap,
            &[],
        )
        .await;
        let upstreams = build_upstreams(&resolved, &cache).await;

        if upstreams.is_empty() && self.cfg.enabled && !self.cfg.search_domains.is_empty() {
            warn!("No upstreams configured — only local resolution active");
        }
        #[cfg(feature = "adblock")]
        let db_adblock = self.ctx.get_dns_adblock();
        let db_rewrites = self.ctx.get_dns_rewrites();
        let rewrites = Arc::new(RewriteStore::new());
        rewrites.replace_rules(db_rewrites);

        #[cfg(feature = "adblock")]
        let filter = {
            let adblock_enabled = db_adblock.enabled;
            debug!("Adblock filter initializing (enabled: {})", adblock_enabled,);
            let blocker = AdBlocker::new(adblock_enabled);
            blocker.sync_from_context(&self.ctx);
            blocker.replace_config(
                db_adblock.blocking_mode,
                db_adblock.blocking_ip_v4,
                db_adblock.blocking_ip_v6,
            );
            Some(Arc::new(blocker))
        };

        // The live config is the only source (`[dns] upstream_mode`): `Sequential` is a valid
        // choice, not "unset".
        let mode = self.ctx.get_dns_upstream_mode();
        let recursive = Arc::new(UpstreamStrategy::new(mode, upstreams));

        let query_log = if self.cfg.query_log.enabled {
            Some(Arc::new(QueryRing::new(self.cfg.query_log.ring_size)))
        } else {
            None
        };

        let mut pipeline = Pipeline::new();
        pipeline.push(RewriteMiddleware::new());
        pipeline.push(LocalResolverMiddleware::new());
        #[cfg(feature = "adblock")]
        pipeline.push(AdblockMiddleware::new());
        pipeline.push(CacheMiddleware::new());
        pipeline.push(UpstreamMiddleware::new());

        let dns_ctx = DnsContext {
            cfg: Arc::clone(&self.cfg),
            stats: Arc::clone(&self.stats),
            bus: self.ctx.bus(),
            ctx: self.ctx.clone(),
            query_log,
            pipeline,
            streams: Arc::new(TransportMetrics::new()),
            local: LocalResolver::new(Arc::clone(&self.cfg), self.ctx.clone()),
            recursive,
            cache: Arc::clone(&cache),
            rewrites,
            #[cfg(feature = "adblock")]
            filter,
            reverse_attempts: parking_lot::Mutex::new(HashMap::new()),
            compiled_ignore_clients: CompiledIgnoreClients::compile(
                &self.cfg.query_log.ignore_clients,
            ),
        };

        let dns_ctx = Arc::new(dns_ctx);
        Ok(dns_ctx)
    }
}

const DNS_DEPS: &[Edge] = &[
    Edge::after(ServiceId::Db),
    Edge::wants(ServiceId::Wan),
    Edge::wants(ServiceId::Interfaces),
    Edge::wants(ServiceId::Dhcp4),
    Edge::wants(ServiceId::Dhcp6),
];

impl LanforgeService for DnsService {
    fn spec(&self) -> ServiceSpec {
        ServiceSpec {
            id: Self::SERVICE_ID,
            display_name: "DNS Server",
            runtime: RuntimeClass::Dedicated {
                multi_thread: true,
                worker_threads: None,
            },
            restart: RestartPolicy {
                base_backoff: Duration::from_secs(2),
                max_backoff: Duration::from_secs(30),
                max_retries: 0,
                healthy_uptime: Duration::from_secs(30),
            },
            shutdown_timeout: Duration::from_secs(3),
            deps: DNS_DEPS,
            condition: Condition {
                sections: &[ConfigDomain::DnsListen],
                eval: |ctx| {
                    let live = ctx.get_dns_listen();
                    if !live.enabled {
                        Activation::Dormant(DormantReason::disabled("dns.enabled"))
                    } else if live.listen.as_slice().is_empty() {
                        Activation::Dormant(DormantReason::disabled("dns.listen"))
                    } else {
                        Activation::Active
                    }
                },
            },
        }
    }

    fn describe(&self) -> String {
        format!("DNS on {}", self.cfg.listen)
    }
}

impl AsyncService for DnsService {
    async fn serve(&mut self, ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        // Listeners and `enabled` come from the live config (seeded from `[dns]` at boot, changed
        // by a reload); every reader below (TCP worker, DoT, DoQ, status) sees them through
        // `self.cfg`.
        self.cfg = Arc::new(DnsConfig {
            // The site's domains are live too (`[system] search_domains`); a change is applied
            // in place below.
            search_domains: ctx.get_site_domains().0,
            ..with_live_listeners(&self.cfg, &ctx.get_dns_listen())
        });
        if !self.cfg.enabled {
            info!("DNS Service disabled in config");
            h.dormant(DormantReason::disabled("dns.enabled"));
            return Ok(());
        }

        let dns_ctx = self.init_dns_context().await?;
        // Other front ends (DoH) reach the engine through the context while this run serves; the
        // guard withdraws it on every exit, so they get "not ready" instead of a stopped run's
        // engine, and its cache and filter are freed with the run.
        let _published = PublishedEngine::new(ctx, &dns_ctx);

        let parallelism = thread::available_parallelism().map_or(1, NonZero::get);
        info!(handlers = parallelism, "Starting service");

        let mut workers = Vec::new();
        // Listeners that could not open (TCP, DoT, DoQ): the service still answers over UDP,
        // degraded, for the whole run. Only a UDP address with no socket at all is fatal.
        let mut listener_faults: Vec<String> = Vec::new();
        // The service serves the sockets it is given: an injected transport alone, or UDP and TCP
        // bound on the configured listen addresses.
        let mut tcp_worker = None;
        if let Some(ref transport) = self.custom_transport {
            info!("Custom/inert UDP transport active");
            ctx.set_service_transports(Self::SERVICE_ID, vec![transport.metrics_handle()]);
            for _ in 0..parallelism {
                workers.push(spawn_udp_worker(Arc::clone(&dns_ctx), transport.clone()));
            }
        } else {
            let addrs = self.cfg.listen.addrs();
            if addrs.is_empty() {
                return Err(CoreError::Generic(
                    "No DNS listen addresses configured".to_string(),
                ));
            }

            // One counter per UDP socket, plus the messages of TCP/DoT/DoQ together.
            let mut counters = Vec::with_capacity(addrs.len() + 1);
            counters.push(Arc::clone(&dns_ctx.streams));
            // Bind every address before spawning any worker: on a bind error the sockets already
            // bound are dropped here, not left to detached workers that would hold the port.
            let transports = addrs
                .iter()
                .map(|addr| bind_udp(*addr).map(|t| (addr, t)))
                .collect::<Result<Vec<_>, _>>()?;
            let bound: Vec<SocketAddr> = transports
                .iter()
                .flat_map(|(_, t)| t.local_addrs().unwrap_or_default())
                .collect();
            for (addr, transport) in transports {
                // `[::]` serves both families, and falls back to one when the other is taken.
                if addr.is_ipv6()
                    && addr.ip().is_unspecified()
                    && !bound.iter().any(|b| b.is_ipv4() && b.port() == addr.port())
                {
                    listener_faults.push(format!(
                        "no answers over IPv4: another program holds UDP port {}",
                        addr.port()
                    ));
                }
                counters.push(transport.metrics_handle());
                info!(%addr, "UDP listening");
                for _ in 0..parallelism {
                    workers.push(spawn_udp_worker(Arc::clone(&dns_ctx), transport.clone()));
                }
            }
            ctx.set_service_transports(Self::SERVICE_ID, counters);
            let mut tcp_listeners = Vec::with_capacity(addrs.len());
            for addr in addrs {
                match bind_tcp(addr) {
                    Ok(listener) => tcp_listeners.push((addr, listener)),
                    Err(e) => listener_faults.push(format!("tcp listener: {e}")),
                }
            }
            tcp_worker = Some(spawn_tcp_worker(Arc::clone(&dns_ctx), tcp_listeners));
        }

        // The request queue outlives this instance: callers keep the same `DnsHandle` and wait
        // through a restart instead of failing on a closed channel. Taken once the sockets are
        // bound, so a bind error does not drop it.
        let mut mpsc_rx = ctx.take_dns_requests();

        #[cfg(feature = "adblock")]
        info!("Adblock feature compiled in");
        #[cfg(not(feature = "adblock"))]
        info!("Adblock feature not compiled in");

        #[cfg(feature = "adblock")]
        let adblock_worker = if dns_ctx.filter.is_some() {
            Some(spawn_adblock_manager(Arc::clone(&dns_ctx)))
        } else {
            None
        };

        let cache_worker = spawn_cache_handler(Arc::clone(&dns_ctx));

        #[cfg(feature = "dot")]
        let dot_worker = if let Some(addr) = self.cfg.dot_listen {
            if let (Some(cert), Some(key)) = (&self.cfg.tls_cert, &self.cfg.tls_key) {
                match bind_dot(addr, cert, key) {
                    Ok((listener, acceptor)) => Some(tokio::spawn(run_dot_worker(
                        listener,
                        acceptor,
                        addr,
                        Arc::clone(&dns_ctx),
                    ))),
                    Err(e) => {
                        listener_faults.push(format!("DoT listener: {e}"));
                        None
                    }
                }
            } else {
                warn!(
                    "DoT is enabled on {addr} but tls_cert/tls_key is missing; DoT listener dormant"
                );
                None
            }
        } else {
            None
        };

        #[cfg(feature = "doq")]
        let (doq_stop, doq_stop_rx) = oneshot::channel();
        #[cfg(feature = "doq")]
        let doq_worker = if let Some(addr) = self.cfg.doq_listen {
            if let (Some(cert), Some(key)) = (&self.cfg.tls_cert, &self.cfg.tls_key) {
                match doq::bind_doq(addr, cert, key) {
                    Ok(endpoint) => Some(tokio::spawn(doq::run_doq_worker(
                        endpoint,
                        addr,
                        Arc::clone(&dns_ctx),
                        doq_stop_rx,
                    ))),
                    Err(e) => {
                        listener_faults.push(format!("DoQ listener: {e}"));
                        None
                    }
                }
            } else {
                warn!(
                    "DoQ is enabled on {addr} but tls_cert/tls_key is missing; DoQ listener dormant"
                );
                None
            }
        } else {
            None
        };

        let mut bus_rx = ctx.bus_ref().subscribe_dns();
        let mut sys_rx = ctx.bus_ref().subscribe_system();
        let mut pppoe_rx = ctx.bus_ref().subscribe_pppoe();
        let mut wan_rx = ctx.watch_wan();
        let mut upstreams_sub = ctx.config_subscription::<Vec<UpstreamTarget>>();
        let mut mode_sub = ctx.config_subscription::<UpstreamMode>();
        let mut listen_sub = ctx.config_subscription::<DnsListenConfig>();
        let mut rewrites_sub = ctx.config_subscription::<Vec<RewriteRule>>();
        let mut domains_sub = ctx.config_subscription::<SiteDomains>();
        let mut reverse_sub = ctx.config_subscription::<Vec<DnsReverseResolver>>();
        resync_reverse_routes(&dns_ctx, &reverse_sub.current()).await;
        let mut filter_subs = FilterSubscriptions::new(ctx);

        let (mpsc_stop_tx, mut mpsc_stop_rx) = oneshot::channel::<()>();
        let mpsc_worker = {
            let dns_ctx = Arc::clone(&dns_ctx);
            tokio::spawn(async move {
                // Requests run concurrently: one waiting on an upstream (a diagnostic query)
                // must not hold up stats or adblock toggles behind it.
                let mut in_flight = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut mpsc_stop_rx => break,
                        msg = mpsc_rx.recv() => match msg {
                            Some((req, resp_tx)) => {
                                let dns_ctx = Arc::clone(&dns_ctx);
                                in_flight.spawn(async move {
                                    let _ = resp_tx.send(handle_dns_request(req, dns_ctx).await);
                                });
                            }
                            None => break,
                        },
                        Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
                    }
                }
                // In-flight requests belong to this instance: their callers get an error.
                in_flight.shutdown().await;
                // Handed back so the next instance serves whatever queued up meanwhile.
                mpsc_rx
            })
        };

        // Host-name upstreams are looked up again on this clock (see `NAME_REFRESH`).
        let mut name_lookup = time::interval(NAME_REFRESH);
        name_lookup.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        name_lookup.reset_after(NAME_RETRY);

        // Closes the query log's repeat windows (see `QueryRing::admit`). Armed while a window is
        // open: with no queries the loop is never woken for it.
        let mut repeat_tick = time::interval(LOG_REPEAT_TICK);
        repeat_tick.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut repeats_open = false;

        // What the service reports: a listener that never opened outranks the upstream state,
        // which the WAN flips; the WAN coming back never clears a listener fault.
        for fault in &listener_faults {
            warn!("{fault}; serving without it");
        }
        let listener_fault = (!listener_faults.is_empty())
            .then(|| DegradedReason::Custom(Cow::Owned(listener_faults.join("; "))));
        let report = |upstream_reachable: bool| match &listener_fault {
            Some(why) => h.degraded(why.clone()),
            None if upstream_reachable => h.ready(),
            None => h.degraded(DegradedReason::UpstreamUnreachable),
        };
        // Upstreams are reached through the WAN (whatever brings it up: PPPoE or the OS); with no
        // WAN configured lanforge cannot judge them. Read the WAN now: `changed()` only reports
        // later updates, and a DNS started without internet is not healthy.
        let upstream_reachable =
            |wan: &WanSnapshot| wan.is_up() || ctx.effective_wan_iface().is_none();
        report(upstream_reachable(&wan_rx.borrow_and_update()));

        loop {
            if !ctx.is_running() {
                break;
            }
            tokio::select! {
                () = dns_ctx.log_repeats_opened(), if !repeats_open => {
                    repeats_open = true;
                    repeat_tick.reset();
                }
                _ = repeat_tick.tick(), if repeats_open => {
                    repeats_open = dns_ctx.flush_log_repeats(unix_now_secs());
                }
                _ = name_lookup.tick() => {
                    if !resync_upstreams(ctx, &dns_ctx, false).await {
                        name_lookup.reset_after(NAME_RETRY);
                    }
                }
                Ok(()) = wan_rx.changed() => {
                    let reachable = upstream_reachable(&wan_rx.borrow());
                    report(reachable);
                }

                cmd = h.next_command() => {
                    match cmd {
                        ServiceCommand::Stop | ServiceCommand::Shutdown => {
                            info!("DNS service received stop/shutdown command, terminating event loop");
                            break;
                        }
                        ServiceCommand::Restart => {
                            info!("DNS service received restart command, restarting");
                            h.request_restart();
                            break;
                        }
                        _ => {}
                    }
                }
                event_res = sys_rx.recv() => match event_res {
                    Ok(event) => {
                        if let LanforgeEvent::System(SystemEvent::Shutdown) = event.event {
                            info!("DNS service received shutdown signal, terminating event loop");
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                },
                // The ISP resolvers come from the live PPPoE status, not from the event payload: a
                // lagged topic loses nothing, it just resyncs.
                event_res = pppoe_rx.recv() => match event_res {
                    Ok(event) => {
                        if matches!(
                            event.event,
                            LanforgeEvent::Pppoe(
                                PppoeEvent::SessionUp(_)
                                    | PppoeEvent::SessionDown { .. }
                                    | PppoeEvent::DnsServersChanged { .. }
                            )
                        ) && !resync_upstreams(ctx, &dns_ctx, false).await
                        {
                            name_lookup.reset_after(NAME_RETRY);
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        if !resync_upstreams(ctx, &dns_ctx, false).await {
                            name_lookup.reset_after(NAME_RETRY);
                        }
                    }
                    Err(RecvError::Closed) => break,
                },
                // Live config sections: applied in place, sockets untouched (D-9).
                Some(_) = upstreams_sub.next() => {
                    info!("Reloading upstreams");
                    if !resync_upstreams(ctx, &dns_ctx, true).await {
                        name_lookup.reset_after(NAME_RETRY);
                    }
                }
                // New listen address/port or TLS identity: restart the DNS service alone (the
                // daemon, PPPoE and every other service keep running).
                Some(delta) = listen_sub.next() => {
                    if delta.impact != ChangeImpact::Rebind {
                        info!(bootstrap = ?delta.new.bootstrap, "DNS bootstrap resolvers changed");
                        if !resync_upstreams(ctx, &dns_ctx, false).await {
                            name_lookup.reset_after(NAME_RETRY);
                        }
                        continue;
                    }
                    info!("DNS listeners changed, restarting the DNS service");
                    h.request_restart();
                    break;
                }
                Some(delta) = mode_sub.next() => {
                    info!(mode = ?*delta.new, "Upstream resolution mode changed");
                    dns_ctx.recursive.set_mode(*delta.new);
                }
                Some(delta) = domains_sub.next() => {
                    info!(domains = ?delta.new.0, "Site search domains changed; applied in place");
                    dns_ctx.local.set_domains(&delta.new.0);
                }
                Some(delta) = reverse_sub.next() => {
                    info!(resolvers = delta.new.len(), "Reverse resolvers changed; applied in place");
                    resync_reverse_routes(&dns_ctx, &delta.new).await;
                }
                Some(delta) = rewrites_sub.next() => {
                    info!("Reloading rewrites");
                    dns_ctx.rewrites.replace_rules((*delta.new).clone());
                    info!("Rewrites reloaded");
                }
                change = filter_subs.next() => {
                    apply_filter_change(&dns_ctx, &self.ctx, change);
                }
                msg = bus_rx.recv() => {
                    match msg {
                        Ok(timed_event) => match timed_event.event {
                            LanforgeEvent::Dns(DnsEvent::CacheFlush) => {
                                info!("Flushing cache");
                                dns_ctx.cache.invalidate_all();
                                info!("Cache flushed");
                            }
                            #[cfg(feature = "adblock")]
                            LanforgeEvent::Dns(DnsEvent::AdblockToggle { enabled, duration_secs }) => {
                                if let Some(filter) = &dns_ctx.filter {
                                    // Arm the pause deadline *before* disabling: the adblock worker
                                    // treats "disabled with no deadline" as a permanent state.
                                    if !enabled && let Some(secs) = duration_secs {
                                        let until = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_secs() + secs;
                                        filter.timer.disabled_until.store(until, Ordering::Relaxed);
                                        filter.set_enabled(false);
                                        info!(duration_secs = secs, "Adblocker disabled temporarily");
                                    } else {
                                        filter.set_enabled(enabled);
                                        info!(enabled = enabled, "Adblocker toggle updated");
                                    }
                                    dns_ctx.cache.invalidate_all();
                                }
                            }
                            _ => {}
                        }
                        // Toggles are also config writes, re-applied by `filter_subs`; only a
                        // temporary pause lives in the event alone.
                        Err(RecvError::Lagged(n)) => {
                            warn!(lost = n, "DNS bus lagged; a temporary adblock pause may have been missed");
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        // Abort *and* await every worker: an aborted JoinHandle resolves only once its future
        // (and the sockets it owns) has been dropped, so a restart can rebind port 53 at once.
        let mut tasks = workers;
        tasks.extend(tcp_worker);
        tasks.push(cache_worker);
        #[cfg(feature = "dot")]
        tasks.extend(dot_worker);
        #[cfg(feature = "adblock")]
        tasks.extend(adblock_worker);
        for task in &tasks {
            task.abort();
        }
        join_all(tasks).await;
        // DoQ stops cooperatively: its endpoint must close and drain to release the UDP port.
        #[cfg(feature = "doq")]
        if let Some(mut task) = doq_worker {
            let _ = doq_stop.send(());
            let drain = doq::DRAIN_TIMEOUT + Duration::from_millis(500);
            if time::timeout(drain, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
        let _ = mpsc_stop_tx.send(());
        // Parked for the next instance only while the daemon runs: at a daemon shutdown none
        // comes, and a parked queue held the DB worker's last request (lifetime stats) for the
        // whole request timeout, past the DB's own shutdown timeout. Dropped, requests fail now.
        if let Ok(rx) = mpsc_worker.await
            && ctx.is_running()
        {
            ctx.return_dns_requests(rx);
        }
        // The workers are gone: write the repeat counts still open, none is lost on a stop.
        dns_ctx.drain_log_repeats();
        ctx.set_service_state(Self::SERVICE_ID, ServiceState::Inactive);

        Ok(())
    }
}

/// Keeps a run's `DnsContext` in the context's shared map for as long as the run lives.
struct PublishedEngine {
    ctx: LanforgeContext,
    engine: Arc<DnsContext>,
}

impl PublishedEngine {
    fn new(ctx: &LanforgeContext, engine: &Arc<DnsContext>) -> Self {
        ctx.provide_shared(Arc::clone(engine));
        Self {
            ctx: ctx.clone(),
            engine: Arc::clone(engine),
        }
    }
}

impl Drop for PublishedEngine {
    fn drop(&mut self) {
        self.ctx.withdraw_shared(&self.engine);
    }
}

/// How often the query log's repeat windows are checked: a folded line is written at most this
/// long after its window ends.
const LOG_REPEAT_TICK: Duration = Duration::from_secs(10);

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Upstreams DNS forwards to: the configured ones or, when none is configured, the resolvers the
/// ISP announced on the live `PPPoE` session (IPCP IPv4, then RA RDNSS IPv6). Derived from current
/// state, never from an event payload, so a restart with the session up or a lagged bus cannot
/// leave the LAN without one.
fn effective_upstream_targets(ctx: &LanforgeContext) -> Vec<UpstreamTarget> {
    let configured = ctx.get_dns_upstreams();
    if !configured.is_empty() {
        return configured;
    }
    ctx.pppoe_status()
        .filter(|s| s.state == PppoeSessionState::Connected)
        .map(|s| {
            s.dns_servers
                .iter()
                .map(|ip| UpstreamTarget::at(SocketAddr::new(*ip, 53), UpstreamProtocol::Udp, None))
                .collect()
        })
        .unwrap_or_default()
}

/// How often host-name upstreams are looked up again while each has an address, and while
/// one has none (the bootstrap resolvers are unreachable at boot, before `PPPoE` is up).
const NAME_REFRESH: Duration = Duration::from_secs(300);
const NAME_RETRY: Duration = Duration::from_secs(30);

/// Where each of `targets` is reached: its address, or what its host name looks up to through
/// the `bootstrap` resolvers. A name keeps the address in use (`current`) while it still has it,
/// so a name whose answers rotate does not rebuild its upstream; a name that does not look up
/// keeps the address in use, else is left out and the flag comes back false.
async fn upstream_addrs(
    targets: &[UpstreamTarget],
    bootstrap: &[SocketAddr],
    current: &[(UpstreamTarget, SocketAddr)],
) -> (Vec<(UpstreamTarget, SocketAddr)>, bool) {
    let mut resolved = Vec::with_capacity(targets.len());
    let mut complete = true;
    for target in targets {
        let name = match target.addr {
            UpstreamAddr::Ip(addr) => {
                resolved.push((target.clone(), addr));
                continue;
            }
            UpstreamAddr::Name(_) => target.host_name().unwrap_or_default(),
        };
        let in_use = current
            .iter()
            .find(|(t, _)| t == target)
            .map(|&(_, addr)| addr);
        match bootstrap::lookup(name, bootstrap).await {
            Ok(ips) => {
                let addr = in_use
                    .filter(|a| ips.contains(&a.ip()))
                    .unwrap_or_else(|| SocketAddr::new(ips[0], target.addr.port()));
                resolved.push((target.clone(), addr));
            }
            Err(e) => {
                warn!(upstream = %target, error = %e, "DNS upstream host name did not look up");
                match in_use {
                    Some(addr) => resolved.push((target.clone(), addr)),
                    None => complete = false,
                }
            }
        }
    }
    (resolved, complete)
}

async fn build_upstreams(
    resolved: &[(UpstreamTarget, SocketAddr)],
    cache: &Arc<DnsCache>,
) -> Vec<Arc<UpstreamManager>> {
    let mut upstreams = Vec::with_capacity(resolved.len());
    for (target, addr) in resolved {
        match UpstreamManager::new(target, *addr, Arc::clone(cache)).await {
            Ok(mgr) => upstreams.push(mgr),
            Err(e) => error!(upstream = %target, error = %e, "Failed to initialize upstream"),
        }
    }
    upstreams
}

/// Points the resolver at [`effective_upstream_targets`]. `force` rebuilds even an unchanged set
/// (an explicit config change); otherwise an unchanged set is left alone, cache included.
/// `cfg` with its listener and cache fields taken from the live `DnsListenConfig`.
fn with_live_listeners(cfg: &DnsConfig, live: &DnsListenConfig) -> DnsConfig {
    DnsConfig {
        enabled: live.enabled,
        listen: live.listen.clone(),
        dot_listen: live.dot_listen.filter(|_| live.dot_enabled),
        doq_listen: live.doq_listen.filter(|_| live.doq_enabled),
        tls_cert: live.tls_cert.clone(),
        tls_key: live.tls_key.clone(),
        cache_size: live.cache_size,
        cache_min_ttl: live.cache_min_ttl,
        ..cfg.clone()
    }
}

/// Returns false while a host-name upstream has no address yet.
async fn resync_upstreams(ctx: &LanforgeContext, dns_ctx: &DnsContext, force: bool) -> bool {
    let current: Vec<(UpstreamTarget, SocketAddr)> = dns_ctx
        .recursive
        .all_upstreams()
        .map(|m| (m.target.clone(), m.addr))
        .collect();
    let (wanted, complete) = upstream_addrs(
        &effective_upstream_targets(ctx),
        &ctx.get_dns_listen().bootstrap,
        &current,
    )
    .await;
    // The resolver keeps them by tier and domain, not in file order: compared as sets.
    let unchanged = current.len() == wanted.len() && wanted.iter().all(|w| current.contains(w));
    if !force && unchanged {
        return complete;
    }
    info!(upstreams = ?wanted.iter().map(|(t, a)| format!("{t} ({a})")).collect::<Vec<_>>(), "DNS upstreams updated");
    dns_ctx
        .recursive
        .replace_upstreams(build_upstreams(&wanted, &dns_ctx.cache).await);
    if !dns_ctx.recursive.is_empty() {
        dns_ctx.cache.invalidate_all();
    }
    complete
}

/// Points the PTR routes at `[dns.reverse]`. A resolver already in use keeps its socket.
async fn resync_reverse_routes(dns_ctx: &DnsContext, resolvers: &[DnsReverseResolver]) {
    let current = dns_ctx.recursive.reverse_routes();
    let mut routes: Vec<ReverseRoute> = Vec::with_capacity(resolvers.len());
    for r in resolvers {
        // The file form refuses host names: a reverse resolver is an address.
        let Some(addr) = r.resolver.addr.ip() else {
            continue;
        };
        let in_use = current
            .iter()
            .chain(&routes)
            .find(|route| route.upstream.target == r.resolver)
            .map(|route| Arc::clone(&route.upstream));
        let upstream = match in_use {
            Some(upstream) => upstream,
            None => match UpstreamManager::new(&r.resolver, addr, Arc::clone(&dns_ctx.cache)).await
            {
                Ok(upstream) => upstream,
                Err(e) => {
                    error!(subnet = %r.subnet, resolver = %r.resolver, error = %e, "Failed to initialize reverse resolver");
                    continue;
                }
            },
        };
        routes.push(ReverseRoute {
            subnet: r.subnet,
            upstream,
        });
    }
    dns_ctx.recursive.replace_reverse_routes(routes);
}

async fn handle_dns_request(req: DnsRequest, dns_ctx: Arc<DnsContext>) -> DnsResponse {
    match req {
        DnsRequest::Stats => {
            let stats = &dns_ctx.stats;
            DnsResponse::Stats(DnsStatsResponse {
                total_requests: stats.requests_total.load(Ordering::Relaxed),
                cache_hits: stats.cache_hits.load(Ordering::Relaxed),
                cache_misses: stats.cache_misses.load(Ordering::Relaxed),
                upstream_errors: stats.upstream_errors.load(Ordering::Relaxed),
                auth_queries: stats.auth_queries.load(Ordering::Relaxed),
                recursions: stats.recursions.load(Ordering::Relaxed),
                #[cfg(feature = "adblock")]
                blocked_queries: stats.blocked_queries.load(Ordering::Relaxed),
                #[cfg(not(feature = "adblock"))]
                blocked_queries: 0,
                resolved_total: stats.resolved_total.load(Ordering::Relaxed),
                failed_total: stats.failed_total.load(Ordering::Relaxed),
                cache_entries: stats.cache_entries.load(Ordering::Relaxed),
                cache_capacity: stats.cache_capacity.load(Ordering::Relaxed),
                cache_evictions: stats.cache_evictions.load(Ordering::Relaxed),
            })
        }
        DnsRequest::LifetimeStats => DnsResponse::LifetimeStats(dns_ctx.stats.lifetime_snapshot()),
        DnsRequest::Upstreams => DnsResponse::Upstreams(dns_ctx.recursive.snapshots()),
        DnsRequest::UpstreamAdd { .. } => {
            DnsResponse::UpstreamAdd(Err("Mutations handled via context/api dispatcher".into()))
        }
        DnsRequest::UpstreamRemove { .. } => {
            DnsResponse::UpstreamRemove(Err("Mutations handled via context/api dispatcher".into()))
        }
        DnsRequest::CacheDump {
            limit,
            offset,
            q,
            kind,
        } => {
            let q_lower = q.as_deref().map(|s| s.to_lowercase());
            let mut entries = Vec::new();
            for (name, k, data, expires_in_secs) in dns_ctx.cache.dump() {
                if let Some(target_kind) = kind
                    && k != target_kind
                {
                    continue;
                }
                if let Some(query) = &q_lower
                    && !name.to_lowercase().contains(query)
                    && !data.to_lowercase().contains(query)
                {
                    continue;
                }
                entries.push(DnsCacheEntry {
                    name,
                    kind: k,
                    data,
                    expires_in_secs,
                });
            }
            let total = entries.len();
            let start = offset.unwrap_or(0).min(total);
            let end = (start + limit.unwrap_or(total)).min(total);
            let paginated = entries[start..end].to_vec();

            DnsResponse::CacheDump(DnsCacheResponse {
                entries: paginated,
                total,
            })
        }
        DnsRequest::CacheStatsExt => {
            let (total_entries, entries_by_type, memory_usage_bytes, average_ttl_secs) =
                dns_ctx.cache.get_stats_ext();
            DnsResponse::CacheStatsExt(DnsCacheStatsExtResponse {
                total_entries,
                entries_by_type: entries_by_type
                    .into_iter()
                    .map(|(rtype, count)| (rtype.to_string(), count))
                    .collect(),
                memory_usage_bytes,
                average_ttl_secs,
                min_ttl: dns_ctx.cache.min_ttl(),
                evictions: dns_ctx.stats.cache_evictions.load(Ordering::Relaxed),
                capacity: dns_ctx.cache.capacity(),
            })
        }
        DnsRequest::AdblockStatus => {
            #[cfg(feature = "adblock")]
            {
                if let Some(adblocker) = &dns_ctx.filter {
                    let runtime_cfg = adblocker.config.read();
                    let cache_dir = dns_ctx
                        .cfg
                        .adblock_cache_dir
                        .as_deref()
                        .unwrap_or("/var/lib/lanforge");
                    let manifest_path = Path::new(cache_dir).join("adblock").join("manifest.json");
                    let manifest = AdblockManifest::load_or_default(&manifest_path);
                    let last_update = if manifest.last_merge == 0 {
                        None
                    } else {
                        Some(manifest.last_merge)
                    };
                    let mut sources_ok = 0;
                    let mut sources_failing = 0;
                    for s in manifest.sources.values() {
                        if s.consecutive_failures > 0 {
                            sources_failing += 1;
                        } else if s.last_success > 0 {
                            sources_ok += 1;
                        }
                    }

                    let adblock_cfg = dns_ctx.ctx.get_dns_adblock();
                    let next_update = if adblock_cfg.enabled {
                        let target = compute_next_refresh_target(
                            chrono::Local::now(),
                            adblock_cfg.refresh_time,
                        );
                        Some(target.timestamp() as u64)
                    } else {
                        None
                    };

                    DnsResponse::AdblockStatus(DnsAdblockStatusResponse {
                        enabled: adblocker.is_enabled(),
                        disabled_until: {
                            let until = adblocker.timer.disabled_until.load(Ordering::Relaxed);
                            if until == 0 { None } else { Some(until) }
                        },
                        remaining_secs: adblocker.timer.remaining_secs(),
                        blocklist_size: adblocker.blocklist_size(),
                        allowlist_size: adblocker.allowlist_size(),
                        blocking_mode: runtime_cfg.mode,
                        blocking_ip_v4: runtime_cfg.ipv4,
                        blocking_ip_v6: runtime_cfg.ipv6,
                        exceptions_size: adblocker.exceptions_size(),
                        last_update,
                        next_update,
                        sources_ok,
                        sources_failing,
                        refresh_time: adblock_cfg.refresh_time,
                    })
                } else {
                    DnsResponse::AdblockStatus(DnsAdblockStatusResponse::default())
                }
            }
            #[cfg(not(feature = "adblock"))]
            {
                DnsResponse::AdblockStatus(DnsAdblockStatusResponse::default())
            }
        }
        DnsRequest::AdblockSources => {
            #[cfg(feature = "adblock")]
            {
                let urls = adblock_sources(&dns_ctx.ctx);
                let cache_dir = dns_ctx
                    .cfg
                    .adblock_cache_dir
                    .as_deref()
                    .unwrap_or("/var/lib/lanforge");
                let manifest_path = Path::new(cache_dir).join("adblock").join("manifest.json");
                let manifest = AdblockManifest::load_or_default(&manifest_path);

                let sources = urls
                    .into_iter()
                    .map(|u| {
                        let id = u.source_id();
                        if let Some(sm) = manifest.sources.get(&id) {
                            AdblockSourceStatus {
                                id,
                                name: u.name.clone(),
                                url: u.url,
                                format: u.format,
                                format_detected: Some(sm.format_detected),
                                blocks: sm.stats.blocks as usize,
                                exceptions: sm.stats.exceptions as usize,
                                unsupported: sm.stats.unsupported as usize,
                                last_attempt: sm.last_attempt,
                                last_success: if sm.last_success == 0 {
                                    None
                                } else {
                                    Some(sm.last_success)
                                },
                                consecutive_failures: sm.consecutive_failures,
                                last_error: sm.last_error.clone(),
                                sample_unsupported: sm.unsupported_samples.clone(),
                                kind: u.kind,
                            }
                        } else {
                            AdblockSourceStatus {
                                id,
                                name: u.name.clone(),
                                url: u.url,
                                format: u.format,
                                format_detected: None,
                                blocks: 0,
                                exceptions: 0,
                                unsupported: 0,
                                last_attempt: 0,
                                last_success: None,
                                consecutive_failures: 0,
                                last_error: None,
                                sample_unsupported: Vec::new(),
                                kind: u.kind,
                            }
                        }
                    })
                    .collect();

                DnsResponse::AdblockSources(DnsAdblockSourcesResponse { sources })
            }
            #[cfg(not(feature = "adblock"))]
            {
                DnsResponse::AdblockSources(DnsAdblockSourcesResponse {
                    sources: Vec::new(),
                })
            }
        }
        DnsRequest::AdblockCheck { domain, client } => {
            #[cfg(feature = "adblock")]
            {
                if let Some(filter) = &dns_ctx.filter {
                    let cleaned = domain.trim_end_matches('.').to_ascii_lowercase();
                    let layers = client.map_or(ClientLayers::GLOBAL, |ip| {
                        filter.client_layers(&dns_ctx.ctx, ip)
                    });
                    let matched_filter = filter.check(&cleaned, layers);
                    let mut source_matches = Vec::new();
                    if let Some(FilterMatch {
                        origin:
                            FilterOrigin::List { source_id } | FilterOrigin::GroupList { source_id, .. },
                        action,
                        ref rule,
                        important,
                    }) = matched_filter
                    {
                        let urls = adblock_sources(&dns_ctx.ctx);
                        let url = urls
                            .iter()
                            .find(|u| u.source_id() == source_id)
                            .map(|u| u.url.clone())
                            .unwrap_or_else(|| format!("source#{source_id}"));

                        source_matches.push(AdblockSourceMatch {
                            source_id,
                            url,
                            action,
                            rule: rule.as_deref().map(ToString::to_string),
                            important,
                        });
                    }
                    DnsResponse::AdblockCheck(AdblockCheckResponse {
                        domain,
                        matched: matched_filter.is_some(),
                        filter: matched_filter,
                        source_matches,
                        bypass: layers.bypass,
                        groups: filter.group_names(layers),
                    })
                } else {
                    DnsResponse::AdblockCheck(AdblockCheckResponse {
                        domain,
                        ..Default::default()
                    })
                }
            }
            #[cfg(not(feature = "adblock"))]
            {
                let _ = client;
                DnsResponse::AdblockCheck(AdblockCheckResponse {
                    domain,
                    ..Default::default()
                })
            }
        }
        DnsRequest::AdblockSet { .. } => {
            DnsResponse::AdblockSet(Err("Mutations handled via context/api dispatcher".into()))
        }
        DnsRequest::AdblockConfigSet { .. } => DnsResponse::AdblockConfigSet(Err(
            "Mutations handled via context/api dispatcher".into(),
        )),
        DnsRequest::AdblockReload => {
            #[cfg(feature = "adblock")]
            {
                use lanforge_core::bus::LanforgeEvent;

                let _ = dns_ctx
                    .bus
                    .publish(LanforgeEvent::Dns(DnsEvent::AdblockReload));
                DnsResponse::AdblockReload(Ok(()))
            }
            #[cfg(not(feature = "adblock"))]
            {
                DnsResponse::AdblockReload(Err("Adblock not enabled".into()))
            }
        }
        DnsRequest::AdblockUrlList => {
            #[cfg(feature = "adblock")]
            {
                DnsResponse::AdblockUrlList(dns_ctx.ctx.get_dns_adblock_urls())
            }
            #[cfg(not(feature = "adblock"))]
            {
                DnsResponse::AdblockUrlList(Vec::new())
            }
        }
        DnsRequest::AdblockUrlAdd { .. } => {
            DnsResponse::AdblockUrlAdd(Err("Mutations handled via context/api dispatcher".into()))
        }
        DnsRequest::AdblockUrlRemove { .. } => DnsResponse::AdblockUrlRemove(Err(
            "Mutations handled via context/api dispatcher".into(),
        )),
        DnsRequest::Query { name, qtype } => {
            DnsResponse::Query(resolve_diagnostic_internal(&dns_ctx, &name, qtype).await)
        }
    }
}

async fn resolve_diagnostic_internal(
    dns_ctx: &DnsContext,
    name: &str,
    qtype: DnsRecordType,
) -> Result<(Vec<DnsRecordEntry>, bool, String), String> {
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

    let mut resp_buf = Vec::new();
    let Some(header) = WireHeader::parse(&wire_query) else {
        return Err("Failed to parse query header".into());
    };
    let Some(question) = WireQuestion::parse(&wire_query) else {
        return Err("Failed to parse query question".into());
    };

    let req = DnsPipelineRequest::new(
        &wire_query,
        &header,
        &question,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        TransportProtocol::Udp,
    );

    if let Err(e) = dns_ctx.pipeline.run(dns_ctx, req, &mut resp_buf).await {
        return Err(format!("Pipeline error: {e}"));
    }

    let mut decoder = WireDecoder::new(&resp_buf);
    let Some(msg) = decoder.decode_message() else {
        return Err("Failed to decode pipeline response".into());
    };

    let auth = msg.header.aa;
    let records = msg
        .answers
        .into_iter()
        .map(|r| DnsRecordEntry {
            name: r.name.to_string(),
            kind: r.rtype,
            data: r.rdata.to_string(),
            ttl: r.ttl,
        })
        .collect();

    let result_str = if let Some(ring) = &dns_ctx.query_log
        && let Some(last) = ring.get_recent(1).into_iter().next()
        && last.domain.as_ref() == name
    {
        format!("{:?}", last.result)
    } else {
        let key = CacheKey::for_query(&wire_query, &question);

        if let Some(entry) = dns_ctx.cache.cache.get(&key) {
            if entry.is_block {
                "CachedBlock".to_string()
            } else {
                "Cached".to_string()
            }
        } else if dns_ctx.rewrites.resolve_rewrite(name).is_some() {
            "Rewritten".to_string()
        } else if dns_ctx.local.resolve_local(name, qtype).is_some()
            || (qtype == DnsRecordType::PTR
                && dns_ctx
                    .local
                    .resolve_ptr(name)
                    .is_ok_and(|res| res.is_some()))
        {
            "Local".to_string()
        } else {
            #[cfg(feature = "adblock")]
            let is_blocked = dns_ctx
                .filter
                .as_ref()
                .is_some_and(|f| f.should_block(name));
            #[cfg(not(feature = "adblock"))]
            let is_blocked = false;

            if is_blocked {
                "Blocked".to_string()
            } else {
                "Forwarded".to_string()
            }
        }
    };

    Ok((records, auth, result_str))
}

/// Change of a filter-related config section observed by the DNS service loop.
enum FilterChange {
    /// A rules file or the groups changed: resync the in-memory filter.
    #[cfg_attr(not(feature = "adblock"), allow(dead_code))]
    Rules,
    /// Adblock settings changed (mode, blocking IPs, enabled).
    #[cfg_attr(not(feature = "adblock"), allow(dead_code))]
    Adblock(Arc<AdblockDbConfig>),
}

/// Filter config subscriptions. `tokio::select!` arms cannot be `#[cfg]`-gated, so without the
/// `adblock` feature this type exists but never yields.
#[cfg(feature = "adblock")]
struct FilterSubscriptions {
    rules: ConfigSubscription<AdblockRules>,
    adblock: ConfigSubscription<AdblockDbConfig>,
    policy: ConfigSubscription<AdblockPolicy>,
}

#[cfg(feature = "adblock")]
impl FilterSubscriptions {
    fn new(ctx: &LanforgeContext) -> Self {
        Self {
            rules: ctx.config_subscription(),
            adblock: ctx.config_subscription(),
            policy: ctx.config_subscription(),
        }
    }

    async fn next(&mut self) -> FilterChange {
        tokio::select! {
            Some(_) = self.rules.next() => FilterChange::Rules,
            Some(_) = self.policy.next() => FilterChange::Rules,
            Some(delta) = self.adblock.next() => FilterChange::Adblock(delta.new),
            else => future::pending().await,
        }
    }
}

#[cfg(not(feature = "adblock"))]
struct FilterSubscriptions;

#[cfg(not(feature = "adblock"))]
impl FilterSubscriptions {
    const fn new(_ctx: &LanforgeContext) -> Self {
        Self
    }

    async fn next(&mut self) -> FilterChange {
        future::pending().await
    }
}

#[cfg(feature = "adblock")]
fn apply_filter_change(dns_ctx: &DnsContext, ctx: &LanforgeContext, change: FilterChange) {
    let Some(filter) = &dns_ctx.filter else {
        return;
    };
    match change {
        FilterChange::Rules => {
            info!("Reloading adblock rules and groups");
            filter.sync_from_context(ctx);
        }
        FilterChange::Adblock(cfg) => {
            info!("Reloading adblock config");
            filter.replace_config(cfg.blocking_mode, cfg.blocking_ip_v4, cfg.blocking_ip_v6);
            filter.set_enabled(cfg.enabled);
        }
    }
    dns_ctx.cache.invalidate_all();
}

#[cfg(not(feature = "adblock"))]
fn apply_filter_change(_dns_ctx: &DnsContext, _ctx: &LanforgeContext, _change: FilterChange) {}
