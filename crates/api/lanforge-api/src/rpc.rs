use crate::api::{
    AdblockCheckResponse, AdblockGroupChange, AuthTokenResponse, AuthTokensResponse, BackupBundle,
    CreateUserPayload, DeviceListQuery, DevicesResponse, DhcpOptionsResponse,
    DhcpPoolsConfigResponse, DhcpPoolsResponse, DhcpReconcileResponse, DnsAdblockGroupsResponse,
    DnsAdblockRulesResponse, DnsAdblockSourcesResponse, DnsAdblockStatusResponse,
    DnsAdblockUrlsResponse, DnsAllowlistResponse, DnsAnalyticsResponse, DnsCacheResponse,
    DnsCacheStatsExtResponse, DnsQueryLogResponse, DnsQueryResponse, DnsReverseResolversResponse,
    DnsRewritesResponse, DnsStatsResponse, DnsUpstreamModeResponse, DnsUpstreamsResponse,
    EventKind, HostConfigEntry, HostsResponse, LeasesResponse, MemoryResponse, RpcCallError,
    ServiceBannersResponse, ServiceStopImpactResponse, SetLogLevelRequest, SetupPayload,
    SetupResponse, SetupStatusResponse, SimpleSuccess, StatusResponse, SystemConfigExport,
    SystemConfigImportResponse, TransientHostsResponse, UserListResponse, UserResponse,
    WhoisResponse,
};
use lanforge_macros::lanforge_rpc;
use lanforge_types::{
    auth::ApiScopes,
    identifiers::MacAddr,
    logging::LogLevelStatus,
    network::{
        QueryResult, TrafficConfig,
        dhcp::{DhcpOptionsConfig, Dhcpv4Pool, Dhcpv6Pool},
        dns::{
            DnsRecordType,
            adblock::{AdblockSourceFormat, AdblockUrlKind, BlockingMode, RewriteRule, TimeOfDay},
            upstream::{UpstreamMode, UpstreamProtocol},
        },
        firewall::{
            FirewallCommitRequest, FirewallCommitResponse, FirewallConfig, FirewallStatus,
            FirewallValidationReport, RulesetFormat,
        },
        ipv6_pd::{Ipv6PdConfig, Ipv6PdStatus},
        pppoe::PppoeConfig,
        ra::RaServerConfig,
        traffic::TrafficTelemetryResponse,
    },
    system::{PppoeStatusResponse, RaStatusResponse, ServiceAction, TrafficStatusResponse},
    update::LeaseTarget,
};

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[allow(clippy::too_many_arguments)]
#[lanforge_rpc]
pub trait LanforgeRpc {
    /// The daemon's build token (`lanforge_types::build::BuildInfo`). **Must stay the first
    /// method:** request and response variant 0 carrying a `String` is the one message every
    /// lanforge build reads alike, so a CLI can tell which daemon it talks to even when the rest
    /// of the protocol differs.
    fn build(&self) -> impl Future<Output = String> + Send;
    fn status(&self) -> impl Future<Output = Result<Box<StatusResponse>, RpcCallError>> + Send;
    fn service_control(
        &self,
        id: String,
        action: ServiceAction,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn service_banners(
        &self,
    ) -> impl Future<Output = Result<ServiceBannersResponse, RpcCallError>> + Send;
    fn list_devices(
        &self,
        query: Box<DeviceListQuery>,
    ) -> impl Future<Output = Result<DevicesResponse, RpcCallError>> + Send;
    /// Replaces the addresses linked to a device (tailnet / VPN addresses).
    fn device_linked_addresses_set(
        &self,
        mac: MacAddr,
        addresses: Vec<IpAddr>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn reload(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn log(
        &self,
        follow: bool,
        n: Option<usize>,
        filter: Option<Vec<EventKind>>,
    ) -> impl Future<Output = Result<(), RpcCallError>> + Send;

    fn shutdown(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn host_add(
        &self,
        entry: Box<HostConfigEntry>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn host_import(
        &self,
        hosts: Vec<HostConfigEntry>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn host_set(
        &self,
        mac: MacAddr,
        field: String,
        value: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn host_remove(
        &self,
        mac: MacAddr,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn host_list(&self) -> impl Future<Output = Result<HostsResponse, RpcCallError>> + Send;
    fn lease_renew(
        &self,
        mac: MacAddr,
        target: Option<LeaseTarget>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn lease_release(
        &self,
        mac: MacAddr,
        target: Option<LeaseTarget>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dhcp_pools(&self) -> impl Future<Output = Result<DhcpPoolsResponse, RpcCallError>> + Send;
    fn dhcp_options(
        &self,
    ) -> impl Future<Output = Result<Box<DhcpOptionsResponse>, RpcCallError>> + Send;
    fn update_dhcp_options(
        &self,
        options: Box<DhcpOptionsConfig>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dhcp_pools_config(
        &self,
    ) -> impl Future<Output = Result<Box<DhcpPoolsConfigResponse>, RpcCallError>> + Send;
    fn update_dhcp_pools_config(
        &self,
        v4_pools: Vec<Dhcpv4Pool>,
        v6_pools: Vec<Dhcpv6Pool>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dhcp_reconcile(
        &self,
    ) -> impl Future<Output = Result<DhcpReconcileResponse, RpcCallError>> + Send;
    fn db_log_clean(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn db_prune(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn purge(
        &self,
        mac: MacAddr,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn wol(
        &self,
        target: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn whois(
        &self,
        target: String,
    ) -> impl Future<Output = Result<Box<WhoisResponse>, RpcCallError>> + Send;
    fn dns_stats(&self)
    -> impl Future<Output = Result<Box<DnsStatsResponse>, RpcCallError>> + Send;
    fn dns_analytics(
        &self,
        limit: Option<usize>,
        client: Option<String>,
    ) -> impl Future<Output = Result<Box<DnsAnalyticsResponse>, RpcCallError>> + Send;
    fn dns_upstreams(
        &self,
    ) -> impl Future<Output = Result<DnsUpstreamsResponse, RpcCallError>> + Send;
    fn dns_upstream_add(
        &self,
        addr: SocketAddr,
        protocol: UpstreamProtocol,
        domain: Option<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_upstream_remove(
        &self,
        addr: SocketAddr,
        protocol: UpstreamProtocol,
        domain: Option<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_upstream_mode_get(
        &self,
    ) -> impl Future<Output = Result<DnsUpstreamModeResponse, RpcCallError>> + Send;
    fn dns_upstream_mode_set(
        &self,
        mode: UpstreamMode,
    ) -> impl Future<Output = Result<DnsUpstreamModeResponse, RpcCallError>> + Send;
    fn dns_query(
        &self,
        name: String,
        record_type: Option<DnsRecordType>,
    ) -> impl Future<Output = Result<Box<DnsQueryResponse>, RpcCallError>> + Send;
    fn dns_cache_flush(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_cache_dump(
        &self,
        limit: Option<usize>,
        offset: Option<usize>,
        q: Option<String>,
        kind: Option<DnsRecordType>,
    ) -> impl Future<Output = Result<DnsCacheResponse, RpcCallError>> + Send;
    fn dns_cache_stats_ext(
        &self,
    ) -> impl Future<Output = Result<Box<DnsCacheStatsExtResponse>, RpcCallError>> + Send;
    fn dns_adblock_set(
        &self,
        enabled: bool,
        duration_secs: Option<u64>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_config_set(
        &self,
        blocking_mode: Option<BlockingMode>,
        blocking_ip_v4: Option<Option<Ipv4Addr>>,
        blocking_ip_v6: Option<Option<Ipv6Addr>>,
        refresh_time: Option<TimeOfDay>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_reload(
        &self,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    #[allow(clippy::too_many_arguments)]
    fn dns_query_log(
        &self,
        follow: bool,
        n: Option<usize>,
        client: Option<String>,
        domain: Option<String>,
        qtype: Option<DnsRecordType>,
        result: Option<QueryResult>,
        offset: Option<usize>,
    ) -> impl Future<Output = Result<DnsQueryLogResponse, RpcCallError>> + Send;
    fn dns_adblock_status(
        &self,
    ) -> impl Future<Output = Result<Box<DnsAdblockStatusResponse>, RpcCallError>> + Send;
    fn dns_block(
        &self,
        domain: String,
        group: Option<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_allow(
        &self,
        domain: String,
        group: Option<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_unallow(
        &self,
        domain: String,
        group: Option<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_rewrite_add(
        &self,
        rule: Box<RewriteRule>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_rewrite_remove(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_rewrite_clear(&self)
    -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_rewrite_import(
        &self,
        rules: Vec<RewriteRule>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_rewrite_export(
        &self,
    ) -> impl Future<Output = Result<DnsRewritesResponse, RpcCallError>> + Send;
    fn dns_rewrites(
        &self,
    ) -> impl Future<Output = Result<DnsRewritesResponse, RpcCallError>> + Send;
    fn dns_allowlist(
        &self,
        group: Option<String>,
    ) -> impl Future<Output = Result<DnsAllowlistResponse, RpcCallError>> + Send;
    fn dns_adblock_url_add(
        &self,
        name: Option<String>,
        url: String,
        kind: AdblockUrlKind,
        format: Option<AdblockSourceFormat>,
        group: Option<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_url_remove(
        &self,
        url: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_url_list(
        &self,
    ) -> impl Future<Output = Result<DnsAdblockUrlsResponse, RpcCallError>> + Send;
    fn dns_adblock_sources(
        &self,
    ) -> impl Future<Output = Result<DnsAdblockSourcesResponse, RpcCallError>> + Send;
    fn dns_adblock_check(
        &self,
        domain: String,
        client: Option<IpAddr>,
    ) -> impl Future<Output = Result<Box<AdblockCheckResponse>, RpcCallError>> + Send;
    fn dns_adblock_rules(
        &self,
        group: Option<String>,
    ) -> impl Future<Output = Result<DnsAdblockRulesResponse, RpcCallError>> + Send;
    fn dns_adblock_groups(
        &self,
    ) -> impl Future<Output = Result<Box<DnsAdblockGroupsResponse>, RpcCallError>> + Send;
    fn dns_adblock_group_create(
        &self,
        name: String,
        lists: Vec<String>,
        clients: Vec<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_group_change(
        &self,
        name: String,
        change: Box<AdblockGroupChange>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_group_delete(
        &self,
        name: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_bypass_change(
        &self,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_adblock_device_change(
        &self,
        mac: MacAddr,
        join: Vec<String>,
        leave: Vec<String>,
        bypass: Option<bool>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn db_reset(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn leases(&self) -> impl Future<Output = Result<LeasesResponse, RpcCallError>> + Send;
    fn ak_generate(
        &self,
        name: String,
        scopes: Option<ApiScopes>,
        expires_at: Option<i64>,
    ) -> impl Future<Output = Result<Box<AuthTokenResponse>, RpcCallError>> + Send;
    fn ak_delete(
        &self,
        id_or_name: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn ak_renew(
        &self,
        id_or_name: String,
    ) -> impl Future<Output = Result<Box<AuthTokenResponse>, RpcCallError>> + Send;
    fn ak_list(&self) -> impl Future<Output = Result<AuthTokensResponse, RpcCallError>> + Send;
    fn system_config_export(
        &self,
    ) -> impl Future<Output = Result<Box<SystemConfigExport>, RpcCallError>> + Send;
    fn system_config_import(
        &self,
        config: Box<SystemConfigExport>,
    ) -> impl Future<Output = Result<SystemConfigImportResponse, RpcCallError>> + Send;
    fn dns_reverse_resolver_add(
        &self,
        subnet: String,
        resolver_uri: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_reverse_resolver_remove(
        &self,
        subnet: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn dns_reverse_resolver_list(
        &self,
    ) -> impl Future<Output = Result<DnsReverseResolversResponse, RpcCallError>> + Send;
    fn transient_host_list(
        &self,
    ) -> impl Future<Output = Result<TransientHostsResponse, RpcCallError>> + Send;
    fn pppoe_status(
        &self,
    ) -> impl Future<Output = Result<Box<PppoeStatusResponse>, RpcCallError>> + Send;
    /// The IPv6 prefix client: its settings and the prefix it holds.
    fn ipv6_pd(&self) -> impl Future<Output = Result<Box<Ipv6PdStatus>, RpcCallError>> + Send;
    fn update_ipv6_pd(
        &self,
        cfg: Ipv6PdConfig,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn pppoe_reconnect(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn pppoe_disconnect(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn pppoe_config(&self) -> impl Future<Output = Result<Box<PppoeConfig>, RpcCallError>> + Send;
    fn update_pppoe_config(
        &self,
        cfg: Box<PppoeConfig>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn ra_status(&self)
    -> impl Future<Output = Result<Box<RaStatusResponse>, RpcCallError>> + Send;
    fn ra_config(&self) -> impl Future<Output = Result<Box<RaServerConfig>, RpcCallError>> + Send;

    fn update_ra_config(
        &self,
        cfg: Box<RaServerConfig>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn ra_trigger(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn user_create(
        &self,
        payload: Box<CreateUserPayload>,
    ) -> impl Future<Output = Result<Box<UserResponse>, RpcCallError>> + Send;
    fn user_list(&self) -> impl Future<Output = Result<UserListResponse, RpcCallError>> + Send;
    fn user_delete(
        &self,
        username: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn user_passwd(
        &self,
        username: String,
        new_password: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn system_setup_status(
        &self,
    ) -> impl Future<Output = Result<Box<SetupStatusResponse>, RpcCallError>> + Send;
    fn system_setup(
        &self,
        payload: Box<SetupPayload>,
    ) -> impl Future<Output = Result<Box<SetupResponse>, RpcCallError>> + Send;
    fn firewall_status(
        &self,
    ) -> impl Future<Output = Result<Box<FirewallStatus>, RpcCallError>> + Send;
    fn firewall_config(
        &self,
    ) -> impl Future<Output = Result<Box<FirewallConfig>, RpcCallError>> + Send;
    fn update_firewall_config(
        &self,
        cfg: Box<FirewallConfig>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn firewall_reload(&self) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn firewall_propose(
        &self,
        candidate: Box<FirewallConfig>,
    ) -> impl Future<Output = Result<Box<FirewallValidationReport>, RpcCallError>> + Send;
    fn firewall_commit(
        &self,
        req: Box<FirewallCommitRequest>,
    ) -> impl Future<Output = Result<Box<FirewallCommitResponse>, RpcCallError>> + Send;
    fn firewall_confirm(
        &self,
        tx_id: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn firewall_abort(
        &self,
        tx_id: String,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    /// The firewall's table as the kernel holds it.
    fn firewall_ruleset(
        &self,
        format: RulesetFormat,
    ) -> impl Future<Output = Result<String, RpcCallError>> + Send;
    fn traffic_status(
        &self,
    ) -> impl Future<Output = Result<Box<TrafficStatusResponse>, RpcCallError>> + Send;
    fn traffic_config(
        &self,
    ) -> impl Future<Output = Result<Box<TrafficConfig>, RpcCallError>> + Send;
    fn update_traffic_config(
        &self,
        cfg: Box<TrafficConfig>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    fn traffic_telemetry(
        &self,
    ) -> impl Future<Output = Result<Box<TrafficTelemetryResponse>, RpcCallError>> + Send;
    /// The configuration file as it is on disk.
    fn system_config_toml(&self) -> impl Future<Output = Result<String, RpcCallError>> + Send;
    /// Dry-run of a stop: the running services that require `id` and what they do (D-20).
    fn service_stop_impact(
        &self,
        id: String,
    ) -> impl Future<Output = Result<ServiceStopImpactResponse, RpcCallError>> + Send;
    /// The daemon's log filter and where it comes from.
    fn log_level(&self) -> impl Future<Output = Result<Box<LogLevelStatus>, RpcCallError>> + Send;
    /// Changes the log filter (saved, or for a limited time); answers the new status.
    fn set_log_level(
        &self,
        req: SetLogLevelRequest,
    ) -> impl Future<Output = Result<Box<LogLevelStatus>, RpcCallError>> + Send;
    /// The plain backup bundle (admin only; the client seals it).
    fn backup(&self) -> impl Future<Output = Result<Box<BackupBundle>, RpcCallError>> + Send;
    /// Restores a bundle: refused as a whole (nothing written) or written and reloaded in place.
    fn restore(
        &self,
        bundle: Box<BackupBundle>,
    ) -> impl Future<Output = Result<SimpleSuccess, RpcCallError>> + Send;
    /// The daemon's memory, split by where it goes.
    fn memory(&self) -> impl Future<Output = Result<Box<MemoryResponse>, RpcCallError>> + Send;
}
