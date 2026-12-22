use lanforge_types::{
    events::TimedEvent,
    logging::LogLevelStatus,
    network::{
        TrafficConfig,
        dns::adblock::rules_file::RulesImport,
        firewall::{
            FirewallCommitResponse, FirewallConfig, FirewallStatus, FirewallValidationReport,
        },
        ipv6_pd::Ipv6PdStatus,
        pppoe::PppoeConfig,
        ra::RaServerConfig,
        traffic::TrafficTelemetryResponse,
    },
    system::{PppoeStatusResponse, RaStatusResponse, TrafficStatusResponse},
};
use serde::{Deserialize, Serialize};

pub mod auth;
pub mod backup;
pub mod common;
pub mod devices;
pub mod dhcp;
pub mod dns;
pub mod events;
pub mod system;

pub use auth::*;
pub use backup::*;
pub use common::*;
pub use devices::*;
pub use dhcp::*;
pub use dns::*;
pub use events::*;
pub use system::*;

/// Represents a response sent from the daemon to a client.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Response {
    /// Detailed system status.
    Status(Box<StatusResponse>),
    /// List of managed devices.
    Devices(DevicesResponse),
    /// List of manually configured hosts.
    Hosts(HostsResponse),
    /// Generic error message.
    Error {
        /// Human-readable error description.
        error: String,
    },
    /// The request was refused (an invalid value, one the configuration cannot hold, a
    /// conflict): the caller's to fix, nothing changed. HTTP 400.
    Rejected {
        /// Why, for the user.
        error: String,
    },
    /// The item the request names does not exist; nothing changed. HTTP 404.
    NotFound {
        /// What was not found, for the user.
        error: String,
    },
    /// Generic success indicator.
    Success(SimpleSuccess),
    /// A live event from the internal bus (for 'watch' or 'log' commands).
    Event(TimedEvent),
    /// Response for a Whois query.
    Whois(Box<WhoisResponse>),
    /// Response for DNS statistics.
    DnsStats(Box<DnsStatsResponse>),
    /// Response for DNS analytics.
    DnsAnalytics(Box<DnsAnalyticsResponse>),
    /// Response for DNS upstreams status.
    DnsUpstreams(DnsUpstreamsResponse),
    /// Response for DNS upstream mode.
    DnsUpstreamMode(DnsUpstreamModeResponse),
    /// Response for a DNS diagnostic query.
    DnsQuery(Box<DnsQueryResponse>),
    /// Response for DNS query logs.
    DnsQueryLog(DnsQueryLogResponse),
    /// Response for DNS adblock status.
    DnsAdblockStatus(Box<DnsAdblockStatusResponse>),
    /// Response for DHCP pool utilization.
    DhcpPools(DhcpPoolsResponse),
    /// Response for DNS cache dump.
    DnsCache(DnsCacheResponse),
    /// List of active DHCP leases.
    Leases(LeasesResponse),
    /// List of DNS rewrite rules.
    DnsRewrites(DnsRewritesResponse),
    /// List of DNS allowlist entries.
    DnsAllowlist(DnsAllowlistResponse),
    /// List of adblock source URLs.
    DnsAdblockUrls(DnsAdblockUrlsResponse),
    /// List of custom adblock rules.
    DnsAdblockRules(DnsAdblockRulesResponse),
    /// Response for adblock compiled sources status.
    DnsAdblockSources(DnsAdblockSourcesResponse),
    /// Response for adblock domain diagnostic check.
    AdblockCheck(Box<AdblockCheckResponse>),
    /// Response for a generated API token.
    AuthToken(Box<AuthTokenResponse>),
    /// List of all API tokens.
    AuthTokens(AuthTokensResponse),
    /// In-depth DNS cache stats.
    DnsCacheStatsExt(Box<DnsCacheStatsExtResponse>),
    /// Decoupled service banners.
    ServiceBanners(ServiceBannersResponse),
    /// Full system configuration export.
    SystemConfig(Box<SystemConfigExport>),
    /// The plain backup bundle (admin only; the CLI seals it).
    Backup(Box<BackupBundle>),
    /// Full system configuration import response.
    SystemConfigImport(SystemConfigImportResponse),
    /// List of DNS reverse resolvers.
    DnsReverseResolvers(DnsReverseResolversResponse),
    /// List of transient hosts.
    TransientHosts(TransientHostsResponse),
    /// `PPPoE` session status response.
    PppoeStatus(Box<PppoeStatusResponse>),
    /// `PPPoE` configuration response.
    PppoeConfig(Box<PppoeConfig>),
    /// Router Advertisement server status and metrics response.
    RaStatus(Box<RaStatusResponse>),
    /// Router Advertisement runtime configuration response.
    RaConfig(Box<RaServerConfig>),
    /// DHCPv6-PD client settings and state.
    Ipv6Pd(Box<Ipv6PdStatus>),
    /// User account details response.
    User(Box<UserResponse>),
    /// List of user accounts response.
    UserList(UserListResponse),
    /// Configured DHCP options response.
    DhcpOptions(Box<DhcpOptionsResponse>),
    /// Configured DHCP pools configuration response.
    DhcpPoolsConfig(Box<DhcpPoolsConfigResponse>),
    /// Setup status response.
    SetupStatus(Box<SetupStatusResponse>),
    /// Setup completion response.
    Setup(Box<SetupResponse>),
    /// DHCP lease sanity check and reconciliation response.
    DhcpReconcile(DhcpReconcileResponse),
    /// Firewall operational status and metrics response.
    FirewallStatus(Box<FirewallStatus>),
    /// Firewall declarative configuration response.
    FirewallConfig(Box<FirewallConfig>),
    /// Firewall transaction pre-flight validation report.
    FirewallValidation(Box<FirewallValidationReport>),
    /// Firewall transaction commit result.
    FirewallCommit(Box<FirewallCommitResponse>),
    /// Traffic and SQM operational status and metrics response.
    TrafficStatus(Box<TrafficStatusResponse>),
    /// Traffic and SQM declarative configuration response.
    TrafficConfig(Box<TrafficConfig>),
    /// Traffic telemetry response containing instantaneous rates, conntrack, and SQM stats.
    TrafficTelemetry(Box<TrafficTelemetryResponse>),
    /// What a bulk import of adblock rules did.
    DnsAdblockRulesImport(Box<RulesImport>),
    DnsAdblockGroups(Box<DnsAdblockGroupsResponse>),
    /// The running services a stop would affect (D-20 dry-run).
    ServiceStopImpact(ServiceStopImpactResponse),
    /// The daemon's log filter and where it comes from.
    LogLevel(Box<LogLevelStatus>),
    /// One device's DNS activity over the last day.
    DeviceDns(Box<DeviceDnsResponse>),
    /// One domain's DNS activity over the last day.
    DnsDomain(Box<DnsDomainResponse>),
    /// What the daemon resolves to one device (forwards, rewrites, bound names).
    DeviceRules(Box<DeviceRulesResponse>),
    /// The daemon's memory, split by where it goes.
    Memory(Box<MemoryResponse>),
    /// The firewall's table as the kernel holds it (`nft list table`).
    FirewallRuleset(String),
    /// The service the request needs is not running (disabled, or not up yet): nothing changed,
    /// and the request is worth repeating once it is. HTTP 503.
    Unavailable {
        /// Which service, for the user.
        error: String,
    },
}
