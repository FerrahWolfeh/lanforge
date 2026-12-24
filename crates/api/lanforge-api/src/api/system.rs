use std::net::{Ipv4Addr, Ipv6Addr};

use super::common::{
    Capabilities, HttpDataResponse, HttpWrappedResponse, ServerCapabilities, ServiceBanner,
};
use lanforge_types::logging::{LogFilter, LogLevelStatus};
use lanforge_types::network::dhcp::{Dhcpv4Pool, Dhcpv6Pool};
use lanforge_types::network::firewall::{
    FirewallCommitResponse, FirewallConfig, FirewallStatus, FirewallValidationReport,
};
use lanforge_types::network::ipv6_pd::{Ipv6PdConfig, Ipv6PdStatus};
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::ra::{DnsslConfig, RAPrefix, RaServerConfig, RdnssConfig};
use lanforge_types::network::traffic::{TrafficConfig, TrafficTelemetryResponse};
use lanforge_types::storage::TableUsage;
use lanforge_types::system::{
    PppoeStatusResponse, RaStatusResponse, RuntimeTasks, ServiceId, TrafficStatusResponse,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Interface information.
#[derive(Debug, Serialize, Clone, Deserialize, TS)]
pub struct Interfaces {
    /// Lan interface name (e.g., "eth0").
    pub lan: String,
}

/// Full system status information.
#[derive(Debug, Serialize, Deserialize, TS)]
pub struct StatusResponse {
    /// Seconds since the daemon started.
    pub uptime_secs: u64,
    /// Current daemon version.
    pub version: String,
    /// Underlying database statistics.
    pub db: DbStatus,
    /// Local network interface and prefix status.
    pub network: NetworkStatus,
    /// Usage of system resources (CPU, Memory).
    pub resources: ResourcesStatus,
    /// General device counting statistics.
    pub devices: DevicesStats,
    /// Daemon capabilities.
    pub capabilities: Capabilities,
    /// Decoupled server capabilities (compiled vs enabled).
    pub server_caps: ServerCapabilities,
    /// Decoupled service banners.
    pub service_banners: Vec<ServiceBanner>,
    /// Config file problems found at the last load or reload: what is not applied and why.
    /// Always serialized: postcard (UDS) has no field names, a skipped field ends the message
    /// early and the client cannot decode it.
    #[serde(default)]
    pub config_issues: Vec<String>,
}

/// Response containing all decoupled service banners.
#[derive(Debug, Serialize, Deserialize, TS)]
pub struct ServiceBannersResponse {
    pub banners: Vec<ServiceBanner>,
}

/// What stopping a service does to the running services that `Require` it (D-20): they keep
/// running and apply their loss policy; none is stopped or restarted.
#[derive(Debug, Serialize, Deserialize, TS)]
pub struct ServiceStopImpactResponse {
    pub id: ServiceId,
    pub affected: Vec<StopImpactEntry>,
    /// What the stop does beyond the graph (e.g. `PPPoE`: the internet goes down), if serving.
    /// Always serialized (postcard on the UDS).
    pub warning: Option<String>,
}

/// One running dependent of a service about to stop.
#[derive(Debug, Serialize, Deserialize, TS)]
pub struct StopImpactEntry {
    pub id: ServiceId,
    pub name: String,
    pub outcome: StopOutcome,
}

/// What a dependent does while a service it requires is stopped (its `LossPolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum StopOutcome {
    /// Keeps running unchanged.
    KeepsRunning,
    /// Keeps running, shown as degraded.
    Degraded,
    /// Stays up but suspends its work until the service is back.
    Paused,
}

impl StopOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepsRunning => "keeps running",
            Self::Degraded => "degraded",
            Self::Paused => "paused",
        }
    }
}

impl HttpWrappedResponse for ServiceStopImpactResponse {
    type Wrapper = HttpDataResponse<ServiceStopImpactResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

/// Statistics and path information for the persistent database.
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct DbStatus {
    /// Filesystem path to the database file.
    pub path: String,
    /// Current database file size in bytes.
    pub size_bytes: u64,
    /// Seconds since the last data flush to disk.
    pub last_flush_secs_ago: u64,
}

/// Statistics about daemon resource consumption.
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct ResourcesStatus {
    /// Resident Set Size (RSS) in bytes.
    pub memory_rss_bytes: u64,
    /// Virtual Memory Size (VMS) in bytes.
    pub memory_vms_bytes: u64,
}

/// The daemon's memory, split by where it goes (`GET /memory`).
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct MemoryResponse {
    /// Resident set size.
    pub rss_bytes: u64,
    /// Resident anonymous memory: heap and thread stacks.
    pub anon_bytes: u64,
    /// Resident file pages (the mapped binary, the adblock lists); the kernel drops and reloads
    /// them under memory pressure.
    pub file_bytes: u64,
    /// Threads of the daemon process.
    pub threads: u32,
    /// glibc's heap; `None` off glibc (with another allocator installed it stays near zero).
    pub heap: Option<HeapUsage>,
    /// Live tasks of each Tokio runtime.
    pub runtimes: Vec<RuntimeTasks>,
    /// The runtime database; `None` when it is not a file (in-memory mode) or unreadable.
    pub runtime_db: Option<RuntimeDbUsage>,
}

impl HttpWrappedResponse for MemoryResponse {
    type Wrapper = HttpDataResponse<MemoryResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

/// glibc's heap accounting.
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct HeapUsage {
    /// Bytes in allocated chunks.
    pub in_use_bytes: u64,
    /// Free bytes in the heap, resident or not: the daemon returns their pages to the kernel
    /// every minute, so `anon_bytes` tells what they hold in RAM.
    pub free_bytes: u64,
    /// Bytes of large blocks served by their own mapping.
    pub mmap_bytes: u64,
}

/// The runtime database (logs, analytics, runtime devices); on tmpfs its file is RAM.
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct RuntimeDbUsage {
    pub path: String,
    /// Bytes the file occupies (on tmpfs, RAM).
    pub resident_bytes: u64,
    /// The file's length.
    pub file_bytes: u64,
    /// Queries in the DNS query log.
    pub query_log_rows: u64,
    /// Per table, largest first.
    pub tables: Vec<TableUsage>,
}

/// Information about the host's current network configuration.
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct NetworkStatus {
    /// Primary LAN interface being managed (e.g., "eth0").
    pub lan_iface: String,
    /// Primary IPv4 address of the LAN interface.
    pub lan_ipv4: Option<Ipv4Addr>,
    /// Primary IPv4 address with CIDR (e.g., "192.168.1.1/24").
    pub lan_ipv4_cidr: Option<u8>,
    /// Primary IPv6 address of the LAN interface.
    pub lan_ipv6: Option<Ipv6Addr>,
    /// Primary GUA prefix.
    pub gua: Option<Ipv6Addr>,
    /// Primary ULA prefix.
    pub ula: Option<Ipv6Addr>,
}

/// Device classification statistics.
#[derive(Debug, Serialize, Deserialize, Default, TS)]
pub struct DevicesStats {
    /// Combined total of all devices in database.
    pub total: usize,
    /// Devices seen in the last 5 minutes.
    pub online: usize,
    /// Devices configured via `lanforge.toml`.
    pub static_toml: usize,
    /// Devices configured/updated via CLI control.
    pub managed_cli: usize,
    /// Purely dynamic devices (no manual config).
    pub dynamic: usize,
}

use crate::api::devices::HostConfigEntry;
use crate::api::dns::{AllowlistEntry, DnsUpstreamConfig};
use lanforge_types::network::dns::{
    AdblockUrlEntry,
    adblock::{AdblockDbConfig, AdblockRuleEntry, RewriteRule},
};

use lanforge_types::network::DnsReverseResolver;
use lanforge_types::network::dhcp::DhcpOptionsConfig;

/// Unified system configuration export aggregating all persistent database tables.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct SystemConfigExport {
    pub hosts: Vec<HostConfigEntry>,
    pub dns_rewrites: Vec<RewriteRule>,
    pub dns_upstreams: Vec<DnsUpstreamConfig>,
    pub dns_adblock_config: AdblockDbConfig,
    pub dns_adblock_urls: Vec<AdblockUrlEntry>,
    pub dns_allowlist: Vec<AllowlistEntry>,
    #[serde(default)]
    pub dns_adblock_rules: Option<Vec<AdblockRuleEntry>>,
    pub dhcp_v4_pools: Option<Vec<Dhcpv4Pool>>,
    pub dhcp_v6_pools: Option<Vec<Dhcpv6Pool>>,
    pub ra_prefixes: Option<Vec<RAPrefix>>,
    pub ra_rdnss: Option<Vec<RdnssConfig>>,
    pub ra_dnssl: Option<Vec<DnsslConfig>>,
    pub pppoe_config: Option<Box<PppoeConfig>>,
    #[serde(default)]
    pub dhcp_options: Option<Box<DhcpOptionsConfig>>,
    #[serde(default)]
    pub dns_reverse_resolvers: Option<Vec<DnsReverseResolver>>,
    #[serde(default)]
    pub firewall_config: Option<Box<FirewallConfig>>,
    #[serde(default)]
    pub traffic_config: Option<Box<TrafficConfig>>,
    #[serde(default)]
    pub system_iface: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub ipv6_pd: Option<Ipv6PdConfig>,
}

impl HttpWrappedResponse for PppoeConfig {
    type Wrapper = HttpDataResponse<PppoeConfig>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for StatusResponse {
    type Wrapper = HttpDataResponse<StatusResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for ServiceBannersResponse {
    type Wrapper = HttpDataResponse<ServiceBannersResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for SystemConfigExport {
    type Wrapper = HttpDataResponse<SystemConfigExport>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, TS)]
#[serde(rename_all = "snake_case")]
pub enum ImportSection {
    Hosts,
    DnsRewrites,
    DnsUpstreams,
    DnsAdblockConfig,
    DnsAdblockUrls,
    DnsAllowlist,
    DnsAdblockRules,
    DhcpV4Pools,
    DhcpV6Pools,
    RaPrefixes,
    RaRdnss,
    RaDnssl,
    PppoeConfig,
    DhcpOptions,
    DnsReverseResolvers,
    FirewallConfig,
    TrafficConfig,
    Ipv6Pd,
}

impl ImportSection {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Hosts => "hosts",
            Self::DnsRewrites => "dns_rewrites",
            Self::DnsUpstreams => "dns_upstreams",
            Self::DnsAdblockConfig => "dns_adblock_config",
            Self::DnsAdblockUrls => "dns_adblock_urls",
            Self::DnsAllowlist => "dns_allowlist",
            Self::DnsAdblockRules => "dns_adblock_rules",
            Self::DhcpV4Pools => "dhcp_v4_pools",
            Self::DhcpV6Pools => "dhcp_v6_pools",
            Self::RaPrefixes => "ra_prefixes",
            Self::RaRdnss => "ra_rdnss",
            Self::RaDnssl => "ra_dnssl",
            Self::PppoeConfig => "pppoe_config",
            Self::DhcpOptions => "dhcp_options",
            Self::DnsReverseResolvers => "dns_reverse_resolvers",
            Self::FirewallConfig => "firewall_config",
            Self::TrafficConfig => "traffic_config",
            Self::Ipv6Pd => "ipv6_pd",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct ImportResult {
    pub section: ImportSection,
    pub success: bool,
    pub count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct SystemConfigImportResponse {
    pub results: Vec<ImportResult>,
    pub total_success: bool,
}

impl HttpWrappedResponse for SystemConfigImportResponse {
    type Wrapper = HttpDataResponse<SystemConfigImportResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for PppoeStatusResponse {
    type Wrapper = HttpDataResponse<PppoeStatusResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for Ipv6PdStatus {
    type Wrapper = HttpDataResponse<Ipv6PdStatus>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for RaStatusResponse {
    type Wrapper = HttpDataResponse<RaStatusResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for RaServerConfig {
    type Wrapper = HttpDataResponse<RaServerConfig>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

pub use lanforge_types::system::{
    NetworkInterfaceInfo, SetupPayload, SetupPppoeNftables, SetupRaConfig, SetupResponse,
    SetupStatusResponse, SetupWanConfig,
};

impl HttpWrappedResponse for SetupStatusResponse {
    type Wrapper = HttpDataResponse<SetupStatusResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for SetupResponse {
    type Wrapper = HttpDataResponse<SetupResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for FirewallConfig {
    type Wrapper = HttpDataResponse<FirewallConfig>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for FirewallStatus {
    type Wrapper = HttpDataResponse<FirewallStatus>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for FirewallValidationReport {
    type Wrapper = HttpDataResponse<FirewallValidationReport>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for FirewallCommitResponse {
    type Wrapper = HttpDataResponse<FirewallCommitResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for TrafficConfig {
    type Wrapper = HttpDataResponse<TrafficConfig>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for TrafficStatusResponse {
    type Wrapper = HttpDataResponse<TrafficStatusResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for TrafficTelemetryResponse {
    type Wrapper = HttpDataResponse<TrafficTelemetryResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

/// A change of the daemon's log filter.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
pub struct SetLogLevelRequest {
    /// The new filter; `None` drops the saved and any temporary filter (back to `RUST_LOG`).
    pub filter: Option<LogFilter>,
    /// How long the filter lasts, in seconds; `None` saves it (kept across restarts).
    /// Required for a filter with `trace` anywhere.
    pub duration_secs: Option<u64>,
}

impl HttpWrappedResponse for LogLevelStatus {
    type Wrapper = HttpDataResponse<LogLevelStatus>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}
