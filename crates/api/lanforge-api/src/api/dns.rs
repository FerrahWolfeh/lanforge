use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use super::common::{
    CacheMeta, HttpDataResponse, HttpPaginatedResponse, HttpWrappedResponse, LogMeta,
};
use super::devices::DeviceDnsBucket;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::adblock::rules_file::RulesImport;
pub use lanforge_types::network::dns::adblock::{
    AdblockRuleAction, AdblockRuleEntry, AdblockSourceFormat, FilterAction, FilterMatch,
    FilterOrigin,
};
pub use lanforge_types::network::dns::{
    AdblockCheckResponse, AdblockSourceMatch, AdblockSourceStatus, AdblockUrlEntry,
    DnsAdblockSourcesResponse, DnsAdblockStatusResponse, DnsCacheEntry, DnsCacheResponse,
    DnsCacheStatsExtResponse, DnsStatsResponse, UpstreamMode,
};
use lanforge_types::network::{
    DnsRecordEntry, DnsRecordType, DnsReverseResolver, QueryLogEntry, QueryResult,
    UpstreamHealthSnapshot,
    dns::{adblock::RewriteRule, upstream::UpstreamTarget},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A single entry in the top domains list.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct TopDomainEntry {
    pub domain: String,
    pub count: u64,
}

/// A single entry in the query types list.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct QueryTypeEntry {
    pub qtype: String,
    pub count: u64,
}

/// A single entry in the query rate timeline.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct QueryRateEntry {
    pub timestamp: u64,
    pub count: u64,
    #[serde(default)]
    pub cached: u64,
    #[serde(default)]
    pub forwarded: u64,
    #[serde(default)]
    pub blocked: u64,
    #[serde(default)]
    pub local: u64,
    #[serde(default)]
    pub rewritten: u64,
    #[serde(default)]
    pub record_types: HashMap<String, u32>,
    #[serde(default)]
    pub outcome_types: HashMap<String, HashMap<String, u32>>,
}

/// A single entry in the protocol distribution list.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct ProtocolStatEntry {
    pub protocol: String,
    pub count: u64,
    pub percentage: f32,
}

/// Response containing aggregated DNS analytics.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsAnalyticsResponse {
    pub top_domains: Vec<TopDomainEntry>,
    pub query_types: Vec<QueryTypeEntry>,
    pub query_rate: Vec<QueryRateEntry>,
    pub top_clients: Vec<TopClientEntry>,
    pub protocol_stats: Vec<ProtocolStatEntry>,
    pub top_blocked_domains: Vec<TopDomainEntry>,
    pub top_blocked_clients: Vec<TopClientEntry>,
    pub blocked_query_rate: Vec<QueryRateEntry>,
    /// Queries of every client over the window the top lists cover, listed there or not.
    #[serde(default)]
    pub total_queries: u64,
    /// The blocked ones among `total_queries`.
    #[serde(default)]
    pub total_blocked: u64,
}

/// A single entry in the top clients list.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct TopClientEntry {
    /// The client's busiest address.
    pub ip: String,
    pub hostname: Option<String>,
    pub count: u64,
    #[serde(default)]
    pub blocked_count: u64,
    /// Every address counted in this row, busiest first: one device's addresses (LAN and
    /// linked) make one row.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// The device's MAC when the row is a known device.
    #[serde(default)]
    pub mac: Option<String>,
}

/// One domain's DNS activity over the last day, by device.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsDomainResponse {
    /// The domain as the query log stores it: lowercase, no trailing dot.
    pub domain: String,
    /// Start of the window, Unix seconds.
    pub since: u64,
    /// Width of each `rate` bucket, seconds.
    pub bucket_secs: u64,
    /// Queries in the window (blocked ones included).
    pub total: u64,
    /// Blocked queries in the window.
    pub blocked: u64,
    /// Unix seconds of the latest query, `None` when the window has none.
    pub last_seen: Option<u64>,
    /// Every bucket of the window, oldest first.
    pub rate: Vec<DeviceDnsBucket>,
    /// Who asked, busiest first: one row per device, one per address of an unknown one.
    pub clients: Vec<DnsDomainClient>,
}

/// One device (or unknown address) that asked for a `DnsDomainResponse` domain.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsDomainClient {
    /// The device's MAC when known.
    pub mac: Option<String>,
    /// The device's display name when known.
    pub name: Option<String>,
    /// Addresses counted in this row, busiest first.
    pub addresses: Vec<String>,
    pub total: u64,
    pub blocked: u64,
    /// Unix seconds of the row's latest query.
    pub last_seen: u64,
}

impl HttpWrappedResponse for DnsDomainResponse {
    type Wrapper = HttpDataResponse<DnsDomainResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

/// A response containing status for all configured DNS upstreams.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsUpstreamsResponse {
    pub upstreams: Vec<UpstreamHealthSnapshot>,
}

/// Results of a DNS diagnostic query.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct DnsQueryResponse {
    /// The resolved records.
    pub records: Vec<DnsRecordEntry>,
    /// Query latency in milliseconds.
    pub latency_ms: u64,
    /// Whether the result was authoritative.
    pub authoritative: bool,
    /// Detailed resolution outcome (e.g., "Rewritten", "Local", "Cached", "Forwarded", "Blocked").
    pub result: String,
}

/// A single entry in the detailed DNS query log.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsQueryLogEntry {
    pub timestamp: u64,
    pub src_ip: IpAddr,
    pub domain: Arc<str>,
    pub src_hostname: Option<String>,
    pub answer: Option<String>,
    pub src_mac: Option<MacAddr>,
    pub result: QueryResult,
    pub cached: bool,
    pub qtype: DnsRecordType,
    pub upstream_us: u32,
    #[serde(default)]
    pub filter: Option<Box<FilterMatch>>,
    #[serde(default)]
    pub coalesce_id: Option<u64>,
    /// Identical queries this line stands for (`1` = a single query).
    pub repeats: u32,
    /// The upstream that answered, as configured; `None` when none was asked.
    #[serde(default)]
    pub upstream: Option<Arc<str>>,
}

impl DnsQueryLogEntry {
    /// A logged query with the client's MAC and name as the daemon knows them now.
    #[must_use]
    pub fn from_query(
        q: QueryLogEntry,
        src_mac: Option<MacAddr>,
        src_hostname: Option<String>,
    ) -> Self {
        Self {
            timestamp: q.timestamp,
            src_ip: q.src_ip,
            src_mac,
            src_hostname,
            domain: q.domain,
            qtype: q.qtype,
            result: q.result,
            upstream_us: q.upstream_us,
            cached: q.cached,
            answer: q.answer,
            filter: q.filter,
            coalesce_id: q.coalesce_id,
            repeats: q.repeats,
            upstream: q.upstream,
        }
    }
}

/// A response containing recent DNS query logs.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsQueryLogResponse {
    pub entries: Vec<DnsQueryLogEntry>,
    pub total: usize,
}

/// Response containing all DNS rewrite rules.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsRewritesResponse {
    pub rewrites: Vec<RewriteRule>,
}

/// A single entry in the DNS allowlist.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct AllowlistEntry {
    /// 63-bit content hash of the rule line: a string in JSON.
    #[ts(type = "string")]
    #[serde(with = "lanforge_types::utils::serde::id_as_string")]
    pub id: i64,
    pub domain: String,
}

/// Response containing the DNS allowlist.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsAllowlistResponse {
    pub allowlist: Vec<AllowlistEntry>,
}

/// Response containing adblock source URLs.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsAdblockUrlsResponse {
    pub urls: Vec<AdblockUrlEntry>,
}

/// Response containing custom adblock rules.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsAdblockRulesResponse {
    pub rules: Vec<AdblockRuleEntry>,
}

/// A device an adblock client selector names now.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, TS)]
pub struct AdblockClientDevice {
    pub mac: MacAddr,
    pub name: String,
}

/// A client selector of an adblock group or `bypass` (`192.168.1.64/28`, `dev:pixel`), with
/// the devices it names now (none for a subnet).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, TS)]
pub struct AdblockClientEntry {
    pub selector: String,
    pub devices: Vec<AdblockClientDevice>,
}

/// An `[adblock.groups.<name>]`: its own lists (source names), its rules file and its clients.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, TS)]
pub struct AdblockGroupEntry {
    pub name: String,
    pub lists: Vec<String>,
    pub rules_file: Option<String>,
    /// Enabled allow and block rules of its rules file.
    pub allow_rules: usize,
    pub block_rules: usize,
    pub clients: Vec<AdblockClientEntry>,
}

/// Members to add to an adblock group and to take out of it: lists by source name or URL,
/// clients by selector (`192.168.1.64/28`, `dev:<name|mac>`).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default, TS)]
pub struct AdblockGroupChange {
    #[serde(default)]
    pub add_lists: Vec<String>,
    #[serde(default)]
    pub remove_lists: Vec<String>,
    #[serde(default)]
    pub add_clients: Vec<String>,
    #[serde(default)]
    pub remove_clients: Vec<String>,
}

/// The adblock groups, in file order, and the bypassed clients.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default, TS)]
pub struct DnsAdblockGroupsResponse {
    pub groups: Vec<AdblockGroupEntry>,
    pub bypass: Vec<AdblockClientEntry>,
}

impl HttpWrappedResponse for DnsAdblockGroupsResponse {
    type Wrapper = HttpDataResponse<Self>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

/// A configured DNS upstream entry: the `[dns.upstreams]` group name and the target as written
/// (`"tls://dns.google"`), TLS name, host name, `DoH` path and domain included.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, TS)]
pub struct DnsUpstreamConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub target: UpstreamTarget,
}

/// Response containing all DNS reverse resolvers.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsReverseResolversResponse {
    pub resolvers: Vec<DnsReverseResolver>,
}

impl HttpWrappedResponse for DnsStatsResponse {
    type Wrapper = HttpDataResponse<DnsStatsResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsAnalyticsResponse {
    type Wrapper = HttpDataResponse<DnsAnalyticsResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsUpstreamsResponse {
    type Wrapper = HttpDataResponse<DnsUpstreamsResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsQueryResponse {
    type Wrapper = HttpDataResponse<DnsQueryResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsCacheResponse {
    type Wrapper = HttpPaginatedResponse<Vec<DnsCacheEntry>, CacheMeta>;

    fn wrap(self) -> Self::Wrapper {
        HttpPaginatedResponse {
            data: self.entries,
            meta: CacheMeta {
                total: self.total,
                limit: 50,
                offset: 0,
            },
        }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        Self {
            entries: wrapper.data,
            total: wrapper.meta.total,
        }
    }
}

impl HttpWrappedResponse for DnsCacheStatsExtResponse {
    type Wrapper = HttpDataResponse<DnsCacheStatsExtResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsAdblockStatusResponse {
    type Wrapper = HttpDataResponse<DnsAdblockStatusResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsAdblockUrlsResponse {
    type Wrapper = HttpDataResponse<DnsAdblockUrlsResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for RulesImport {
    type Wrapper = HttpDataResponse<RulesImport>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsAdblockRulesResponse {
    type Wrapper = HttpDataResponse<DnsAdblockRulesResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsAllowlistResponse {
    type Wrapper = HttpDataResponse<DnsAllowlistResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsRewritesResponse {
    type Wrapper = HttpDataResponse<DnsRewritesResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsQueryLogResponse {
    type Wrapper = HttpPaginatedResponse<Vec<DnsQueryLogEntry>, LogMeta>;

    fn wrap(self) -> Self::Wrapper {
        HttpPaginatedResponse {
            data: self.entries,
            meta: LogMeta {
                total: self.total,
                limit: 100,
                offset: 0,
            },
        }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        Self {
            entries: wrapper.data,
            total: wrapper.meta.total,
        }
    }
}

impl HttpWrappedResponse for DnsReverseResolversResponse {
    type Wrapper = HttpDataResponse<DnsReverseResolversResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DnsAdblockSourcesResponse {
    type Wrapper = HttpDataResponse<DnsAdblockSourcesResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for AdblockCheckResponse {
    type Wrapper = HttpDataResponse<AdblockCheckResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct DnsUpstreamModeResponse {
    pub mode: UpstreamMode,
}

impl HttpWrappedResponse for DnsUpstreamModeResponse {
    type Wrapper = HttpDataResponse<DnsUpstreamModeResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}
