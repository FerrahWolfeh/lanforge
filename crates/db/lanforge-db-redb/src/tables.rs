//! Table definitions for `lanforge-db-redb`.

use redb::TableDefinition;

pub const TABLE_DEVICES: TableDefinition<[u8; 6], &[u8]> = TableDefinition::new("devices");
pub const TABLE_RUNTIME_DEVICES: TableDefinition<[u8; 6], &[u8]> =
    TableDefinition::new("runtime_devices");
pub const TABLE_CONFIG: TableDefinition<&str, &[u8]> = TableDefinition::new("config");
pub const TABLE_META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
pub const TABLE_USERS: TableDefinition<&str, &[u8]> = TableDefinition::new("users");
pub const TABLE_API_TOKENS: TableDefinition<&str, &[u8]> = TableDefinition::new("api_tokens");
pub const TABLE_LOG_EVENTS: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("log_events");
/// The DNS query log, packed into blocks keyed by `(oldest timestamp, sequence)`.
pub const TABLE_DNS_QUERY_BLOCKS: TableDefinition<(u64, u64), &[u8]> =
    TableDefinition::new("dns_query_blocks");
/// Upstream names referenced by index from DNS query log rows.
pub const TABLE_DNS_QUERY_UPSTREAMS: TableDefinition<u32, &str> =
    TableDefinition::new("dns_query_upstreams");
pub const TABLE_DNS_TELEMETRY: TableDefinition<u64, &[u8]> = TableDefinition::new("dns_telemetry");
pub const TABLE_DNS_STATS_HOURLY: TableDefinition<u64, &[u8]> =
    TableDefinition::new("dns_stats_hourly");
