//! `LogStore` implementation for `RedbDatabase`.

use crate::tables::{
    TABLE_CONFIG, TABLE_DNS_QUERIES, TABLE_DNS_QUERY_UPSTREAMS, TABLE_DNS_STATS_HOURLY,
    TABLE_DNS_TELEMETRY, TABLE_LOG_EVENTS, TABLE_RUNTIME_DEVICES,
};
use crate::{RedbDatabase, decode, decode_ref, encode, encode_into};
use lanforge_core::bus::TimedEvent;
use lanforge_db_core::{DbError, DnsQueryRateBucket, LogStore};
use lanforge_types::device::{Device, Origin};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::{
    DnsLifetimeStats, DnsRecordType, FilterMatch, TransportProtocol,
};
use lanforge_types::network::{QueryLogEntry, QueryResult, TrafficHistorySample};
use lanforge_types::storage::{
    DnsAnalyticsData, DnsClientActivity, DnsDomainActivity, DnsDomainClientCount,
};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::slice;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct BlockedQueryEntry {
    pub timestamp: u64,
    pub src_ip: String,
    pub src_mac: Option<String>,
    pub domain: String,
}

const MAX_HOURLY_CARDINALITY: usize = 2_000;

/// Positional postcard record: `total` and `blocked` stay the first two fields (see
/// [`HourlyDnsHead`]); new fields go at the end.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct HourlyDnsStats {
    total: u64,
    blocked: u64,
    domains: BTreeMap<String, u64>,
    clients: BTreeMap<String, u64>,
    qtypes: BTreeMap<u16, u64>,
    protocols: BTreeMap<String, u64>,
    blocked_domains: BTreeMap<String, u64>,
    blocked_clients: BTreeMap<String, u64>,
    other_domains: u64,
    other_clients: u64,
    other_qtypes: u64,
    other_protocols: u64,
    other_blocked_domains: u64,
    other_blocked_clients: u64,
    client_domains: BTreeMap<String, u64>,
    other_client_domains: u64,
}

/// The leading counters of an [`HourlyDnsStats`] record. Postcard ignores the bytes after the
/// last field read, so this skips the string maps that dominate the record's decode cost.
#[derive(serde::Deserialize)]
struct HourlyDnsHead {
    _total: u64,
    blocked: u64,
}

/// The leading fields of an [`HourlyDnsStats`] record that the analytics lists read, borrowing
/// their keys from the stored bytes. A postcard map is a length and then its key/value pairs,
/// byte for byte a sequence of tuples, and the bytes after the last field read are ignored, so
/// the `client_domains` map at the end of the record is never decoded.
#[derive(serde::Deserialize)]
struct HourlyView<'a> {
    _total: u64,
    _blocked: u64,
    #[serde(borrow)]
    domains: Vec<(&'a str, u64)>,
    #[serde(borrow)]
    clients: Vec<(&'a str, u64)>,
    qtypes: Vec<(u16, u64)>,
    #[serde(borrow)]
    protocols: Vec<(&'a str, u64)>,
    #[serde(borrow)]
    blocked_domains: Vec<(&'a str, u64)>,
    #[serde(borrow)]
    blocked_clients: Vec<(&'a str, u64)>,
}

/// The analytics lists summed over the recent hourly buckets. Keys are copied once, when first
/// seen, not once per bucket.
#[derive(Default)]
struct HourlyTally {
    domains: HashMap<String, u64>,
    clients: HashMap<String, u64>,
    qtypes: HashMap<u16, u64>,
    protocols: HashMap<String, u64>,
    blocked_domains: HashMap<String, u64>,
    blocked_clients: HashMap<String, u64>,
}

fn bump(map: &mut HashMap<String, u64>, rows: &[(&str, u64)]) {
    for &(key, n) in rows {
        if let Some(count) = map.get_mut(key) {
            *count += n;
        } else {
            map.insert(key.to_owned(), n);
        }
    }
}

impl HourlyTally {
    fn add(&mut self, view: &HourlyView<'_>) {
        bump(&mut self.domains, &view.domains);
        bump(&mut self.clients, &view.clients);
        bump(&mut self.protocols, &view.protocols);
        bump(&mut self.blocked_domains, &view.blocked_domains);
        bump(&mut self.blocked_clients, &view.blocked_clients);
        for &(qtype, n) in &view.qtypes {
            *self.qtypes.entry(qtype).or_default() += n;
        }
    }
}

fn sorted_query_types(qtypes: HashMap<u16, u64>) -> Vec<(u16, u64)> {
    let mut rows: Vec<_> = qtypes.into_iter().collect();
    rows.sort_unstable();
    rows
}

fn sorted_protocols(protocols: HashMap<String, u64>) -> Vec<(String, u64)> {
    let mut rows: Vec<_> = protocols.into_iter().collect();
    rows.sort_unstable();
    rows
}

fn bump_capped(map: &mut BTreeMap<String, u64>, key: String, n: u64, other: &mut u64) {
    if let Some(count) = map.get_mut(&key) {
        *count += n;
    } else if map.len() < MAX_HOURLY_CARDINALITY {
        map.insert(key, n);
    } else {
        *other += n;
    }
}

fn bump_capped_qtype(map: &mut BTreeMap<u16, u64>, key: u16, n: u64, other: &mut u64) {
    if let Some(count) = map.get_mut(&key) {
        *count += n;
    } else if map.len() < MAX_HOURLY_CARDINALITY {
        map.insert(key, n);
    } else {
        *other += n;
    }
}

/// A `QueryLogEntry` as stored before `repeats` existed: one line was one query. Postcard is
/// positional, so those rows fail to decode as the current struct and are read through this.
#[derive(serde::Deserialize)]
struct QueryLogEntryV1 {
    timestamp: u64,
    src_ip: IpAddr,
    domain: Arc<str>,
    upstream_us: u32,
    qtype: DnsRecordType,
    result: QueryResult,
    cached: bool,
    src_mac: Option<MacAddr>,
    answer: Option<String>,
    protocol: TransportProtocol,
    filter: Option<Box<FilterMatch>>,
    coalesce_id: Option<u64>,
}

impl From<QueryLogEntryV1> for QueryLogEntry {
    fn from(v1: QueryLogEntryV1) -> Self {
        Self {
            timestamp: v1.timestamp,
            src_ip: v1.src_ip,
            domain: v1.domain,
            upstream_us: v1.upstream_us,
            qtype: v1.qtype,
            result: v1.result,
            cached: v1.cached,
            src_mac: v1.src_mac,
            answer: v1.answer,
            protocol: v1.protocol,
            filter: v1.filter,
            coalesce_id: v1.coalesce_id,
            repeats: 1,
            upstream: None,
        }
    }
}

/// A `QueryLogEntry` as stored before `upstream` existed (positional, like [`QueryLogEntryV1`]).
#[derive(serde::Deserialize)]
struct QueryLogEntryV2 {
    timestamp: u64,
    src_ip: IpAddr,
    domain: Arc<str>,
    upstream_us: u32,
    qtype: DnsRecordType,
    result: QueryResult,
    cached: bool,
    src_mac: Option<MacAddr>,
    answer: Option<String>,
    protocol: TransportProtocol,
    filter: Option<Box<FilterMatch>>,
    coalesce_id: Option<u64>,
    repeats: u32,
}

impl From<QueryLogEntryV2> for QueryLogEntry {
    fn from(v2: QueryLogEntryV2) -> Self {
        Self {
            timestamp: v2.timestamp,
            src_ip: v2.src_ip,
            domain: v2.domain,
            upstream_us: v2.upstream_us,
            qtype: v2.qtype,
            result: v2.result,
            cached: v2.cached,
            src_mac: v2.src_mac,
            answer: v2.answer,
            protocol: v2.protocol,
            filter: v2.filter,
            coalesce_id: v2.coalesce_id,
            repeats: v2.repeats,
            upstream: None,
        }
    }
}

/// Leading byte of a [`StoredQuery`] row. Older rows start with the generic codec version (1).
const QUERY_ROW_COMPACT: u8 = 2;

/// [`QueryLogEntry::answer`] as stored: an address when the text is one in canonical form (so it
/// reads back byte for byte), the text otherwise.
#[derive(serde::Serialize, serde::Deserialize)]
enum StoredAnswer<'a> {
    None,
    V4([u8; 4]),
    V6([u8; 16]),
    Text(&'a str),
}

impl<'a> StoredAnswer<'a> {
    fn of(answer: Option<&'a str>) -> Self {
        let Some(text) = answer else {
            return Self::None;
        };
        match text.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if ip.to_string() == text => Self::V4(ip.octets()),
            Ok(IpAddr::V6(ip)) if ip.to_string() == text => Self::V6(ip.octets()),
            _ => Self::Text(text),
        }
    }

    fn into_text(self) -> Option<String> {
        match self {
            Self::None => None,
            Self::V4(octets) => Some(Ipv4Addr::from(octets).to_string()),
            Self::V6(octets) => Some(Ipv6Addr::from(octets).to_string()),
            Self::Text(text) => Some(text.to_owned()),
        }
    }
}

/// A query-log row as stored since the compact format: the MAC as bytes, the answer as an
/// address when it is one, and the upstream as an index into [`TABLE_DNS_QUERY_UPSTREAMS`]
/// instead of text repeated on every row. Positional postcard: new fields go at the end.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredQuery<'a> {
    timestamp: u64,
    src_ip: IpAddr,
    domain: &'a str,
    upstream_us: u32,
    qtype: DnsRecordType,
    result: QueryResult,
    cached: bool,
    src_mac: Option<[u8; 6]>,
    #[serde(borrow)]
    answer: StoredAnswer<'a>,
    protocol: TransportProtocol,
    filter: Option<Cow<'a, FilterMatch>>,
    coalesce_id: Option<u64>,
    repeats: u32,
    upstream: Option<u32>,
}

impl StoredQuery<'_> {
    fn into_entry(self, upstreams: &[Arc<str>]) -> QueryLogEntry {
        QueryLogEntry {
            timestamp: self.timestamp,
            src_ip: self.src_ip,
            domain: Arc::from(self.domain),
            upstream_us: self.upstream_us,
            qtype: self.qtype,
            result: self.result,
            cached: self.cached,
            src_mac: self.src_mac.map(MacAddr),
            answer: self.answer.into_text(),
            protocol: self.protocol,
            filter: self.filter.map(|filter| Box::new(filter.into_owned())),
            coalesce_id: self.coalesce_id,
            repeats: self.repeats,
            upstream: self
                .upstream
                .and_then(|i| upstreams.get(usize::try_from(i).ok()?))
                .cloned(),
        }
    }
}

/// Appends `entry` to `bytes` as a [`StoredQuery`] row.
fn encode_query(
    entry: &QueryLogEntry,
    upstream: Option<u32>,
    bytes: &mut Vec<u8>,
) -> Result<(), DbError> {
    let row = StoredQuery {
        timestamp: entry.timestamp,
        src_ip: entry.src_ip,
        domain: &entry.domain,
        upstream_us: entry.upstream_us,
        qtype: entry.qtype,
        result: entry.result,
        cached: entry.cached,
        src_mac: entry.src_mac.map(|mac| mac.0),
        answer: StoredAnswer::of(entry.answer.as_deref()),
        protocol: entry.protocol,
        filter: entry.filter.as_deref().map(Cow::Borrowed),
        coalesce_id: entry.coalesce_id,
        repeats: entry.repeats,
        upstream,
    };
    bytes.clear();
    bytes.push(QUERY_ROW_COMPACT);
    *bytes = postcard::to_extend(&row, mem::take(bytes))?;
    Ok(())
}

impl RedbDatabase {
    /// Reads [`TABLE_DNS_QUERY_UPSTREAMS`] into memory (empty when the table does not exist).
    pub(crate) fn load_query_upstreams(&self) -> Result<(), DbError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let names = match txn.open_table(TABLE_DNS_QUERY_UPSTREAMS) {
            Ok(table) => table
                .iter()
                .map_err(|e| DbError::Backend(e.to_string()))?
                .map(|row| {
                    row.map(|(_, name)| Arc::from(name.value()))
                        .map_err(|e| DbError::Backend(e.to_string()))
                })
                .collect::<Result<_, _>>()?,
            Err(redb::TableError::TableDoesNotExist(_)) => Vec::new(),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };
        *self.query_upstreams.write() = names;
        Ok(())
    }

    /// The index of `name` in [`TABLE_DNS_QUERY_UPSTREAMS`], adding it within `txn` when new.
    fn query_upstream_index(
        &self,
        txn: &redb::WriteTransaction,
        name: &str,
    ) -> Result<u32, DbError> {
        if let Some(i) = self
            .query_upstreams
            .read()
            .iter()
            .position(|n| &**n == name)
        {
            return u32::try_from(i).map_err(|_| DbError::Validation("too many upstreams".into()));
        }
        let mut names = self.query_upstreams.write();
        let i = u32::try_from(names.len())
            .map_err(|_| DbError::Validation("too many upstreams".into()))?;
        txn.open_table(TABLE_DNS_QUERY_UPSTREAMS)
            .map_err(|e| DbError::Backend(e.to_string()))?
            .insert(i, name)
            .map_err(|e| DbError::Backend(e.to_string()))?;
        names.push(Arc::from(name));
        Ok(i)
    }

    fn write_dns_queries(&self, entries: &[Arc<QueryLogEntry>]) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_DNS_QUERIES)
                .map_err(|e| DbError::Backend(e.to_string()))?;

            let mut bytes_buf = Vec::with_capacity(512);
            for entry in entries {
                let ts = entry.timestamp;
                let seq = self.log_seq.fetch_add(1, Ordering::Relaxed);
                let upstream = entry
                    .upstream
                    .as_deref()
                    .map(|name| self.query_upstream_index(&write_txn, name))
                    .transpose()?;
                encode_query(entry, upstream, &mut bytes_buf)?;
                table
                    .insert((ts, seq), bytes_buf.as_slice())
                    .map_err(|e| DbError::Backend(e.to_string()))?;
            }

            // Pre-aggregate telemetry buckets (15-minute / 900s buckets)
            if let Ok(mut table_telemetry) = write_txn.open_table(TABLE_DNS_TELEMETRY) {
                let mut cached_buckets: HashMap<u64, DnsQueryRateBucket> =
                    HashMap::with_capacity(2);

                for entry in entries {
                    let bucket_ts = (entry.timestamp / 900) * 900;
                    let bucket = match cached_buckets.get_mut(&bucket_ts) {
                        Some(b) => b,
                        None => {
                            let loaded = match table_telemetry
                                .get(bucket_ts)
                                .map_err(|e| DbError::Backend(e.to_string()))?
                            {
                                Some(val) => {
                                    decode(val.value()).unwrap_or_else(|_| DnsQueryRateBucket {
                                        timestamp: bucket_ts,
                                        ..Default::default()
                                    })
                                }
                                None => DnsQueryRateBucket {
                                    timestamp: bucket_ts,
                                    ..Default::default()
                                },
                            };
                            cached_buckets.entry(bucket_ts).or_insert(loaded)
                        }
                    };

                    bucket.add(entry);
                }

                for (bucket_ts, bucket) in cached_buckets {
                    let val_bytes = encode(&bucket)
                        .map_err(|e| DbError::Backend(format!("Serialization error: {e}")))?;
                    table_telemetry
                        .insert(bucket_ts, val_bytes.as_slice())
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                }
            }

            let mut hourly = write_txn
                .open_table(TABLE_DNS_STATS_HOURLY)
                .map_err(|e| DbError::Backend(e.to_string()))?;
            let mut buckets: HashMap<u64, HourlyDnsStats> = HashMap::with_capacity(2);
            for entry in entries {
                let hour_ts = (entry.timestamp / 3600) * 3600;
                let stats = match buckets.entry(hour_ts) {
                    Entry::Occupied(row) => row.into_mut(),
                    Entry::Vacant(row) => {
                        let existing = hourly
                            .get(hour_ts)
                            .map_err(|e| DbError::Backend(e.to_string()))?
                            .map(|value| decode(value.value()))
                            .transpose()?
                            .unwrap_or_default();
                        row.insert(existing)
                    }
                };
                // One line stands for `repeats` queries.
                let n = u64::from(entry.repeats);
                stats.total += n;
                let client = entry.src_ip.to_string();
                bump_capped(
                    &mut stats.clients,
                    client.clone(),
                    n,
                    &mut stats.other_clients,
                );
                bump_capped_qtype(
                    &mut stats.qtypes,
                    u16::from(entry.qtype),
                    n,
                    &mut stats.other_qtypes,
                );
                let protocol = entry.protocol.to_string().to_ascii_lowercase();
                bump_capped(
                    &mut stats.protocols,
                    protocol,
                    n,
                    &mut stats.other_protocols,
                );
                let is_blocked = matches!(
                    entry.result,
                    QueryResult::Blocked | QueryResult::CachedBlock
                );
                if is_blocked {
                    stats.blocked += n;
                    bump_capped(
                        &mut stats.blocked_domains,
                        entry.domain.to_string(),
                        n,
                        &mut stats.other_blocked_domains,
                    );
                    bump_capped(
                        &mut stats.blocked_clients,
                        client,
                        n,
                        &mut stats.other_blocked_clients,
                    );
                } else {
                    bump_capped(
                        &mut stats.domains,
                        entry.domain.to_string(),
                        n,
                        &mut stats.other_domains,
                    );
                    bump_capped(
                        &mut stats.client_domains,
                        format!("{}|{}", entry.src_ip, entry.domain),
                        n,
                        &mut stats.other_client_domains,
                    );
                }
            }
            for (hour_ts, stats) in buckets {
                let bytes = encode(&stats)?;
                hourly
                    .insert(hour_ts, bytes.as_slice())
                    .map_err(|e| DbError::Backend(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.maybe_prune(now_secs)?;

        Ok(())
    }

    /// A snapshot of the upstream names for decoding rows outside the lock.
    fn query_upstream_names(&self) -> Vec<Arc<str>> {
        self.query_upstreams.read().clone()
    }
}

/// Decodes a stored query-log row: compact, or the older full `QueryLogEntry` (current,
/// pre-`upstream` or pre-`repeats`).
fn decode_query(bytes: &[u8], upstreams: &[Arc<str>]) -> Result<QueryLogEntry, DbError> {
    if let Some((&QUERY_ROW_COMPACT, payload)) = bytes.split_first() {
        return Ok(postcard::from_bytes::<StoredQuery<'_>>(payload)?.into_entry(upstreams));
    }
    decode::<QueryLogEntry>(bytes).or_else(|err| {
        decode::<QueryLogEntryV2>(bytes)
            .map(QueryLogEntry::from)
            .or_else(|_| decode::<QueryLogEntryV1>(bytes).map(QueryLogEntry::from))
            .map_err(|_| err)
    })
}

/// Hands the stored bytes of each of the last 168 hourly buckets, oldest first, to `each`.
fn for_each_recent_hourly(
    db: &RedbDatabase,
    each: &mut dyn FnMut(&[u8]) -> Result<(), DbError>,
) -> Result<(), DbError> {
    let txn = db
        .db
        .begin_read()
        .map_err(|e| DbError::Backend(e.to_string()))?;
    let table = match txn.open_table(TABLE_DNS_STATS_HOURLY) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
        Err(error) => return Err(DbError::Backend(error.to_string())),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let start = (now / 3600).saturating_sub(167) * 3600;
    for row in table
        .range(start..)
        .map_err(|e| DbError::Backend(e.to_string()))?
        .take(168)
    {
        let (_, value) = row.map_err(|e| DbError::Backend(e.to_string()))?;
        each(value.value())?;
    }
    Ok(())
}

fn load_recent_hourly_stats(db: &RedbDatabase) -> Result<Vec<HourlyDnsStats>, DbError> {
    let mut buckets = Vec::new();
    for_each_recent_hourly(db, &mut |bytes| {
        buckets.push(decode(bytes)?);
        Ok(())
    })?;
    Ok(buckets)
}

fn tally_recent_hourly(db: &RedbDatabase) -> Result<HourlyTally, DbError> {
    let mut tally = HourlyTally::default();
    for_each_recent_hourly(db, &mut |bytes| {
        tally.add(&decode_ref::<HourlyView<'_>>(bytes)?);
        Ok(())
    })?;
    Ok(tally)
}

fn ranked(counts: HashMap<String, u64>, limit: usize) -> Vec<(String, u64)> {
    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows.truncate(limit);
    rows
}

fn top_domains_of_ip(buckets: &[HourlyDnsStats], ip: IpAddr, limit: usize) -> Vec<(String, u64)> {
    let prefix = format!("{ip}|");
    let mut counts = HashMap::<String, u64>::new();
    for bucket in buckets {
        for (key, count) in &bucket.client_domains {
            if let Some(domain) = key.strip_prefix(&prefix) {
                *counts.entry(domain.to_string()).or_default() += count;
            }
        }
    }
    ranked(counts, limit)
}

/// Per client: queries and blocked queries, a client seen only blocked included.
fn top_clients_of(
    clients: HashMap<String, u64>,
    blocked: &HashMap<String, u64>,
    limit: usize,
) -> Vec<(String, u64, u64)> {
    let mut rows: Vec<_> = blocked
        .iter()
        .filter(|(client, _)| !clients.contains_key(*client))
        .map(|(client, n)| (client.clone(), 0, *n))
        .collect();
    rows.extend(clients.into_iter().map(|(client, total)| {
        let blocked = blocked.get(&client).copied().unwrap_or(0);
        (client, total, blocked)
    }));
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows.truncate(limit);
    rows
}

fn query_matches(
    entry: &QueryLogEntry,
    client_filter_lower: Option<&str>,
    domain_filter_lower: Option<&str>,
    qtype_filter: Option<DnsRecordType>,
    result_filter: Option<QueryResult>,
) -> bool {
    if let Some(client) = client_filter_lower {
        let ip_matches = entry.src_ip.to_string().contains(client);
        let mac_matches = entry
            .src_mac
            .is_some_and(|mac| mac.to_string().to_lowercase().contains(client));
        if !ip_matches && !mac_matches {
            return false;
        }
    }
    if domain_filter_lower.is_some_and(|domain| !entry.domain.to_lowercase().contains(domain)) {
        return false;
    }
    if qtype_filter.is_some_and(|qtype| entry.qtype != qtype) {
        return false;
    }
    if result_filter.is_some_and(|result| entry.result != result) {
        return false;
    }
    true
}

/// The runtime form of `device`: its `last_seen` slot holds `last_observed` (the liveness is
/// rebuilt on load from the addresses' own timestamps, which the record keeps).
fn runtime_record(device: &Device) -> Device {
    let mut record = device.clone();
    record.last_seen = device.last_observed;
    record.last_observed = SystemTime::UNIX_EPOCH;
    record
}

/// A device read back from its runtime form (see [`runtime_record`]).
fn restored_runtime_device(mut device: Device) -> Device {
    device.last_observed = device.last_seen;
    device.last_seen = device.calculate_last_seen();
    device
}

impl RedbDatabase {
    pub fn load_runtime_devices(&self) -> Result<Vec<Device>, DbError> {
        let devices = self.read_table_or_default(TABLE_RUNTIME_DEVICES, |table| {
            let count = table.len().unwrap_or(0) as usize;
            let mut list = Vec::with_capacity(count);
            for row in table.iter()? {
                let (_, value) = row?;
                list.push(restored_runtime_device(decode(value.value())?));
            }
            Ok(list)
        })?;
        Ok(devices)
    }

    pub fn sync_runtime_devices(
        &self,
        upserts: &[Arc<Device>],
        deletes: &[MacAddr],
    ) -> Result<(), DbError> {
        if upserts.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        let txn = self.begin_write()?;
        let mut table = txn.open_table(TABLE_RUNTIME_DEVICES)?;
        for mac in deletes {
            table.remove(mac.0)?;
        }
        let mut bytes = Vec::with_capacity(512);
        for device in upserts {
            if device.origin == Origin::Dynamic {
                encode_into(&runtime_record(device), &mut bytes)?;
                table.insert(device.mac.0, bytes.as_slice())?;
            } else {
                table.remove(device.mac.0)?;
            }
        }
        drop(table);
        txn.commit()?;
        Ok(())
    }

    pub fn replace_runtime_devices(&self, upserts: &[Arc<Device>]) -> Result<(), DbError> {
        let txn = self.begin_write()?;
        let mut table = txn.open_table(TABLE_RUNTIME_DEVICES)?;
        let keys: Vec<[u8; 6]> = table
            .iter()?
            .map(|row| row.map(|(key, _)| key.value()).map_err(DbError::from))
            .collect::<Result<_, _>>()?;
        for key in keys {
            table.remove(key)?;
        }
        let mut bytes = Vec::with_capacity(512);
        for device in upserts
            .iter()
            .filter(|device| device.origin == Origin::Dynamic)
        {
            encode_into(&runtime_record(device), &mut bytes)?;
            table.insert(device.mac.0, bytes.as_slice())?;
        }
        drop(table);
        txn.commit()?;
        Ok(())
    }

    /// Auto-prunes older events and caps table sizes to prevent unbounded disk growth.
    pub fn maybe_prune(&self, now_secs: i64) -> Result<(), DbError> {
        let last = self.last_prune.load(Ordering::Relaxed);
        if now_secs - last >= 60
            && self
                .last_prune
                .compare_exchange(last, now_secs, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            let cutoff = now_secs - (7 * 24 * 3600);
            self.prune_logs(cutoff)?;
        }
        Ok(())
    }
}

/// Empty `(bucket start, queries, blocked)` slots for every bucket from `since_secs` to
/// `now_secs`, with the bucket width (at least 1) and the first bucket's start.
fn rate_buckets(
    since_secs: u64,
    now_secs: u64,
    bucket_secs: u64,
) -> (u64, u64, Vec<(u64, u64, u64)>) {
    let bucket_secs = bucket_secs.max(1);
    let first = since_secs / bucket_secs * bucket_secs;
    let rate = (first..=now_secs.max(first))
        .step_by(usize::try_from(bucket_secs).unwrap_or(usize::MAX))
        .map(|start| (start, 0, 0))
        .collect();
    (bucket_secs, first, rate)
}

/// Adds `n` queries (blocked ones when `is_blocked`) to the slot of `timestamp`.
fn count_in_bucket(
    rate: &mut [(u64, u64, u64)],
    first: u64,
    bucket_secs: u64,
    timestamp: u64,
    n: u64,
    is_blocked: bool,
) {
    let slot = usize::try_from(timestamp.saturating_sub(first) / bucket_secs)
        .ok()
        .and_then(|i| rate.get_mut(i));
    if let Some(slot) = slot {
        slot.1 += n;
        if is_blocked {
            slot.2 += n;
        }
    }
}

impl LogStore for RedbDatabase {
    fn load_runtime_devices(&self) -> Result<Vec<Device>, DbError> {
        RedbDatabase::load_runtime_devices(self)
    }

    fn sync_runtime_devices(
        &self,
        upserts: &[Arc<Device>],
        deletes: &[MacAddr],
    ) -> Result<(), DbError> {
        RedbDatabase::sync_runtime_devices(self, upserts, deletes)
    }

    fn replace_runtime_devices(&self, upserts: &[Arc<Device>]) -> Result<(), DbError> {
        RedbDatabase::replace_runtime_devices(self, upserts)
    }

    fn record_log(&self, timed_event: &TimedEvent) -> Result<(), DbError> {
        let mut buf = Vec::with_capacity(256);
        self.record_logs_batch(slice::from_ref(timed_event), &mut buf)
    }

    fn record_logs_batch(
        &self,
        events: &[TimedEvent],
        bytes_buf: &mut Vec<u8>,
    ) -> Result<(), DbError> {
        if events.is_empty() {
            return Ok(());
        }

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_LOG_EVENTS)
                .map_err(|e| DbError::Backend(e.to_string()))?;

            for event in events {
                let ts = event
                    .timestamp
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let seq = self.log_seq.fetch_add(1, Ordering::Relaxed);
                bytes_buf.clear();
                encode_into(event, bytes_buf)?;
                table
                    .insert((ts, seq), bytes_buf.as_slice())
                    .map_err(|e| DbError::Backend(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.maybe_prune(now_secs)?;

        Ok(())
    }

    fn record_dns_queries_batch(&self, entries: &[Arc<QueryLogEntry>]) -> Result<(), DbError> {
        // An upstream name added in a transaction that did not commit is not in the table.
        self.write_dns_queries(entries)
            .inspect_err(|_| drop(self.load_query_upstreams()))
    }

    fn record_dns_query(&self, entry: &QueryLogEntry) -> Result<(), DbError> {
        self.record_dns_queries_batch(&[Arc::new(entry.clone())])
    }

    fn clear_logs(&self) -> Result<(), DbError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let _ = write_txn.delete_table(TABLE_LOG_EVENTS);
            let _ = write_txn.delete_table(TABLE_DNS_QUERIES);
            let _ = write_txn.delete_table(TABLE_DNS_QUERY_UPSTREAMS);
            let _ = write_txn.delete_table(TABLE_DNS_TELEMETRY);
            let _ = write_txn.delete_table(TABLE_DNS_STATS_HOURLY);
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        self.query_upstreams.write().clear();
        Ok(())
    }

    fn prune_logs(&self, before: i64) -> Result<(), DbError> {
        let cutoff = before.max(0) as u64;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            // 1. Prune TABLE_LOG_EVENTS
            if let Ok(mut table) = write_txn.open_table(TABLE_LOG_EVENTS) {
                loop {
                    let mut chunk = Vec::with_capacity(512);
                    for item in table
                        .range(..(cutoff, 0))
                        .map_err(|e| DbError::Backend(e.to_string()))?
                        .take(512)
                    {
                        let (k, _) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                        chunk.push(k.value());
                    }
                    if chunk.is_empty() {
                        break;
                    }
                    for k in chunk {
                        let _ = table.remove(k);
                    }
                }

                // Capacity cap (10,000)
                let mut len = table.len().map_err(|e| DbError::Backend(e.to_string()))? as usize;
                while len > 10_000 {
                    let to_take = (len - 10_000).min(512);
                    let mut chunk = Vec::with_capacity(to_take);
                    for item in table
                        .iter()
                        .map_err(|e| DbError::Backend(e.to_string()))?
                        .take(to_take)
                    {
                        let (k, _) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                        chunk.push(k.value());
                    }
                    if chunk.is_empty() {
                        break;
                    }
                    len -= chunk.len();
                    for k in chunk {
                        let _ = table.remove(k);
                    }
                }
            }

            // 2. Prune TABLE_DNS_QUERIES
            if let Ok(mut table) = write_txn.open_table(TABLE_DNS_QUERIES) {
                loop {
                    let mut chunk = Vec::with_capacity(512);
                    for item in table
                        .range(..(cutoff, 0))
                        .map_err(|e| DbError::Backend(e.to_string()))?
                        .take(512)
                    {
                        let (k, _) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                        chunk.push(k.value());
                    }
                    if chunk.is_empty() {
                        break;
                    }
                    for k in chunk {
                        let _ = table.remove(k);
                    }
                }

                // Capacity cap (100,000)
                let mut len = table.len().map_err(|e| DbError::Backend(e.to_string()))? as usize;
                while len > 100_000 {
                    let to_take = (len - 100_000).min(512);
                    let mut chunk = Vec::with_capacity(to_take);
                    for item in table
                        .iter()
                        .map_err(|e| DbError::Backend(e.to_string()))?
                        .take(to_take)
                    {
                        let (k, _) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                        chunk.push(k.value());
                    }
                    if chunk.is_empty() {
                        break;
                    }
                    len -= chunk.len();
                    for k in chunk {
                        let _ = table.remove(k);
                    }
                }
            }

            // 3. Prune TABLE_DNS_TELEMETRY (keep up to 30 days of 15-minute buckets)
            if let Ok(mut table) = write_txn.open_table(TABLE_DNS_TELEMETRY) {
                let telemetry_cutoff = cutoff.saturating_sub(23 * 86400); // 30 days total retention
                loop {
                    let mut chunk = Vec::with_capacity(512);
                    for item in table
                        .range(..telemetry_cutoff)
                        .map_err(|e| DbError::Backend(e.to_string()))?
                        .take(512)
                    {
                        let (k, _) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                        chunk.push(k.value());
                    }
                    if chunk.is_empty() {
                        break;
                    }
                    for k in chunk {
                        let _ = table.remove(k);
                    }
                }
            }

            if let Ok(mut table) = write_txn.open_table(TABLE_DNS_STATS_HOURLY) {
                let hourly_cutoff = cutoff.saturating_sub(167 * 3600);
                let old: Vec<u64> = table
                    .range(..hourly_cutoff)
                    .map_err(|e| DbError::Backend(e.to_string()))?
                    .map(|row| {
                        row.map(|(key, _)| key.value())
                            .map_err(|e| DbError::Backend(e.to_string()))
                    })
                    .collect::<Result<_, _>>()?;
                for hour in old {
                    table
                        .remove(hour)
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(())
    }

    fn get_history(&self, limit: usize) -> Result<Vec<TimedEvent>, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_LOG_EVENTS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };

        let mut entries = Vec::with_capacity(limit);
        for item in table
            .iter()
            .map_err(|e| DbError::Backend(e.to_string()))?
            .rev()
            .take(limit)
        {
            let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
            let event: TimedEvent = decode(val.value())
                .map_err(|e| DbError::Backend(format!("Deserialization error: {e}")))?;
            entries.push(event);
        }
        entries.reverse();
        Ok(entries)
    }

    fn get_dns_query_history(
        &self,
        limit: usize,
        offset: Option<usize>,
        client: Option<String>,
        domain: Option<String>,
        qtype: Option<DnsRecordType>,
        result: Option<QueryResult>,
    ) -> Result<(Vec<QueryLogEntry>, usize), DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_DNS_QUERIES) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok((Vec::new(), 0)),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };
        let upstreams = self.query_upstream_names();

        let offset = offset.unwrap_or(0);
        let client_filter = client
            .as_deref()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty());
        let domain_filter = domain
            .as_deref()
            .map(|d| d.trim())
            .filter(|d| !d.is_empty());
        let has_filters = client_filter.is_some()
            || domain_filter.is_some()
            || qtype.is_some()
            || result.is_some();

        if has_filters {
            let cf_lower = client_filter.map(|c| c.to_lowercase());
            let df_lower = domain_filter.map(|d| d.to_lowercase());
            let mut matched_total = 0;
            let mut entries = Vec::with_capacity(limit);

            for item in table
                .iter()
                .map_err(|e| DbError::Backend(e.to_string()))?
                .rev()
            {
                let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                let bytes = val.value();
                let entry = match decode_query(bytes, &upstreams) {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::warn!(
                            "Skipping unreadable DNS query log entry during filtering: {e}"
                        );
                        continue;
                    }
                };
                if query_matches(
                    &entry,
                    cf_lower.as_deref(),
                    df_lower.as_deref(),
                    qtype,
                    result,
                ) {
                    if matched_total >= offset && entries.len() < limit {
                        entries.push(entry);
                    }
                    matched_total += 1;
                }
            }
            Ok((entries, matched_total))
        } else {
            let total = table.len().map_err(|e| DbError::Backend(e.to_string()))? as usize;
            if offset >= total {
                return Ok((Vec::new(), total));
            }

            let mut entries = Vec::with_capacity(limit);
            for item in table
                .iter()
                .map_err(|e| DbError::Backend(e.to_string()))?
                .rev()
                .skip(offset)
            {
                if entries.len() >= limit {
                    break;
                }
                let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                match decode_query(val.value(), &upstreams) {
                    Ok(entry) => entries.push(entry),
                    Err(e) => {
                        tracing::warn!("Skipping unreadable DNS query log entry: {e}");
                    }
                }
            }

            Ok((entries, total))
        }
    }

    fn get_dns_top_domains(&self, limit: usize) -> Result<Vec<(String, u64)>, DbError> {
        Ok(ranked(tally_recent_hourly(self)?.domains, limit))
    }

    fn get_dns_top_domains_for_client(
        &self,
        client: &str,
        limit: usize,
    ) -> Result<Vec<(String, u64)>, DbError> {
        if let Ok(ip) = client.parse::<IpAddr>() {
            return Ok(top_domains_of_ip(
                &load_recent_hourly_stats(self)?,
                ip,
                limit,
            ));
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_DNS_QUERIES) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };
        let upstreams = self.query_upstream_names();

        let client_ip: Option<IpAddr> = client.parse().ok();
        let client_mac: Option<MacAddr> = client.parse().ok();

        let mut counts: HashMap<String, u64> = HashMap::new();
        for item in table.iter().map_err(|e| DbError::Backend(e.to_string()))? {
            let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
            let entry = decode_query(val.value(), &upstreams)?;
            if matches!(
                entry.result,
                QueryResult::Blocked | QueryResult::CachedBlock
            ) {
                continue;
            }
            let matches = (client_ip.is_some() && client_ip == Some(entry.src_ip))
                || (client_mac.is_some() && client_mac == entry.src_mac);
            if matches {
                let n = u64::from(entry.repeats);
                if let Some(count) = counts.get_mut(entry.domain.as_ref()) {
                    *count += n;
                } else {
                    counts.insert(entry.domain.to_string(), n);
                }
            }
        }

        let mut vec: Vec<(String, u64)> = counts.into_iter().collect();
        vec.sort_by_key(|b| Reverse(b.1));
        vec.truncate(limit);
        Ok(vec)
    }

    fn get_dns_query_types(&self) -> Result<Vec<(u16, u64)>, DbError> {
        Ok(sorted_query_types(tally_recent_hourly(self)?.qtypes))
    }

    fn get_dns_query_rate_detailed(
        &self,
        since_secs: u64,
        now_secs: u64,
        bucket_secs: u64,
    ) -> Result<Vec<DnsQueryRateBucket>, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;

        let bsize = if bucket_secs == 0 { 900 } else { bucket_secs };

        // 1. Try reading from pre-aggregated TABLE_DNS_TELEMETRY first
        if let Ok(table_telemetry) = read_txn.open_table(TABLE_DNS_TELEMETRY) {
            let rounded_since = (since_secs / 900) * 900;
            let mut buckets: Vec<DnsQueryRateBucket> = Vec::new();

            for item in table_telemetry
                .range(rounded_since..=now_secs)
                .map_err(|e| DbError::Backend(e.to_string()))?
            {
                let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                if let Ok(b) = decode::<DnsQueryRateBucket>(val.value()) {
                    buckets.push(b);
                }
            }

            if !buckets.is_empty() {
                buckets.sort_by_key(|b| b.timestamp);
                if bsize == 900 {
                    return Ok(buckets);
                }
                let mut reaggregated: BTreeMap<u64, DnsQueryRateBucket> = BTreeMap::new();
                for b in buckets {
                    let target_ts = (b.timestamp / bsize) * bsize;
                    let target =
                        reaggregated
                            .entry(target_ts)
                            .or_insert_with(|| DnsQueryRateBucket {
                                timestamp: target_ts,
                                ..Default::default()
                            });
                    target.total += b.total;
                    target.cached += b.cached;
                    target.forwarded += b.forwarded;
                    target.blocked += b.blocked;
                    target.local += b.local;
                    target.rewritten += b.rewritten;
                    for (k, v) in b.record_types {
                        *target.record_types.entry(k).or_insert(0) += v;
                    }
                    for (outcome, map) in b.outcome_types {
                        let out_map = target.outcome_types.entry(outcome).or_default();
                        for (rtype, cnt) in map {
                            *out_map.entry(rtype).or_insert(0) += cnt;
                        }
                    }
                }
                return Ok(reaggregated.into_values().collect());
            }
        }

        // 2. Fallback to scanning raw TABLE_DNS_QUERIES
        let table = match read_txn.open_table(TABLE_DNS_QUERIES) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };
        let upstreams = self.query_upstream_names();

        let bsize = if bucket_secs == 0 { 30 } else { bucket_secs };
        let mut buckets: HashMap<u64, DnsQueryRateBucket> = HashMap::new();
        for item in table
            .range((since_secs, 0)..=(now_secs, u64::MAX))
            .map_err(|e| DbError::Backend(e.to_string()))?
        {
            let (k, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
            let (ts, _) = k.value();
            let entry = decode_query(val.value(), &upstreams)?;
            let bucket_ts = (ts / bsize) * bsize;
            let bucket = buckets
                .entry(bucket_ts)
                .or_insert_with(|| DnsQueryRateBucket {
                    timestamp: bucket_ts,
                    ..Default::default()
                });
            bucket.add(&entry);
        }

        let mut vec: Vec<DnsQueryRateBucket> = buckets.into_values().collect();
        vec.sort_by_key(|a| a.timestamp);
        Ok(vec)
    }

    fn get_dns_top_clients(&self, limit: usize) -> Result<Vec<(String, u64, u64)>, DbError> {
        let tally = tally_recent_hourly(self)?;
        Ok(top_clients_of(tally.clients, &tally.blocked_clients, limit))
    }

    fn get_dns_protocol_stats(&self) -> Result<Vec<(String, u64)>, DbError> {
        Ok(sorted_protocols(tally_recent_hourly(self)?.protocols))
    }

    fn get_dns_top_blocked_domains(&self, limit: usize) -> Result<Vec<(String, u64)>, DbError> {
        Ok(ranked(tally_recent_hourly(self)?.blocked_domains, limit))
    }

    fn get_dns_top_blocked_clients(&self, limit: usize) -> Result<Vec<(String, u64)>, DbError> {
        Ok(ranked(tally_recent_hourly(self)?.blocked_clients, limit))
    }

    /// One read of the hourly buckets for every list of the analytics page; the default would
    /// decode the whole week once per list.
    fn get_dns_analytics(
        &self,
        limit: usize,
        client: Option<&str>,
    ) -> Result<DnsAnalyticsData, DbError> {
        let tally = tally_recent_hourly(self)?;
        let top_domains = match client {
            Some(c) => self
                .get_dns_top_domains_for_client(c, limit)
                .unwrap_or_default(),
            None => ranked(tally.domains, limit),
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let since_secs = now_secs.saturating_sub(86400);
        Ok(DnsAnalyticsData {
            top_domains,
            detailed_rates: self
                .get_dns_query_rate_detailed(since_secs, now_secs, 900)
                .unwrap_or_default(),
            top_clients: top_clients_of(tally.clients, &tally.blocked_clients, usize::MAX),
            protocol_stats: sorted_protocols(tally.protocols),
            top_blocked_domains: ranked(tally.blocked_domains, limit),
            top_blocked_clients: ranked(tally.blocked_clients, usize::MAX),
            blocked_query_rate: self
                .get_dns_blocked_query_rate(since_secs, now_secs)
                .unwrap_or_default(),
            query_types: sorted_query_types(tally.qtypes),
        })
    }

    fn get_dns_blocked_query_rate(
        &self,
        since_secs: u64,
        now_secs: u64,
    ) -> Result<Vec<(u64, u64)>, DbError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match txn.open_table(TABLE_DNS_STATS_HOURLY) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(DbError::Backend(error.to_string())),
        };
        table
            .range((since_secs / 3600) * 3600..=now_secs)
            .map_err(|e| DbError::Backend(e.to_string()))?
            .map(|row| {
                let (key, value) = row.map_err(|e| DbError::Backend(e.to_string()))?;
                let head: HourlyDnsHead = decode(value.value())?;
                Ok((key.value(), head.blocked))
            })
            .collect()
    }

    fn get_dns_client_activity(
        &self,
        since_secs: u64,
        now_secs: u64,
        bucket_secs: u64,
        limit: usize,
        is_client: &mut dyn FnMut(IpAddr, Option<MacAddr>) -> bool,
    ) -> Result<DnsClientActivity, DbError> {
        let (bucket_secs, first, mut rate) = rate_buckets(since_secs, now_secs, bucket_secs);
        let mut activity = DnsClientActivity::default();
        let mut answered = HashMap::<Arc<str>, u64>::new();
        let mut blocked = HashMap::<Arc<str>, u64>::new();

        let txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        match txn.open_table(TABLE_DNS_QUERIES) {
            Ok(table) => {
                let upstreams = self.query_upstream_names();
                for item in table
                    .range((since_secs, 0)..=(now_secs, u64::MAX))
                    .map_err(|e| DbError::Backend(e.to_string()))?
                {
                    let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                    let entry = match decode_query(val.value(), &upstreams) {
                        Ok(entry) => entry,
                        Err(e) => {
                            tracing::warn!("Skipping unreadable DNS query log entry: {e}");
                            continue;
                        }
                    };
                    if !is_client(entry.src_ip, entry.src_mac) {
                        continue;
                    }
                    let n = u64::from(entry.repeats);
                    let is_blocked = matches!(
                        entry.result,
                        QueryResult::Blocked | QueryResult::CachedBlock
                    );
                    activity.total += n;
                    count_in_bucket(
                        &mut rate,
                        first,
                        bucket_secs,
                        entry.timestamp,
                        n,
                        is_blocked,
                    );
                    let counts = if is_blocked {
                        activity.blocked += n;
                        &mut blocked
                    } else {
                        &mut answered
                    };
                    *counts.entry(entry.domain).or_default() += n;
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(DbError::Backend(e.to_string())),
        }

        let top = |counts: HashMap<Arc<str>, u64>| {
            let mut rows: Vec<(String, u64)> = counts
                .into_iter()
                .map(|(domain, count)| (domain.to_string(), count))
                .collect();
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            rows.truncate(limit);
            rows
        };
        activity.rate = rate;
        activity.top_domains = top(answered);
        activity.top_blocked_domains = top(blocked);
        Ok(activity)
    }

    fn get_dns_domain_activity(
        &self,
        since_secs: u64,
        now_secs: u64,
        bucket_secs: u64,
        domain: &str,
    ) -> Result<DnsDomainActivity, DbError> {
        let (bucket_secs, first, mut rate) = rate_buckets(since_secs, now_secs, bucket_secs);
        let mut activity = DnsDomainActivity::default();
        let mut clients = HashMap::<(IpAddr, Option<MacAddr>), DnsDomainClientCount>::new();

        let txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        match txn.open_table(TABLE_DNS_QUERIES) {
            Ok(table) => {
                let upstreams = self.query_upstream_names();
                for item in table
                    .range((since_secs, 0)..=(now_secs, u64::MAX))
                    .map_err(|e| DbError::Backend(e.to_string()))?
                {
                    let (_, val) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                    let entry = match decode_query(val.value(), &upstreams) {
                        Ok(entry) => entry,
                        Err(e) => {
                            tracing::warn!("Skipping unreadable DNS query log entry: {e}");
                            continue;
                        }
                    };
                    if &*entry.domain != domain {
                        continue;
                    }
                    let n = u64::from(entry.repeats);
                    let is_blocked = matches!(
                        entry.result,
                        QueryResult::Blocked | QueryResult::CachedBlock
                    );
                    activity.total += n;
                    if is_blocked {
                        activity.blocked += n;
                    }
                    activity.last_seen = activity.last_seen.max(Some(entry.timestamp));
                    count_in_bucket(
                        &mut rate,
                        first,
                        bucket_secs,
                        entry.timestamp,
                        n,
                        is_blocked,
                    );
                    let row = clients.entry((entry.src_ip, entry.src_mac)).or_insert(
                        DnsDomainClientCount {
                            ip: entry.src_ip,
                            mac: entry.src_mac,
                            total: 0,
                            blocked: 0,
                            last_seen: 0,
                        },
                    );
                    row.total += n;
                    if is_blocked {
                        row.blocked += n;
                    }
                    row.last_seen = row.last_seen.max(entry.timestamp);
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(DbError::Backend(e.to_string())),
        }
        activity.rate = rate;
        activity.clients = clients.into_values().collect();
        Ok(activity)
    }

    fn load_dns_lifetime_stats(&self) -> Result<DnsLifetimeStats, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_CONFIG) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(DnsLifetimeStats::default()),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };

        match table
            .get("dns_lifetime_stats")
            .map_err(|e| DbError::Backend(e.to_string()))?
        {
            Some(val) => {
                let stats: DnsLifetimeStats = decode(val.value())
                    .map_err(|e| DbError::Backend(format!("Deserialization error: {e}")))?;
                Ok(stats)
            }
            None => Ok(DnsLifetimeStats::default()),
        }
    }

    fn save_dns_lifetime_stats(&self, stats: &DnsLifetimeStats) -> Result<(), DbError> {
        let bytes =
            encode(stats).map_err(|e| DbError::Backend(format!("Serialization error: {e}")))?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_CONFIG)
                .map_err(|e| DbError::Backend(e.to_string()))?;
            table
                .insert("dns_lifetime_stats", bytes.as_slice())
                .map_err(|e| DbError::Backend(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(())
    }

    fn load_traffic_history(&self) -> Result<Vec<TrafficHistorySample>, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_CONFIG) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };

        match table
            .get("traffic_history_snapshot")
            .map_err(|e| DbError::Backend(e.to_string()))?
        {
            Some(val) => {
                let samples: Vec<TrafficHistorySample> = decode(val.value())
                    .map_err(|e| DbError::Backend(format!("Deserialization error: {e}")))?;
                Ok(samples)
            }
            None => Ok(Vec::new()),
        }
    }

    fn save_traffic_history(&self, samples: &[TrafficHistorySample]) -> Result<(), DbError> {
        let bytes =
            encode(samples).map_err(|e| DbError::Backend(format!("Serialization error: {e}")))?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_CONFIG)
                .map_err(|e| DbError::Backend(e.to_string()))?;
            table
                .insert("traffic_history_snapshot", bytes.as_slice())
                .map_err(|e| DbError::Backend(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(())
    }
}
