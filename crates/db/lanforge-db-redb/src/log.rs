//! `LogStore` implementation for `RedbDatabase`.

use crate::query_log::QUERY_ROW_CAP;
use crate::tables::{
    TABLE_CONFIG, TABLE_DNS_QUERY_BLOCKS, TABLE_DNS_QUERY_UPSTREAMS, TABLE_DNS_STATS_HOURLY,
    TABLE_DNS_TELEMETRY, TABLE_LOG_EVENTS, TABLE_RUNTIME_DEVICES,
};
use crate::{RedbDatabase, decode, encode, encode_into};
use lanforge_core::bus::TimedEvent;
use lanforge_db_core::{DbError, DnsQueryRateBucket, LogStore};
use lanforge_types::device::{Device, Origin};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::{DnsLifetimeStats, DnsRecordType};
use lanforge_types::network::{QueryLogEntry, QueryResult, TrafficHistorySample};
use lanforge_types::storage::{
    DnsAnalyticsData, DnsClientActivity, DnsDomainActivity, DnsDomainClientCount, StorageUsage,
    TableUsage,
};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableHandle};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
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

/// One hour of DNS analytics, stored as an [`HourlyRecord`].
#[derive(Clone, Default)]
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
    /// Answered queries per (client, domain).
    client_domains: BTreeMap<(String, String), u64>,
    other_client_domains: u64,
}

/// Leading byte of an [`HourlyRecord`]. Records with the generic codec byte (1) spelled every
/// `client_domains` key out as `"ip|domain"` text; [`RedbDatabase::migrate_hourly_stats`]
/// rewrites them at open.
const HOURLY_CODEC: u8 = 2;

/// An [`HourlyDnsStats`] as stored, positional postcard: `total` and `blocked` stay the first
/// two fields (see [`HourlyDnsHead`]) and the maps up to `blocked_clients` the next ones (see
/// [`HourlyView`]); new fields go at the end. `client_domains` holds indexes into `clients` and
/// `domains` (in key order) instead of repeating their text.
#[derive(serde::Serialize, serde::Deserialize)]
struct HourlyRecord<'a> {
    total: u64,
    blocked: u64,
    domains: Cow<'a, BTreeMap<String, u64>>,
    clients: Cow<'a, BTreeMap<String, u64>>,
    qtypes: Cow<'a, BTreeMap<u16, u64>>,
    protocols: Cow<'a, BTreeMap<String, u64>>,
    blocked_domains: Cow<'a, BTreeMap<String, u64>>,
    blocked_clients: Cow<'a, BTreeMap<String, u64>>,
    other_domains: u64,
    other_clients: u64,
    other_qtypes: u64,
    other_protocols: u64,
    other_blocked_domains: u64,
    other_blocked_clients: u64,
    client_domains: Vec<(u32, u32, u64)>,
    other_client_domains: u64,
}

fn hourly_payload(bytes: &[u8]) -> Result<&[u8], DbError> {
    match bytes.split_first() {
        Some((&HOURLY_CODEC, payload)) => Ok(payload),
        _ => Err(DbError::Validation(
            "unsupported hourly DNS stats codec".into(),
        )),
    }
}

/// Positions of `keys` in iteration order.
fn key_positions<'a>(keys: impl Iterator<Item = &'a String>) -> HashMap<&'a str, u32> {
    keys.zip(0..).map(|(key, i)| (key.as_str(), i)).collect()
}

impl HourlyDnsStats {
    fn encode(&self) -> Result<Vec<u8>, DbError> {
        let clients = key_positions(self.clients.keys());
        let domains = key_positions(self.domains.keys());
        // A pair whose client or domain fell past the cardinality cap has nothing to point at.
        let mut other_client_domains = self.other_client_domains;
        let client_domains = self
            .client_domains
            .iter()
            .filter_map(|((client, domain), &n)| {
                let pair = clients
                    .get(client.as_str())
                    .zip(domains.get(domain.as_str()))
                    .map(|(&c, &d)| (c, d, n));
                if pair.is_none() {
                    other_client_domains += n;
                }
                pair
            })
            .collect();
        let record = HourlyRecord {
            total: self.total,
            blocked: self.blocked,
            domains: Cow::Borrowed(&self.domains),
            clients: Cow::Borrowed(&self.clients),
            qtypes: Cow::Borrowed(&self.qtypes),
            protocols: Cow::Borrowed(&self.protocols),
            blocked_domains: Cow::Borrowed(&self.blocked_domains),
            blocked_clients: Cow::Borrowed(&self.blocked_clients),
            other_domains: self.other_domains,
            other_clients: self.other_clients,
            other_qtypes: self.other_qtypes,
            other_protocols: self.other_protocols,
            other_blocked_domains: self.other_blocked_domains,
            other_blocked_clients: self.other_blocked_clients,
            client_domains,
            other_client_domains,
        };
        Ok(postcard::to_extend(&record, vec![HOURLY_CODEC])?)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DbError> {
        let record: HourlyRecord<'_> = postcard::from_bytes(hourly_payload(bytes)?)?;
        let clients: Vec<&String> = record.clients.keys().collect();
        let domains: Vec<&String> = record.domains.keys().collect();
        let mut other_client_domains = record.other_client_domains;
        let mut client_domains = BTreeMap::new();
        for &(c, d, n) in &record.client_domains {
            let at = |list: &[&String], i: u32| {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| list.get(i))
                    .map(|key| (*key).clone())
            };
            match at(&clients, c).zip(at(&domains, d)) {
                Some(pair) => {
                    client_domains.insert(pair, n);
                }
                None => other_client_domains += n,
            }
        }
        Ok(Self {
            total: record.total,
            blocked: record.blocked,
            domains: record.domains.into_owned(),
            clients: record.clients.into_owned(),
            qtypes: record.qtypes.into_owned(),
            protocols: record.protocols.into_owned(),
            blocked_domains: record.blocked_domains.into_owned(),
            blocked_clients: record.blocked_clients.into_owned(),
            other_domains: record.other_domains,
            other_clients: record.other_clients,
            other_qtypes: record.other_qtypes,
            other_protocols: record.other_protocols,
            other_blocked_domains: record.other_blocked_domains,
            other_blocked_clients: record.other_blocked_clients,
            client_domains,
            other_client_domains,
        })
    }
}

/// An hourly record as stored with the generic codec byte, read only to migrate it.
#[derive(serde::Deserialize)]
struct HourlyDnsStatsV1 {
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

impl From<HourlyDnsStatsV1> for HourlyDnsStats {
    fn from(v1: HourlyDnsStatsV1) -> Self {
        let mut other_client_domains = v1.other_client_domains;
        let mut client_domains = BTreeMap::new();
        for (key, n) in v1.client_domains {
            match key.split_once('|') {
                Some((client, domain)) => {
                    client_domains.insert((client.to_owned(), domain.to_owned()), n);
                }
                None => other_client_domains += n,
            }
        }
        Self {
            total: v1.total,
            blocked: v1.blocked,
            domains: v1.domains,
            clients: v1.clients,
            qtypes: v1.qtypes,
            protocols: v1.protocols,
            blocked_domains: v1.blocked_domains,
            blocked_clients: v1.blocked_clients,
            other_domains: v1.other_domains,
            other_clients: v1.other_clients,
            other_qtypes: v1.other_qtypes,
            other_protocols: v1.other_protocols,
            other_blocked_domains: v1.other_blocked_domains,
            other_blocked_clients: v1.other_blocked_clients,
            client_domains,
            other_client_domains,
        }
    }
}

impl RedbDatabase {
    /// Rewrites hourly records stored with the generic codec byte as [`HourlyRecord`]s; an
    /// unreadable one is dropped (every analytics read would fail on it). `true` when it
    /// rewrote any.
    pub(crate) fn migrate_hourly_stats(&self) -> Result<bool, DbError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(TABLE_DNS_STATS_HOURLY) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let mut rewrites = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            let bytes = value.value();
            if bytes.first() == Some(&HOURLY_CODEC) {
                continue;
            }
            let stats = decode::<HourlyDnsStatsV1>(bytes).map(HourlyDnsStats::from);
            if let Err(e) = &stats {
                tracing::warn!(
                    hour = key.value(),
                    "Dropping an unreadable hourly DNS record: {e}"
                );
            }
            rewrites.push((key.value(), stats.ok()));
        }
        drop(table);
        drop(txn);
        if rewrites.is_empty() {
            return Ok(false);
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TABLE_DNS_STATS_HOURLY)?;
            for (hour, stats) in &rewrites {
                match stats {
                    Some(stats) => {
                        table.insert(hour, stats.encode()?.as_slice())?;
                    }
                    None => {
                        table.remove(hour)?;
                    }
                }
            }
        }
        txn.commit()?;
        tracing::info!(
            hours = rewrites.len(),
            "Rewrote the hourly DNS stats in the indexed format"
        );
        Ok(true)
    }
}

#[cfg(test)]
impl RedbDatabase {
    /// `clients` entries, `client_domains` pairs and `other_client_domains` of one hour.
    pub(crate) fn hourly_pair_counts(&self, hour: u64) -> (usize, usize, u64) {
        let txn = self.db.begin_read().unwrap();
        let table = txn.open_table(TABLE_DNS_STATS_HOURLY).unwrap();
        let stats = HourlyDnsStats::decode(table.get(hour).unwrap().unwrap().value()).unwrap();
        (
            stats.clients.len(),
            stats.client_domains.len(),
            stats.other_client_domains,
        )
    }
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

fn bump_capped<K: Ord>(map: &mut BTreeMap<K, u64>, key: K, n: u64, other: &mut u64) {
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

impl RedbDatabase {
    fn prune_tables(&self, before: i64) -> Result<(), DbError> {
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

            // 2. The DNS query log
            self.prune_query_blocks(&write_txn, cutoff, QUERY_ROW_CAP)?;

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

    fn write_dns_queries(&self, entries: &[Arc<QueryLogEntry>]) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let rows: Vec<&QueryLogEntry> = entries.iter().map(AsRef::as_ref).collect();
            self.append_query_rows(&write_txn, &rows)?;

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
                            .map(|value| HourlyDnsStats::decode(value.value()))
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
                        (entry.src_ip.to_string(), entry.domain.to_string()),
                        n,
                        &mut stats.other_client_domains,
                    );
                }
            }
            for (hour_ts, stats) in buckets {
                let bytes = stats.encode()?;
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
        buckets.push(HourlyDnsStats::decode(bytes)?);
        Ok(())
    })?;
    Ok(buckets)
}

fn tally_recent_hourly(db: &RedbDatabase) -> Result<HourlyTally, DbError> {
    let mut tally = HourlyTally::default();
    for_each_recent_hourly(db, &mut |bytes| {
        tally.add(&postcard::from_bytes::<HourlyView<'_>>(hourly_payload(
            bytes,
        )?)?);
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
    let ip = ip.to_string();
    let mut counts = HashMap::<String, u64>::new();
    for bucket in buckets {
        for ((client, domain), count) in &bucket.client_domains {
            if *client == ip {
                *counts.entry(domain.clone()).or_default() += count;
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
            .inspect_err(|_| self.reload_query_log())
    }

    fn record_dns_query(&self, entry: &QueryLogEntry) -> Result<(), DbError> {
        self.record_dns_queries_batch(&[Arc::new(entry.clone())])
    }

    fn storage_usage(&self) -> Result<StorageUsage, DbError> {
        let txn = self.db.begin_read()?;
        let mut tables = Vec::new();
        for handle in txn.list_tables()? {
            let name = handle.name().to_owned();
            let table = txn.open_untyped_table(handle)?;
            let stats = table.stats()?;
            tables.push(TableUsage {
                name,
                entries: table.len()?,
                stored_bytes: stats.stored_bytes(),
                fragmented_bytes: stats.fragmented_bytes(),
            });
        }
        tables.sort_by_key(|t| Reverse(t.stored_bytes));
        Ok(StorageUsage {
            tables,
            query_log_rows: self.query_row_count(),
        })
    }

    fn clear_logs(&self) -> Result<(), DbError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let _ = write_txn.delete_table(TABLE_LOG_EVENTS);
            let _ = write_txn.delete_table(TABLE_DNS_QUERY_BLOCKS);
            let _ = write_txn.delete_table(TABLE_DNS_QUERY_UPSTREAMS);
            let _ = write_txn.delete_table(TABLE_DNS_TELEMETRY);
            let _ = write_txn.delete_table(TABLE_DNS_STATS_HOURLY);
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        self.reset_query_log();
        Ok(())
    }

    fn prune_logs(&self, before: i64) -> Result<(), DbError> {
        // The query row count moves with the transaction; one that did not commit leaves it off.
        self.prune_tables(before)
            .inspect_err(|_| self.reload_query_log())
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
            self.scan_queries(0, u64::MAX, true, &mut |entry| {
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
                true
            })?;
            Ok((entries, matched_total))
        } else {
            let total = usize::try_from(self.query_row_count()).unwrap_or(usize::MAX);
            if offset >= total {
                return Ok((Vec::new(), total));
            }
            Ok((self.query_page(offset, limit)?, total))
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
        let client_ip: Option<IpAddr> = client.parse().ok();
        let client_mac: Option<MacAddr> = client.parse().ok();

        let mut counts: HashMap<String, u64> = HashMap::new();
        self.scan_queries(0, u64::MAX, false, &mut |entry| {
            if matches!(
                entry.result,
                QueryResult::Blocked | QueryResult::CachedBlock
            ) {
                return true;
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
            true
        })?;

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

        // 2. Fall back to the query log itself
        drop(read_txn);
        let bsize = if bucket_secs == 0 { 30 } else { bucket_secs };
        let mut buckets: HashMap<u64, DnsQueryRateBucket> = HashMap::new();
        self.scan_queries(since_secs, now_secs, false, &mut |entry| {
            let bucket_ts = (entry.timestamp / bsize) * bsize;
            buckets
                .entry(bucket_ts)
                .or_insert_with(|| DnsQueryRateBucket {
                    timestamp: bucket_ts,
                    ..Default::default()
                })
                .add(&entry);
            true
        })?;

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
                let head: HourlyDnsHead = postcard::from_bytes(hourly_payload(value.value())?)?;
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

        self.scan_queries(since_secs, now_secs, false, &mut |entry| {
            if !is_client(entry.src_ip, entry.src_mac) {
                return true;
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
            true
        })?;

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

        self.scan_queries(since_secs, now_secs, false, &mut |entry| {
            if &*entry.domain != domain {
                return true;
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
            let row =
                clients
                    .entry((entry.src_ip, entry.src_mac))
                    .or_insert(DnsDomainClientCount {
                        ip: entry.src_ip,
                        mac: entry.src_mac,
                        total: 0,
                        blocked: 0,
                        last_seen: 0,
                    });
            row.total += n;
            if is_blocked {
                row.blocked += n;
            }
            row.last_seen = row.last_seen.max(entry.timestamp);
            true
        })?;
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
