//! The DNS query log on the runtime database (tmpfs, so every byte is RAM).
//!
//! Queries are packed into blocks of about one page ([`BLOCK_LIMIT`]): each block keeps one copy
//! of the domains, clients, answers and filter matches its rows repeat, and the rows hold indexes
//! into those lists and a timestamp relative to the block's oldest. The newest block is reopened
//! and extended by each write until it would outgrow a page. A block's key is its oldest
//! timestamp, so range reads seek to it; rows inside a block keep their logging order.

use crate::RedbDatabase;
use crate::tables::{TABLE_DNS_QUERY_BLOCKS, TABLE_DNS_QUERY_UPSTREAMS};
use lanforge_db_core::DbError;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::{DnsRecordType, FilterMatch, TransportProtocol};
use lanforge_types::network::{QueryLogEntry, QueryResult};
use redb::{ReadableDatabase, ReadableTable, WriteTransaction};
use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::hash::Hash;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Rows kept in the log; whole blocks are dropped, so it holds up to one block more.
pub(crate) const QUERY_ROW_CAP: u64 = 100_000;
/// Largest encoded block that still shares a 4 KiB leaf page with its key and the page header.
const BLOCK_LIMIT: usize = 4000;
/// Leading byte of a block value.
const BLOCK_CODEC: u8 = 1;
/// Upper bound of rows tried for one block (a row takes at least a few bytes).
const MAX_BLOCK_ROWS: usize = 1024;

/// [`QueryLogEntry::answer`] as stored: an address when the text is one in canonical form (so it
/// reads back byte for byte), the text otherwise.
#[derive(Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
enum StoredAnswer<'a> {
    None,
    V4([u8; 4]),
    V6([u8; 16]),
    Text(&'a str),
}

/// A [`fmt::Write`] that only checks the text written is exactly `rest`, without a buffer.
struct Spells<'a> {
    rest: &'a str,
}

impl fmt::Write for Spells<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.rest = self.rest.strip_prefix(s).ok_or(fmt::Error)?;
        Ok(())
    }
}

/// Whether `value` displays as exactly `text`.
fn displays_as(value: &dyn fmt::Display, text: &str) -> bool {
    let mut check = Spells { rest: text };
    fmt::write(&mut check, format_args!("{value}")).is_ok() && check.rest.is_empty()
}

impl<'a> StoredAnswer<'a> {
    fn of(answer: Option<&'a str>) -> Self {
        let Some(text) = answer else {
            return Self::None;
        };
        match text.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if displays_as(&ip, text) => Self::V4(ip.octets()),
            Ok(IpAddr::V6(ip)) if displays_as(&ip, text) => Self::V6(ip.octets()),
            _ => Self::Text(text),
        }
    }

    fn to_text(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::V4(octets) => Some(Ipv4Addr::from(*octets).to_string()),
            Self::V6(octets) => Some(Ipv6Addr::from(*octets).to_string()),
            Self::Text(text) => Some((*text).to_owned()),
        }
    }
}

/// The leading fields of a [`Block`]: what pruning and paging read without the rest.
#[derive(serde::Deserialize)]
struct BlockHead {
    count: u32,
    last_ts: u64,
}

/// The leading fields of a [`Block`] up to its client list: what the activity views read to
/// skip a block that holds none of the rows they count.
#[derive(serde::Deserialize)]
struct BlockLists<'a> {
    _count: u32,
    _last_ts: u64,
    _first_ts: u64,
    #[serde(borrow)]
    domains: Vec<&'a str>,
    clients: Vec<(IpAddr, Option<[u8; 6]>)>,
}

/// A block of query rows. Positional postcard: `count` and `last_ts` stay first (see
/// [`BlockHead`]), the lists up to `clients` next (see [`BlockLists`]); new fields go at the end.
#[derive(serde::Serialize, serde::Deserialize)]
struct Block<'a> {
    count: u32,
    last_ts: u64,
    first_ts: u64,
    #[serde(borrow)]
    domains: Vec<&'a str>,
    clients: Vec<(IpAddr, Option<[u8; 6]>)>,
    #[serde(borrow)]
    answers: Vec<StoredAnswer<'a>>,
    #[serde(borrow)]
    filters: Vec<Cow<'a, FilterMatch>>,
    rows: Vec<BlockRow>,
}

/// One query of a [`Block`]; the `u32` fields index the block's lists, `upstream` indexes
/// [`TABLE_DNS_QUERY_UPSTREAMS`].
#[derive(serde::Serialize, serde::Deserialize)]
struct BlockRow {
    ts_delta: u64,
    client: u32,
    domain: u32,
    answer: u32,
    filter: Option<u32>,
    upstream_us: u32,
    qtype: DnsRecordType,
    result: QueryResult,
    cached: bool,
    protocol: TransportProtocol,
    coalesce_id: Option<u64>,
    repeats: u32,
    upstream: Option<u32>,
}

/// The index of `key` in `list`, appending it when new.
fn intern<K: Eq + Hash + Clone>(index: &mut HashMap<K, u32>, list: &mut Vec<K>, key: K) -> u32 {
    match index.entry(key) {
        Entry::Occupied(slot) => *slot.get(),
        Entry::Vacant(slot) => {
            // A block holds at most MAX_BLOCK_ROWS rows, so its lists stay far below u32::MAX.
            let i = u32::try_from(list.len()).unwrap_or(u32::MAX);
            list.push(slot.key().clone());
            slot.insert(i);
            i
        }
    }
}

/// Encodes `rows` as one block into `bytes` (cleared first).
fn encode_block(
    rows: &[&QueryLogEntry],
    upstream_of: &mut dyn FnMut(&str) -> Result<u32, DbError>,
    bytes: &mut Vec<u8>,
) -> Result<(), DbError> {
    let first_ts = rows.iter().map(|r| r.timestamp).min().unwrap_or(0);
    let last_ts = rows.iter().map(|r| r.timestamp).max().unwrap_or(0);
    let (mut domains, mut domain_ix) = (Vec::new(), HashMap::new());
    let (mut clients, mut client_ix) = (Vec::new(), HashMap::new());
    let (mut answers, mut answer_ix) = (Vec::new(), HashMap::new());
    let mut filters: Vec<Cow<'_, FilterMatch>> = Vec::new();
    let mut stored = Vec::with_capacity(rows.len());
    for row in rows {
        let filter = row.filter.as_deref().map(|filter| {
            filters
                .iter()
                .position(|f| **f == *filter)
                .unwrap_or_else(|| {
                    filters.push(Cow::Borrowed(filter));
                    filters.len() - 1
                })
        });
        stored.push(BlockRow {
            ts_delta: row.timestamp - first_ts,
            client: intern(
                &mut client_ix,
                &mut clients,
                (row.src_ip, row.src_mac.map(|mac| mac.0)),
            ),
            domain: intern(&mut domain_ix, &mut domains, &*row.domain),
            answer: intern(
                &mut answer_ix,
                &mut answers,
                StoredAnswer::of(row.answer.as_deref()),
            ),
            filter: filter.and_then(|i| u32::try_from(i).ok()),
            upstream_us: row.upstream_us,
            qtype: row.qtype,
            result: row.result,
            cached: row.cached,
            protocol: row.protocol,
            coalesce_id: row.coalesce_id,
            repeats: row.repeats,
            upstream: row.upstream.as_deref().map(&mut *upstream_of).transpose()?,
        });
    }
    let block = Block {
        count: u32::try_from(rows.len()).unwrap_or(u32::MAX),
        last_ts,
        first_ts,
        domains,
        clients,
        answers,
        filters,
        rows: stored,
    };
    bytes.clear();
    bytes.push(BLOCK_CODEC);
    *bytes = postcard::to_extend(&block, mem::take(bytes))?;
    Ok(())
}

fn block_payload(bytes: &[u8]) -> Result<&[u8], DbError> {
    match bytes.split_first() {
        Some((&BLOCK_CODEC, payload)) => Ok(payload),
        _ => Err(DbError::Validation("unsupported query block codec".into())),
    }
}

fn block_head(bytes: &[u8]) -> Result<BlockHead, DbError> {
    Ok(postcard::from_bytes(block_payload(bytes)?)?)
}

/// The rows of a block in logging order.
fn decode_block(bytes: &[u8], upstreams: &[Arc<str>]) -> Result<Vec<QueryLogEntry>, DbError> {
    let block: Block<'_> = postcard::from_bytes(block_payload(bytes)?)?;
    let domains: Vec<Arc<str>> = block.domains.iter().map(|d| Arc::from(*d)).collect();
    let missing = || DbError::Validation("query block row points past its lists".into());
    block
        .rows
        .iter()
        .map(|row| {
            let at = |i: u32| usize::try_from(i).map_err(|_| missing());
            let (src_ip, src_mac) = *block.clients.get(at(row.client)?).ok_or_else(missing)?;
            Ok(QueryLogEntry {
                timestamp: block.first_ts + row.ts_delta,
                src_ip,
                domain: Arc::clone(domains.get(at(row.domain)?).ok_or_else(missing)?),
                upstream_us: row.upstream_us,
                qtype: row.qtype,
                result: row.result,
                cached: row.cached,
                src_mac: src_mac.map(MacAddr),
                answer: block
                    .answers
                    .get(at(row.answer)?)
                    .ok_or_else(missing)?
                    .to_text(),
                protocol: row.protocol,
                filter: match row.filter {
                    Some(i) => Some(Box::new(
                        block
                            .filters
                            .get(at(i)?)
                            .ok_or_else(missing)?
                            .as_ref()
                            .clone(),
                    )),
                    None => None,
                },
                coalesce_id: row.coalesce_id,
                repeats: row.repeats,
                upstream: row
                    .upstream
                    .and_then(|i| upstreams.get(usize::try_from(i).ok()?))
                    .cloned(),
            })
        })
        .collect()
}

/// The longest prefix of `rows` (at least one row) whose block fits [`BLOCK_LIMIT`], encoded
/// into `bytes`; returns its length.
fn fill_block(
    rows: &[&QueryLogEntry],
    upstream_of: &mut dyn FnMut(&str) -> Result<u32, DbError>,
    bytes: &mut Vec<u8>,
) -> Result<usize, DbError> {
    let candidate = rows.len().min(MAX_BLOCK_ROWS);
    encode_block(&rows[..candidate], upstream_of, bytes)?;
    if bytes.len() <= BLOCK_LIMIT || candidate == 1 {
        return Ok(candidate);
    }
    // `fits` rows fit (one row always goes, however large); `over` rows do not.
    let (mut fits, mut over) = (1, candidate);
    while over - fits > 1 {
        let mid = fits + (over - fits) / 2;
        encode_block(&rows[..mid], upstream_of, bytes)?;
        if bytes.len() <= BLOCK_LIMIT {
            fits = mid;
        } else {
            over = mid;
        }
    }
    encode_block(&rows[..fits], upstream_of, bytes)?;
    Ok(fits)
}

/// One logged query as the activity views count it, borrowed from its block.
pub(crate) struct QueryTally<'a> {
    pub(crate) timestamp: u64,
    pub(crate) src_ip: IpAddr,
    pub(crate) src_mac: Option<MacAddr>,
    pub(crate) domain: &'a str,
    pub(crate) result: QueryResult,
    pub(crate) repeats: u32,
}

/// The rows [`RedbDatabase::tally_queries`] hands out.
pub(crate) enum QueryMatch<'q> {
    /// Queries for this exact name.
    Domain(&'q str),
    /// Queries from the clients this accepts (asked once per block and client).
    Client(&'q mut dyn FnMut(IpAddr, Option<MacAddr>) -> bool),
}

/// [`QueryMatch`] resolved against one block's lists.
enum BlockMatch {
    Domain(u32),
    Clients(Vec<bool>),
}

impl BlockMatch {
    /// `None` when no row of the block can match.
    fn of(lists: &BlockLists<'_>, matching: &mut QueryMatch<'_>) -> Option<Self> {
        match matching {
            QueryMatch::Domain(name) => {
                let i = lists.domains.iter().position(|d| d == name)?;
                u32::try_from(i).ok().map(Self::Domain)
            }
            QueryMatch::Client(accepts) => {
                let wanted: Vec<bool> = lists
                    .clients
                    .iter()
                    .map(|&(ip, mac)| accepts(ip, mac.map(MacAddr)))
                    .collect();
                wanted.contains(&true).then_some(Self::Clients(wanted))
            }
        }
    }

    fn keeps(&self, row: &BlockRow) -> bool {
        match self {
            Self::Domain(i) => row.domain == *i,
            Self::Clients(wanted) => usize::try_from(row.client)
                .ok()
                .and_then(|i| wanted.get(i))
                .copied()
                .unwrap_or(false),
        }
    }
}

impl RedbDatabase {
    /// Loads the query log's in-memory state at open.
    pub(crate) fn load_query_log(&self) -> Result<(), DbError> {
        self.load_query_upstreams()?;
        self.count_query_rows()
    }

    /// Reads [`TABLE_DNS_QUERY_UPSTREAMS`] into memory (empty when the table does not exist).
    fn load_query_upstreams(&self) -> Result<(), DbError> {
        let txn = self.db.begin_read()?;
        let names = match txn.open_table(TABLE_DNS_QUERY_UPSTREAMS) {
            Ok(table) => table
                .iter()?
                .map(|row| row.map(|(_, name)| Arc::from(name.value())))
                .collect::<Result<_, _>>()?,
            Err(redb::TableError::TableDoesNotExist(_)) => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        *self.query_upstreams.write() = names;
        Ok(())
    }

    /// Sums the block heads into the row count, and starts the key sequence past every key in
    /// use (a restart within the same second must not overwrite a block).
    fn count_query_rows(&self) -> Result<(), DbError> {
        let txn = self.db.begin_read()?;
        let (mut rows, mut next_seq) = (0, 0);
        match txn.open_table(TABLE_DNS_QUERY_BLOCKS) {
            Ok(table) => {
                for item in table.iter()? {
                    let (key, value) = item?;
                    next_seq = next_seq.max(key.value().1.saturating_add(1));
                    match block_head(value.value()) {
                        Ok(head) => rows += u64::from(head.count),
                        Err(e) => tracing::warn!("Unreadable DNS query block head: {e}"),
                    }
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(e.into()),
        }
        self.query_rows.store(rows, Ordering::Relaxed);
        self.log_seq.fetch_max(next_seq, Ordering::Relaxed);
        Ok(())
    }

    /// Reloads the in-memory state after a write that did not commit.
    pub(crate) fn reload_query_log(&self) {
        if let Err(e) = self
            .load_query_upstreams()
            .and_then(|()| self.count_query_rows())
        {
            tracing::warn!("Could not reload the DNS query log state: {e}");
        }
    }

    pub(crate) fn reset_query_log(&self) {
        self.query_upstreams.write().clear();
        self.query_rows.store(0, Ordering::Relaxed);
    }

    /// Appends `rows` within `txn`: the newest block is extended while it fits a page, then new
    /// blocks follow. The row count is updated before the commit (see [`Self::reload_query_log`]).
    pub(crate) fn append_query_rows(
        &self,
        txn: &WriteTransaction,
        rows: &[&QueryLogEntry],
    ) -> Result<(), DbError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut table = txn.open_table(TABLE_DNS_QUERY_BLOCKS)?;
        let upstreams = self.query_upstream_names();
        let open = match table.last()? {
            Some((key, value)) if value.value().len() < BLOCK_LIMIT => {
                Some((key.value(), decode_block(value.value(), &upstreams)))
            }
            _ => None,
        };
        let mut reopened = Vec::new();
        if let Some((key, decoded)) = open {
            match decoded {
                Ok(decoded) => {
                    table.remove(key)?;
                    self.query_rows
                        .fetch_sub(u64::try_from(decoded.len()).unwrap_or(0), Ordering::Relaxed);
                    reopened = decoded;
                }
                Err(e) => tracing::warn!("Not extending an unreadable DNS query block: {e}"),
            }
        }
        let all: Vec<&QueryLogEntry> = reopened.iter().chain(rows.iter().copied()).collect();
        let mut upstream_of = |name: &str| self.query_upstream_index(txn, name);
        let mut bytes = Vec::with_capacity(BLOCK_LIMIT);
        let mut rest = all.as_slice();
        while !rest.is_empty() {
            let n = fill_block(rest, &mut upstream_of, &mut bytes)?;
            let (block, tail) = rest.split_at(n);
            let first_ts = block.iter().map(|r| r.timestamp).min().unwrap_or(0);
            let seq = self.log_seq.fetch_add(1, Ordering::Relaxed);
            table.insert((first_ts, seq), bytes.as_slice())?;
            self.query_rows
                .fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
            rest = tail;
        }
        Ok(())
    }

    /// The index of `name` in [`TABLE_DNS_QUERY_UPSTREAMS`], adding it within `txn` when new.
    fn query_upstream_index(&self, txn: &WriteTransaction, name: &str) -> Result<u32, DbError> {
        let too_many = || DbError::Validation("too many upstreams".into());
        if let Some(i) = self
            .query_upstreams
            .read()
            .iter()
            .position(|n| &**n == name)
        {
            return u32::try_from(i).map_err(|_| too_many());
        }
        let mut names = self.query_upstreams.write();
        let i = u32::try_from(names.len()).map_err(|_| too_many())?;
        txn.open_table(TABLE_DNS_QUERY_UPSTREAMS)?.insert(i, name)?;
        names.push(Arc::from(name));
        Ok(i)
    }

    /// A snapshot of the upstream names for decoding rows outside the lock.
    fn query_upstream_names(&self) -> Vec<Arc<str>> {
        self.query_upstreams.read().clone()
    }

    /// Drops blocks whose rows are all older than `cutoff`, then the oldest blocks while the
    /// log keeps at least `cap` rows without them.
    pub(crate) fn prune_query_blocks(
        &self,
        txn: &WriteTransaction,
        cutoff: u64,
        cap: u64,
    ) -> Result<(), DbError> {
        let mut table = txn.open_table(TABLE_DNS_QUERY_BLOCKS)?;
        let mut drop_keys = Vec::new();
        let mut rows = self.query_rows.load(Ordering::Relaxed);
        // The cap drops oldest blocks only, so it stops at the first block it keeps.
        let mut capping = true;
        for item in table.iter()? {
            let (key, value) = item?;
            let key = key.value();
            let Ok(head) = block_head(value.value()) else {
                drop_keys.push((key, 0));
                continue;
            };
            let count = u64::from(head.count);
            if head.last_ts < cutoff || (capping && rows.saturating_sub(count) >= cap) {
                drop_keys.push((key, count));
                rows = rows.saturating_sub(count);
            } else {
                capping = false;
                if key.0 >= cutoff {
                    break;
                }
            }
        }
        for (key, count) in drop_keys {
            table.remove(key)?;
            self.query_rows.fetch_sub(count, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Rows logged in the database (an estimate between a write and its commit).
    pub(crate) fn query_row_count(&self) -> u64 {
        self.query_rows.load(Ordering::Relaxed)
    }

    /// Hands the value of each block that may hold a row stamped in `since..=until` to `visit`,
    /// oldest first or newest first, until `visit` returns `false`.
    fn visit_blocks(
        &self,
        since: u64,
        until: u64,
        newest_first: bool,
        visit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), DbError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(TABLE_DNS_QUERY_BLOCKS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        // Blocks are keyed by their oldest row; walk back past blocks starting before `since`
        // whose newest row is still in range.
        let mut start = (since, 0);
        for item in table.range(..(since, 0))?.rev() {
            let (key, value) = item?;
            match block_head(value.value()) {
                Ok(head) if head.last_ts < since => break,
                _ => start = key.value(),
            }
        }
        let range = table.range(start..=(until, u64::MAX))?;
        if newest_first {
            for item in range.rev() {
                if !visit(item?.1.value()) {
                    break;
                }
            }
        } else {
            for item in range {
                if !visit(item?.1.value()) {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Hands each logged query with a timestamp in `since..=until` to `each`, oldest first or
    /// newest first, until `each` returns `false`. Unreadable blocks are skipped.
    pub(crate) fn scan_queries(
        &self,
        since: u64,
        until: u64,
        newest_first: bool,
        each: &mut dyn FnMut(QueryLogEntry) -> bool,
    ) -> Result<(), DbError> {
        let upstreams = self.query_upstream_names();
        self.visit_blocks(since, until, newest_first, &mut |value| {
            let mut rows = match decode_block(value, &upstreams) {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!("Skipping unreadable DNS query block: {e}");
                    return true;
                }
            };
            if newest_first {
                rows.reverse();
            }
            rows.into_iter()
                .filter(|row| (since..=until).contains(&row.timestamp))
                .all(&mut *each)
        })
    }

    /// Hands each logged query stamped in `since..=until` that `matching` selects to `each`,
    /// oldest first. Reads only the lists of blocks without such a query and builds no
    /// [`QueryLogEntry`]. Unreadable blocks are skipped.
    pub(crate) fn tally_queries(
        &self,
        since: u64,
        until: u64,
        mut matching: QueryMatch<'_>,
        each: &mut dyn FnMut(QueryTally<'_>),
    ) -> Result<(), DbError> {
        let unreadable = |e: DbError| tracing::warn!("Skipping unreadable DNS query block: {e}");
        self.visit_blocks(since, until, false, &mut |value| {
            let payload = match block_payload(value) {
                Ok(payload) => payload,
                Err(e) => {
                    unreadable(e);
                    return true;
                }
            };
            let wanted = match postcard::from_bytes::<BlockLists<'_>>(payload) {
                Ok(lists) => BlockMatch::of(&lists, &mut matching),
                Err(e) => {
                    unreadable(e.into());
                    return true;
                }
            };
            let Some(wanted) = wanted else {
                return true;
            };
            let block = match postcard::from_bytes::<Block<'_>>(payload) {
                Ok(block) => block,
                Err(e) => {
                    unreadable(e.into());
                    return true;
                }
            };
            for row in block.rows.iter().filter(|row| wanted.keeps(row)) {
                let timestamp = block.first_ts + row.ts_delta;
                let at = |i: u32| usize::try_from(i).ok();
                let (Some(&(src_ip, src_mac)), Some(domain)) = (
                    at(row.client).and_then(|i| block.clients.get(i)),
                    at(row.domain).and_then(|i| block.domains.get(i)),
                ) else {
                    unreadable(DbError::Validation(
                        "query block row points past its lists".into(),
                    ));
                    return true;
                };
                if (since..=until).contains(&timestamp) {
                    each(QueryTally {
                        timestamp,
                        src_ip,
                        src_mac: src_mac.map(MacAddr),
                        domain,
                        result: row.result,
                        repeats: row.repeats,
                    });
                }
            }
            true
        })
    }

    /// Up to `limit` queries, newest first, after skipping the `offset` newest: whole blocks
    /// are skipped by their row count.
    pub(crate) fn query_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<QueryLogEntry>, DbError> {
        let mut page = Vec::with_capacity(limit.min(1024));
        if limit == 0 {
            return Ok(page);
        }
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(TABLE_DNS_QUERY_BLOCKS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(page),
            Err(e) => return Err(e.into()),
        };
        let upstreams = self.query_upstream_names();
        let mut skip = offset;
        for item in table.iter()?.rev() {
            let (_, value) = item?;
            let value = value.value();
            if skip > 0
                && let Ok(head) = block_head(value)
                && let Ok(count) = usize::try_from(head.count)
                && skip >= count
            {
                skip -= count;
                continue;
            }
            let rows = match decode_block(value, &upstreams) {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!("Skipping unreadable DNS query block: {e}");
                    continue;
                }
            };
            let skipped = skip.min(rows.len());
            skip -= skipped;
            page.extend(
                rows.into_iter()
                    .rev()
                    .skip(skipped)
                    .take(limit - page.len()),
            );
            if page.len() >= limit {
                break;
            }
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanforge_db_core::LogStore;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Row `i`: domains, clients and answers repeat with different periods, as real traffic.
    fn row(i: u64, timestamp: u64) -> QueryLogEntry {
        QueryLogEntry {
            timestamp,
            src_ip: IpAddr::from([192, 168, 1, u8::try_from(i % 23).unwrap()]),
            domain: Arc::from(format!("d{}.example{}.com", i % 311, i % 7).as_str()),
            upstream_us: u32::try_from(i % 5000).unwrap(),
            qtype: if i.is_multiple_of(3) {
                DnsRecordType::AAAA
            } else {
                DnsRecordType::A
            },
            result: QueryResult::Forwarded,
            cached: i.is_multiple_of(4),
            src_mac: (!i.is_multiple_of(23))
                .then(|| MacAddr([2, 0, 0, 0, 0, u8::try_from(i % 23).unwrap()])),
            answer: Some(format!("192.0.2.{}", i % 97)),
            protocol: TransportProtocol::Udp,
            filter: None,
            coalesce_id: None,
            repeats: 1,
            upstream: Some(Arc::from(if i.is_multiple_of(2) {
                "udp://1.1.1.1:53"
            } else {
                "udp://1.0.0.1:53"
            })),
        }
    }

    fn write(db: &RedbDatabase, rows: &[QueryLogEntry]) {
        db.record_dns_queries_batch(&rows.iter().cloned().map(Arc::new).collect::<Vec<_>>())
            .unwrap();
    }

    fn block_sizes(db: &RedbDatabase) -> Vec<usize> {
        let txn = db.db.begin_read().unwrap();
        let table = txn.open_table(TABLE_DNS_QUERY_BLOCKS).unwrap();
        table
            .iter()
            .unwrap()
            .map(|item| item.unwrap().1.value().len())
            .collect()
    }

    fn debug(rows: &[QueryLogEntry]) -> Vec<String> {
        rows.iter().map(|r| format!("{r:?}")).collect()
    }

    /// Batches of every size extend the newest block until it would outgrow a page; pages, time
    /// ranges that start inside a block, and the activity views' per-domain and per-client reads
    /// return exactly the rows a flat log would.
    #[test]
    fn blocks_fit_a_page_and_read_like_a_flat_log() {
        let db = RedbDatabase::open_in_memory();
        let start = now() - 6 * 3600;
        // Two rows per second, slightly out of order inside each pair (logging order is kept).
        let logged: Vec<QueryLogEntry> = (0..3000)
            .map(|i| row(i, start + i / 2 + u64::from(i % 2 == 0)))
            .collect();
        let mut rest = logged.as_slice();
        for size in [1, 7, 100, 33, 250, 2].iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let (batch, tail) = rest.split_at((*size).min(rest.len()));
            write(&db, batch);
            rest = tail;
        }

        let sizes = block_sizes(&db);
        assert!(
            sizes.len() > 10,
            "3000 rows span many blocks: {}",
            sizes.len()
        );
        assert!(sizes.iter().all(|&n| n <= BLOCK_LIMIT), "{sizes:?}");
        let full = sizes[..sizes.len() - 1].iter().sum::<usize>() / (sizes.len() - 1);
        assert!(
            full > BLOCK_LIMIT * 3 / 4,
            "closed blocks are nearly full: {full}"
        );

        let newest_first: Vec<QueryLogEntry> = logged.iter().rev().cloned().collect();
        for offset in [0, 1, 99, 150, 1234, 2950, 2999, 3000] {
            let (page, total) = db
                .get_dns_query_history(50, Some(offset), None, None, None, None)
                .unwrap();
            assert_eq!(total, 3000);
            let end = (offset + 50).min(3000);
            assert_eq!(
                debug(&page),
                debug(&newest_first[offset.min(3000)..end]),
                "offset {offset}"
            );
        }
        let (page, matched) = db
            .get_dns_query_history(5, Some(2), None, Some("d7.example".into()), None, None)
            .unwrap();
        let expected: Vec<QueryLogEntry> = newest_first
            .iter()
            .filter(|r| r.domain.contains("d7.example"))
            .cloned()
            .collect();
        assert_eq!(matched, expected.len());
        assert_eq!(debug(&page), debug(&expected[2..7]));

        for (since, until) in [
            (start + 777, start + 1203),
            (start, start),
            (start + 1499, u64::MAX),
        ] {
            let mut read = Vec::new();
            db.scan_queries(since, until, false, &mut |r| {
                read.push(r);
                true
            })
            .unwrap();
            let expected: Vec<QueryLogEntry> = logged
                .iter()
                .filter(|r| (since..=until).contains(&r.timestamp))
                .cloned()
                .collect();
            assert_eq!(debug(&read), debug(&expected), "{since}..={until}");

            // The activity views read the same rows, skipping blocks without a match.
            let client = IpAddr::from([192, 168, 1, 5]);
            for matching in ["d7.example0.com", "192.168.1.5"] {
                let mut tallied = Vec::new();
                let mut push = |r: QueryTally<'_>| {
                    tallied.push(format!(
                        "{} {} {} {}",
                        r.timestamp, r.src_ip, r.domain, r.repeats
                    ));
                };
                let mut is_client = |ip: IpAddr, _| ip == client;
                let wanted = if matching == "192.168.1.5" {
                    QueryMatch::Client(&mut is_client)
                } else {
                    QueryMatch::Domain(matching)
                };
                db.tally_queries(since, until, wanted, &mut push).unwrap();
                let expected: Vec<String> = logged
                    .iter()
                    .filter(|r| (since..=until).contains(&r.timestamp))
                    .filter(|r| &*r.domain == matching || r.src_ip.to_string() == matching)
                    .map(|r| format!("{} {} {} {}", r.timestamp, r.src_ip, r.domain, r.repeats))
                    .collect();
                assert!(
                    since != start + 777 || !expected.is_empty(),
                    "{matching} is logged in the inner window"
                );
                assert_eq!(tallied, expected, "{matching} in {since}..={until}");
            }
        }
    }

    /// Pruning drops whole blocks: those entirely past the cutoff, then the oldest while the cap
    /// still holds without them. The row count follows, and the newest rows always stay.
    #[test]
    fn prune_drops_whole_blocks_and_keeps_the_newest() {
        let db = RedbDatabase::open_in_memory();
        let start = now() - 3 * 3600;
        let logged: Vec<QueryLogEntry> = (0..2000).map(|i| row(i, start + i)).collect();
        for batch in logged.chunks(64) {
            write(&db, batch);
        }
        let total = |db: &RedbDatabase| {
            db.get_dns_query_history(1, None, None, None, None, None)
                .unwrap()
                .1
        };
        assert_eq!(total(&db), 2000);

        let prune = |cutoff: u64, cap: u64| {
            let txn = db.db.begin_write().unwrap();
            db.prune_query_blocks(&txn, cutoff, cap).unwrap();
            txn.commit().unwrap();
        };
        prune(start + 500, QUERY_ROW_CAP);
        let (oldest, kept) = {
            let mut oldest = u64::MAX;
            db.scan_queries(0, u64::MAX, false, &mut |r| {
                oldest = oldest.min(r.timestamp);
                true
            })
            .unwrap();
            (oldest, total(&db))
        };
        assert!(
            oldest <= start + 500,
            "a block holding the cutoff stays whole"
        );
        assert!(oldest > start, "blocks entirely past the cutoff go");
        assert_eq!(u64::try_from(kept).unwrap(), db.query_row_count());
        assert_eq!(kept, usize::try_from(start + 2000 - oldest).unwrap());

        prune(0, 700);
        let kept = total(&db);
        assert!((700..700 + MAX_BLOCK_ROWS).contains(&kept), "{kept}");
        let (newest, _) = db
            .get_dns_query_history(1, None, None, None, None, None)
            .unwrap();
        assert_eq!(debug(&newest), debug(&logged[1999..]));
        assert_eq!(u64::try_from(kept).unwrap(), db.query_row_count());
    }

    /// The cap stops at the first block it keeps: a newer block holding fewer rows (long
    /// answers) is not dropped in its place, which would leave a gap in the log.
    #[test]
    fn cap_never_drops_a_newer_block_than_one_it_keeps() {
        let db = RedbDatabase::open_in_memory();
        let start = now() - 3600;
        let logged: Vec<QueryLogEntry> = (0..600)
            .map(|i| {
                let mut r = row(i, start + i);
                if i >= 200 {
                    r.answer = Some(format!("{i}-{}", "x".repeat(300)));
                }
                r
            })
            .collect();
        for batch in logged.chunks(50) {
            write(&db, batch);
        }
        let counts: Vec<u64> = {
            let txn = db.db.begin_read().unwrap();
            let table = txn.open_table(TABLE_DNS_QUERY_BLOCKS).unwrap();
            table
                .iter()
                .unwrap()
                .map(|item| u64::from(block_head(item.unwrap().1.value()).unwrap().count))
                .collect()
        };
        assert!(counts[0] > counts[counts.len() - 2] + 1, "{counts:?}");
        // The oldest block is just too big to drop and holds the time cutoff, so the walk goes
        // on past it; every later block is smaller than it.
        let cap = 600 - counts[0] + 1;
        let txn = db.db.begin_write().unwrap();
        db.prune_query_blocks(&txn, start + 1, cap).unwrap();
        txn.commit().unwrap();
        let (rows, total) = db
            .get_dns_query_history(1000, None, None, None, None, None)
            .unwrap();
        assert_eq!(total, 600);
        let mut rows = rows;
        rows.reverse();
        assert_eq!(debug(&rows), debug(&logged));
    }
}
