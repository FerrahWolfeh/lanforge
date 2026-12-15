use bytes::Bytes;
use dashmap::DashMap;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use lanforge_dns_wire::{
    WireDecoder, WireHeader, WireOptScanner, WireQuestion, WireResponseWriter,
};
use lanforge_types::network::dns::DnsRecordType;

use crate::telemetry::DnsStats;

use smallvec::SmallVec;

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub struct CacheKey {
    pub qname: SmallVec<[u8; 64]>,
    pub qtype: u16,
    pub qclass: u16,
    /// What of the query shapes the upstream's answer, which is asked the query as it came:
    /// [`Self::EDNS`], [`Self::DNSSEC_OK`], [`Self::CHECKING_DISABLED`]. A client without EDNS
    /// must not get an OPT record, one without DO no RRSIGs, one with DO not an answer stripped
    /// of them (RFC 6891 §7, RFC 4035 §3.2.1).
    pub variant: u8,
}

impl CacheKey {
    pub const EDNS: u8 = 1;
    pub const DNSSEC_OK: u8 = 2;
    pub const CHECKING_DISABLED: u8 = 4;

    /// The key of the query `data` whose question is `question`.
    #[inline]
    #[must_use]
    pub fn for_query(data: &[u8], question: &WireQuestion<'_>) -> Self {
        let mut key = Self::new(question.qname_raw(), question.qtype(), question.qclass());
        if let Some(opt) =
            WireHeader::parse(data).and_then(|h| WireOptScanner::scan(data, &h, question))
        {
            key.variant = Self::EDNS | if opt.dnssec_ok { Self::DNSSEC_OK } else { 0 };
        }
        if data.get(3).is_some_and(|flags| flags & 0x10 != 0) {
            key.variant |= Self::CHECKING_DISABLED;
        }
        key
    }

    #[inline]
    #[must_use]
    pub fn new(qname: impl AsRef<[u8]>, qtype: u16, qclass: u16) -> Self {
        let mut qname_vec = SmallVec::<[u8; 64]>::from_slice(qname.as_ref());
        qname_vec.make_ascii_lowercase();
        Self {
            qname: qname_vec,
            qtype,
            qclass,
            variant: 0,
        }
    }
}

/// Whether a cached DNS response represents a normal upstream answer or a synthetic block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheEntryKind {
    /// Normal upstream response.
    Answer,
    /// Synthetic block response (e.g. adblock).
    Block,
}

#[derive(Clone)]
pub struct CachedResponse {
    pub data: Bytes,
    pub created_at: Instant,
    /// Seconds from `created_at` until the entry expires.
    pub ttl: u32,
    pub ttl_offsets: SmallVec<[u16; 8]>,
    pub is_block: bool,
}

// The table holds `cache_size` of these inline (rounded up to a power of two per shard).
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<CachedResponse>() <= 80);

impl CachedResponse {
    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.created_at + Duration::from_secs(u64::from(self.ttl))
    }
}

/// Most entries one insert into a full cache looks at to make room.
const EVICTION_BATCH: usize = 10;

pub struct DnsCache {
    pub cache: DashMap<CacheKey, CachedResponse>,
    stats: Option<Arc<DnsStats>>,
    capacity: u64,
    min_ttl: u32,
}

impl DnsCache {
    #[must_use]
    pub fn new(capacity: u64, min_ttl: u32, stats: Option<Arc<DnsStats>>) -> Self {
        Self {
            cache: DashMap::with_capacity(capacity as usize),
            stats,
            capacity,
            min_ttl,
        }
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    #[must_use]
    pub fn get_wire_into(
        &self,
        query_data: &[u8],
        question: &WireQuestion<'_>,
        out: &mut Vec<u8>,
    ) -> Option<bool> {
        let key = CacheKey::for_query(query_data, question);

        let entry = self.cache.get(&key)?;
        let now = Instant::now();
        if now >= entry.expires_at() {
            drop(entry);
            self.cache.remove(&key);
            return None;
        }

        let elapsed = now.duration_since(entry.created_at).as_secs() as u32;
        out.clear();
        out.extend_from_slice(&entry.data);

        // 1. Patch ID
        if out.len() >= 2 && query_data.len() >= 2 {
            out[0] = query_data[0];
            out[1] = query_data[1];
        }
        // The asker's spelling of the name, not the first asker's: the key ignores case.
        WireResponseWriter::echo_qname(out, question);

        // 2. TTL Scrubbing
        if elapsed > 0 {
            for offset in entry.ttl_offsets.iter().map(|&o| usize::from(o)) {
                if offset + 4 <= out.len() {
                    let current_ttl = u32::from_be_bytes([
                        out[offset],
                        out[offset + 1],
                        out[offset + 2],
                        out[offset + 3],
                    ]);
                    let new_ttl = current_ttl.saturating_sub(elapsed);
                    let ttl_bytes = new_ttl.to_be_bytes();
                    out[offset..offset + 4].copy_from_slice(&ttl_bytes);
                }
            }
        }

        Some(entry.is_block)
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    #[must_use]
    pub fn get_wire(
        &self,
        query_data: &[u8],
        question: &WireQuestion<'_>,
    ) -> Option<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        let is_block = self.get_wire_into(query_data, question, &mut out)?;
        Some((out, is_block))
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn insert(
        &self,
        mut key: CacheKey,
        response_data: Vec<u8>,
        ttl_offsets: SmallVec<[u16; 8]>,
        min_ttl_found: u32,
        kind: CacheEntryKind,
    ) {
        // The answer's lowest TTL, floored at the configured minimum. TTL 0 means "do not
        // cache" (RFC 1035 3.2.1, RFC 2308 5): kept for the floor only, or not at all.
        let ttl = min_ttl_found.max(self.min_ttl);
        if ttl == 0 {
            return;
        }

        key.qname.make_ascii_lowercase();
        // Full: drop arbitrary entries until there is room. Expired ones go in the periodic
        // `cleanup` sweep, never here: a sweep per insert made every miss on a full cache scan
        // and write-lock every shard.
        if self.capacity > 0 && self.cache.len() as u64 >= self.capacity {
            let victims: SmallVec<[CacheKey; EVICTION_BATCH]> = self
                .cache
                .iter()
                .take(EVICTION_BATCH)
                .map(|entry| entry.key().clone())
                .collect();
            let mut evicted: u64 = 0;
            for k in victims {
                if (self.cache.len() as u64) < self.capacity {
                    break;
                }
                if self.cache.remove(&k).is_some() {
                    evicted += 1;
                }
            }
            if evicted > 0
                && let Some(stats) = &self.stats
            {
                stats.cache_evictions.fetch_add(evicted, Ordering::Relaxed);
            }
        }

        let cached_response = CachedResponse {
            data: Bytes::from(response_data),
            created_at: Instant::now(),
            ttl,
            ttl_offsets,
            is_block: kind == CacheEntryKind::Block,
        };
        self.cache.insert(key, cached_response);
        #[cfg(feature = "hotpath")]
        {
            hotpath::gauge!("dns_cache_size").set(self.cache.len() as f64);
        }
    }

    pub fn invalidate_all(&self) {
        self.cache.clear();
    }

    #[must_use]
    pub fn dump(&self) -> Vec<(String, DnsRecordType, String, u64)> {
        let now = Instant::now();
        self.cache
            .iter()
            .map(|entry| {
                let (key, value) = entry.pair();
                let mut name_decoder = WireDecoder::new(&key.qname);
                let name = name_decoder
                    .decode_name()
                    .map_or_else(|| "invalid".to_string(), |n| n.to_string());
                let kind = DnsRecordType::from(key.qtype);

                let mut msg_decoder = WireDecoder::new(&value.data);
                let data = if let Some(msg) = msg_decoder.decode_message() {
                    if msg.answers.is_empty() {
                        "no-data".to_string()
                    } else if msg.answers.len() == 1 {
                        msg.answers[0].rdata.to_string()
                    } else {
                        let formatted: Vec<String> =
                            msg.answers.iter().map(|r| r.rdata.to_string()).collect();
                        formatted.join(", ")
                    }
                } else {
                    "wire-error".to_string()
                };
                let ttl = value.expires_at().saturating_duration_since(now).as_secs();
                (name, kind, data, ttl)
            })
            .collect()
    }

    pub fn cleanup(&self) {
        let now = Instant::now();
        self.cache.retain(|_, v| v.expires_at() > now);
        #[cfg(feature = "hotpath")]
        {
            hotpath::gauge!("dns_cache_size").set(self.cache.len() as f64);
        }
    }

    #[must_use]
    pub fn get_stats_ext(&self) -> (u64, HashMap<DnsRecordType, u64>, u64, u64) {
        let mut stats = HashMap::new();
        let mut total_mem = 0;
        let mut total_ttl = 0;
        let count = self.cache.len() as u64;
        let now = Instant::now();

        for entry in self.cache.iter() {
            let (key, value) = entry.pair();
            let kind = DnsRecordType::from(key.qtype);
            *stats.entry(kind).or_insert(0) += 1;

            // Heuristic memory usage: key size + data size + fixed overhead
            total_mem += (key.qname.len() + value.data.len() + 64) as u64;
            total_ttl += value.expires_at().saturating_duration_since(now).as_secs();
        }

        let avg_ttl = total_ttl.checked_div(count).unwrap_or(0);
        (count, stats, total_mem, avg_ttl)
    }

    #[must_use]
    pub fn min_ttl(&self) -> u32 {
        self.min_ttl
    }

    #[must_use]
    pub fn capacity(&self) -> u64 {
        self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanforge_dns_wire::WireEncoder;
    use lanforge_types::network::dns::{DnsClass, DnsMessage, DnsQuestion};

    #[test]
    fn cache_hit_patches_the_id_and_scrubs_the_ttl() {
        let cache = DnsCache::new(100, 30, None);

        let mut query = DnsMessage::new();
        query.header.id = 0xAAAA;
        query.header.qdcount = 1;
        query.questions.push(DnsQuestion {
            name: Arc::from("example.com"),
            qtype: DnsRecordType::A,
            qclass: DnsClass::IN,
        });
        let query_data = WireEncoder::new().encode_message(&query);
        let question = WireQuestion::parse(&query_data).expect("Should parse query");

        // A fake response with one TTL field at offset 40.
        let mut resp_data = vec![0u8; 64];
        resp_data[0..2].copy_from_slice(&0xBBBBu16.to_be_bytes());
        let ttl_offset = 40;
        resp_data[ttl_offset..ttl_offset + 4].copy_from_slice(&60u32.to_be_bytes());

        let key = CacheKey::for_query(&query_data, &question);
        cache.insert(
            key.clone(),
            resp_data,
            smallvec::smallvec![ttl_offset as u16],
            60,
            CacheEntryKind::Answer,
        );

        // Another client asks in another case (DNS 0x20): the reply echoes its spelling.
        query.questions[0].name = Arc::from("ExAmPlE.CoM");
        let query_data = WireEncoder::new().encode_message(&query);
        let question = WireQuestion::parse(&query_data).expect("Should parse query");
        let (hit, _) = cache.get_wire(&query_data, &question).expect("cache hit");
        let qname = question.qname_raw();
        assert_eq!(&hit[12..12 + qname.len()], qname, "the asker's spelling");
        assert_eq!(
            hit[0..2],
            0xAAAAu16.to_be_bytes(),
            "ID is patched to the query's"
        );

        // Ten seconds later the TTL has been decremented by the time spent in the cache.
        cache.cache.get_mut(&key).unwrap().created_at -= Duration::from_secs(10);
        let (hit, _) = cache.get_wire(&query_data, &question).expect("cache hit");
        let ttl = u32::from_be_bytes(hit[ttl_offset..ttl_offset + 4].try_into().unwrap());
        assert_eq!(ttl, 50);
    }

    /// The upstream answers the query as it came, so an answer is reused only for a query of
    /// the same kind: without EDNS (no OPT record), with it, with DO (RRSIGs).
    #[test]
    fn answers_are_kept_apart_per_edns_and_dnssec_ok() {
        let plain = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        let with_opt = |flags: u8| {
            let mut q = plain.to_vec();
            q[11] = 1; // ARCOUNT
            q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, flags, 0, 0, 0]);
            q
        };
        let queries = [plain.to_vec(), with_opt(0), with_opt(0x80)];
        let cache = DnsCache::new(100, 30, None);
        for (i, asked) in queries.iter().enumerate() {
            let question = WireQuestion::parse(asked).unwrap();
            cache.insert(
                CacheKey::for_query(asked, &question),
                asked.clone(),
                SmallVec::new(),
                60,
                CacheEntryKind::Answer,
            );
            for (j, other) in queries.iter().enumerate() {
                let hit = cache.get_wire(other, &WireQuestion::parse(other).unwrap());
                assert_eq!(
                    hit.map(|(r, _)| r[11]),
                    (j <= i).then_some(other[11]),
                    "query {j} after caching {i}"
                );
            }
        }
    }

    #[test]
    fn expired_entries_miss() {
        let cache = DnsCache::new(10, 30, None);
        let key = CacheKey::new(b"\x04test\x00", 1, 1);
        cache.insert(
            key.clone(),
            vec![0; 64],
            SmallVec::new(),
            1,
            CacheEntryKind::Answer,
        );
        // TTL 0 means "do not cache" (RFC 1035 3.2.1): it is held for the configured floor
        // only, never the 24 h it used to get.
        let zero = CacheKey::new(b"\x04zero\x00", 1, 1);
        cache.insert(
            zero.clone(),
            vec![0; 64],
            SmallVec::new(),
            0,
            CacheEntryKind::Answer,
        );
        let query = |name: &[u8]| {
            let mut data = vec![0u8; 12];
            data[5] = 1; // QDCOUNT = 1
            data.extend_from_slice(name);
            data.extend_from_slice(b"\x00\x01\x00\x01");
            data
        };
        let names = [&b"\x04test\x00"[..], b"\x04zero\x00"];
        for name in names {
            let data = query(name);
            let question = WireQuestion::parse(&data).expect("Should parse");
            assert!(
                cache.get_wire(&data, &question).is_some(),
                "fresh entry hits"
            );
        }
        for k in [&key, &zero] {
            cache.cache.get_mut(k).unwrap().created_at -= Duration::from_secs(31);
        }
        for name in names {
            let data = query(name);
            let question = WireQuestion::parse(&data).expect("Should parse");
            assert!(cache.get_wire(&data, &question).is_none());
        }

        // Without a floor a TTL 0 answer is not stored at all.
        let unfloored = DnsCache::new(10, 0, None);
        unfloored.insert(
            zero,
            vec![0; 64],
            SmallVec::new(),
            0,
            CacheEntryKind::Answer,
        );
        assert_eq!(unfloored.cache.len(), 0);
    }

    #[test]
    fn insert_into_a_full_cache_evicts_one_entry_and_counts_it() {
        let stats = Arc::new(DnsStats::new());
        let cache = DnsCache::new(4, 30, Some(Arc::clone(&stats)));
        let key = |i: u32| CacheKey::new(format!("\x05test{i}\x00").into_bytes(), 1, 1);
        for i in 1..=4 {
            cache.insert(
                key(i),
                vec![0; 64],
                SmallVec::new(),
                30,
                CacheEntryKind::Answer,
            );
        }
        // Expired entries wait for the periodic sweep: the insert makes room for itself only.
        for i in 1..=3 {
            cache.cache.get_mut(&key(i)).unwrap().created_at -= Duration::from_secs(31);
        }
        cache.insert(
            key(5),
            vec![0; 64],
            SmallVec::new(),
            30,
            CacheEntryKind::Answer,
        );

        assert!(cache.cache.contains_key(&key(5)));
        assert_eq!(cache.cache.len(), 4);
        assert_eq!(stats.cache_evictions.load(Ordering::Relaxed), 1);
        cache.cleanup();
        assert!(cache.cache.len() < 4, "the sweep drops the expired ones");
    }
}
