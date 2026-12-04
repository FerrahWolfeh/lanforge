use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::mem;
use std::path::Path;

use fst::raw::{Fst, Output};
use fst::{Map, MapBuilder};
use lanforge_types::network::dns::adblock::syntax::MatchFlags;
use memmap2::Mmap;

use crate::error::DnsError;

pub const LABEL_SEPARATOR: u8 = b'\x01';

const SOURCE_IDX_SHIFT: u32 = 16;

#[inline]
#[must_use]
pub fn encode_val(flags: MatchFlags, source_idx: u16) -> u64 {
    (flags.0 as u64) | ((source_idx as u64) << SOURCE_IDX_SHIFT)
}

#[inline]
#[must_use]
pub fn decode_val(val: u64) -> (MatchFlags, u16) {
    let flags = MatchFlags((val & 0xFF) as u8);
    let source_idx = ((val >> SOURCE_IDX_SHIFT) & 0xFFFF) as u16;
    (flags, source_idx)
}

/// Reverses domain labels separated by `\x01` into a stack buffer.
/// E.g. "sub.example.com" -> "com\x01example\x01sub".
/// Returns the number of bytes written, or None if domain exceeds buffer or is invalid.
#[inline]
pub fn encode_reversed_domain(domain: &str, out: &mut [u8; 256]) -> Option<usize> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }

    let mut pos = 0;
    let mut first = true;
    for label in domain.rsplit('.') {
        if label.is_empty() {
            return None;
        }
        if !first {
            if pos >= out.len() {
                return None;
            }
            out[pos] = LABEL_SEPARATOR;
            pos += 1;
        }
        first = false;
        let bytes = label.as_bytes();
        let next_pos = pos + bytes.len();
        if next_pos > out.len() {
            return None;
        }
        let dest = &mut out[pos..next_pos];
        dest.copy_from_slice(bytes);
        dest.make_ascii_lowercase();
        pos = next_pos;
    }

    Some(pos)
}

/// Helper returning the reversed domain key as an owned `String`.
#[must_use]
pub fn reverse_domain_key(domain: &str) -> Option<String> {
    let mut buf = [0u8; 256];
    let len = encode_reversed_domain(domain, &mut buf)?;
    // Whole labels (split at the ASCII '.') plus 0x01 separators: always valid UTF-8.
    String::from_utf8(buf[..len].to_vec()).ok()
}

/// A matched rule result from the FST engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchCandidate {
    pub flags: MatchFlags,
    pub source_idx: u16,
}

/// Walks an FST Map checking for ancestor wildcards and exact match.
/// Zero allocations, zero heap locks. A level whose key prefix `skip` returns true for (a
/// `$badfilter` from another list) does not match; the other levels still do.
pub fn match_reversed_key<D: AsRef<[u8]>>(
    fst: &Fst<D>,
    key: &[u8],
    skip: impl Fn(&[u8]) -> bool,
) -> Option<MatchCandidate> {
    if fst.is_empty() {
        return None;
    }

    let mut node = fst.root();
    let mut output = Output::zero();
    let mut best_candidate: Option<MatchCandidate> = None;

    for (i, &b) in key.iter().enumerate() {
        // If we are at a separator boundary, check if the preceding node is a final state
        // with SUBDOMAINS wildcard flag set.
        if b == LABEL_SEPARATOR && node.is_final() {
            let val = output.cat(node.final_output()).value();
            let (flags, source_idx) = decode_val(val);
            if flags.is_subdomains() && !skip(&key[..i]) {
                let candidate = MatchCandidate { flags, source_idx };
                if flags.is_important() || best_candidate.is_none() {
                    best_candidate = Some(candidate);
                }
            }
        }

        let Some(trans_idx) = node.find_input(b) else {
            return best_candidate;
        };
        let trans = node.transition(trans_idx);
        output = output.cat(trans.out);
        node = fst.node(trans.addr);
    }

    // End of key: check for exact match on the final node
    if node.is_final() {
        let val = output.cat(node.final_output()).value();
        let (flags, source_idx) = decode_val(val);
        if flags.is_self() && !skip(key) {
            let candidate = MatchCandidate { flags, source_idx };
            if flags.is_important()
                || best_candidate
                    .as_ref()
                    .is_none_or(|c| !c.flags.is_important())
            {
                best_candidate = Some(candidate);
            }
        }
    }

    best_candidate
}

/// Memory-mapped FST map backed by disk.
pub struct DiskFilterMap {
    map: Map<Mmap>,
}

impl DiskFilterMap {
    pub fn open(path: &Path) -> Result<Self, DnsError> {
        let file = File::open(path)?;
        // SAFETY: a mapped file must not change underneath us. Compiled lists are only ever written
        // to a tempfile and renamed into place (`build_fst_map`) or unlinked; neither touches the
        // inode this map holds.
        let mmap = unsafe { Mmap::map(&file)? };
        let map =
            Map::new(mmap).map_err(|e| DnsError::Generic(format!("FST map load failed: {e}")))?;
        Ok(Self { map })
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn match_domain(&self, domain: &str) -> Option<MatchCandidate> {
        let mut key_buf = [0u8; 256];
        let len = encode_reversed_domain(domain, &mut key_buf)?;
        self.match_reversed(&key_buf[..len], |_| false)
    }

    #[inline]
    pub fn match_reversed(
        &self,
        rev_key: &[u8],
        skip: impl Fn(&[u8]) -> bool,
    ) -> Option<MatchCandidate> {
        match_reversed_key(self.map.as_fst(), rev_key, skip)
    }
}

/// One entry of [`FstKeys`]: its key's place in the shared buffer and its rule's flags.
#[derive(Clone, Copy)]
struct FstKey {
    start: u32,
    len: u8,
    flags: MatchFlags,
}

/// The reversed-domain keys of one list's FST, packed in a single buffer with an 8-byte index
/// entry each (the list's index is the same for all): a list of a million domains costs a few
/// tens of MB to compile, not one `String` per domain twice over.
pub struct FstKeys {
    source_idx: u16,
    bytes: Vec<u8>,
    keys: Vec<FstKey>,
}

impl FstKeys {
    #[must_use]
    pub const fn new(source_idx: u16) -> Self {
        Self {
            source_idx,
            bytes: Vec::new(),
            keys: Vec::new(),
        }
    }

    /// Room for `bytes` of key text and `keys` entries. A large allocation is mapped lazily,
    /// so reserving the list's size up front costs only the pages the keys fill.
    #[must_use]
    pub fn with_capacity(source_idx: u16, bytes: usize, keys: usize) -> Self {
        Self {
            source_idx,
            bytes: Vec::with_capacity(bytes),
            keys: Vec::with_capacity(keys),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Adds `domain` (reversed) with `flags`; `false` when it is not a valid domain key.
    pub fn push(&mut self, domain: &str, flags: MatchFlags) -> bool {
        let mut buf = [0u8; 256];
        let (Some(len), Ok(start)) = (
            encode_reversed_domain(domain, &mut buf),
            u32::try_from(self.bytes.len()),
        ) else {
            return false;
        };
        let Ok(len8) = u8::try_from(len) else {
            return false;
        };
        self.bytes.extend_from_slice(&buf[..len]);
        self.keys.push(FstKey {
            start,
            len: len8,
            flags,
        });
        true
    }

    fn key(&self, k: FstKey) -> &[u8] {
        let start = k.start as usize;
        &self.bytes[start..start + usize::from(k.len)]
    }

    /// Writes the keys to `target_path` as an FST map (via a tempfile renamed into place). A key
    /// added more than once maps to the union of its flags.
    pub fn write_fst(mut self, target_path: &Path) -> Result<(), DnsError> {
        let mut keys = mem::take(&mut self.keys);
        keys.sort_unstable_by(|a, b| self.key(*a).cmp(self.key(*b)));

        let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }

        let tmp_file = tempfile::Builder::new()
            .prefix("lanforge-filter-")
            .suffix(".fst.tmp")
            .tempfile_in(parent)
            .map_err(|e| DnsError::Generic(format!("Failed to create tempfile: {e}")))?;

        let mut writer = BufWriter::new(tmp_file);
        let mut builder = MapBuilder::new(&mut writer)
            .map_err(|e| DnsError::Generic(format!("MapBuilder creation failed: {e}")))?;

        let mut pending: Option<(&[u8], MatchFlags)> = None;
        for k in keys {
            let key = self.key(k);
            match pending {
                Some((prev, flags)) if prev == key => {
                    pending = Some((prev, MatchFlags(flags.0 | k.flags.0)));
                }
                _ => {
                    if let Some((prev, flags)) = pending {
                        builder
                            .insert(prev, encode_val(flags, self.source_idx))
                            .map_err(|e| DnsError::Generic(format!("FST insertion error: {e}")))?;
                    }
                    pending = Some((key, k.flags));
                }
            }
        }
        if let Some((prev, flags)) = pending {
            builder
                .insert(prev, encode_val(flags, self.source_idx))
                .map_err(|e| DnsError::Generic(format!("FST insertion error: {e}")))?;
        }

        builder
            .finish()
            .map_err(|e| DnsError::Generic(format!("MapBuilder finish failed: {e}")))?;

        writer
            .flush()
            .map_err(|e| DnsError::Generic(format!("MapBuilder flush failed: {e}")))?;

        let tmp_file = writer
            .into_inner()
            .map_err(|e| DnsError::Generic(format!("Buffer unwrap failed: {e}")))?;

        tmp_file
            .persist(target_path)
            .map_err(|e| DnsError::Generic(format!("Atomic persist failed: {e}")))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_matching() {
        let dir = tempfile::tempdir().unwrap();
        let fst_path = dir.path().join("test.fst");

        let mut entries = FstKeys::new(7);

        // 1. Wildcard: example.com (SELF | SUBDOMAINS)
        entries.push("example.com", MatchFlags::wildcard());

        // 2. Exact only: exact-only.com (SELF)
        entries.push("exact-only.com", MatchFlags::exact());

        // 3. Subdomains only: *.subonly.com (SUBDOMAINS)
        entries.push("subonly.com", MatchFlags::subdomains_only());

        // 4. Important: important.com (SELF | SUBDOMAINS | IMPORTANT)
        entries.push("important.com", MatchFlags::wildcard().with_important());

        // 5. A key listed twice maps to the union of its flags.
        entries.push("dup.com", MatchFlags::exact());
        entries.push("dup.com", MatchFlags::subdomains_only());

        entries.write_fst(&fst_path).unwrap();

        let filter = DiskFilterMap::open(&fst_path).unwrap();

        // Check 1: example.com -> matches exact
        let m = filter.match_domain("example.com").unwrap();
        assert_eq!(m.source_idx, 7);
        assert!(m.flags.is_self());

        // Check 1b: sub.example.com -> matches wildcard
        let m = filter.match_domain("sub.example.com").unwrap();
        assert_eq!(m.source_idx, 7);
        assert!(m.flags.is_subdomains());

        // Check 1c: deep.sub.example.com -> matches wildcard
        let m = filter.match_domain("deep.sub.example.com").unwrap();
        assert_eq!(m.source_idx, 7);
        assert!(m.flags.is_subdomains());

        // Check 2: exact-only.com -> matches exact
        let m = filter.match_domain("exact-only.com").unwrap();
        assert_eq!(m.source_idx, 7);
        assert!(m.flags.is_self());

        // Check 2b: sub.exact-only.com -> SHOULD NOT MATCH (exact only!)
        assert_eq!(filter.match_domain("sub.exact-only.com"), None);

        // Check 3: subonly.com -> SHOULD NOT MATCH (subdomains only!)
        assert_eq!(filter.match_domain("subonly.com"), None);

        // Check 3b: sub.subonly.com -> matches!
        let m = filter.match_domain("sub.subonly.com").unwrap();
        assert_eq!(m.source_idx, 7);
        assert!(m.flags.is_subdomains());

        // Check 4: important.com and sub.important.com -> matches with important
        let m = filter.match_domain("sub.important.com").unwrap();
        assert_eq!(m.source_idx, 7);
        assert!(m.flags.is_important());

        // Check 5: both entries of dup.com count
        assert!(filter.match_domain("dup.com").unwrap().flags.is_self());
        assert!(
            filter
                .match_domain("a.dup.com")
                .unwrap()
                .flags
                .is_subdomains()
        );

        // Check clean domain -> None
        assert_eq!(filter.match_domain("google.com"), None);
        assert_eq!(filter.match_domain("notexample.com"), None);
        assert_eq!(filter.match_domain("example.com.org"), None);
    }
}
