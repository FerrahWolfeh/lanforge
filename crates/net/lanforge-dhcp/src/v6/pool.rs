//! Multi-prefix IPv6 address pool for `DHCPv6` (`IA_NA` + `IA_PD`).
//!
//! Supports simultaneous `ULA` and `GUA` prefix operation, with both
//! **fixed** (prefix-bound) and **floating** (suffix-only) pool ranges.
//!
//! ## Pool Types
//!
//! | Type | Use Case | Example |
//! | :--- | :--- | :--- |
//! | `Fixed` | Addresses tied to a specific 64-bit prefix | `fd00::100`–`fd00::200` |
//! | `Floating` | Suffix ranges that apply to any managed prefix | `::100`–`::200` on ULA or GUA |
//!
//! ## Allocation Strategy
//!
//! 1. **Static reservations** — pre-allocated on startup per prefix
//! 2. **Sticky leases** — return same address for returning DUID+IAID
//! 3. **Deterministic** — hash(DUID, IAID, index) for reproducible assignment
//! 4. **Random fallback** — when deterministic slots are taken
//!
//! ## Multi-Prefix Operation
//!
//! When both `ULA` and `GUA` prefixes are configured, the pool allocates
//! addresses on both prefixes simultaneously. A single `IA_NA` request
//! may receive one `ULA` and one `GUA` address.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;
use tokio::time::Instant;

use crate::traits::DhcpPool;
use lanforge_core::context::LanforgeContext;
use lanforge_types::device::{IPv6State, Ipv6AddrOrSuffix};
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::network::Ipv6Prefix;
use lanforge_types::network::dhcp::Dhcpv6Pool;
use rand::random;

/// Range definition for a `DHCPv6` address pool.
#[derive(Clone, Debug)]
pub enum PoolRange {
    /// A range bound to a specific 64-bit prefix (e.g., `fd00::100`–`fd00::200`).
    Fixed {
        /// First 4 segments (64 bits) of the prefix.
        prefix: [u16; 4],
        /// Lower bound of the range as a full 128-bit value.
        start_u128: u128,
        /// Upper bound of the range as a full 128-bit value.
        end_u128: u128,
    },
    /// A "floating" range that applies to any managed prefix (ULA or GUA).
    /// The suffix is combined with the active prefix at allocation time.
    Floating {
        /// Lower bound 64-bit suffix.
        start_suffix: [u8; 8],
        /// Upper bound 64-bit suffix.
        end_suffix: [u8; 8],
    },
}

impl PoolRange {
    const fn from_cidr(addr: Ipv6Addr, len: u8) -> Self {
        let segs = addr.segments();
        if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
            // Floating range from CIDR (e.g. ::/64)
            let start = [0u8; 8];
            let end = if len <= 64 {
                [0xff; 8]
            } else {
                let total_host_bits = 128 - len;
                let end_u64 = if total_host_bits >= 64 {
                    !0u64
                } else {
                    (1u64 << total_host_bits) - 1
                };
                end_u64.to_be_bytes()
            };

            return Self::Floating {
                start_suffix: start,
                end_suffix: end,
            };
        }
        // Fixed range from CIDR (e.g. fd00::/64)
        let start_u128 = u128::from_be_bytes(addr.octets());
        let host_bits = 128 - len;
        let end_u128 = if host_bits >= 128 {
            !0u128
        } else {
            start_u128 | ((1u128 << host_bits) - 1)
        };

        Self::Fixed {
            prefix: [segs[0], segs[1], segs[2], segs[3]],
            start_u128,
            end_u128,
        }
    }

    fn from_full_addrs(start: Ipv6Addr, end: Ipv6Addr) -> Self {
        let s_segs = start.segments();
        let e_segs = end.segments();
        if s_segs[0..4] == e_segs[0..4] {
            let start_u128 = u128::from_be_bytes(start.octets());
            let end_u128 = u128::from_be_bytes(end.octets());
            if start_u128 <= end_u128 {
                Self::Fixed {
                    prefix: [s_segs[0], s_segs[1], s_segs[2], s_segs[3]],
                    start_u128,
                    end_u128,
                }
            } else {
                tracing::warn!(
                    "[DHCPv6] Invalid Fixed range: start {} is greater than end {}. Falling back to empty.",
                    start,
                    end
                );
                Self::Floating {
                    start_suffix: [0; 8],
                    end_suffix: [0; 8],
                }
            }
        } else {
            let start_suffix = [
                s_segs[4].to_be_bytes()[0],
                s_segs[4].to_be_bytes()[1],
                s_segs[5].to_be_bytes()[0],
                s_segs[5].to_be_bytes()[1],
                s_segs[6].to_be_bytes()[0],
                s_segs[6].to_be_bytes()[1],
                s_segs[7].to_be_bytes()[0],
                s_segs[7].to_be_bytes()[1],
            ];
            let end_suffix = [
                e_segs[4].to_be_bytes()[0],
                e_segs[4].to_be_bytes()[1],
                e_segs[5].to_be_bytes()[0],
                e_segs[5].to_be_bytes()[1],
                e_segs[6].to_be_bytes()[0],
                e_segs[6].to_be_bytes()[1],
                e_segs[7].to_be_bytes()[0],
                e_segs[7].to_be_bytes()[1],
            ];
            if start_suffix <= end_suffix {
                Self::Floating {
                    start_suffix,
                    end_suffix,
                }
            } else {
                tracing::warn!("[DHCPv6] Invalid Floating range suffixes. Falling back to empty.");
                Self::Floating {
                    start_suffix: [0; 8],
                    end_suffix: [0; 8],
                }
            }
        }
    }

    #[must_use]
    pub fn from_config(cfg: &Dhcpv6Pool) -> Self {
        if let Some(ref cidr) = cfg.address
            && let Some((addr, len)) = Self::parse_cidr(cidr)
        {
            return Self::from_cidr(addr, len);
        }

        match (&cfg.range_start, &cfg.range_end) {
            (Some(Ipv6AddrOrSuffix::Full(start)), Some(Ipv6AddrOrSuffix::Full(end))) => {
                Self::from_full_addrs(*start, *end)
            }
            (Some(Ipv6AddrOrSuffix::Suffix(s)), Some(Ipv6AddrOrSuffix::Suffix(e))) => {
                if s <= e {
                    Self::Floating {
                        start_suffix: s.0,
                        end_suffix: e.0,
                    }
                } else {
                    tracing::warn!(
                        "[DHCPv6] Invalid Suffix range suffixes. Falling back to empty."
                    );
                    Self::Floating {
                        start_suffix: [0; 8],
                        end_suffix: [0; 8],
                    }
                }
            }
            _ => Self::Floating {
                start_suffix: [0; 8],
                end_suffix: [0, 0, 0, 0, 0, 0, 0xff, 0xff], // Safe default
            },
        }
    }

    fn parse_cidr(s: &str) -> Option<(Ipv6Addr, u8)> {
        let parts: Vec<&str> = s.split('/').collect();
        let addr = parts[0].parse::<Ipv6Addr>().ok()?;
        let len = if parts.len() > 1 {
            parts[1].parse::<u8>().ok()?
        } else {
            64
        };
        Some((addr, len))
    }
}

/// Multi-prefix IPv6 address pool supporting `IA_NA` and `IA_PD` allocation.
///
/// Manages both `ULA` (static) and `GUA` (dynamic, from `RA`) prefixes simultaneously.
/// Addresses are tracked per `DUID`+`IAID` for sticky lease behavior.
#[allow(dead_code)]
pub struct Ipv6Pool {
    /// Configured pool ranges (Fixed or Floating).
    pub pools: Vec<PoolRange>,
    /// Static ULA prefix from configuration (`fd00::/8`).
    pub ula_prefix: Option<Ipv6Addr>,
    /// Dynamic GUA prefix detected from Router Advertisements.
    pub gua_prefix: Option<Ipv6Prefix>,
    /// Prefix length for the ULA (typically 64).
    pub ula_prefix_len: u8,
    /// Blacklisted IPs from DECLINE with quarantine timestamp.
    /// Declined addresses (DAD failed) and when: out of the pool for `DECLINE_QUARANTINE`.
    blacklisted: HashMap<Ipv6Addr, Instant>,
    /// Static IP reservations to prevent dynamic allocation collisions.
    reserved_static: Vec<Ipv6Addr>,
}

impl Ipv6Pool {
    pub fn new(pools: &[Dhcpv6Pool], ula_prefix: Option<Ipv6Addr>, ula_prefix_len: u8) -> Self {
        Self {
            pools: pools.iter().map(PoolRange::from_config).collect(),
            ula_prefix,
            gua_prefix: None,
            ula_prefix_len,
            blacklisted: HashMap::new(),
            reserved_static: Vec::new(),
        }
    }
    /// Updates the dynamic GUA prefix.
    pub const fn set_gua_prefix(&mut self, prefix: Ipv6Prefix) {
        self.gua_prefix = Some(prefix);
    }

    /// Computes live utilization statistics per active prefix (ULA, GUA).
    /// Returns a list of: (prefix, `prefix_len`, total, used, available `utilization_percent`)
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn stats_per_prefix(
        &self,
        ctx: &LanforgeContext,
    ) -> Vec<(Ipv6Addr, u8, u32, u32, u32, f32)> {
        let mut prefixes = Vec::new();
        if let Some(ula) = self.ula_prefix {
            prefixes.push((ula, self.ula_prefix_len));
        }
        if let Some(gua) = self.gua_prefix {
            prefixes.push((gua.to_addr(), 64));
        }

        let used_counts: Vec<u32> = ctx.with_state(|state| {
            let mut counts = vec![0u32; prefixes.len()];
            for dev in state.devices.values() {
                for v6_state in &dev.v6 {
                    if let IPv6State::Dynamic(lease) = v6_state {
                        for (idx, (prefix, _)) in prefixes.iter().enumerate() {
                            if Self::prefix_matches(*prefix, lease.ip) {
                                counts[idx] = counts[idx].saturating_add(1);
                            }
                        }
                    }
                }
            }
            counts
        });

        let mut results = Vec::with_capacity(prefixes.len());

        for ((prefix, prefix_len), used_count) in prefixes.into_iter().zip(used_counts) {
            let mut total_size = 0u32;
            for pool in &self.pools {
                match pool {
                    PoolRange::Fixed {
                        prefix: fixed_p,
                        start_u128,
                        end_u128,
                    } => {
                        let fixed_prefix = Ipv6Addr::new(
                            fixed_p[0], fixed_p[1], fixed_p[2], fixed_p[3], 0, 0, 0, 0,
                        );
                        if fixed_prefix == prefix {
                            let size = if *end_u128 >= *start_u128 {
                                end_u128.saturating_sub(*start_u128) + 1
                            } else {
                                0
                            };
                            total_size =
                                total_size.saturating_add(u32::try_from(size).unwrap_or(u32::MAX));
                        }
                    }
                    PoolRange::Floating {
                        start_suffix,
                        end_suffix,
                    } => {
                        let start = u64::from_be_bytes(*start_suffix);
                        let end = u64::from_be_bytes(*end_suffix);
                        let size = if end >= start {
                            end.saturating_sub(start) + 1
                        } else {
                            0
                        };
                        total_size =
                            total_size.saturating_add(u32::try_from(size).unwrap_or(u32::MAX));
                    }
                }
            }

            let available = total_size.saturating_sub(used_count);
            let utilization_percent = if total_size > 0 {
                (used_count as f32 / total_size as f32) * 100.0
            } else {
                0.0
            };

            results.push((
                prefix,
                prefix_len,
                total_size,
                used_count,
                available,
                utilization_percent,
            ));
        }

        results
    }

    const fn prefix_matches(prefix: Ipv6Addr, ip: Ipv6Addr) -> bool {
        let p_segs = prefix.segments();
        let ip_segs = ip.segments();
        p_segs[0] == ip_segs[0]
            && p_segs[1] == ip_segs[1]
            && p_segs[2] == ip_segs[2]
            && p_segs[3] == ip_segs[3]
    }

    /// Constructs an IPv6 address given a device's configured suffix and a prefix.
    #[must_use]
    pub fn construct_addr(&self, prefix: Ipv6Addr, suffix: &Ipv6AddrOrSuffix) -> Ipv6Addr {
        match suffix {
            Ipv6AddrOrSuffix::Full(ip) => *ip,
            Ipv6AddrOrSuffix::Suffix(s) => s.resolve(prefix),
        }
    }

    /// Constructs an IPv6 address given a device's configured suffix and an `Ipv6Prefix`.
    #[must_use]
    pub fn construct_addr_prefix(&self, prefix: Ipv6Prefix, suffix: &Ipv6AddrOrSuffix) -> Ipv6Addr {
        self.construct_addr(prefix.to_addr(), suffix)
    }

    /// Helper for `construct_static_ula` for legacy calls.
    #[must_use]
    pub fn construct_static_ula(&self, suffix: &Ipv6AddrOrSuffix) -> Option<Ipv6Addr> {
        self.ula_prefix.map(|ula| self.construct_addr(ula, suffix))
    }

    /// Collects static suffix addresses across all active prefixes.
    /// Returns addresses for every prefix where the device has a static reservation.
    /// Allocates IPv6 addresses for the given DUID+IAID.
    /// Returns a list of addresses (e.g. one ULA and one GUA).
    pub fn allocate(
        &mut self,
        ctx: &LanforgeContext,
        duid: &Duid,
        iaid: u32,
        mac: Option<MacAddr>,
        requested: Option<Ipv6Addr>,
    ) -> Vec<Ipv6Addr> {
        let prefixes = self.get_active_prefixes();

        // 1. Static reservations & 2. Sticky dynamic lease check under a single state lock.
        let (static_ips, sticky_ips) = ctx.with_state(|state| {
            let dev = state
                .get_by_duid(duid)
                .or_else(|| mac.and_then(|m| state.devices.get(&m)));

            let Some(dev) = dev else {
                return (Vec::new(), Vec::new());
            };

            // 1. Static reservations take absolute priority (OpenWrt-style).
            let mut statics = Vec::new();
            for prefix in &prefixes {
                for v6_state in &dev.v6 {
                    if let IPv6State::Static(suffix, _) = v6_state {
                        let ip = self.construct_addr(*prefix, suffix);
                        if Self::is_on_prefix(&ip, prefix) && !statics.contains(&ip) {
                            statics.push(ip);
                        }
                    }
                }
            }

            if !statics.is_empty() {
                return (statics, Vec::new());
            }

            // 2. Sticky IP check: return previously assigned dynamic leases for this IAID.
            let mut sticky = Vec::new();
            for v6_state in &dev.v6 {
                if let IPv6State::Dynamic(lease) = v6_state
                    && lease.iaid == iaid
                {
                    sticky.push(lease.ip);
                }
            }

            (Vec::new(), sticky)
        });

        if !static_ips.is_empty() {
            return static_ips;
        }

        // A sticky lease only survives while its prefix is still served: after a renumber the
        // withdrawn GUA must not be renewed, and the IAID gets an address on the new one.
        let mut assigned: Vec<Ipv6Addr> = sticky_ips
            .into_iter()
            .filter(|ip| prefixes.iter().any(|p| Self::is_on_prefix(ip, p)))
            .collect();

        // 3. Fresh dynamic allocation for every served prefix the IAID has no address on.
        for &prefix in &prefixes {
            if assigned.iter().any(|ip| Self::is_on_prefix(ip, &prefix)) {
                continue;
            }
            if let Some(ip) = self.allocate_for_prefix(ctx, prefix, duid, mac, requested, &assigned)
            {
                assigned.push(ip);
            }
        }

        // Prefix order, not the order the leases happen to be stored in.
        assigned.sort_by_key(|ip| prefixes.iter().position(|p| Self::is_on_prefix(ip, p)));
        assigned
    }

    /// Gathers all prefixes that this service should provide addresses for.
    fn get_active_prefixes(&self) -> Vec<Ipv6Addr> {
        let mut prefixes = Vec::new();
        if let Some(ula) = self.ula_prefix {
            prefixes.push(ula);
        }
        if let Some(gua) = self.gua_prefix {
            prefixes.push(gua.to_addr());
        }

        // Include any Fixed pool prefixes that aren't already covered
        for pool in &self.pools {
            if let PoolRange::Fixed { prefix: p, .. } = pool {
                let addr = Ipv6Addr::new(p[0], p[1], p[2], p[3], 0, 0, 0, 0);
                if !prefixes.contains(&addr) {
                    prefixes.push(addr);
                }
            }
        }
        prefixes
    }

    /// Logic for a single prefix allocation attempt.
    fn allocate_for_prefix(
        &self,
        ctx: &LanforgeContext,
        prefix: Ipv6Addr,
        duid: &Duid,
        mac: Option<MacAddr>,
        requested: Option<Ipv6Addr>,
        already_assigned: &[Ipv6Addr],
    ) -> Option<Ipv6Addr> {
        // 1. Requested IP check
        if let Some(req_ip) = requested
            && Self::is_on_prefix(&req_ip, &prefix)
            && !already_assigned.contains(&req_ip) // Added check
            && self.is_available(ctx, &req_ip, mac, duid)
        {
            return Some(req_ip);
        }

        // 3. Dynamic Pools
        let mut pool_attempted = false;
        for pool in &self.pools {
            if let PoolRange::Fixed {
                prefix: p,
                start_u128,
                end_u128,
            } = pool
            {
                let pref_segs = prefix.segments();
                if pref_segs[0..4] == *p {
                    pool_attempted = true;
                    if let Some(ip) =
                        self.allocate_from_range(ctx, prefix, *start_u128, *end_u128, mac, duid)
                        && !already_assigned.contains(&ip)
                    {
                        // Added check
                        return Some(ip);
                    }
                }
            }
        }

        // 4. Floating Pools
        for pool in &self.pools {
            if let PoolRange::Floating {
                start_suffix,
                end_suffix,
            } = pool
            {
                pool_attempted = true;
                let start_u128 = Self::combine_pref_suf(&prefix, *start_suffix);
                let end_u128 = Self::combine_pref_suf(&prefix, *end_suffix);
                if let Some(ip) =
                    self.allocate_from_range(ctx, prefix, start_u128, end_u128, mac, duid)
                    && !already_assigned.contains(&ip)
                {
                    // Added check
                    return Some(ip);
                }
            }
        }

        // 5. Fallback: Randomized IID
        if !pool_attempted {
            let pref_int = u128::from_be_bytes(prefix.octets());
            let mask = !0u128 >> 64;

            // Step 1: Deterministic IID
            let det_suffix = Self::generate_deterministic_u128(&prefix, duid.as_bytes(), mask);
            let ip = Ipv6Addr::from((pref_int | (det_suffix & mask)).to_be_bytes());
            if self.is_available(ctx, &ip, mac, duid) {
                return Some(ip);
            }

            // Step 2: Limited random attempts
            for _ in 0..10 {
                let random_suffix: u128 = random::<u128>() & mask;
                let ip = Ipv6Addr::from((pref_int | random_suffix).to_be_bytes());
                if self.is_available(ctx, &ip, mac, duid) {
                    return Some(ip);
                }
            }
        }

        None
    }

    #[must_use]
    pub fn has_binding(&self, ctx: &LanforgeContext, duid: &Duid, iaid: u32) -> bool {
        ctx.with_state(|t| {
            t.get_by_duid(duid).is_some_and(|dev| {
                dev.v6
                    .iter()
                    .any(|state| matches!(state, IPv6State::Dynamic(lease) if lease.iaid == iaid))
            })
        })
    }

    #[must_use]
    pub fn has_prefix_binding(&self, ctx: &LanforgeContext, duid: &Duid, iaid: u32) -> bool {
        ctx.with_state(|t| {
            t.get_by_duid(duid)
                .is_some_and(|dev| dev.v6_prefixes.iter().any(|pref| pref.iaid == iaid))
        })
    }

    #[must_use]
    pub fn lookup(&self, ctx: &LanforgeContext, duid: &Duid, iaid: u32) -> Vec<Ipv6Addr> {
        ctx.with_state(|t| {
            t.get_by_duid(duid).map_or_else(Vec::new, |dev| {
                dev.v6
                    .iter()
                    .filter_map(|state| match state {
                        IPv6State::Dynamic(lease) if lease.iaid == iaid => Some(lease.ip),
                        _ => None,
                    })
                    .collect()
            })
        })
    }

    #[must_use]
    pub fn lookup_prefix(
        &self,
        ctx: &LanforgeContext,
        duid: &Duid,
        iaid: u32,
    ) -> Option<(Ipv6Addr, u8)> {
        let sticky = ctx.with_state(|t| {
            t.get_by_duid(duid).and_then(|dev| {
                dev.v6_prefixes
                    .iter()
                    .find(|pref| pref.iaid == iaid)
                    .map(|pref| (pref.prefix, pref.len))
            })
        });
        if sticky.is_some() {
            return sticky;
        }
        None
    }

    #[must_use]
    pub fn lookup_by_mac_legacy(&self, ctx: &LanforgeContext, mac: MacAddr) -> Vec<Ipv6Addr> {
        ctx.with_device(&mac, |dev| {
            dev.v6.iter().filter_map(IPv6State::ip).collect()
        })
        .unwrap_or_default()
    }

    fn combine_pref_suf(prefix: &Ipv6Addr, suffix: [u8; 8]) -> u128 {
        let mut octets = prefix.octets();
        octets[8..16].copy_from_slice(&suffix);
        u128::from_be_bytes(octets)
    }

    fn allocate_from_range(
        &self,
        ctx: &LanforgeContext,
        prefix: Ipv6Addr,
        start: u128,
        end: u128,
        target_mac: Option<MacAddr>,
        target_duid: &Duid,
    ) -> Option<Ipv6Addr> {
        if end < start {
            return None;
        }
        let size = end.saturating_sub(start) + 1;

        ctx.with_state(|state| {
            let is_available_fn = |ip: &Ipv6Addr| -> bool {
                if self.reserved_static.contains(ip) || self.is_quarantined(ip) {
                    return false;
                }
                if let Some(mac) = state.get_mac_by_ip(IpAddr::V6(*ip))
                    && Some(mac) != target_mac
                {
                    if let Some(device) = state.devices.get(&mac)
                        && device.duid.as_ref() == Some(target_duid)
                    {
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            };

            // 1. Deterministic Candidate (Stability)
            let det_offset =
                Self::generate_deterministic_u128(&prefix, target_duid.as_bytes(), size);
            let det_ip = Ipv6Addr::from((start + (det_offset % size)).to_be_bytes());
            if is_available_fn(&det_ip) {
                return Some(det_ip);
            }

            // 2. Limited Probabilistic Retries (Safety)
            for _ in 0..10 {
                let offset = random::<u128>() % size;
                let ip = Ipv6Addr::from((start + offset).to_be_bytes());
                if is_available_fn(&ip) {
                    return Some(ip);
                }
            }

            // 3. Fallback Linear Scan (Exhaustive guarantee under single state read)
            let max_scan = size.min(1000);
            for offset in 0..max_scan {
                let ip = Ipv6Addr::from((start + offset).to_be_bytes());
                if is_available_fn(&ip) {
                    return Some(ip);
                }
            }
            None
        })
    }

    fn generate_deterministic_u128(prefix: &Ipv6Addr, identifier: &[u8], range_size: u128) -> u128 {
        let mut hasher = DefaultHasher::new();
        prefix.hash(&mut hasher);
        identifier.hash(&mut hasher);
        let hash = hasher.finish();

        if range_size > u128::from(u64::MAX) {
            // If range is huge, mix in more random-ish deterministic bits
            let mut hasher2 = DefaultHasher::new();
            hash.hash(&mut hasher2);
            let hash2 = hasher2.finish();
            (u128::from(hash) << 64) | u128::from(hash2)
        } else {
            u128::from(hash)
        }
    }

    fn is_on_prefix(ip: &Ipv6Addr, prefix: &Ipv6Addr) -> bool {
        let ip_segs = ip.segments();
        let pref_segs = prefix.segments();
        ip_segs[0..4] == pref_segs[0..4]
    }

    fn is_available(
        &self,
        ctx: &LanforgeContext,
        ip: &Ipv6Addr,
        target_mac: Option<MacAddr>,
        target_duid: &Duid,
    ) -> bool {
        if self.reserved_static.contains(ip) || self.is_quarantined(ip) {
            return false;
        }

        ctx.with_state(|state| {
            if let Some(mac) = state.get_mac_by_ip(IpAddr::V6(*ip))
                && Some(mac) != target_mac
            {
                if let Some(device) = state.devices.get(&mac)
                    && device.duid.as_ref() == Some(target_duid)
                {
                    // Owned by the same client (matching DUID), so it is available
                    true
                } else {
                    false
                }
            } else {
                true
            }
        })
    }

    /// Allocates an IPv6 prefix for the given DUID+IAID (Prefix Delegation).
    pub fn allocate_prefix(
        &mut self,
        ctx: &LanforgeContext,
        duid: &Duid,
        iaid: u32,
        _requested: Option<(Ipv6Addr, u8)>,
    ) -> Option<(Ipv6Addr, u8)> {
        // Sticky prefix check globally
        let sticky = ctx.with_state(|t| {
            t.get_by_duid(duid).and_then(|dev| {
                dev.v6_prefixes
                    .iter()
                    .find(|pref| pref.iaid == iaid)
                    .map(|pref| (pref.prefix, pref.len))
            })
        });
        if sticky.is_some() {
            return sticky;
        }

        // If the ULA prefix is /64 or smaller, we cannot delegate /64 sub-prefixes.
        if self.ula_prefix_len >= 64 {
            return None;
        }

        let ula = self.ula_prefix?;
        let ula_int = u128::from_be_bytes(ula.octets());

        // Search for a free /64 within the ULA prefix.
        let step = 1u128 << (128 - 64);
        let start = ula_int;
        let end = ula_int | (!0u128 >> self.ula_prefix_len);

        // Skip the first /64 (reserved for LAN IA_NA usage)
        let mut curr = start + step;
        while curr < end {
            let prefix_addr = Ipv6Addr::from(curr.to_be_bytes());
            if !ctx.is_prefix_delegated(prefix_addr, 64) {
                return Some((prefix_addr, 64));
            }
            curr += step;
        }

        None
    }

    #[must_use]
    /// Whether `ip` belongs to a prefix served on this link: the ULA (with its configured
    /// length), the current GUA, or a fixed pool prefix. Checking the ULA alone rejected every
    /// Request whose first address was a GUA with `NotOnLink`.
    pub fn is_on_link(&self, ip: &Ipv6Addr) -> bool {
        if let Some(ula) = self.ula_prefix {
            let ula_int = u128::from_be_bytes(ula.octets());
            let ip_int = u128::from_be_bytes(ip.octets());
            let mask = !0u128 << (128 - u32::from(self.ula_prefix_len));
            if (ip_int & mask) == (ula_int & mask) {
                return true;
            }
        }
        self.get_active_prefixes()
            .iter()
            .any(|prefix| Self::is_on_prefix(ip, prefix))
    }

    pub fn decline(&mut self, ip: Ipv6Addr) {
        DhcpPool::decline(self, ip);
    }

    /// A declined address comes back after `DECLINE_QUARANTINE`, as in `DHCPv4`: the host whose
    /// address clashed may be long gone.
    fn is_quarantined(&self, ip: &Ipv6Addr) -> bool {
        self.blacklisted
            .get(ip)
            .is_some_and(|t| t.elapsed() < DECLINE_QUARANTINE)
    }
}

/// How long a declined address stays out of the pool.
const DECLINE_QUARANTINE: Duration = Duration::from_hours(2);

impl DhcpPool<Ipv6Addr> for Ipv6Pool {
    fn reserve_statics(&mut self, ips: impl IntoIterator<Item = Ipv6Addr>) {
        for ip in ips {
            if !self.reserved_static.contains(&ip) {
                self.reserved_static.push(ip);
            }
        }
    }

    fn release(&mut self, _ip: &Ipv6Addr) {
        // Releases are handled by DeviceTable event updates matching the IP.
        // We do not manage the mapping internally anymore.
    }

    fn decline(&mut self, ip: Ipv6Addr) {
        self.release(&ip);
        self.blacklisted
            .retain(|_, t| t.elapsed() < DECLINE_QUARANTINE);
        self.blacklisted.insert(ip, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use lanforge_types::{
        device::{Ipv6Suffix, Origin},
        network::dhcp::Dhcpv6Pool,
        update::{CliHostUpdate, DeviceUpdate, FieldUpdate, V6LeaseUpdate},
    };

    use crate::integration_tests::common::init_test_context;

    use super::*;
    use std::iter;
    use std::time::{Duration, SystemTime};

    // Helper building MACs for the tests
    fn mac(last_byte: u8) -> MacAddr {
        MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, last_byte])
    }

    fn duid(last_byte: u8) -> Vec<u8> {
        vec![0, 3, 0, 1, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, last_byte]
    }

    fn commit_lease(
        ctx: &LanforgeContext,
        mac: Option<MacAddr>,
        duid: &[u8],
        iaid: u32,
        ip: Ipv6Addr,
    ) {
        let _ = ctx.apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
            mac,
            duid: Duid::new(duid.to_vec()),
            iaid,
            ips: iter::once(ip).collect(),
            expires: SystemTime::now() + Duration::from_hours(1),
        })));
    }

    fn release_mac(ctx: &LanforgeContext, mac: MacAddr) {
        let _ = ctx.apply(DeviceUpdate::HostRemoved { mac });
    }

    fn pool_of(start: &str, end: &str) -> Vec<Dhcpv6Pool> {
        vec![Dhcpv6Pool {
            range_start: Some(Ipv6AddrOrSuffix::Full(start.parse().unwrap())),
            range_end: Some(Ipv6AddrOrSuffix::Full(end.parse().unwrap())),
            ..Default::default()
        }]
    }

    fn set_static_suffix(ctx: &LanforgeContext, mac: MacAddr, suffix: &str) {
        let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
            mac,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::Set("test".to_string()),
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::NoChange,
                v6_suffix: FieldUpdate::Set(Ipv6AddrOrSuffix::parse(suffix).unwrap()),
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                dns_fallback: FieldUpdate::NoChange,
                class: FieldUpdate::NoChange,
            }),
        });
    }

    #[test]
    fn test_construct_static_ula() {
        let ula = "fd12:3456:7890:abcd::".parse().ok();
        let pool = Ipv6Pool::new(&Vec::new(), ula, 64);

        let suf1 = Ipv6AddrOrSuffix::parse("::1111:2222:3333:4444").unwrap();
        let res = pool.construct_static_ula(&suf1).unwrap();
        assert_eq!(res.to_string(), "fd12:3456:7890:abcd:1111:2222:3333:4444");

        let suf2 = Ipv6AddrOrSuffix::parse("::cafe:babe").unwrap();
        let res2 = pool.construct_static_ula(&suf2).unwrap();
        assert_eq!(res2.to_string(), "fd12:3456:7890:abcd::cafe:babe");
    }

    /// A ranged pool hands out unique in-range addresses until exhausted, then gives a released
    /// address (host removed) to the next client.
    #[test]
    fn ranged_pool_allocates_unique_addresses_until_exhausted_and_reuses_released() {
        let ctx = init_test_context().0;
        let pools = pool_of("fd00::100", "fd00::102");
        let mut pool = Ipv6Pool::new(&pools, "fd00::".parse().ok(), 64);
        let (start, end) = (
            u128::from_be_bytes("fd00::100".parse::<Ipv6Addr>().unwrap().octets()),
            u128::from_be_bytes("fd00::102".parse::<Ipv6Addr>().unwrap().octets()),
        );

        let mut got = Vec::new();
        for n in 1..=3u8 {
            let ips = pool.allocate(&ctx, &Duid::new(duid(n)), 1, Some(mac(n)), None);
            assert_eq!(ips.len(), 1);
            commit_lease(&ctx, Some(mac(n)), &duid(n), 1, ips[0]);
            let raw = u128::from_be_bytes(ips[0].octets());
            assert!((start..=end).contains(&raw), "IP {} out of range", ips[0]);
            assert!(!got.contains(&ips[0]), "{} handed out twice", ips[0]);
            got.push(ips[0]);
        }
        assert!(
            pool.allocate(&ctx, &Duid::new(duid(4)), 1, Some(mac(4)), None)
                .is_empty(),
            "pool must be exhausted"
        );

        release_mac(&ctx, mac(1));
        let ips = pool.allocate(&ctx, &Duid::new(duid(4)), 1, Some(mac(4)), None);
        assert_eq!(ips, vec![got[0]], "the released address is reusable");
    }

    /// With a GUA prefix known, a client gets one address per prefix, and a renewing IAID gets
    /// them in prefix order, not in the order the leases happen to be stored (that order
    /// flipped on every renew: the log alternated ULA/GUA).
    #[test]
    fn dual_prefix_allocation_is_per_prefix_and_comes_back_in_prefix_order() {
        let ctx = init_test_context().0;
        let ula = "fd00::".parse::<Ipv6Addr>().ok();
        let gua = "2001:db8::".parse::<Ipv6Addr>().unwrap();
        let pools = vec![Dhcpv6Pool {
            range_start: Some(Ipv6AddrOrSuffix::Suffix(Ipv6Suffix([
                0, 0, 0, 0, 0, 0, 0, 1,
            ]))),
            range_end: Some(Ipv6AddrOrSuffix::Suffix(Ipv6Suffix([
                0, 0, 0, 0, 0, 0, 0, 0xFF,
            ]))),
            ..Default::default()
        }];
        let mut pool = Ipv6Pool::new(&pools, ula, 64);
        pool.set_gua_prefix(Ipv6Prefix::from_addr(gua));

        let ips = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        assert_eq!(ips.len(), 2, "Should allocate both ULA and GUA");
        assert!(
            ips.iter().any(|ip| ip.segments()[0] == 0xfd00),
            "Missing ULA"
        );
        assert!(
            ips.iter().any(|ip| ip.segments()[0] == 0x2001),
            "Missing GUA"
        );

        let gua_ip: Ipv6Addr = "2001:db8::1449".parse().unwrap();
        let ula_ip: Ipv6Addr = "fd00::8e7".parse().unwrap();
        // Stored GUA first: the binding as the server commits it, both addresses of the IA.
        let _ = ctx.apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
            mac: Some(mac(2)),
            duid: Duid::new(duid(2)),
            iaid: 1,
            ips: [gua_ip, ula_ip].into_iter().collect(),
            expires: SystemTime::now() + Duration::from_hours(1),
        })));
        let ips = pool.allocate(&ctx, &Duid::new(duid(2)), 1, Some(mac(2)), None);
        assert_eq!(ips, vec![ula_ip, gua_ip]);
    }

    /// Without a range the pool draws from the ULA /64; a requested address is honoured and a
    /// client that asks again keeps exactly the addresses it has.
    #[test]
    fn unranged_pool_honours_requests_and_is_sticky() {
        let ctx = init_test_context().0;
        let ula: Ipv6Addr = "fd97:f00d:cafe:3731::".parse().unwrap();
        let mut pool = Ipv6Pool::new(&Vec::new(), Some(ula), 64);

        let requested = "fd97:f00d:cafe:3731::dead:beef"
            .parse::<Ipv6Addr>()
            .unwrap();
        let ips = pool.allocate(&ctx, &Duid::new(duid(9)), 1, Some(mac(9)), Some(requested));
        assert!(ips.contains(&requested), "Must honor requested IP");

        let ips1 = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        assert_eq!(ips1[0].segments()[0..4], ula.segments()[0..4]);
        commit_lease(&ctx, Some(mac(1)), &duid(1), 1, ips1[0]);
        let ips2 = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        assert_eq!(ips1, ips2, "same client asking again keeps its addresses");
    }

    /// A static suffix is applied on every prefix (ULA and GUA), also when the client
    /// reconnects with the lease already committed (the address is in the index but is its own).
    #[test]
    fn static_suffix_is_applied_on_every_prefix_and_survives_reconnect() {
        let ctx = init_test_context().0;
        let mut pool = Ipv6Pool::new(&Vec::new(), "fd00::".parse().ok(), 64);
        pool.set_gua_prefix(Ipv6Prefix::from_addr("2001:db8::".parse().unwrap()));
        set_static_suffix(&ctx, mac(1), "::cafe");
        let ula_static: Ipv6Addr = "fd00::cafe".parse().unwrap();
        let gua_static: Ipv6Addr = "2001:db8::cafe".parse().unwrap();

        let ips = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&ula_static) && ips.contains(&gua_static));

        commit_lease(&ctx, Some(mac(1)), &duid(1), 1, ula_static);
        let ips = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        assert!(
            ips.contains(&ula_static) && ips.contains(&gua_static),
            "Should still return static IPs on reconnect"
        );
    }

    /// A static suffix set after a dynamic lease replaces the sticky dynamic address.
    #[test]
    fn test_static_overrides_sticky() {
        let ctx = init_test_context().0;
        let pools = vec![Dhcpv6Pool {
            range_start: Some(Ipv6AddrOrSuffix::parse("::1").unwrap()),
            range_end: Some(Ipv6AddrOrSuffix::parse("::10").unwrap()),
            ..Default::default()
        }];
        let mut pool = Ipv6Pool::new(&pools, "fd00::".parse().ok(), 64);

        let ips1 = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        let dynamic_ip = ips1[0];
        assert_ne!(dynamic_ip, "fd00::cafe".parse::<Ipv6Addr>().unwrap());
        commit_lease(&ctx, Some(mac(1)), &duid(1), 1, dynamic_ip);

        set_static_suffix(&ctx, mac(1), "::cafe");
        let ips2 = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        assert_eq!(ips2, vec!["fd00::cafe".parse::<Ipv6Addr>().unwrap()]);
    }

    /// CIDR pools expand to a floating (suffix-only) or fixed range; an inverted range
    /// (start > end) must not underflow and degrades to an empty floating range.
    #[test]
    fn pool_ranges_from_cidr_and_inverted_bounds() {
        let floating = PoolRange::from_config(&Dhcpv6Pool {
            address: Some("::/120".to_string()),
            ..Default::default()
        });
        let PoolRange::Floating {
            start_suffix,
            end_suffix,
        } = floating
        else {
            panic!("Expected Floating range for ::/120");
        };
        assert_eq!(start_suffix, [0; 8]);
        assert_eq!(end_suffix, [0, 0, 0, 0, 0, 0, 0, 0xff]);

        let fixed = PoolRange::from_config(&Dhcpv6Pool {
            address: Some("fd00::/120".to_string()),
            ..Default::default()
        });
        let PoolRange::Fixed {
            prefix,
            start_u128,
            end_u128,
        } = fixed
        else {
            panic!("Expected Fixed range for fd00::/120");
        };
        assert_eq!(prefix, [0xfd00, 0, 0, 0]);
        assert_eq!(
            start_u128,
            u128::from_be_bytes("fd00::".parse::<Ipv6Addr>().unwrap().octets())
        );
        assert_eq!(
            end_u128,
            u128::from_be_bytes("fd00::ff".parse::<Ipv6Addr>().unwrap().octets())
        );

        let inverted = PoolRange::from_config(&Dhcpv6Pool {
            range_start: Some(Ipv6AddrOrSuffix::Full("fd00::200".parse().unwrap())),
            range_end: Some(Ipv6AddrOrSuffix::Full("fd00::100".parse().unwrap())),
            ..Default::default()
        });
        assert!(matches!(
            inverted,
            PoolRange::Floating { start_suffix, end_suffix } if start_suffix == [0; 8] && end_suffix == [0; 8]
        ));
    }

    #[test]
    fn test_stats_per_prefix() {
        let ctx = init_test_context().0;
        let ula = "fd00::".parse().unwrap();
        let gua = "2001:db8::".parse().unwrap();
        let pools = vec![Dhcpv6Pool {
            range_start: Some(Ipv6AddrOrSuffix::parse("::1").unwrap()),
            range_end: Some(Ipv6AddrOrSuffix::parse("::10").unwrap()), // size = 16
            ..Default::default()
        }];
        let mut pool = Ipv6Pool::new(&pools, Some(ula), 64);
        pool.set_gua_prefix(Ipv6Prefix::from_addr(gua));

        // Initially no leases
        let stats = pool.stats_per_prefix(&ctx);
        assert_eq!(stats.len(), 2);
        // ULA stats
        assert_eq!(stats[0].0, ula);
        assert_eq!(stats[0].2, 16); // total
        assert_eq!(stats[0].3, 0); // used
        assert_eq!(stats[0].4, 16); // available

        // GUA stats
        assert_eq!(stats[1].0, gua);
        assert_eq!(stats[1].2, 16); // total
        assert_eq!(stats[1].3, 0); // used
        assert_eq!(stats[1].4, 16); // available

        // Allocate a ULA lease for client 1
        let ips1 = pool.allocate(&ctx, &Duid::new(duid(1)), 1, Some(mac(1)), None);
        let ula_ip = ips1.iter().find(|ip| ip.segments()[0] == 0xfd00).unwrap();
        commit_lease(&ctx, Some(mac(1)), &duid(1), 1, *ula_ip);

        // Allocate a GUA lease for client 2
        let ips2 = pool.allocate(&ctx, &Duid::new(duid(2)), 2, Some(mac(2)), None);
        let gua_ip = ips2.iter().find(|ip| ip.segments()[0] == 0x2001).unwrap();
        commit_lease(&ctx, Some(mac(2)), &duid(2), 2, *gua_ip);

        let stats = pool.stats_per_prefix(&ctx);
        assert_eq!(stats[0].3, 1); // used ULA
        assert_eq!(stats[0].4, 15); // available ULA
        assert_eq!(stats[1].3, 1); // used GUA
        assert_eq!(stats[1].4, 15); // available GUA
    }
}
