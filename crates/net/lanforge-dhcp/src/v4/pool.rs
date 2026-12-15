//! IPv4 address pool with dynamic allocation and quarantine.
//!
//! Uses a `RoaringBitmap` for efficient IP tracking (O(1) insert/remove,
//! O(log n) random selection). Supports sticky leases, static reservations,
//! and DECLINE quarantine (2-hour timeout for conflicted IPs).
//!
//! ## Allocation Strategy
//!
//! ```mermaid
//! flowchart TD
//!     START["allocate called for MAC"] --> STATIC{"Static/Dynamic in ctx?"}
//!     STATIC -->|Yes| RETURN["Return existing IP"]
//!     STATIC -->|No| REQUESTED{"Requested IP free?"}
//!     REQUESTED -->|Yes| ASSIGN["Assign requested IP"]
//!     REQUESTED -->|No| RANDOM["Random from available pool"]
//!     RANDOM --> EXHAUSTED{"Pool empty?"}
//!     EXHAUSTED -->|Yes| GC["Garbage collect expired leases"]
//!     EXHAUSTED -->|No| RETURN
//!     GC --> SECOND["Second random pass"]
//!     SECOND --> STILL_EMPTY{"Still empty?"}
//!     STILL_EMPTY -->|Yes| DECLINE["Recover DECLINEd IPs"]
//!     STILL_EMPTY -->|No| RETURN
//!     DECLINE --> RETURN
//! ```
//!
//! ## Quarantine
//!
//! IPs rejected via DHCP DECLINE (client detected IP conflict) are quarantined
//! for 2 hours before being returned to the pool. If the pool is fully exhausted,
//! quarantine is bypassed as an emergency fallback.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant, SystemTime};

use crate::identity::resolve_device;
use crate::traits::DhcpPool;
use lanforge_types::device::state::system_time_to_epoch_u32;
use lanforge_types::device::{Device, IPv4State};
use lanforge_types::identifiers::MacAddr;

use lanforge_core::context::LanforgeContext;

use lanforge_types::network::dhcp::Dhcpv4Pool;
use roaring::RoaringBitmap;

/// Dynamic IPv4 address pool backed by a roaring bitmap.
///
/// # Allocation Guarantees
///
/// - Never assigns an IP already owned by another MAC (checked via `LanforgeContext`)
/// - Respects static reservations by removing them from the available set
/// - Quarantines `DECLINEd` IPs for 2 hours to avoid conflict storms
pub struct IpPool {
    /// Configured pools (ranges).
    pools: Vec<Dhcpv4Pool>,
    /// Precomputed bitmap of all IPs in configured ranges.
    all_pool_ips: RoaringBitmap,
    /// IPs rejected via DECLINE with quarantine timestamp.
    declined: HashMap<Ipv4Addr, Instant>,
    /// Bitmap of free IPs — efficient O(1) insert/remove, O(log n) select.
    available: RoaringBitmap,
    /// Precomputed total number of IPs in the pool.
    total_size: u32,
}

impl IpPool {
    /// Creates a new pool from a list of range configurations. `own` are the server's own
    /// addresses (its identifier, the router): out of the pool for good, whatever a range covers.
    #[must_use]
    pub fn new(pools: Vec<Dhcpv4Pool>, own: &[Ipv4Addr]) -> Self {
        let mut available = RoaringBitmap::new();
        for pool in &pools {
            if pool.range_start <= pool.range_end {
                available.insert_range(u32::from(pool.range_start)..=u32::from(pool.range_end));
            } else {
                tracing::warn!(
                    "[DHCPv4] Invalid pool range: start {} is greater than end {}",
                    pool.range_start,
                    pool.range_end
                );
            }
        }

        for ip in own {
            available.remove(u32::from(*ip));
        }
        let all_pool_ips = available.clone();
        let total_size = u32::try_from(all_pool_ips.len()).unwrap_or(0);

        Self {
            pools,
            all_pool_ips,
            declined: HashMap::new(),
            available,
            total_size,
        }
    }

    /// Cleans up quarantine IPs.
    pub fn cleanup_quarantine(&mut self, now: Instant) {
        // Cleanup Quarantine (DECLINEs) - Recover IPs after 2 hours
        let quarantine_timeout = Duration::from_hours(2);
        let mut recovered_any = false;
        let all_pool_ips = &self.all_pool_ips;
        let available = &mut self.available;
        self.declined.retain(|&ip, time| {
            if now.duration_since(*time) >= quarantine_timeout {
                tracing::info!("Recovering IP {ip} from DECLINE quarantine");
                if all_pool_ips.contains(u32::from(ip)) {
                    available.insert(u32::from(ip));
                    recovered_any = true;
                }
                false
            } else {
                true
            }
        });
        if recovered_any {
            tracing::debug!("Completed quarantine cleanup");
        }
    }

    /// Reconciles the available bitmap against current active leases and reservations in context.
    /// Reclaims expired dynamic leases and ensures all truly free IPs in configured ranges
    /// are present in `self.available`.
    pub fn reconcile_active(&mut self, ctx: &LanforgeContext) {
        let now = SystemTime::now();
        let now_epoch = system_time_to_epoch_u32(now);
        let mut active_ips = RoaringBitmap::new();

        ctx.with_state(|state| {
            for dev in state.devices.values() {
                match &dev.v4 {
                    IPv4State::Static(ip) => {
                        active_ips.insert(u32::from(*ip));
                    }
                    IPv4State::Dynamic(lease) => {
                        if !lease.is_expired(now_epoch) {
                            active_ips.insert(u32::from(lease.ip));
                        }
                    }
                    IPv4State::Discovery(ip, ts) => {
                        if now.duration_since(*ts).unwrap_or(Duration::MAX)
                            < Device::ONLINE_THRESHOLD
                        {
                            active_ips.insert(u32::from(*ip));
                        }
                    }
                    IPv4State::None => {}
                }
            }
            for ip in state.static_registry.v4.keys() {
                active_ips.insert(u32::from(*ip));
            }
        });

        let mut available = self.all_pool_ips.clone();
        available -= active_ips;

        for ip in self.declined.keys() {
            available.remove(u32::from(*ip));
        }

        self.available = available;
    }

    /// Returns the live pool utilization statistics.
    /// Returns: (total, used, available, `utilization_percent`)
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn stats(&self) -> (u32, u32, u32, f32) {
        let total = self.total_pool_size();
        let available = u32::try_from(self.available.len()).unwrap_or(0);
        let used = total.saturating_sub(available);
        let utilization_percent = if total > 0 {
            (used as f32 / total as f32) * 100.0
        } else {
            0.0
        };
        (total, used, available, utilization_percent)
    }

    const fn total_pool_size(&self) -> u32 {
        self.total_size
    }

    /// Allocates an IP for a MAC address.
    pub fn allocate(
        &mut self,
        ctx: &LanforgeContext,
        mac: MacAddr,
        requested: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        self.allocate_with_device(ctx, mac, requested, None)
    }

    /// Allocates an IP for a MAC address, utilizing an optional pre-resolved `Device` reference
    /// to avoid redundant global state lookups.
    pub fn allocate_with_device(
        &mut self,
        ctx: &LanforgeContext,
        mac: MacAddr,
        requested: Option<Ipv4Addr>,
        device: Option<&Device>,
    ) -> Option<Ipv4Addr> {
        let mut dev_owned = None;
        let dev_ref = resolve_device(ctx, mac, device, &mut dev_owned);

        // 1. Sticky / Static: already has allocation in global table
        if let Some(dev) = dev_ref {
            match &dev.v4 {
                IPv4State::Static(ip) => {
                    self.remove_from_available(*ip);
                    return Some(*ip);
                }
                IPv4State::Dynamic(lease) => {
                    if self.is_in_range(lease.ip) {
                        self.remove_from_available(lease.ip);
                        return Some(lease.ip);
                    }
                    tracing::warn!(
                        "Sticky dynamic lease {} for {mac} is outside active pools; will reallocate.",
                        lease.ip
                    );
                }
                IPv4State::Discovery(ip, _) => {
                    if self.is_in_range(*ip) && !self.declined.contains_key(ip) {
                        let owner = ctx.get_mac_by_ip(IpAddr::V4(*ip));
                        if owner.is_none() || owner == Some(mac) {
                            self.remove_from_available(*ip);
                            return Some(*ip);
                        }
                    }
                }
                IPv4State::None => {}
            }
        }

        // 2. Try the requested IP if it's free and in range
        if let Some(req) = requested
            && self.is_in_range(req)
        {
            let owner = ctx.get_mac_by_ip(IpAddr::V4(req));
            if (owner.is_none() || owner == Some(mac)) && !self.declined.contains_key(&req) {
                self.remove_from_available(req);
                return Some(req);
            }
            // Not actually free according to single source of truth, sync
            self.remove_from_available(req);
        }

        // 3. Fallback: Pick from available pool (O(log n))
        if let Some(ip) = self.take_random_free(ctx) {
            return Some(ip);
        }

        // 3.5. Garbage Collection: If pool is empty, scan for naturally expired leases
        self.reconcile_active(ctx);

        // Second pass after GC
        if let Some(ip) = self.take_random_free(ctx) {
            return Some(ip);
        }

        // 4. Emergency fallback: DECLINEs
        if !self.declined.is_empty() {
            tracing::warn!("[DHCPv4] Pool exhausted! Recovering IPs from DECLINE quarantine...");
            let declined_list: Vec<Ipv4Addr> = self.declined.keys().copied().collect();
            self.declined.clear();
            for ip in declined_list {
                if self.is_in_range(ip) && !ctx.get_static_registry().v4.contains_key(&ip) {
                    self.add_to_available(ip);
                }
            }

            if let Some(ip) = self.take_random_free(ctx) {
                return Some(ip);
            }
        }

        None
    }

    /// Draws random addresses from `available` (removing each) until one is neither leased
    /// nor statically reserved. Returns `None` once `available` is empty.
    fn take_random_free(&mut self, ctx: &LanforgeContext) -> Option<Ipv4Addr> {
        loop {
            let len = u32::try_from(self.available.len()).unwrap_or(u32::MAX);
            if len == 0 {
                return None;
            }
            let ip = Ipv4Addr::from(self.available.select(rand::random_range(0..len))?);
            self.remove_from_available(ip);
            if ctx.get_mac_by_ip(IpAddr::V4(ip)).is_none()
                && !ctx.get_static_registry().v4.contains_key(&ip)
            {
                return Some(ip);
            }
        }
    }

    fn add_to_available(&mut self, ip: Ipv4Addr) {
        if self.is_in_range(ip) {
            self.available.insert(u32::from(ip));
        }
    }

    pub fn remove_from_available(&mut self, ip: Ipv4Addr) {
        self.available.remove(u32::from(ip));
    }
}

impl DhcpPool<Ipv4Addr> for IpPool {
    fn reserve_statics(&mut self, ips: impl IntoIterator<Item = Ipv4Addr>) {
        for ip in ips {
            if self.is_in_range(ip) {
                self.remove_from_available(ip);
            }
        }
    }

    fn release(&mut self, ip: &Ipv4Addr) {
        if self.is_in_range(*ip) {
            self.add_to_available(*ip);
        }
    }

    fn decline(&mut self, ip: Ipv4Addr) {
        self.remove_from_available(ip);
        self.declined.insert(ip, Instant::now());
    }
}

impl IpPool {
    /// Check if an IP is within any of the configured dynamic ranges.
    #[must_use]
    pub fn is_in_range(&self, ip: Ipv4Addr) -> bool {
        self.all_pool_ips.contains(u32::from(ip))
    }

    /// Returns the pool configuration matching the given IP address, if any.
    #[must_use]
    pub fn pool_for_ip(&self, ip: Ipv4Addr) -> Option<&Dhcpv4Pool> {
        self.pools
            .iter()
            .find(|p| ip >= p.range_start && ip <= p.range_end)
    }

    /// Checks if a dynamic IP address is valid:
    /// 1. Falls within one of the active dynamic pool ranges.
    /// 2. Matches the subnet mask and router/gateway configuration.
    #[must_use]
    pub fn is_valid_dynamic_ip(
        &self,
        ip: Ipv4Addr,
        server_mask: Ipv4Addr,
        server_router: Option<Ipv4Addr>,
    ) -> bool {
        let Some(pool) = self.pool_for_ip(ip) else {
            return false;
        };

        let mask = pool.subnet_mask.unwrap_or(server_mask);
        let router = pool.router.or(server_router);

        if let Some(r) = router {
            let mask_u32 = u32::from(mask);
            if (u32::from(ip) & mask_u32) != (u32::from(r) & mask_u32) {
                return false;
            }
        }

        true
    }
}

#[cfg(test)]
#[allow(clippy::float_cmp)]
mod tests {

    use lanforge_types::{
        device::Origin,
        network::dhcp::Dhcpv4Pool,
        update::{CliHostUpdate, DeviceUpdate, FieldUpdate},
    };

    use super::*;
    use std::time::{Duration, SystemTime};

    use crate::integration_tests::common::init_test_context;

    fn pool() -> (IpPool, LanforgeContext) {
        let ctx = init_test_context().0;
        (
            IpPool::new(
                vec![Dhcpv4Pool {
                    range_start: Ipv4Addr::new(192, 168, 0, 100),
                    range_end: Ipv4Addr::new(192, 168, 0, 105),
                    ..Default::default()
                }],
                &[],
            ),
            ctx,
        )
    }

    fn mac(last: u8) -> MacAddr {
        MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, last])
    }

    fn static_host(mac: MacAddr, name: &str, ip: Ipv4Addr) -> DeviceUpdate {
        DeviceUpdate::CliHostUpdated {
            mac,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::Set(name.to_string()),
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::Set(ip),
                v6_suffix: FieldUpdate::NoChange,
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                class: FieldUpdate::NoChange,
            }),
        }
    }

    fn grant(mac: MacAddr, ip: Ipv4Addr, expires: SystemTime) -> DeviceUpdate {
        DeviceUpdate::V4LeaseGranted { mac, ip, expires }
    }

    /// A new client gets an address inside the range, a free requested address is honoured,
    /// and a client with a lease keeps its address (sticky).
    #[test]
    fn allocation_stays_in_range_and_is_sticky() {
        let (mut p, ctx) = pool();
        let requested = Ipv4Addr::new(192, 168, 0, 103);
        assert_eq!(p.allocate(&ctx, mac(9), Some(requested)), Some(requested));

        let ip1 = p.allocate(&ctx, mac(1), None).unwrap();
        assert!(p.is_in_range(ip1));
        let _ = ctx.apply(grant(
            mac(1),
            ip1,
            SystemTime::now() + Duration::from_hours(1),
        ));
        assert_eq!(p.allocate(&ctx, mac(1), None), Some(ip1));
    }

    /// Reserved (static) and declined addresses are never handed out; when every address is
    /// quarantined the quarantine is emptied as an emergency instead of refusing service.
    #[test]
    fn reserved_and_declined_ips_are_skipped_and_quarantine_yields_when_exhausted() {
        let (mut p, ctx) = pool(); // 6 IPs (.100 to .105)
        let reserved_ip = Ipv4Addr::new(192, 168, 0, 100);
        let declined_ip = Ipv4Addr::new(192, 168, 0, 101);
        let _ = ctx.apply(static_host(mac(99), "test", reserved_ip));
        p.decline(declined_ip);

        // Exactly the four remaining addresses: every client must get one of them.
        let expiry = SystemTime::now() + Duration::from_hours(1);
        let mut seen = Vec::new();
        for i in 0..4 {
            let ip = p
                .allocate(&ctx, mac(i), None)
                .expect("a free address remains");
            let _ = ctx.apply(grant(mac(i), ip, expiry));
            assert_ne!(ip, reserved_ip, "Must not allocate reserved IP");
            assert_ne!(
                ip, declined_ip,
                "Must not allocate quarantined IP (DECLINE)"
            );
            assert!(!seen.contains(&ip), "{ip} handed out twice");
            seen.push(ip);
        }

        let (mut p, ctx) = pool();
        for i in 100..=105 {
            p.decline(Ipv4Addr::new(192, 168, 0, i));
        }
        let rescued_ip = p.allocate(&ctx, mac(1), None).unwrap();
        assert!(p.is_in_range(rescued_ip));
        assert!(
            p.declined.is_empty(),
            "Quarantine must have been emptied as an emergency"
        );
    }

    /// The server's own addresses are never leased when a range covers them, also after the
    /// pool is rebuilt from the leases (`reconcile_active`).
    #[test]
    fn own_addresses_are_never_leased() {
        let ctx = init_test_context().0;
        let router = Ipv4Addr::new(192, 168, 1, 100);
        let mut p = IpPool::new(
            vec![Dhcpv4Pool {
                range_start: router,
                range_end: Ipv4Addr::new(192, 168, 1, 101),
                ..Default::default()
            }],
            &[router],
        );
        p.reconcile_active(&ctx);
        p.release(&router);
        assert_eq!(p.stats().0, 1, "the router is not counted");
        let first = p.allocate(&ctx, mac(1), None);
        assert_eq!(first, Some(Ipv4Addr::new(192, 168, 1, 101)));
        let _ = ctx.apply(grant(
            mac(1),
            Ipv4Addr::new(192, 168, 1, 101),
            SystemTime::now() + Duration::from_hours(1),
        ));
        assert_eq!(
            p.allocate(&ctx, mac(2), Some(router)),
            None,
            "pool exhausted"
        );
    }

    /// A declined address returns to the pool only after the 2h quarantine.
    #[test]
    fn declined_ip_is_released_after_the_quarantine() {
        let mut p = IpPool::new(
            vec![Dhcpv4Pool {
                range_start: Ipv4Addr::new(192, 168, 1, 100),
                range_end: Ipv4Addr::new(192, 168, 1, 100),
                ..Default::default()
            }],
            &[],
        );
        let ip = Ipv4Addr::new(192, 168, 1, 100);

        p.decline(ip);
        assert!(p.available.is_empty());
        assert_eq!(p.declined.len(), 1);

        p.cleanup_quarantine(Instant::now());
        assert!(p.available.is_empty(), "still quarantined");

        p.cleanup_quarantine(Instant::now() + Duration::from_hours(3));
        assert_eq!(p.available.len(), 1);
        assert_eq!(Ipv4Addr::from(p.available.select(0).unwrap()), ip);
        assert!(p.declined.is_empty());
    }

    #[test]
    fn stats_count_unique_addresses_and_leases() {
        let (mut p, ctx) = pool(); // 6 IPs
        assert_eq!(p.stats(), (6, 0, 6, 0.0));
        let ip = p.allocate(&ctx, mac(1), None).unwrap();
        let _ = ctx.apply(grant(
            mac(1),
            ip,
            SystemTime::now() + Duration::from_hours(1),
        ));
        let (total, used, available, util) = p.stats();
        assert_eq!((total, used, available), (6, 1, 5));
        assert_eq!(util, (1.0 / 6.0) * 100.0);

        // Overlapping ranges (legacy range + pool configuration) count each address once.
        let dup = |_| Dhcpv4Pool {
            range_start: Ipv4Addr::new(192, 168, 1, 100),
            range_end: Ipv4Addr::new(192, 168, 1, 150),
            ..Default::default()
        };
        let p = IpPool::new((0..2).map(dup).collect(), &[]);
        assert_eq!(p.stats(), (51, 0, 51, 0.0));
    }

    /// A stale dynamic lease outside the pool (old subnet) is ignored, while a static
    /// reservation outside the pool is always honoured.
    #[test]
    fn leases_outside_the_pool_are_ignored_unless_static() {
        let (mut p, ctx) = pool(); // 192.168.0.100..=192.168.0.105

        let stale_ip = Ipv4Addr::new(10, 0, 100, 50);
        let _ = ctx.apply(grant(
            mac(1),
            stale_ip,
            SystemTime::now() + Duration::from_hours(1),
        ));
        let allocated = p.allocate(&ctx, mac(1), None).unwrap();
        assert_ne!(
            allocated, stale_ip,
            "Must not honor stale dynamic lease outside pool"
        );
        assert!(p.is_in_range(allocated));

        let static_outside_ip = Ipv4Addr::new(192, 168, 0, 10);
        let _ = ctx.apply(static_host(mac(2), "nas", static_outside_ip));
        assert_eq!(p.allocate(&ctx, mac(2), None), Some(static_outside_ip));
    }

    #[test]
    fn test_is_valid_dynamic_ip_subnet_alignment() {
        let p = IpPool::new(
            vec![Dhcpv4Pool {
                range_start: Ipv4Addr::new(10, 0, 1, 100),
                range_end: Ipv4Addr::new(10, 0, 1, 200),
                ..Default::default()
            }],
            &[],
        );

        let mask_22 = Ipv4Addr::new(255, 255, 252, 0); // /22: 10.0.0.0 - 10.0.3.255
        let gw_22 = Ipv4Addr::new(10, 0, 3, 1);

        // In range and matches /22 subnet
        assert!(p.is_valid_dynamic_ip(Ipv4Addr::new(10, 0, 1, 150), mask_22, Some(gw_22)));

        // Outside pool range entirely
        assert!(!p.is_valid_dynamic_ip(Ipv4Addr::new(10, 0, 100, 50), mask_22, Some(gw_22)));

        // In pool range but gateway is in a completely different subnet
        let mismatched_gw = Ipv4Addr::new(192, 168, 1, 1);
        assert!(!p.is_valid_dynamic_ip(Ipv4Addr::new(10, 0, 1, 150), mask_22, Some(mismatched_gw)));
    }

    /// `reconcile_active` reclaims expired dynamic leases and keeps unexpired and static ones.
    #[test]
    fn reconcile_reclaims_only_expired_leases() {
        let (mut p, ctx) = pool(); // 192.168.0.100..=192.168.0.105
        let expired_ip = Ipv4Addr::new(192, 168, 0, 100);
        let dynamic_ip = Ipv4Addr::new(192, 168, 0, 101);
        let static_ip = Ipv4Addr::new(192, 168, 0, 102);

        let _ = ctx.apply(grant(
            mac(1),
            expired_ip,
            SystemTime::now() - Duration::from_secs(10),
        ));
        let _ = ctx.apply(grant(
            mac(3),
            dynamic_ip,
            SystemTime::now() + Duration::from_hours(1),
        ));
        let _ = ctx.apply(static_host(mac(2), "static-host", static_ip));
        for ip in [expired_ip, dynamic_ip, static_ip] {
            p.remove_from_available(ip);
        }

        p.reconcile_active(&ctx);
        assert!(
            p.available.contains(u32::from(expired_ip)),
            "expired lease reclaimed"
        );
        assert!(
            !p.available.contains(u32::from(dynamic_ip)),
            "active lease kept"
        );
        assert!(
            !p.available.contains(u32::from(static_ip)),
            "static reservation kept"
        );
    }
}
