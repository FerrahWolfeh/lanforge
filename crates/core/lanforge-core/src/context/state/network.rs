use lanforge_types::update::{DelegatedGua, InterfaceState};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
};
use tokio::time::Instant;

/// Simplified DHCP pool metrics for state tracking.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct DhcpPoolStats {
    pub range_start: Option<IpAddr>,
    pub range_end: Option<IpAddr>,
    pub prefix: Option<IpAddr>,
    pub prefix_len: Option<u8>,
    pub total: u32,
    pub used: u32,
    pub available: u32,
    pub utilization_percent: f32,
}

impl DhcpPoolStats {
    #[must_use]
    pub const fn total_addresses(&self) -> u32 {
        self.total
    }
    #[must_use]
    pub const fn used_addresses(&self) -> u32 {
        self.used
    }
    #[must_use]
    pub const fn available_addresses(&self) -> u32 {
        self.available
    }
    #[must_use]
    pub const fn utilization_percent(&self) -> f32 {
        self.utilization_percent
    }
}

/// Managed network interface states.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkState {
    /// Interface configurations indexed by ifindex: what the kernel last reported, with the GUA
    /// taken from `delegated` where there is one. The GUA lifetimes in it count from `learned_at`: read them through [`Self::interface_now`].
    pub interface_ips: HashMap<u32, InterfaceState>,
    /// When the GUA lifetimes of each entry of `interface_ips` were learned.
    pub learned_at: HashMap<u32, Instant>,
    /// GUAs from lanforge's own prefix delegations, and when their lifetimes were learned.
    pub delegated: HashMap<u32, (DelegatedGua, Instant)>,
    /// Fallback ULA prefix from Router Advertisement.
    pub ra_ula_fallback: Option<Ipv6Addr>,
    /// Fallback GUA prefix from Router Advertisement.
    pub ra_gua_fallback: Option<Ipv6Addr>,
}

impl NetworkState {
    /// The interface's addresses with the GUA lifetimes that are left now. The kernel reports
    /// them only when an address changes; in between they run down here.
    #[must_use]
    pub fn interface_now(&self, ifindex: u32) -> Option<InterfaceState> {
        let mut state = self.interface_ips.get(&ifindex)?.clone();
        let age = self.learned_at.get(&ifindex).map_or(0, |at| {
            u32::try_from(at.elapsed().as_secs()).unwrap_or(u32::MAX)
        });
        // `u32::MAX` is an infinite lifetime.
        if state.gua_preferred != u32::MAX {
            state.gua_preferred = state.gua_preferred.saturating_sub(age);
        }
        // The kernel removes an expired address and says so. Until then keep 1 s: a valid
        // lifetime of 0 means "not reported".
        if state.gua_valid != u32::MAX && state.gua_valid != 0 {
            state.gua_valid = state.gua_valid.saturating_sub(age).max(1);
        }
        Some(state)
    }

    pub fn clear(&mut self) {
        self.interface_ips.clear();
        self.learned_at.clear();
        self.delegated.clear();
        self.ra_ula_fallback = None;
        self.ra_gua_fallback = None;
    }
}
