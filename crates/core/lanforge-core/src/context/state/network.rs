use lanforge_types::update::InterfaceState;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
};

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
    /// Interface configurations indexed by ifindex.
    pub interface_ips: HashMap<u32, InterfaceState>,
    /// Fallback ULA prefix from Router Advertisement.
    pub ra_ula_fallback: Option<Ipv6Addr>,
    /// Fallback GUA prefix from Router Advertisement.
    pub ra_gua_fallback: Option<Ipv6Addr>,
}

impl NetworkState {
    pub fn clear(&mut self) {
        self.interface_ips.clear();
        self.ra_ula_fallback = None;
        self.ra_gua_fallback = None;
    }
}
