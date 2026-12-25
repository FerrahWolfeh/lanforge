use std::net::{IpAddr, Ipv4Addr};

use super::common::{HttpDataResponse, HttpWrappedResponse};
use lanforge_types::identifiers::MacAddr;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A response containing active DHCP leases.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct LeasesResponse {
    /// List of lease entries.
    pub leases: Vec<LeaseEntry>,
}

/// A single active DHCP lease entry.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct LeaseEntry {
    /// MAC address of the leased device.
    pub mac: MacAddr,
    /// Hostname of the device.
    pub hostname: String,
    /// Assigned IP address or prefix.
    pub address: IpAddr,
    /// Type of lease (v4, v6, prefix).
    pub kind: LeaseKind,
    /// Expiration timestamp in seconds since epoch; `u32::MAX` never expires (a static host's
    /// ULA).
    pub expires: u64,
    /// Remaining lifetime in seconds.
    pub remaining_secs: u64,
    /// `IA_NA`/`IA_PD` identifier; `None` for `DHCPv4`.
    pub iaid: Option<u32>,
}

impl LeaseEntry {
    /// The lease is infinite (RFC 8415 §7.7): `remaining_secs` means nothing.
    #[must_use]
    pub const fn never_expires(&self) -> bool {
        self.expires >= u32::MAX as u64
    }
}

/// Supported DHCP lease types.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, TS)]
#[serde(rename_all = "snake_case")]
pub enum LeaseKind {
    /// Standard `DHCPv4` lease.
    V4,
    /// `DHCPv6` `IA_NA` address lease.
    V6,
    /// `DHCPv6` `IA_PD` prefix delegation lease.
    V6Prefix,
}

/// Detailed DHCP pool utilization.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct DhcpPoolsResponse {
    pub v4_pools: Vec<DhcpPoolEntry>,
    pub v6_pools: Vec<DhcpPoolEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, TS)]
#[serde(rename_all = "snake_case")]
pub enum DhcpPoolType {
    #[default]
    V4,
    V6,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct DhcpPoolEntry {
    pub pool_type: DhcpPoolType,
    pub range_start: Option<IpAddr>,
    pub range_end: Option<IpAddr>,
    pub prefix: Option<IpAddr>,
    pub prefix_len: Option<u8>,
    pub total: u32,
    pub used: u32,
    pub available: u32,
    pub utilization_percent: f32,
}

use lanforge_types::network::dhcp::{DhcpOptionsConfig, Dhcpv4Pool, Dhcpv6Pool};

/// Aggregate DHCP & TFTP options response.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct DhcpOptionsResponse {
    pub options: DhcpOptionsConfig,
}

/// Configured pool list response with active IPv6 runtime prefixes.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct DhcpPoolsConfigResponse {
    pub v4_pools: Vec<Dhcpv4Pool>,
    pub v6_pools: Vec<Dhcpv6Pool>,
    pub active_ula_prefix: Option<String>,
    pub active_gua_prefix: Option<String>,
}

impl HttpWrappedResponse for LeasesResponse {
    type Wrapper = HttpDataResponse<LeasesResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DhcpPoolsResponse {
    type Wrapper = HttpDataResponse<DhcpPoolsResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DhcpOptionsResponse {
    type Wrapper = HttpDataResponse<DhcpOptionsResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

impl HttpWrappedResponse for DhcpPoolsConfigResponse {
    type Wrapper = HttpDataResponse<DhcpPoolsConfigResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}

/// Response returned following a DHCP lease sanity check and reconciliation audit.
#[derive(Debug, Serialize, Deserialize, Clone, Default, TS)]
pub struct DhcpReconcileResponse {
    /// Stale dynamic leases that were invalidated and removed from state/DB.
    pub invalidated_v4_leases: Vec<InvalidatedLeaseInfo>,
    /// Number of verified valid dynamic leases remaining in pool.
    pub valid_v4_leases: usize,
    /// Number of static reservations untouched.
    pub preserved_static_leases: usize,
}

/// Details about an invalidated dynamic lease.
#[derive(Debug, Serialize, Deserialize, Clone, TS)]
pub struct InvalidatedLeaseInfo {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub reason: String,
}

impl HttpWrappedResponse for DhcpReconcileResponse {
    type Wrapper = HttpDataResponse<DhcpReconcileResponse>;

    fn wrap(self) -> Self::Wrapper {
        HttpDataResponse { data: self }
    }

    fn unwrap(wrapper: Self::Wrapper) -> Self {
        wrapper.data
    }
}
