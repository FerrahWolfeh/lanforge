use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;
use ts_rs::TS;

use crate::device::{DeviceClass, Origin, TransientOrigin};
use crate::identifiers::{Duid, MacAddr};
use crate::network::{Hostname, Ipv6AddrOrSuffix};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FieldUpdate<T> {
    #[serde(rename = "no_change")]
    #[default]
    NoChange,
    #[serde(rename = "clear")]
    Clear,
    #[serde(rename = "set")]
    Set(T),
}

impl<T> From<Option<T>> for FieldUpdate<T> {
    fn from(opt: Option<T>) -> Self {
        opt.map_or_else(|| Self::Clear, |val| Self::Set(val))
    }
}

impl<T> From<T> for FieldUpdate<T> {
    fn from(val: T) -> Self {
        Self::Set(val)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CliHostUpdate {
    pub hostname: FieldUpdate<String>,
    pub duid: FieldUpdate<Duid>,
    pub v4_static: FieldUpdate<Ipv4Addr>,
    pub v6_suffix: FieldUpdate<Ipv6AddrOrSuffix>,
    pub boot_file: FieldUpdate<String>,
    pub class: FieldUpdate<DeviceClass>,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterfaceState {
    pub v4: Option<(Ipv4Addr, u8)>,
    pub link_local: Option<Ipv6Addr>,
    pub gua: Option<Ipv6Addr>,
    pub ula: Option<Ipv6Addr>,
    pub gua_preferred: u32,
    pub gua_valid: u32,
    pub mac: Option<MacAddr>,
}

/// The LAN address lanforge derives from a prefix its own `DHCPv6-PD` client holds, with the
/// lifetimes left (seconds, `u32::MAX` is infinite).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegatedGua {
    pub address: Ipv6Addr,
    pub preferred: u32,
    pub valid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash, TS)]
pub enum LeaseTarget {
    V4,
    V6 { iaid: u32 },
    V6Prefix { iaid: u32 },
}

impl Display for LeaseTarget {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => write!(f, "V4"),
            Self::V6 { iaid } => write!(f, "V6 (IAID: {iaid})"),
            Self::V6Prefix { iaid } => write!(f, "V6-PD (IAID: {iaid})"),
        }
    }
}

/// Details of an assigned or renewed `DHCPv6` lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V6LeaseUpdate {
    pub mac: Option<MacAddr>,
    pub duid: Duid,
    pub iaid: u32,
    /// Every address the server bound to this IA (one per served prefix): the IA's whole set,
    /// each with its own expiry (a static host's ULA never expires, its GUA does).
    pub addrs: SmallVec<[(Ipv6Addr, SystemTime); 2]>,
}

/// Details of a delegated `DHCPv6` prefix (`IA_PD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V6PrefixUpdate {
    pub mac: Option<MacAddr>,
    pub duid: Duid,
    pub iaid: u32,
    pub prefix: Ipv6Addr,
    pub len: u8,
    pub expires: SystemTime,
}

/// Dynamic, non-persisted transient host resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransientHostUpdate {
    pub ip: IpAddr,
    pub hostname: Hostname,
    pub origin: TransientOrigin,
}

/// `DHCPv4` address pool utilization update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpV4PoolUpdate {
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub total: u32,
    pub used: u32,
    pub available: u32,
    pub utilization_percent: f32,
}

/// `DHCPv6` address pool utilization update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpV6PoolUpdate {
    pub pool_id: u32,
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub total: u32,
    pub used: u32,
    pub available: u32,
    pub utilization_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DeviceUpdate {
    V4LeaseGranted {
        mac: MacAddr,
        ip: Ipv4Addr,
        expires: SystemTime,
    },
    V6LeaseGranted(Box<V6LeaseUpdate>),
    V6PrefixAssigned(Box<V6PrefixUpdate>),
    SlaacObserved {
        mac: MacAddr,
        addr: Ipv6Addr,
        is_active: bool,
    },
    NdpSeen {
        mac: MacAddr,
        ip: Ipv6Addr,
        is_active: bool,
    },
    ArpSeen {
        mac: MacAddr,
        ip: Ipv4Addr,
        is_active: bool,
    },
    DhcpHostnameHint {
        mac: MacAddr,
        hostname: String,
    },
    MdnsHostnameHint {
        mac: MacAddr,
        hostname: String,
    },
    DuidAssociated {
        mac: Option<MacAddr>,
        duid: Duid,
        iaid: u32,
    },
    CliHostUpdated {
        mac: MacAddr,
        update: Box<CliHostUpdate>,
    },
    IgnoreDnsLogSet {
        mac: MacAddr,
        ignore: bool,
    },
    IgnoredLogDomainsSet {
        mac: MacAddr,
        domains: Vec<String>,
    },
    HostRemoved {
        mac: MacAddr,
    },
    /// The device left `[hosts]`: its static configuration goes, the device and its history stay.
    HostDemoted {
        mac: MacAddr,
    },
    LeaseReleased {
        mac: MacAddr,
        target: LeaseTarget,
    },
    IpDeleted {
        ip: IpAddr,
    },
    IpOffline {
        ip: IpAddr,
    },
    InterfaceIpsChanged {
        ifindex: u32,
        state: Box<InterfaceState>,
    },
    ClassHint {
        mac: MacAddr,
        class: DeviceClass,
    },
    DeviceInterfaceSeen {
        mac: MacAddr,
        iface: String,
    },
    NeighborBatch {
        entries: Vec<(MacAddr, IpAddr, bool)>,
    },
    TransientHostResolved(Box<TransientHostUpdate>),
    /// The admin set the addresses linked to a device (tailnet / VPN addresses): a full list.
    LinkedAddressesSet {
        mac: MacAddr,
        addresses: Vec<IpAddr>,
    },
    /// The `DHCPv6-PD` client's lease for a LAN interface (`None`: it has none). While there is
    /// one, it decides the interface's GUA, not the kernel's address list.
    DelegatedGuaChanged {
        ifindex: u32,
        gua: Option<Box<DelegatedGua>>,
    },
}
