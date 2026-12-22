//! The `DHCPv6-PD` client: its config section and the state it keeps across restarts.

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use ts_rs::TS;

/// `[ipv6_pd]`: ask the ISP for an IPv6 prefix and number the LAN from it. Off by default: the
/// OS (systemd-networkd) may be doing it already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default, deny_unknown_fields)]
pub struct Ipv6PdConfig {
    pub enabled: bool,
    /// Prefix length to ask for. Only a wish: whatever the ISP delegates is used.
    pub prefix_hint: u8,
}

impl Default for Ipv6PdConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            prefix_hint: 56,
        }
    }
}

impl Ipv6PdConfig {
    /// This config with an unusable hint replaced by the default, and a message if it was. The
    /// LAN needs a /64; no ISP delegates more than a /32 to a customer.
    #[must_use]
    pub fn checked(&self) -> (Self, Vec<String>) {
        if (32..=64).contains(&self.prefix_hint) {
            return (*self, Vec::new());
        }
        let prefix_hint = Self::default().prefix_hint;
        let issue = format!(
            "[ipv6_pd] prefix_hint = {} is outside 32..64; using {prefix_hint}",
            self.prefix_hint
        );
        (
            Self {
                prefix_hint,
                ..*self
            },
            vec![issue],
        )
    }
}

/// What the client keeps in the database: who it is to the ISP, and what it holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationRecord {
    /// The client's DUID, made once. Empty until then.
    pub duid: Vec<u8>,
    pub lease: Option<DelegationLease>,
}

/// A delegated prefix, with the times left (seconds, `None` is infinite) at `saved_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationLease {
    pub server_duid: Vec<u8>,
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    /// Unix time, seconds.
    pub saved_at: u64,
    pub renew: Option<u64>,
    pub rebind: Option<u64>,
    pub preferred: Option<u64>,
    pub valid: Option<u64>,
    /// The WAN link it was granted on.
    pub link: DelegationLink,
}

/// Identifies a WAN link. ISPs drop a delegation with the `PPPoE` session, so another session is
/// another link even on the same interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationLink {
    pub ifindex: u32,
    /// `PPPoE` session id and IPv4 address; `None` when the OS runs the WAN.
    pub session: Option<(u16, Option<Ipv4Addr>)>,
}
