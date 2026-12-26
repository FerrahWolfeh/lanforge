//! `DHCPv4` sanity checking, subnet containment audit, and self-healing.
//!
//! Enforces RFC 2131 network topology safety:
//! 1. Server Identifier (Option 54) MUST match the DHCP server's actual interface IP.
//! 2. Default Gateway (Option 3 - Router) MUST belong to the interface's active subnet.
//!    If outside, it auto-heals to the local interface IP.
//! 3. Subnet Mask (Option 1) MUST match the interface's actual subnet mask.
//! 4. Dynamic IP Pools MUST reside within the interface's active subnet. If completely
//!    outside, sensible ranges are automatically derived for the active prefix.

use crate::v4::config::Dhcpv4Config;
use lanforge_types::network::dhcp::Dhcpv4Pool;
use pnet::datalink::interfaces;
use pnet::ipnetwork::{IpNetwork, Ipv4Network};
use std::net::Ipv4Addr;
use tracing::warn;

/// Default network parameters derived for an IPv4 interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedDhcpDefaults {
    pub router: Ipv4Addr,
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
}

/// Derives sensible `DHCPv4` pool and router settings from an interface's IPv4 network.
#[must_use]
pub fn derive_dhcp_defaults_from_v4(v4: &Ipv4Network) -> DerivedDhcpDefaults {
    let addr = v4.ip();
    let Some((range_start, range_end)) = Dhcpv4Pool::default_range(addr, v4.prefix()) else {
        return DerivedDhcpDefaults {
            router: Ipv4Addr::new(192, 168, 1, 1),
            range_start: Ipv4Addr::new(192, 168, 1, 100),
            range_end: Ipv4Addr::new(192, 168, 1, 240),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        };
    };
    let router = if v4.prefix() == 24 {
        let [a, b, c, _] = addr.octets();
        Ipv4Addr::new(a, b, c, 1)
    } else {
        addr
    };
    DerivedDhcpDefaults {
        router,
        range_start,
        range_end,
        subnet_mask: v4.mask(),
    }
}

/// Audits a `Dhcpv4Config` against the real network interface named in `cfg.iface`.
/// Returns `true` if any field was auto-healed.
pub fn audit_and_auto_heal_dhcpv4(cfg: &mut Dhcpv4Config) -> bool {
    let iface_v4 = interfaces()
        .into_iter()
        .find(|i| i.name == cfg.iface)
        .and_then(|i| {
            i.ips.into_iter().find_map(|ip| match ip {
                IpNetwork::V4(v4) => Some(v4),
                IpNetwork::V6(_) => None,
            })
        });

    audit_and_auto_heal_dhcpv4_with_network(cfg, iface_v4.as_ref())
}

/// Audits a `Dhcpv4Config` against an optional active IPv4 network.
///
/// If `network` is `Some`:
/// - `cfg.server_id` is assigned to `network.ip()`.
/// - `cfg.router` is validated against `network`. If outside, auto-healed to `network.ip()`.
/// - `cfg.subnet_mask` is aligned with `network.mask()`.
/// - `cfg.pools` is validated against `network`. If all pools are outside, a valid pool is auto-derived.
pub fn audit_and_auto_heal_dhcpv4_with_network(
    cfg: &mut Dhcpv4Config,
    network: Option<&Ipv4Network>,
) -> bool {
    let Some(v4) = network else {
        if cfg.server_id == Ipv4Addr::UNSPECIFIED {
            cfg.server_id = cfg.router;
        }
        return false;
    };

    let iface_ip = v4.ip();
    let iface_mask = v4.mask();
    let mut modified = cfg.server_id != iface_ip;

    // 1. Server Identifier (Option 54) MUST be our local IP on this interface
    if modified {
        cfg.server_id = iface_ip;
    }

    // 2. Gateway (Option 3 - Router)
    if !v4.contains(cfg.router) {
        warn!(
            "DHCPv4 SANITY CHECK: Configured gateway {} is outside interface '{}' subnet ({}/{}). Auto-healing gateway to local interface IP {}",
            cfg.router,
            cfg.iface,
            v4.network(),
            v4.prefix(),
            iface_ip
        );
        cfg.router = iface_ip;
        modified = true;
    }

    // 3. Subnet Mask (Option 1)
    if cfg.subnet_mask != iface_mask {
        warn!(
            "DHCPv4 SANITY CHECK: Configured subnet mask {} does not match interface '{}' mask {}. Auto-healing subnet mask.",
            cfg.subnet_mask, cfg.iface, iface_mask
        );
        cfg.subnet_mask = iface_mask;
        modified = true;
    }

    // 4. Dynamic Pools Containment
    if !cfg.pools.is_empty() {
        let any_pool_in_subnet = cfg
            .pools
            .iter()
            .any(|p| v4.contains(p.range_start) && v4.contains(p.range_end));

        if !any_pool_in_subnet {
            warn!(
                "DHCPv4 SANITY CHECK: All configured DHCPv4 pools are outside interface '{}' subnet ({}). Auto-healing dynamic pool to interface subnet.",
                cfg.iface, v4
            );
            let derived = derive_dhcp_defaults_from_v4(v4);
            cfg.pools = vec![Dhcpv4Pool {
                name: Some("Auto-Healed LAN Scope".to_string()),
                range_start: derived.range_start,
                range_end: derived.range_end,
                lease_time: Some(cfg.lease_time),
                router: Some(cfg.router),
                subnet_mask: Some(cfg.subnet_mask),
                dns_servers: cfg.dns.clone(),
                ..Default::default()
            }];
            cfg.range_start = None;
            cfg.range_end = None;
            modified = true;
        }
    }

    modified
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a /22 LAN: an unreachable gateway/mask/server id is healed to the interface address,
    /// a custom gateway still inside the subnet is left alone, and a pool from a foreign subnet
    /// is replaced by one inside the LAN.
    #[test]
    fn audit_heals_what_is_off_the_lan_and_keeps_the_rest() {
        let net = Ipv4Network::new(Ipv4Addr::new(192, 168, 3, 1), 22).unwrap();
        let base = || Dhcpv4Config {
            iface: "eth0".to_string(),
            router: Ipv4Addr::new(192, 168, 3, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 252, 0),
            server_id: Ipv4Addr::new(192, 168, 3, 1),
            ..Default::default()
        };

        let mut cfg = Dhcpv4Config {
            router: Ipv4Addr::new(192, 168, 254, 1), // outside the /22
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0), // /24 instead of /22
            server_id: Ipv4Addr::new(192, 168, 254, 1),
            ..base()
        };
        assert!(audit_and_auto_heal_dhcpv4_with_network(
            &mut cfg,
            Some(&net)
        ));
        assert_eq!(cfg.router, Ipv4Addr::new(192, 168, 3, 1));
        assert_eq!(cfg.server_id, Ipv4Addr::new(192, 168, 3, 1));
        assert_eq!(cfg.subnet_mask, Ipv4Addr::new(255, 255, 252, 0));

        let mut cfg = Dhcpv4Config {
            router: Ipv4Addr::new(192, 168, 3, 254), // reachable custom gateway
            ..base()
        };
        assert!(!audit_and_auto_heal_dhcpv4_with_network(
            &mut cfg,
            Some(&net)
        ));
        assert_eq!(cfg.router, Ipv4Addr::new(192, 168, 3, 254));
        assert_eq!(cfg.server_id, Ipv4Addr::new(192, 168, 3, 1));

        let mut cfg = Dhcpv4Config {
            pools: vec![Dhcpv4Pool {
                range_start: Ipv4Addr::new(10, 0, 0, 100),
                range_end: Ipv4Addr::new(10, 0, 0, 200),
                ..Default::default()
            }],
            ..base()
        };
        assert!(audit_and_auto_heal_dhcpv4_with_network(
            &mut cfg,
            Some(&net)
        ));
        assert_eq!(cfg.pools.len(), 1);
        assert!(net.contains(cfg.pools[0].range_start));
        assert!(net.contains(cfg.pools[0].range_end));
    }
}
