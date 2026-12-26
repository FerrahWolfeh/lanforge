//! The configuration of a new machine, from the few things setup asks.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use lanforge_types::device::Ipv6AddrOrSuffix;
use lanforge_types::network::L4Protocol;
use lanforge_types::network::dhcp::{Dhcpv4Pool, Dhcpv6Pool};
use lanforge_types::network::dns::AdblockUrlEntry;
use lanforge_types::network::dns::adblock::{AdblockDbConfig, AdblockSourceFormat, AdblockUrlKind};
use lanforge_types::network::dns::upstream::{UpstreamProtocol, UpstreamTarget};
use lanforge_types::network::firewall::{
    FirewallConfig, FirewallMode, FirewallPolicy, FirewallZone, HostPortRule,
};
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::ra::{RAPrefix, RaServerConfig};
use lanforge_types::system::{SetupInternet, SetupPayload};

use super::{
    AdblockFile, AdblockSettings, ConfigFile, DhcpSettings, DnsFile, DnsSettings, FirewallFile,
    NamedUpstream, RaFile,
};

/// Quad9, over IPv4 only: it is there on every connection, IPv6 is not.
const UPSTREAMS: [Ipv4Addr; 2] = [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)];

/// Largest PPP payload over plain Ethernet (RFC 2516 §7).
const PPPOE_MTU: u16 = 1492;

/// The home network as the operating system configured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupLan {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// The router this network already has, if any.
    pub gateway: Option<Ipv4Addr>,
    /// The operating system gave it a public IPv6 address: something here already asks the ISP
    /// for a prefix, and only one program may.
    pub has_ipv6: bool,
}

impl ConfigFile {
    /// The file for a machine set up as `setup` asks.
    ///
    /// # Errors
    /// The choices do not fit together. The reason is worded for the user.
    pub fn from_setup(setup: &SetupPayload, lan: SetupLan) -> Result<Self, String> {
        let parts = setup.parts;
        let internet = match &setup.internet {
            Some(_) if !parts.share_internet => None,
            None if parts.share_internet => {
                return Err("Sharing the internet needs the port it arrives on".to_string());
            }
            other => other.as_ref(),
        };
        if internet.is_some_and(|i| i.port() == setup.lan_iface) {
            return Err(format!(
                "{} cannot be both the home network and the internet",
                setup.lan_iface
            ));
        }
        if parts.adblock && !parts.dns {
            return Err("Blocking ads needs DNS".to_string());
        }

        let mut cfg = Self::default();
        cfg.system.iface.clone_from(&setup.lan_iface);
        cfg.set_dhcp_settings(&dhcp(parts.addresses, parts.share_internet, lan)?);
        cfg.ra = RaFile::from_config(&RaServerConfig {
            enabled: parts.addresses,
            managed: true,
            other_config: true,
            // Not a router: hosts take addresses from here, but no default route.
            lifetime_secs: (!parts.share_internet).then_some(0),
            mtu: matches!(internet, Some(SetupInternet::Pppoe { .. })).then_some(PPPOE_MTU.into()),
            prefixes: vec![RAPrefix::ula_dynamic(), RAPrefix::gua_dynamic()],
            ..Default::default()
        });
        cfg.dns = DnsFile::from_config(&DnsSettings {
            upstreams: UPSTREAMS
                .iter()
                .map(|ip| NamedUpstream {
                    name: "default".to_string(),
                    target: UpstreamTarget::at(
                        SocketAddr::new(IpAddr::V4(*ip), 53),
                        UpstreamProtocol::Udp,
                        None,
                    ),
                })
                .collect(),
            ..Default::default()
        });
        cfg.ipv6_pd.enabled = parts.share_internet && parts.addresses && !lan.has_ipv6;
        cfg.dns.enabled = parts.dns;
        cfg.adblock = AdblockFile::from_config(&adblock(parts.adblock));
        cfg.firewall = FirewallFile::from_config(&firewall(setup, internet));
        if let Some(SetupInternet::Pppoe {
            username, password, ..
        }) = internet
        {
            cfg.pppoe = PppoeConfig {
                enabled: true,
                wan_iface: internet.map(SetupInternet::port).unwrap_or_default(),
                username: username.clone(),
                password: password.clone(),
                mru: PPPOE_MTU,
                ..Default::default()
            };
        }
        Ok(cfg)
    }
}

/// The DNS servers are left out: the daemon announces its own while it runs one, otherwise the
/// ISP's or the host's.
fn dhcp(enabled: bool, is_router: bool, lan: SetupLan) -> Result<DhcpSettings, String> {
    let mut dhcp = DhcpSettings::default();
    dhcp.options.v4.enabled = enabled;
    dhcp.options.v6.enabled = enabled;
    if !enabled {
        return Ok(dhcp);
    }
    let (range_start, range_end) =
        Dhcpv4Pool::default_range(lan.addr, lan.prefix).ok_or_else(|| {
            format!(
                "The home network {}/{} has no room for other devices",
                lan.addr, lan.prefix
            )
        })?;
    dhcp.options.v4.router = if is_router {
        Some(lan.addr)
    } else {
        lan.gateway
    };
    dhcp.v4_pools = vec![Dhcpv4Pool {
        name: Some("Home network".to_string()),
        range_start,
        range_end,
        ..Default::default()
    }];
    dhcp.v6_pools = vec![Dhcpv6Pool {
        name: Some("Home network".to_string()),
        range_start: "::100".parse::<Ipv6AddrOrSuffix>().ok(),
        range_end: "::1fff".parse::<Ipv6AddrOrSuffix>().ok(),
        ..Default::default()
    }];
    Ok(dhcp)
}

/// The lists are there even when off, so turning ad blocking on in the panel does something.
fn adblock(enabled: bool) -> AdblockSettings {
    let list = |name: &str, url: &str, format| AdblockUrlEntry {
        id: None,
        name: Some(name.to_string()),
        url: url.to_string(),
        kind: AdblockUrlKind::Blocklist,
        format,
    };
    let sources = vec![
        list(
            "stevenblack",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            AdblockSourceFormat::Hosts,
        ),
        list(
            "oisd",
            "https://big.oisd.nl/domainswg",
            AdblockSourceFormat::Domains,
        ),
    ];
    AdblockSettings {
        config: AdblockDbConfig {
            enabled,
            ..Default::default()
        },
        lists: sources.iter().filter_map(|s| s.name.clone()).collect(),
        sources,
        ..Default::default()
    }
}

fn firewall(setup: &SetupPayload, internet: Option<&SetupInternet>) -> FirewallConfig {
    let mut fw = FirewallConfig {
        // Without the firewall, sharing the internet still needs NAT.
        mode: match (setup.parts.firewall, internet) {
            (true, _) => FirewallMode::Full,
            (false, Some(_)) => FirewallMode::Minimal,
            (false, None) => FirewallMode::Disabled,
        },
        enabled: setup.parts.firewall || internet.is_some(),
        ..Default::default()
    };
    for zone in &mut fw.zones {
        match zone.name.as_str() {
            "internal" => zone.interfaces = vec![setup.lan_iface.clone()],
            "external" => {
                zone.interfaces = internet.map(SetupInternet::port).into_iter().collect();
            }
            _ => {}
        }
    }
    let Some(ssh) = setup.ssh.as_ref().filter(|_| setup.parts.firewall) else {
        return fw;
    };
    let rule = HostPortRule {
        port: ssh.port,
        protocol: L4Protocol::Tcp,
        comment: Some("SSH, open since setup".to_string()),
        keep_on_stop: true,
    };
    match fw
        .zones
        .iter_mut()
        .find(|z| z.interfaces.contains(&ssh.interface))
    {
        // The home network reaches every port already.
        Some(zone) if zone.input_policy == FirewallPolicy::Accept => {}
        Some(zone) => zone.open_ports.push(rule),
        None => fw.zones.push(FirewallZone {
            name: "management".to_string(),
            interfaces: vec![ssh.interface.clone()],
            open_ports: vec![rule],
            input_policy: FirewallPolicy::Drop,
            forward_policy: FirewallPolicy::Drop,
            masquerade: false,
            mtu_fix: false,
        }),
    }
    fw
}

#[cfg(test)]
mod tests {
    use lanforge_types::system::{SetupParts, SetupSsh};

    use super::*;

    const LAN: SetupLan = SetupLan {
        addr: Ipv4Addr::new(192, 168, 50, 2),
        prefix: 24,
        gateway: Some(Ipv4Addr::new(192, 168, 50, 1)),
        has_ipv6: false,
    };

    fn setup(share_internet: bool, others: bool, internet: Option<SetupInternet>) -> SetupPayload {
        SetupPayload {
            parts: SetupParts {
                share_internet,
                firewall: others,
                addresses: others,
                dns: true,
                adblock: others,
            },
            lan_iface: "lan0".to_string(),
            internet,
            admin_password: None,
            ssh: Some(SetupSsh {
                interface: "mgmt0".to_string(),
                port: 2222,
            }),
        }
    }

    fn os(interface: &str) -> Option<SetupInternet> {
        Some(SetupInternet::Os {
            interface: interface.to_string(),
        })
    }

    /// The file as the daemon reads it back.
    fn file(setup: &SetupPayload) -> ConfigFile {
        let text = ConfigFile::from_setup(setup, LAN).unwrap().render_full();
        ConfigFile::parse(&text.unwrap()).unwrap()
    }

    /// A section's value, which the daemon must read without complaint.
    fn clean<T>((value, issues): (T, Vec<String>)) -> T {
        assert!(issues.is_empty(), "{issues:?}");
        value
    }

    fn zone<'a>(fw: &'a FirewallConfig, name: &str) -> Option<&'a FirewallZone> {
        fw.zones.iter().find(|z| z.name == name)
    }

    #[test]
    fn a_full_router_shares_the_internet_and_keeps_the_ssh_session() {
        let cfg = file(&setup(true, true, os("wan0")));
        let fw = clean(cfg.firewall.to_config());
        assert_eq!((fw.enabled, fw.mode), (true, FirewallMode::Full));
        assert_eq!(zone(&fw, "internal").unwrap().interfaces, ["lan0"]);
        let external = zone(&fw, "external").unwrap();
        assert!(external.masquerade && external.open_ports.is_empty());
        assert_eq!(external.interfaces, ["wan0"]);
        let management = zone(&fw, "management").unwrap();
        assert_eq!(management.interfaces, ["mgmt0"]);
        assert_eq!(management.input_policy, FirewallPolicy::Drop);
        assert_eq!(management.open_ports[0].port, 2222);

        let dhcp = clean(cfg.dhcp_settings());
        assert_eq!(dhcp.options.v4.router, Some(LAN.addr));
        assert_eq!(
            dhcp.v4_pools[0].range_start,
            Ipv4Addr::new(192, 168, 50, 100)
        );
        assert!(cfg.adblock.enabled && !cfg.pppoe.enabled);
        // The prefix is asked for here, unless the system already does.
        assert!(cfg.ipv6_pd.enabled);
        let has_ipv6 = SetupLan {
            has_ipv6: true,
            ..LAN
        };
        let numbered = ConfigFile::from_setup(&setup(true, true, os("wan0")), has_ipv6).unwrap();
        assert!(!numbered.ipv6_pd.enabled);
        assert_eq!(clean(cfg.dns.to_config()).upstreams.len(), UPSTREAMS.len());

        // Connected through the internet port: opened there, not in a zone of its own.
        let mut through_wan = setup(true, true, os("wan0"));
        through_wan.ssh.as_mut().unwrap().interface = "wan0".to_string();
        let fw = clean(file(&through_wan).firewall.to_config());
        let ssh = &zone(&fw, "external").unwrap().open_ports[0];
        assert_eq!((ssh.port, ssh.keep_on_stop), (2222, true));
        assert!(zone(&fw, "management").is_none());
    }

    #[test]
    fn parts_left_off_stay_off_and_the_rest_fits_the_existing_router() {
        // Only DNS.
        let cfg = file(&setup(false, false, os("wan0")));
        let fw = clean(cfg.firewall.to_config());
        assert_eq!((fw.enabled, fw.mode), (false, FirewallMode::Disabled));
        assert!(!cfg.dhcp.v4.enabled && !cfg.dhcp.v6.enabled && !cfg.ra.enabled);
        assert!(cfg.dns.enabled && !cfg.adblock.enabled);

        // Addresses next to another router: clients use that one, not this machine.
        let cfg = file(&setup(false, true, None));
        assert_eq!(clean(cfg.dhcp_settings()).options.v4.router, LAN.gateway);
        assert_eq!(clean(cfg.ra.to_config()).lifetime_secs, Some(0));
        assert!(!cfg.ipv6_pd.enabled);

        // Sharing without the firewall still needs NAT.
        let pppoe = SetupInternet::Pppoe {
            interface: "wan0".to_string(),
            username: "line@isp".to_string(),
            password: "secret".to_string(),
            vlan_id: Some(10),
        };
        let cfg = file(&setup(true, false, Some(pppoe)));
        let fw = clean(cfg.firewall.to_config());
        assert_eq!((fw.enabled, fw.mode), (true, FirewallMode::Minimal));
        assert_eq!(zone(&fw, "external").unwrap().interfaces, ["wan0.10"]);
        assert_eq!(
            (cfg.pppoe.enabled, &*cfg.pppoe.wan_iface),
            (true, "wan0.10")
        );
        assert_eq!(clean(cfg.ra.to_config()).mtu, Some(1492));
    }

    #[test]
    fn choices_that_do_not_fit_are_refused() {
        let refused = |setup: &SetupPayload, lan| ConfigFile::from_setup(setup, lan).unwrap_err();
        assert!(refused(&setup(true, true, None), LAN).contains("port it arrives on"));
        assert!(refused(&setup(true, true, os("lan0")), LAN).contains("both"));
        let mut ads = setup(true, true, os("wan0"));
        ads.parts.dns = false;
        assert!(refused(&ads, LAN).contains("needs DNS"));
        let tiny = SetupLan { prefix: 32, ..LAN };
        assert!(refused(&setup(true, true, os("wan0")), tiny).contains("no room"));
    }
}
