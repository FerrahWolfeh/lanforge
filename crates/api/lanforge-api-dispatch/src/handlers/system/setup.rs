use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use lanforge_api::api::{
    NetworkInterfaceInfo, Response, SetupPayload, SetupResponse, SetupStatusResponse,
    SetupWanConfig,
};
use lanforge_api::config_file::{
    AdblockFile, AdblockSettings, ConfigFile, DhcpSettings, DnsFile, DnsSettings, FirewallFile,
    NamedUpstream, RaFile, SecretsFile, SecretsState, write_secrets_text, write_toml_atomically,
};
use lanforge_core::setup::PendingSetup;
use lanforge_crypto::{hash_password, stable_id_or_hash};
use lanforge_db_core::Stores;
use lanforge_types::auth::UserRole;
use lanforge_types::device::Ipv6AddrOrSuffix;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dhcp::{Dhcpv4Pool, Dhcpv6Pool};
use lanforge_types::network::dns::AdblockUrlEntry;
use lanforge_types::network::dns::adblock::{AdblockDbConfig, AdblockSourceFormat, AdblockUrlKind};
use lanforge_types::network::dns::upstream::{UpstreamProtocol, UpstreamTarget};
use lanforge_types::network::firewall::{FirewallConfig, ZoneForwarding};
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::ra::{DnsslConfig, RAPrefix, RaServerConfig};
use lanforge_types::network::{Ipv6Prefix, is_ula};
use pnet::datalink::interfaces;
use pnet::ipnetwork::IpNetwork;
use tracing::{error, info, warn};

use crate::ClientContext;

impl ClientContext {
    /// Inspects the host environment to report first-run readiness and discovered network interfaces.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn handle_setup_status(&self) -> Response {
        let first_run = self.ctx.get_shared::<PendingSetup>().is_some();

        let status = self.ctx.get_status();
        let detected_lan_iface = status
            .as_ref()
            .map(|s| s.lan_iface.clone())
            .unwrap_or_default();
        let detected_gateway = detect_system_gateway();

        let all_interfaces = interfaces();
        let mut detected_subnet_mask = None;
        // The ULA the admin put on the LAN interface (lanforge never assigns one); none found
        // leaves the choice to `auto_ula`.
        let mut detected_ula_prefix = String::new();
        if !detected_lan_iface.is_empty()
            && let Some(lan) = all_interfaces.iter().find(|i| i.name == detected_lan_iface)
        {
            for ip in &lan.ips {
                match ip {
                    IpNetwork::V4(v4) if detected_subnet_mask.is_none() => {
                        detected_subnet_mask = Some(v4.mask());
                    }
                    IpNetwork::V6(v6) if detected_ula_prefix.is_empty() && is_ula(&v6.ip()) => {
                        let prefix = Ipv6Prefix::from_addr(v6.ip());
                        detected_ula_prefix = format!("{}/64", prefix.to_addr());
                    }
                    _ => {}
                }
            }
        }

        let mut iface_infos = Vec::new();
        for iface in all_interfaces {
            if iface.is_loopback()
                || iface.name.starts_with("ifb")
                || iface.name.starts_with("teql")
            {
                continue;
            }
            let is_phys = is_physical_interface(&iface.name);
            let carrier = is_carrier_up(&iface.name) || (iface.is_up() && !iface.ips.is_empty());
            let bus = detect_bus_type(&iface.name);

            iface_infos.push(NetworkInterfaceInfo {
                name: iface.name.clone(),
                mac: iface.mac.map(|m| MacAddr::from(m.octets())),
                is_physical: is_phys,
                is_up: iface.is_up(),
                carrier_up: carrier,
                ips: iface.ips.iter().map(ToString::to_string).collect(),
                bus_type: bus,
            });
        }

        // Sort so physical interfaces with active links appear first
        iface_infos.sort_by(|a, b| {
            b.carrier_up
                .cmp(&a.carrier_up)
                .then_with(|| b.is_physical.cmp(&a.is_physical))
                .then_with(|| a.name.cmp(&b.name))
        });

        Response::SetupStatus(Box::new(SetupStatusResponse {
            first_run,
            is_provisioned: !first_run,
            detected_lan_iface,
            detected_gateway,
            detected_subnet_mask,
            detected_ula_prefix,
            interfaces: iface_infos,
        }))
    }

    /// Atomically applies the initial configuration payload submitted by the setup wizard.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn handle_setup(&self, payload: SetupPayload) -> Response {
        let Some(pending) = self.ctx.get_shared::<PendingSetup>() else {
            return Response::Rejected {
                error: "Lanforge is already set up on this machine".to_string(),
            };
        };
        if self.ctx.is_recovery_mode() {
            return Response::Rejected {
                error: "The database could not be opened, so nothing would be kept: fix it and \
                        restart lanforge before setup"
                    .to_string(),
            };
        }
        let Some(storage) = self.ctx.storage_handle() else {
            return Response::Unavailable {
                error: "Storage service not available".into(),
            };
        };

        let username = payload.admin_username.trim().to_lowercase();
        if username.is_empty() {
            return Response::Rejected {
                error: "Administrator username cannot be empty".to_string(),
            };
        }
        if payload.admin_password.len() < 8 {
            return Response::Rejected {
                error: "Administrator password must be at least 8 characters long".to_string(),
            };
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let password_hash = hash_password(&payload.admin_password);

        let Some(target_path) = self.ctx.config_path() else {
            return Response::Error {
                error: "The configuration file path is not known".to_string(),
            };
        };

        // 1. Create the admin, or give an existing one the new password (a machine that lost
        // its configuration file keeps its users).
        let (name, hash) = (username.clone(), password_hash.clone());
        let saved = storage
            .call(move |s: &Stores| {
                s.auth()
                    .create_user(&name, &hash, UserRole::Admin, now)
                    .map(drop)
                    .or_else(|_| {
                        s.auth().update_user_password(&name, &hash, now)?;
                        s.auth().update_user_role(&name, UserRole::Admin, now)
                    })
            })
            .await;
        if let Err(e) = saved {
            error!("Setup: could not save the administrator: {e}");
            return Response::Error {
                error: "Could not save the administrator account".to_string(),
            };
        }

        // 2. The password hash file beside the configuration: the login of last resort when the
        // database does not open.
        let hash_path = target_path.with_file_name("api_password.hash");
        if let Err(e) = write_secrets_text(&hash_path, &format!("{password_hash}\n")) {
            warn!("Setup: could not write {}: {e}", hash_path.display());
        }

        // 3. Configure DHCPv4 & DHCPv6 Pools and Options
        let router_ip = payload.dhcp_router.unwrap_or(payload.lan_ip);
        let subnet_mask = payload.subnet_mask;
        let mut opts = self.ctx.get_dhcp_options();

        let v4_pool = Dhcpv4Pool {
            name: Some("Primary LAN Scope".to_string()),
            range_start: payload.dhcp_pool_start,
            range_end: payload.dhcp_pool_end,
            lease_time: Some(86400),
            router: Some(router_ip),
            subnet_mask: Some(subnet_mask),
            dns_servers: vec![payload.lan_ip],
            ..Default::default()
        };
        opts.v4.enabled = payload.dhcp_enabled;
        opts.v4.router = Some(router_ip);
        opts.v4.subnet_mask = Some(subnet_mask);
        opts.v4.dns_servers = vec![payload.lan_ip];
        opts.v4.domain_name = Some(payload.domain_name.clone());

        let v6_range_str = payload
            .dhcp_v6_pool_range
            .as_deref()
            .unwrap_or("::100-::1fff");
        let (v6_start, v6_end) = parse_v6_pool_from_range(v6_range_str);
        let v6_pool = Dhcpv6Pool {
            name: Some("Primary LAN IPv6 Scope".to_string()),
            range_start: v6_start,
            range_end: v6_end,
            ..Default::default()
        };
        opts.v6.enabled = payload.dhcp_v6_enabled;
        opts.v6.search_domains = vec![payload.domain_name.clone()];

        // 4. Configure IPv6 Router Advertisement (RA)
        let mut prefixes = Vec::new();
        if let Some(ref ra) = payload.ra {
            if ra.enabled {
                if ra.auto_ula {
                    prefixes.push(RAPrefix::ula_dynamic());
                } else if ra.ula_enabled
                    && let Some(ref ula) = ra.ula_prefix
                {
                    let raw_ula = ula.split('/').next().unwrap_or(ula);
                    prefixes.push(RAPrefix::ula(raw_ula));
                }
                if ra.auto_gua {
                    prefixes.push(RAPrefix::gua_dynamic());
                }
            }
        } else {
            prefixes.push(RAPrefix::ula_dynamic());
            prefixes.push(RAPrefix::gua_dynamic());
        }

        let dnssl = vec![DnsslConfig {
            domains: vec![payload.domain_name.clone()],
            lifetime: Some(600),
        }];
        let (ra_enabled, managed, other_config) = payload
            .ra
            .as_ref()
            .map_or((true, payload.dhcp_v6_enabled, true), |ra| {
                (ra.enabled, ra.managed, ra.other_config)
            });
        let ra = RaServerConfig {
            enabled: ra_enabled,
            managed,
            other_config,
            max_interval_secs: 100,
            lifetime_secs: Some(300),
            mtu: Some(1492),
            prefixes,
            dnssl,
            ..Default::default()
        };

        // 5. Configure Upstream DNS & Adblock
        let mut upstreams = Vec::new();
        if !payload.upstream_dns.is_empty() {
            for server in &payload.upstream_dns {
                let s = server.trim();
                if !s.is_empty() {
                    let addr = if let Ok(sa) = s.parse::<SocketAddr>() {
                        Some(sa)
                    } else if let Ok(ip) = s.parse::<IpAddr>() {
                        Some(SocketAddr::new(ip, 53))
                    } else {
                        None
                    };
                    if let Some(addr) = addr {
                        upstreams.push(UpstreamTarget::at(addr, UpstreamProtocol::Udp, None));
                    }
                }
            }
        }

        let mut adblock_sources = if payload.adblock_sources.is_empty() {
            vec![
                AdblockUrlEntry {
                    id: None,
                    name: Some("StevenBlack Unified".to_string()),
                    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
                        .to_string(),
                    kind: AdblockUrlKind::Blocklist,
                    format: AdblockSourceFormat::Hosts,
                },
                AdblockUrlEntry {
                    id: None,
                    name: Some("OISD Basic".to_string()),
                    url: "https://big.oisd.nl/domainswg".to_string(),
                    kind: AdblockUrlKind::Blocklist,
                    format: AdblockSourceFormat::Domains,
                },
            ]
        } else {
            payload.adblock_sources.clone()
        };
        // `[adblock]` is file-owned: written with the rest of the setup TOML below, every
        // source in the global layer.
        for entry in &mut adblock_sources {
            entry.id = None;
            entry.name = Some(stable_id_or_hash(
                entry.name.as_deref(),
                entry.url.as_bytes(),
                "src",
            ));
        }
        let adblock = AdblockSettings {
            config: AdblockDbConfig {
                enabled: payload.adblock_enabled,
                ..Default::default()
            },
            lists: adblock_sources
                .iter()
                .filter_map(|s| s.name.clone())
                .collect(),
            sources: adblock_sources,
            ..Default::default()
        };

        // 6. Configure WAN / Uplink
        if let Some(SetupWanConfig::SystemGateway { gateway_ip }) = &payload.wan {
            opts.v4.router = Some(*gateway_ip);
        }

        let dhcp = DhcpSettings {
            options: opts,
            v4_pools: vec![v4_pool],
            v6_pools: vec![v6_pool],
        };

        // 7. Seed initial Firewall configuration
        let wan_interface = if let Some(ref wan) = payload.wan {
            match wan {
                SetupWanConfig::Pppoe {
                    interface, vlan_id, ..
                } => {
                    if let Some(vid) = vlan_id {
                        Some(format!("{interface}.{vid}"))
                    } else {
                        Some(interface.clone())
                    }
                }
                SetupWanConfig::SystemGateway { .. } => None,
            }
        } else {
            None
        };

        let mut initial_firewall = FirewallConfig::default();
        if let Some(mode) = payload.firewall_mode {
            initial_firewall.mode = mode;
        }
        if let Some(SetupWanConfig::Pppoe {
            nftables: Some(nft),
            ..
        }) = payload.wan.as_ref()
        {
            initial_firewall.flow_offload = nft.flow_offload;
            initial_firewall.bypass_dns = nft.bypass_dns;
            initial_firewall.bypass_vowifi = nft.bypass_vowifi;
        }
        if let Some(internal_zone) = initial_firewall
            .zones
            .iter_mut()
            .find(|z| z.name == "internal")
        {
            internal_zone.interfaces = vec![payload.lan_iface.clone()];
        }
        if let Some(wan_if) = wan_interface
            && let Some(external_zone) = initial_firewall
                .zones
                .iter_mut()
                .find(|z| z.name == "external")
        {
            external_zone.interfaces = vec![wan_if];
        }
        if !initial_firewall
            .forwardings
            .iter()
            .any(|f| f.from == "internal" && f.to == "external")
        {
            initial_firewall.forwardings.push(ZoneForwarding {
                from: "internal".into(),
                to: "external".into(),
            });
        }

        // 8. Everything the daemon must keep goes to disk before the configuration file: that
        // file is what says "set up", so a failure on the way leaves setup open.
        let _ = self.flush_now().await;
        let pppoe = setup_pppoe_config(&payload);
        let written = generate_setup_toml(
            &payload,
            pppoe.as_ref(),
            &initial_firewall,
            &dhcp,
            &ra,
            &upstreams,
            &adblock,
        )
        .and_then(|toml| {
            if let Some(pppoe) = pppoe {
                if let SecretsState::SetAside(reason) = SecretsFile::load(&target_path) {
                    return Err(reason);
                }
                let mut secrets = SecretsFile::default();
                secrets.pppoe.password = Some(pppoe.password);
                secrets.write(&target_path).map_err(|e| e.to_string())?;
            }
            write_toml_atomically(&target_path, &toml).map_err(|e| e.to_string())
        });
        if let Err(e) = written {
            error!("Setup: could not write {}: {e}", target_path.display());
            return Response::Error {
                error: format!("Could not write {}: {e}", target_path.display()),
            };
        }
        info!("Setup: configuration written to {}", target_path.display());
        pending.finish();

        Response::Setup(Box::new(SetupResponse {
            success: true,
            token: String::new(), // Will be populated with JWT by the HTTP layer
            username,
            message: "Lanforge initial setup completed successfully".to_string(),
        }))
    }
}

fn parse_v6_pool_from_range(
    range_str: &str,
) -> (Option<Ipv6AddrOrSuffix>, Option<Ipv6AddrOrSuffix>) {
    if let Some((start, end)) = range_str.split_once('-') {
        let s = start.trim().parse().ok();
        let e = end.trim().parse().ok();
        (s, e)
    } else {
        (None, None)
    }
}

/// The `PPPoE` client configuration the setup wizard asks for, if the WAN is `PPPoE`.
fn setup_pppoe_config(payload: &SetupPayload) -> Option<PppoeConfig> {
    let Some(SetupWanConfig::Pppoe {
        interface,
        username,
        password,
        vlan_id,
        mtu,
        nftables,
    }) = &payload.wan
    else {
        return None;
    };
    let wan_iface = vlan_id.map_or_else(|| interface.clone(), |vid| format!("{interface}.{vid}"));
    let mut cfg = PppoeConfig {
        enabled: true,
        wan_iface,
        username: username.clone(),
        password: password.clone(),
        mru: mtu.unwrap_or(1492),
        ..Default::default()
    };
    if let Some(nft) = nftables {
        cfg.nftables.flow_offload = nft.flow_offload;
        cfg.nftables.mss_clamping = nft.mss_clamping;
        cfg.nftables.masquerade = nft.masquerade;
        cfg.nftables.bypass_dns = nft.bypass_dns;
        cfg.nftables.bypass_vowifi = nft.bypass_vowifi;
        cfg.nftables.lan_ifaces = vec![payload.lan_iface.clone()];
    }
    Some(cfg)
}

fn generate_setup_toml(
    payload: &SetupPayload,
    pppoe: Option<&PppoeConfig>,
    firewall: &FirewallConfig,
    dhcp: &DhcpSettings,
    ra: &RaServerConfig,
    upstreams: &[UpstreamTarget],
    adblock: &AdblockSettings,
) -> Result<String, String> {
    let mut cfg = ConfigFile::default();
    cfg.system.iface = payload.lan_iface.clone();
    cfg.system.search_domains = vec![payload.domain_name.clone()];
    cfg.system.debounce_secs = Some(2);

    // DHCP and TFTP: what setup applies.
    cfg.set_dhcp_settings(dhcp);

    // RA: what setup applies.
    cfg.ra = RaFile::from_config(ra);

    // DNS: the upstreams setup applies.
    cfg.dns = DnsFile::from_config(&DnsSettings {
        upstreams: upstreams
            .iter()
            .map(|target| NamedUpstream {
                name: "default".to_string(),
                target: target.clone(),
            })
            .collect(),
        ..Default::default()
    });

    // DNS Adblock: what setup applies.
    cfg.adblock = AdblockFile::from_config(adblock);

    // Firewall: the same value the daemon applies (zones bound to the chosen interfaces).
    cfg.firewall = FirewallFile::from_config(firewall);

    // PPPoE: the same value the daemon applies, so the file holds every field.
    if let Some(pppoe) = pppoe {
        cfg.pppoe = pppoe.clone();
    }

    cfg.render_full().map_err(|e| e.to_string())
}

fn detect_system_gateway() -> Option<Ipv4Addr> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            let dest = fields[1];
            let flags = u32::from_str_radix(fields[3], 16).unwrap_or(0);
            if dest == "00000000" && (flags & 0x2) != 0 {
                let gateway_hex = fields[2];
                if let Ok(num) = u32::from_str_radix(gateway_hex, 16) {
                    let bytes = num.to_ne_bytes();
                    return Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
                }
            }
        }
    }
    None
}

fn detect_bus_type(iface_name: &str) -> String {
    let dev_path = format!("/sys/class/net/{iface_name}/device");
    if let Ok(target) = fs::read_link(&dev_path) {
        let s = target.to_string_lossy();
        if s.contains("usb") {
            return "USB".to_string();
        }
        if s.contains("pci") {
            return "PCIe".to_string();
        }
        return "Physical".to_string();
    }
    if iface_name.starts_with("br") {
        return "Bridge".to_string();
    }
    "Virtual".to_string()
}

fn is_carrier_up(iface_name: &str) -> bool {
    fs::read_to_string(format!("/sys/class/net/{iface_name}/carrier"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn is_physical_interface(iface_name: &str) -> bool {
    Path::new(&format!("/sys/class/net/{iface_name}/device")).exists()
}
