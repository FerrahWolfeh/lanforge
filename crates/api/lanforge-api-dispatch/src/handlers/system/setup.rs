use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, mem};

use lanforge_api::api::{
    NetworkInterfaceInfo, NetworkInterfacesResponse, Response, SetupInternet, SetupPayload,
    SetupResponse, SetupStatusResponse,
};
use lanforge_api::config_file::{
    ConfigFile, SecretsFile, SecretsState, SetupLan, write_secrets_text, write_toml_atomically,
};
use lanforge_core::setup::PendingSetup;
use lanforge_crypto::hash_password;
use lanforge_db_core::{DbError, Stores};
use lanforge_types::auth::UserRole;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::ipv6_pd::DelegationRecord;
use pnet::datalink::{NetworkInterface, interfaces};
use pnet::ipnetwork::IpNetwork;
use tracing::{error, info, warn};

use crate::ClientContext;

/// The user setup creates.
const ADMIN: &str = "admin";

impl ClientContext {
    /// What setup needs to know about this machine.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn handle_setup_status(&self) -> Response {
        Response::SetupStatus(Box::new(SetupStatusResponse {
            first_run: self.ctx.get_shared::<PendingSetup>().is_some(),
            has_users: self.has_users().await.unwrap_or(false),
            internet_iface: default_route().map(|(iface, _)| iface),
            interfaces: network_interfaces(),
        }))
    }

    /// The network ports to choose from in the settings.
    #[must_use]
    pub fn network_interfaces(&self) -> NetworkInterfacesResponse {
        NetworkInterfacesResponse {
            lan_iface: self
                .ctx
                .get_status()
                .map(|s| s.lan_iface.clone())
                .unwrap_or_default(),
            interfaces: network_interfaces(),
        }
    }

    async fn has_users(&self) -> Result<bool, Response> {
        let Some(storage) = self.ctx.storage_handle() else {
            return Err(Response::Unavailable {
                error: "Storage service not available".into(),
            });
        };
        storage
            .call(|s: &Stores| s.auth().count_users())
            .await
            .map(|n| n > 0)
            .map_err(|e: DbError| {
                error!("Setup: could not read the users: {e}");
                Response::Unavailable {
                    error: "Could not read the users".into(),
                }
            })
    }

    /// Sets the machine up: writes the configuration derived from the user's choices.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn handle_setup(&self, payload: SetupPayload) -> Response {
        let rejected = |error: String| Response::Rejected { error };
        let Some(pending) = self.ctx.get_shared::<PendingSetup>() else {
            return rejected("Lanforge is already set up on this machine".to_string());
        };
        if self.ctx.is_recovery_mode() {
            return rejected(
                "The database could not be opened, so nothing would be kept: fix it and restart \
                 lanforge before setup"
                    .to_string(),
            );
        }
        let has_users = match self.has_users().await {
            Ok(has_users) => has_users,
            Err(response) => return response,
        };
        let holds_prefix = match self.ctx.storage_handle() {
            Some(storage) => storage
                .call(|s: &Stores| s.db().load_delegation())
                .await
                .is_ok_and(|record: DelegationRecord| record.lease.is_some()),
            None => false,
        };
        match &payload.admin_password {
            Some(p) if p.len() < 8 => {
                return rejected("The password needs at least 8 characters".to_string());
            }
            None if !has_users => return rejected("A password is needed".to_string()),
            _ => {}
        }
        let planned = lan_of(&payload).and_then(|mut lan| {
            // On a machine that only lost its file the address may be lanforge's own.
            lan.has_ipv6 &= !holds_prefix;
            Ok((lan.addr, ConfigFile::from_setup(&payload, lan)?))
        });
        let (lan_ip, config) = match planned {
            Ok(planned) => planned,
            Err(reason) => return rejected(reason),
        };
        let Some(target_path) = self.ctx.config_path() else {
            return Response::Error {
                error: "The configuration file path is not known".to_string(),
            };
        };

        if let Some(password) = &payload.admin_password
            && let Err(response) = self.save_admin(&target_path, password).await
        {
            return response;
        }

        // Everything the daemon must keep goes to disk before the configuration file: that file
        // is what says "set up", so a failure on the way leaves setup open.
        let _ = self.flush_now().await;
        if let Err(e) = write_setup(&target_path, config) {
            error!("Setup: could not write {}: {e}", target_path.display());
            return Response::Error {
                error: format!("Could not write {}: {e}", target_path.display()),
            };
        }
        info!("Setup: configuration written to {}", target_path.display());
        pending.finish();
        Response::Setup(Box::new(SetupResponse { lan_ip }))
    }

    /// Creates `admin`, or gives an existing one the new password (a machine that lost its
    /// configuration file keeps its users).
    async fn save_admin(&self, config_path: &Path, password: &str) -> Result<(), Response> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let password_hash = hash_password(password);
        let failed = |e: &dyn Display| {
            error!("Setup: could not save the administrator: {e}");
            Response::Error {
                error: "Could not save the administrator account".to_string(),
            }
        };
        let Some(storage) = self.ctx.storage_handle() else {
            return Err(failed(&"no storage"));
        };
        let hash = password_hash.clone();
        storage
            .call(move |s: &Stores| {
                s.auth()
                    .create_user(ADMIN, &hash, UserRole::Admin, now)
                    .map(drop)
                    .or_else(|_| {
                        s.auth().update_user_password(ADMIN, &hash, now)?;
                        s.auth().update_user_role(ADMIN, UserRole::Admin, now)
                    })
            })
            .await
            .map_err(|e: DbError| failed(&e))?;

        // The password hash file beside the configuration: the login of last resort when the
        // database does not open.
        let hash_path = config_path.with_file_name("api_password.hash");
        if let Err(e) = write_secrets_text(&hash_path, &format!("{password_hash}\n")) {
            warn!("Setup: could not write {}: {e}", hash_path.display());
        }
        Ok(())
    }
}

/// The machine's ports, the connected physical ones first.
fn network_interfaces() -> Vec<NetworkInterfaceInfo> {
    let mut iface_infos = Vec::new();
    for iface in interfaces() {
        if iface.is_loopback() || iface.name.starts_with("ifb") || iface.name.starts_with("teql") {
            continue;
        }
        iface_infos.push(NetworkInterfaceInfo {
            is_physical: is_physical_interface(&iface.name),
            carrier_up: is_carrier_up(&iface.name) || (iface.is_up() && !iface.ips.is_empty()),
            bus_type: detect_bus_type(&iface.name),
            mac: iface.mac.map(|m| MacAddr::from(m.octets())),
            is_up: iface.is_up(),
            ips: iface.ips.iter().map(ToString::to_string).collect(),
            name: iface.name,
        });
    }

    // Sort so physical interfaces with active links appear first
    iface_infos.sort_by(|a, b| {
        b.carrier_up
            .cmp(&a.carrier_up)
            .then_with(|| b.is_physical.cmp(&a.is_physical))
            .then_with(|| a.name.cmp(&b.name))
    });
    iface_infos
}

/// Writes the secrets, then the configuration without them.
fn write_setup(path: &Path, mut config: ConfigFile) -> Result<(), String> {
    if config.pppoe.enabled {
        if let SecretsState::SetAside(reason) = SecretsFile::load(path) {
            return Err(reason);
        }
        let mut secrets = SecretsFile::default();
        secrets.pppoe.password = Some(mem::take(&mut config.pppoe.password));
        secrets.write(path).map_err(|e| e.to_string())?;
    }
    let toml = config.render_full().map_err(|e| e.to_string())?;
    write_toml_atomically(path, &toml).map_err(|e| e.to_string())
}

/// The home network on the chosen port. Checks that every port named exists: the operating
/// system owns the links and addresses, lanforge creates none of them.
fn lan_of(payload: &SetupPayload) -> Result<SetupLan, String> {
    let all = interfaces();
    let exists = |name: &str| all.iter().any(|i: &NetworkInterface| i.name == name);
    let missing = |name: &str| format!("This machine has no network port {name}");
    if let Some(internet) = payload
        .internet
        .as_ref()
        .filter(|_| payload.parts.share_internet)
    {
        let port = internet.port();
        if !exists(&port) {
            return Err(match internet {
                SetupInternet::Pppoe {
                    interface,
                    vlan_id: Some(id),
                    ..
                } if exists(interface) => {
                    format!("{port} does not exist: create VLAN {id} on {interface} first")
                }
                _ => missing(&port),
            });
        }
    }
    if let Some(ssh) = payload.ssh.as_ref().filter(|ssh| !exists(&ssh.interface)) {
        return Err(missing(&ssh.interface));
    }
    let lan = all
        .iter()
        .find(|i| i.name == payload.lan_iface)
        .ok_or_else(|| missing(&payload.lan_iface))?;
    let v4 = lan
        .ips
        .iter()
        .find_map(|ip| match ip {
            IpNetwork::V4(v4) => Some(*v4),
            IpNetwork::V6(_) => None,
        })
        .ok_or_else(|| {
            format!(
                "{} has no IPv4 address: give it a fixed one first",
                lan.name
            )
        })?;
    Ok(SetupLan {
        addr: v4.ip(),
        prefix: v4.prefix(),
        gateway: default_route()
            .and_then(|(_, gateway)| gateway)
            .filter(|gateway| v4.contains(*gateway)),
        has_ipv6: lan
            .ips
            .iter()
            .any(|ip| matches!(ip.ip(), IpAddr::V6(v6) if v6.segments()[0] & 0xe000 == 0x2000)),
    })
}

/// The port of the IPv4 default route with the lowest metric, and its gateway (none on a
/// point-to-point link).
fn default_route() -> Option<(String, Option<Ipv4Addr>)> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let &[iface, dest, gateway, _flags, _, _, metric, mask, ..] = fields.as_slice() else {
                return None;
            };
            if dest != "00000000" || mask != "00000000" {
                return None;
            }
            // The kernel prints the address as a native-endian number.
            let gateway = u32::from_str_radix(gateway, 16).ok()?.to_ne_bytes();
            let gateway = Some(Ipv4Addr::from(gateway)).filter(|ip| !ip.is_unspecified());
            Some((metric.parse::<u32>().ok()?, iface.to_string(), gateway))
        })
        .min_by_key(|(metric, ..)| *metric)
        .map(|(_, iface, gateway)| (iface, gateway))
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
