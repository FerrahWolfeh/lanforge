//! What this machine needs before lanforge can run the chosen parts. Every problem comes with the
//! commands that solve it; setup only shows them, since the system belongs to the user.

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::Ipv4Addr;
use std::process::Command;

use color_eyre::Result;
use colored::Colorize;

use lanforge_api::api::{SetupParts, SetupStatusResponse};

use super::ipv4_of;

pub const NETWORK_GUIDE: &str =
    "https://github.com/FerrahWolfeh/lanforge/blob/main/docs/NETWORK_MANAGERS.md";

/// Something the user has to solve.
pub struct Problem {
    pub what: String,
    /// What to run, in order. Empty when no command is safe to suggest.
    pub commands: Vec<String>,
}

impl Problem {
    fn new(what: impl Into<String>, commands: &[&str]) -> Self {
        Self {
            what: what.into(),
            commands: commands.iter().map(ToString::to_string).collect(),
        }
    }

    pub fn print(&self) {
        println!("  {} {}", "✗".red().bold(), self.what);
        for command in &self.commands {
            println!("      {}", command.cyan());
        }
    }
}

/// The system checks the chosen parts need: what is fine, and what is not.
pub fn run(parts: SetupParts) -> Vec<Result<&'static str, Problem>> {
    let mut checks = Vec::new();
    // First, while the machine surely still resolves names: this one downloads.
    if parts.share_internet || parts.firewall {
        checks.push(nftables());
    }
    if parts.dns {
        checks.push(port_53());
    }
    if parts.firewall {
        checks.push(other_firewall());
    }
    if parts.share_internet {
        checks.push(forwarding());
    }
    checks
}

/// Shows the checks until everything passes.
pub fn wait_until_ready(parts: SetupParts) -> Result<()> {
    loop {
        println!("\nChecking this machine...");
        let mut ready = true;
        for check in run(parts) {
            match check {
                Ok(fine) => println!("  {} {fine}", "✓".green().bold()),
                Err(problem) => {
                    ready = false;
                    problem.print();
                }
            }
        }
        if ready {
            println!();
            return Ok(());
        }
        wait_for_enter()?;
    }
}

/// Waits while the user solves what was just shown.
pub fn wait_for_enter() -> Result<()> {
    print!("\nRun this in another terminal, then press Enter to check again (Ctrl+C to leave): ");
    io::stdout().flush()?;
    if io::stdin().lock().read_line(&mut String::new())? == 0 {
        color_eyre::eyre::bail!("Nothing was changed: solve the above and run setup again");
    }
    Ok(())
}

fn nftables() -> Result<&'static str, Problem> {
    if Command::new("nft").arg("--version").output().is_ok() {
        return Ok("nftables is installed");
    }
    let install = [
        ("dnf", "sudo dnf install nftables"),
        ("apt-get", "sudo apt-get install nftables"),
        ("pacman", "sudo pacman -S nftables"),
        ("zypper", "sudo zypper install nftables"),
    ]
    .into_iter()
    .find(|(tool, _)| Command::new(tool).arg("--version").output().is_ok())
    .map(|(_, command)| command);
    Err(Problem::new(
        "nftables is not installed",
        install.as_slice(),
    ))
}

fn port_53() -> Result<&'static str, Problem> {
    let mut inodes = HashSet::new();
    for (table, listening) in [("udp", "07"), ("udp6", "07"), ("tcp", "0A"), ("tcp6", "0A")] {
        let text = fs::read_to_string(format!("/proc/net/{table}")).unwrap_or_default();
        inodes.extend(listeners(&text, 53, listening));
    }
    if inodes.is_empty() {
        return Ok("Port 53 is free");
    }
    let Some((program, unit)) = owner_of(&inodes) else {
        return Err(Problem::new("Port 53 is in use by another program", &[]));
    };
    if unit.as_deref() == Some("systemd-resolved.service") {
        let mut problem = Problem::new(
            "Port 53 is in use by systemd-resolved",
            &[
                "sudo mkdir -p /etc/systemd/resolved.conf.d",
                "printf '[Resolve]\\nDNSStubListener=no\\n' | sudo tee /etc/systemd/resolved.conf.d/lanforge.conf",
            ],
        );
        // Otherwise this machine itself would keep asking the listener that is gone.
        if fs::read_link("/etc/resolv.conf").is_ok_and(|to| to.ends_with("stub-resolv.conf")) {
            problem
                .commands
                .push("sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf".to_string());
        }
        problem
            .commands
            .push("sudo systemctl restart systemd-resolved".to_string());
        return Err(problem);
    }
    let what = format!("Port 53 is in use by {program}");
    // Only a unit that is the DNS server itself: a dnsmasq may belong to libvirt or a container.
    let stop = unit
        .filter(|unit| unit.strip_suffix(".service") == Some(program.as_str()))
        .map(|unit| format!("sudo systemctl disable --now {unit}"));
    Err(Problem {
        what,
        commands: stop.into_iter().collect(),
    })
}

/// The socket inodes bound to `port` in a `/proc/net/{tcp,udp}` table.
fn listeners(table: &str, port: u16, state: &str) -> Vec<u64> {
    let port = format!("{port:04X}");
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let bound = fields.next()?.rsplit(':').next()? == port;
            let listening = fields.nth(1)? == state;
            fields.nth(5)?.parse().ok().filter(|_| bound && listening)
        })
        .collect()
}

/// The program holding one of the sockets, and its systemd unit. Needs root.
fn owner_of(inodes: &HashSet<u64>) -> Option<(String, Option<String>)> {
    let sockets: HashSet<String> = inodes.iter().map(|i| format!("socket:[{i}]")).collect();
    let pid = fs::read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
        fs::read_dir(entry.path().join("fd"))
            .ok()?
            .flatten()
            .filter_map(|fd| fs::read_link(fd.path()).ok())
            .any(|to| to.to_str().is_some_and(|to| sockets.contains(to)))
            .then_some(pid)
    })?;
    let program = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    let unit = cgroup
        .trim()
        .rsplit('/')
        .next()
        .filter(|unit| unit.ends_with(".service"))
        .map(ToString::to_string);
    Some((program.trim().to_string(), unit))
}

/// The program that asks the ISP for IPv6 on `port` itself. It holds the `DHCPv6` client port on the
/// link's own address, so the kernel hands it every answer: lanforge's client would hear nothing.
pub fn ipv6_client_on(port: &str) -> Option<String> {
    let addresses = fs::read_to_string("/proc/net/if_inet6").ok()?;
    let sockets = fs::read_to_string("/proc/net/udp6").ok()?;
    let inodes: HashSet<u64> = addresses
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            (fields.next_back()? == port).then(|| on_address(&sockets, address))
        })
        .flat_map(|held| listeners(&held, 546, "07"))
        .collect();
    (!inodes.is_empty()).then(|| {
        owner_of(&inodes).map_or_else(|| "another program".to_string(), |(program, _)| program)
    })
}

/// The lines of a `/proc/net/udp6` table bound to `address`, given as in `/proc/net/if_inet6`: that
/// one is in network order, the table has each 32-bit word in the machine's.
fn on_address(table: &str, address: &str) -> String {
    let words: Option<String> = (0..4)
        .map(|i| {
            let word = u32::from_str_radix(address.get(i * 8..i * 8 + 8)?, 16).ok()?;
            Some(format!("{:08X}", u32::from_ne_bytes(word.to_be_bytes())))
        })
        .collect();
    let Some(words) = words else {
        return String::new();
    };
    table
        .lines()
        .filter(|l| {
            l.split_whitespace()
                .nth(1)
                .is_some_and(|a| a.starts_with(&words))
        })
        .fold(String::new(), |text, l| text + l + "\n")
}

fn other_firewall() -> Result<&'static str, Problem> {
    if is_active("firewalld") {
        return Err(Problem::new(
            "firewalld is active and would block lanforge",
            &["sudo systemctl disable --now firewalld"],
        ));
    }
    let ufw = fs::read_to_string("/etc/ufw/ufw.conf").unwrap_or_default();
    if ufw.lines().any(|l| l.trim() == "ENABLED=yes") {
        return Err(Problem::new(
            "ufw is active and would block lanforge",
            &["sudo ufw disable"],
        ));
    }
    Ok("No other firewall is active")
}

fn forwarding() -> Result<&'static str, Problem> {
    let off = |path: &str| fs::read_to_string(path).is_ok_and(|v| v.trim() == "0");
    if off("/proc/sys/net/ipv4/ip_forward") || off("/proc/sys/net/ipv6/conf/all/forwarding") {
        return Err(Problem::new(
            "This machine does not pass traffic from one port to another",
            &[
                "printf 'net.ipv4.ip_forward=1\\nnet.ipv6.conf.all.forwarding=1\\n' | sudo tee /etc/sysctl.d/90-lanforge.conf",
                "sudo sysctl -p /etc/sysctl.d/90-lanforge.conf",
            ],
        ));
    }
    Ok("This machine may pass traffic from one port to another")
}

pub fn is_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

/// Who configures the network ports.
enum Manager {
    Nm,
    Networkd,
    Unknown,
}

fn manager_of(port: &str) -> Manager {
    let state = Command::new("nmcli")
        .args(["-g", "GENERAL.STATE", "device", "show", port])
        .output();
    // "10 (unmanaged)": NetworkManager runs, but leaves this port to someone else.
    if state.is_ok_and(|o| o.status.success() && !o.stdout.starts_with(b"10 ")) {
        Manager::Nm
    } else if is_active("systemd-networkd") {
        Manager::Networkd
    } else {
        Manager::Unknown
    }
}

/// The home port has no IPv4 address yet.
pub fn no_address(port: &str, status: &SetupStatusResponse) -> Problem {
    let addr = free_address(status);
    let commands = match manager_of(port) {
        Manager::Nm => vec![
            format!(
                "sudo nmcli con add con-name lanforge-lan type ethernet ifname {port} ipv4.method manual ipv4.addresses {addr}/24 ipv4.never-default yes"
            ),
            "sudo nmcli con up lanforge-lan".to_string(),
        ],
        Manager::Networkd => vec![
            format!(
                "printf '[Match]\\nName={port}\\n[Network]\\nAddress={addr}/24\\nIPv6AcceptRA=no\\nConfigureWithoutCarrier=yes\\n' | sudo tee /etc/systemd/network/05-lanforge-lan.network"
            ),
            "sudo networkctl reload".to_string(),
        ],
        Manager::Unknown => Vec::new(),
    };
    let what = format!("{port} has no fixed address yet, and your home network needs one");
    if commands.is_empty() {
        let by_hand = format!(
            "{what}.\n    Give it {addr}/24 in your system's network settings ({NETWORK_GUIDE})"
        );
        return Problem::new(by_hand, &[]);
    }
    Problem { what, commands }
}

/// `NetworkManager` asks for an address on the `PPPoE` port, where nobody answers: every boot would
/// wait a minute for it, SSH included.
pub fn dhcp_on_pppoe_port(port: &str) -> Option<Problem> {
    let Manager::Nm = manager_of(port) else {
        return None;
    };
    let nmcli = |args: &[&str]| {
        let out = Command::new("nmcli").args(args).output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let profile = nmcli(&["-g", "GENERAL.CON-UUID", "device", "show", port]).unwrap_or_default();
    if !profile.is_empty()
        && nmcli(&["-g", "ipv4.method", "con", "show", &profile]).as_deref() == Some("disabled")
    {
        return None;
    }
    let add = format!(
        "sudo nmcli con add con-name lanforge-wan type ethernet ifname {port} ipv4.method disabled ipv6.method disabled"
    );
    Some(Problem::new(
        format!("{port} waits for an address that never comes with PPPoE, which delays every boot"),
        &[&add, "sudo nmcli con up lanforge-wan"],
    ))
}

/// The ISP's VLAN `id` has no port on this machine yet.
pub fn no_vlan(port: &str, id: u16) -> Problem {
    let what = format!("VLAN {id} does not exist on {port} yet");
    match manager_of(port) {
        Manager::Nm => Problem {
            what,
            commands: vec![format!(
                "sudo nmcli con add con-name lanforge-vlan type vlan ifname {port}.{id} dev {port} id {id} ipv4.method disabled ipv6.method disabled"
            )],
        },
        _ => Problem {
            what: format!("{what}.\n    Create {port}.{id} as described in {NETWORK_GUIDE}"),
            commands: Vec::new(),
        },
    }
}

/// The router address of a /24 no other port of this machine uses.
fn free_address(status: &SetupStatusResponse) -> Ipv4Addr {
    let taken = |candidate: Ipv4Addr| {
        status
            .interfaces
            .iter()
            .filter_map(ipv4_of)
            .any(|(a, len)| {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(len.min(24)))
                    .unwrap_or(0);
                u32::from(a) & mask == u32::from(candidate) & mask
            })
    };
    // Not 192.168.0.x or 192.168.1.x: the ISP's equipment usually sits there.
    (50..=250)
        .step_by(10)
        .map(|n| Ipv4Addr::new(192, 168, n, 1))
        .find(|a| !taken(*a))
        .unwrap_or(Ipv4Addr::new(10, 77, 0, 1))
}

/// Whether the port's address came from another router's DHCP, so it may change.
pub fn address_may_change(port: &str) -> bool {
    Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", port, "dynamic"])
        .output()
        .is_ok_and(|o| !o.stdout.trim_ascii().is_empty())
}

#[cfg(test)]
mod tests {
    use lanforge_api::api::NetworkInterfaceInfo;

    use super::*;

    /// `/proc/net` lines from a Fedora machine: systemd-resolved on 127.0.0.53:53, a client's
    /// connection *to* port 53 and an established one *from* it, which hold nothing.
    #[test]
    fn only_a_listener_on_the_port_counts() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            \x20 0: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   193        0 8123 1 0 100 0 0 10 0\n\
            \x20 1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9001 1 0 100 0 0 10 0\n\
            \x20 2: 0F02000A:A1B2 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 9002 1 0 100 0 0 10 0\n\
            \x20 3: 3500007F:0035 0100007F:A1B2 01 00000000:00000000 00:00000000 00000000   193        0 9003 1 0 100 0 0 10 0\n";
        assert_eq!(listeners(table, 53, "0A"), [8123]);
    }

    /// `/proc/net/udp6` with `NetworkManager` as the `DHCPv6` client of one port and lanforge's own
    /// client, which listens on any address.
    #[cfg(target_endian = "little")]
    #[test]
    fn a_dhcpv6_client_is_found_by_the_address_it_holds() {
        let table = "  sl  local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            \x20 1: 000080FE00000000FF005450110200FE:0222 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 8123 2 0 0\n\
            \x20 2: 00000000000000000000000000000000:0222 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9001 2 0 0\n";
        let held = |address| listeners(&on_address(table, address), 546, "07");
        assert_eq!(held("fe80000000000000505400fffe000211"), [8123]);
        assert_eq!(held("fe80000000000000505400fffe000212"), [0; 0]);
    }

    #[test]
    fn the_suggested_network_is_not_one_the_machine_is_on() {
        let on = |ips: &[&str]| SetupStatusResponse {
            first_run: true,
            has_users: false,
            internet_iface: None,
            interfaces: ips
                .iter()
                .map(|ip| NetworkInterfaceInfo {
                    name: "eth0".to_string(),
                    mac: None,
                    ips: vec![(*ip).to_string()],
                    is_up: true,
                    is_physical: true,
                    carrier_up: true,
                    bus_type: String::new(),
                })
                .collect(),
        };
        let suggested = |ips: &[&str]| free_address(&on(ips)).to_string();
        assert_eq!(suggested(&["10.0.0.2/24"]), "192.168.50.1");
        // The second one covers 192.168.60.x too.
        assert_eq!(
            suggested(&["192.168.50.7/28", "192.168.61.9/22"]),
            "192.168.70.1"
        );
        assert_eq!(suggested(&["192.168.7.7/16"]), "10.77.0.1");
    }
}
