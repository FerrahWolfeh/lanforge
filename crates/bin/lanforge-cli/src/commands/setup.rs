use std::io::{Read, stdin};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::{env, fmt, fs, process};

use color_eyre::Result;
use color_eyre::eyre::{bail, eyre};
use colored::Colorize;
use comfy_table::Cell;
use inquire::list_option::ListOption;
use inquire::validator::Validation;
use inquire::{Confirm, CustomUserError, MultiSelect, Password, PasswordDisplayMode, Select, Text};

use lanforge_api::api::{
    NetworkInterfaceInfo, SetupInternet, SetupParts, SetupPayload, SetupSsh, SetupStatusResponse,
};
use lanforge_types::network::dhcp::Dhcpv4Pool;

use crate::client::LanforgeClient;
use crate::output::{Printer, Tone};

mod checks;
mod verify;

#[derive(clap::Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct SetupArgs {
    #[command(subcommand)]
    pub subcommand: Option<SetupSubcommand>,
}

#[derive(clap::Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum SetupSubcommand {
    /// Ask what this machine should do and set it up (default)
    Wizard,
    /// Show whether this machine is set up, and its network ports
    Status,
    /// Set up without questions, from a JSON file
    Apply {
        /// The choices, as JSON (`-` reads standard input)
        file: String,
    },
}

impl SetupArgs {
    pub async fn execute(self, client: &LanforgeClient, printer: &Printer) -> Result<()> {
        match self.subcommand.unwrap_or(SetupSubcommand::Wizard) {
            SetupSubcommand::Wizard => run_wizard(client, printer).await,
            SetupSubcommand::Status => show_setup_status(client, printer).await,
            SetupSubcommand::Apply { file } => apply_setup(client, printer, &file).await,
        }
    }
}

async fn show_setup_status(client: &LanforgeClient, printer: &Printer) -> Result<()> {
    let status = client.system_setup_status().await?;
    if printer.json {
        return printer.print_json(&*status);
    }
    let state = if status.first_run {
        "not set up yet"
    } else {
        "set up"
    };
    printer.title(Tone::Plain, "Setup", state);
    render_interfaces_table(&status, printer);
    Ok(())
}

fn render_interfaces_table(status: &SetupStatusResponse, printer: &Printer) {
    let mut table = printer.new_table();
    table.set_header(vec!["Port", "MAC address", "Type", "Cable", "Addresses"]);
    for iface in &status.interfaces {
        table.add_row(vec![
            Cell::new(&iface.name),
            Cell::new(iface.mac.map_or_else(|| "-".to_string(), |m| m.to_string())),
            Cell::new(&iface.bus_type),
            Cell::new(cable(iface)),
            Cell::new(if iface.ips.is_empty() {
                "-".to_string()
            } else {
                iface.ips.join(", ")
            }),
        ]);
    }
    println!("{table}");
}

const fn cable(iface: &NetworkInterfaceInfo) -> &'static str {
    if iface.carrier_up {
        "cable connected"
    } else {
        "no cable"
    }
}

/// The IPv4 address and prefix length of a port.
fn ipv4_of(iface: &NetworkInterfaceInfo) -> Option<(Ipv4Addr, u8)> {
    iface.ips.iter().find_map(|cidr| {
        let (addr, prefix) = cidr.split_once('/')?;
        Some((addr.parse().ok()?, prefix.parse().ok()?))
    })
}

/// A part of lanforge the user can pick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    ShareInternet,
    Firewall,
    Addresses,
    Dns,
    Adblock,
}

impl Part {
    const ALL: [Self; 5] = [
        Self::ShareInternet,
        Self::Firewall,
        Self::Addresses,
        Self::Dns,
        Self::Adblock,
    ];
}

impl Part {
    const fn name(self) -> &'static str {
        match self {
            Self::ShareInternet => "Share the internet",
            Self::Firewall => "Firewall",
            Self::Addresses => "Give out addresses",
            Self::Dns => "DNS",
            Self::Adblock => "Block ads and trackers",
        }
    }
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::ShareInternet => "connect your home to your ISP",
            Self::Firewall => "block unwanted access from the internet",
            Self::Addresses => "devices join the network by themselves",
            Self::Dns => "find sites, and your devices by name",
            Self::Adblock => "for every device in the house (uses DNS)",
        };
        write!(f, "{:<24}{what}", self.name())
    }
}

/// A port in a list of choices.
struct PortChoice {
    name: String,
    label: String,
}

impl fmt::Display for PortChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// The ports a person can plug a cable into; every port where there is none (containers).
fn ports(status: &SetupStatusResponse) -> Vec<&NetworkInterfaceInfo> {
    let physical: Vec<_> = status.interfaces.iter().filter(|i| i.is_physical).collect();
    if physical.is_empty() {
        status.interfaces.iter().collect()
    } else {
        physical
    }
}

fn ask_port(
    question: &str,
    status: &SetupStatusResponse,
    ssh: Option<&SetupSsh>,
    not: Option<&str>,
) -> Result<String> {
    let mut candidates: Vec<_> = ports(status)
        .into_iter()
        .filter(|i| Some(i.name.as_str()) != not)
        .collect();
    let brings_internet =
        |i: &NetworkInterfaceInfo| status.internet_iface.as_ref() == Some(&i.name);
    let carries_ssh = |i: &NetworkInterfaceInfo| ssh.is_some_and(|s| s.interface == i.name);
    // The likely answer first: connected, with an address, and not in use for something else.
    candidates.sort_by_key(|i| {
        (
            brings_internet(i),
            carries_ssh(i),
            !i.carrier_up,
            ipv4_of(i).is_none(),
        )
    });
    let choices: Vec<_> = candidates
        .into_iter()
        .map(|i| {
            let addr = ipv4_of(i).map_or_else(String::new, |(addr, _)| addr.to_string());
            let mut label = format!("{:<12}{:<17}{addr:<17}", i.name, cable(i));
            if brings_internet(i) {
                label.push_str("has internet  ");
            }
            if carries_ssh(i) {
                label.push_str("you are connected through this one");
            }
            PortChoice {
                name: i.name.clone(),
                label: label.trim_end().to_string(),
            }
        })
        .collect();
    if choices.is_empty() {
        bail!("This machine has no other network port");
    }
    Ok(Select::new(question, choices)
        .with_formatter(&|choice| choice.value.name.clone())
        .prompt()?
        .name)
}

fn ask_parts(two_ports: bool) -> Result<SetupParts> {
    // With one port something else is the router, and it already gives out addresses.
    let options: Vec<Part> = Part::ALL
        .into_iter()
        .filter(|p| two_ports || !matches!(p, Part::ShareInternet | Part::Firewall))
        .collect();
    let on: Vec<usize> = (0..options.len())
        .filter(|&i| two_ports || options[i] != Part::Addresses)
        .collect();
    if !two_ports {
        println!(
            "Sharing the internet and the firewall need two network ports; this machine has one.\n"
        );
    }
    let picked = MultiSelect::new("What should it do on this machine?", options)
        .with_default(&on)
        .with_help_message(
            "Space: on/off   Enter: continue   You can change this later in the panel",
        )
        .with_validator(
            |picked: &[ListOption<&Part>]| -> Result<_, CustomUserError> {
                Ok(if picked.is_empty() {
                    Validation::Invalid("Choose at least one".into())
                } else {
                    Validation::Valid
                })
            },
        )
        .with_formatter(&|picked| {
            let names: Vec<_> = picked.iter().map(|p| p.value.name()).collect();
            names.join(", ")
        })
        .prompt()?;
    let has = |part| picked.contains(&part);
    Ok(SetupParts {
        share_internet: has(Part::ShareInternet),
        firewall: has(Part::Firewall),
        addresses: has(Part::Addresses),
        dns: has(Part::Dns) || has(Part::Adblock),
        adblock: has(Part::Adblock),
    })
}

fn ask_internet(
    status: &SetupStatusResponse,
    ssh: Option<&SetupSsh>,
    lan: &str,
) -> Result<SetupInternet> {
    let working = status.internet_iface.as_deref().filter(|i| *i != lan);
    let pppoe = "My ISP gave me a username and password (PPPoE)".to_string();
    let by_os = working.map_or_else(
        || "Another way: this machine gets it by itself on another port".to_string(),
        |iface| format!("Already working on {iface}"),
    );
    let picked =
        Select::new("How does the internet arrive?", vec![by_os, pppoe.clone()]).prompt()?;
    if picked != pppoe {
        let interface = match working {
            Some(iface) => iface.to_string(),
            None => ask_port("Which port does it arrive on?", status, ssh, Some(lan))?,
        };
        return Ok(SetupInternet::Os { interface });
    }
    let interface = ask_port(
        "Which port is connected to the ISP's equipment?",
        status,
        ssh,
        Some(lan),
    )?;
    let username = Text::new("Username:").prompt()?.trim().to_string();
    let password = Password::new("Password:")
        .with_display_mode(PasswordDisplayMode::Masked)
        .without_confirmation()
        .prompt()?;
    let vlan =
        Text::new("Does your ISP require a VLAN number? (Enter if you do not know)").prompt()?;
    let vlan_id = match vlan.trim() {
        "" => None,
        number => Some(
            number
                .parse::<u16>()
                .ok()
                .filter(|id| (1..=4094).contains(id))
                .ok_or_else(|| eyre!("A VLAN number goes from 1 to 4094"))?,
        ),
    };
    Ok(SetupInternet::Pppoe {
        interface,
        username,
        password,
        vlan_id,
    })
}

/// The daemon's answer, starting it first when it is not running: right after the package is
/// installed nothing did yet.
async fn start_and_ask(client: &LanforgeClient) -> Result<Box<SetupStatusResponse>> {
    let error = match client.system_setup_status().await {
        Ok(status) => return Ok(status),
        Err(error) => error,
    };
    if !is_root() {
        return Err(error.wrap_err("Run it as root: `sudo lanforge setup`"));
    }
    if checks::is_active("lanforge") || !systemctl(&["enable", "--now", "lanforge"]) {
        return Err(error);
    }
    client.system_setup_status().await
}

fn is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|me| me.uid() == 0)
}

fn systemctl(args: &[&str]) -> bool {
    process::Command::new("systemctl")
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

async fn run_wizard(client: &LanforgeClient, printer: &Printer) -> Result<()> {
    let mut status = start_and_ask(client).await?;
    if !status.first_run {
        printer.info("Lanforge is already set up on this machine.");
        println!("Change settings in the web panel or with `lanforge --help`.");
        return Ok(());
    }
    let ssh = ssh_session(&status);

    println!("{}", "Welcome to lanforge.".bold());
    println!("It can run your whole home network, or only the parts you want.\n");
    let parts = ask_parts(ports(&status).len() > 1)?;
    checks::wait_until_ready(parts)?;

    let (lan_iface, internet, open_ssh) = loop {
        let question = if parts.share_internet {
            "Which port goes to your home network?"
        } else {
            "Which port is connected to your network?"
        };
        let lan = ask_port(question, &status, ssh.as_ref(), None)?;
        while !status
            .interfaces
            .iter()
            .any(|i| i.name == lan && ipv4_of(i).is_some())
        {
            println!();
            checks::no_address(&lan, &status).print();
            checks::wait_for_enter()?;
            status = client.system_setup_status().await?;
        }
        let internet = if parts.share_internet {
            Some(ask_internet(&status, ssh.as_ref(), &lan)?)
        } else {
            None
        };
        if let Some(SetupInternet::Pppoe {
            interface, vlan_id, ..
        }) = &internet
        {
            status = prepare_pppoe_port(client, status, interface, *vlan_id).await?;
        }
        let through_internet = ssh.as_ref().is_some_and(|ssh| {
            parts.firewall
                && internet.as_ref().map(SetupInternet::port).as_ref() == Some(&ssh.interface)
        });
        if !through_internet || keep_ssh_from_internet(ssh.as_ref())? {
            break (lan, internet, ssh.filter(|_| parts.firewall));
        }
    };

    let admin_password = if status.has_users {
        None
    } else {
        Some(ask_admin_password()?)
    };
    let payload = SetupPayload {
        parts,
        lan_iface,
        internet,
        admin_password,
        ssh: open_ssh,
    };
    print_summary(&payload, &status);
    if checks::address_may_change(&payload.lan_iface) {
        printer.warning(&format!(
            "The address of {} comes from another router and may change. Reserve it there, or \
             give this machine a fixed one.",
            payload.lan_iface
        ));
    }
    if !printer.yes && !Confirm::new("Apply?").with_default(true).prompt()? {
        printer.info("Nothing was changed.");
        return Ok(());
    }

    apply_and_verify(client, printer, payload).await
}

/// Applies the choices and stays until it is clear what works.
async fn apply_and_verify(
    client: &LanforgeClient,
    printer: &Printer,
    payload: SetupPayload,
) -> Result<()> {
    let parts = payload.parts;
    let done = client.system_setup(payload.clone()).await?;
    println!();
    printer.success("Settings saved in /etc/lanforge/lanforge.toml");
    // Started by hand, it would be gone after the next boot.
    if is_root() && checks::is_active("lanforge") && !systemctl(&["is-enabled", "-q", "lanforge"]) {
        systemctl(&["enable", "-q", "lanforge"]);
    }
    let works = verify::run(client, &payload, done.lan_ip).await?;

    println!();
    if works {
        println!("{}", "Done.".bold());
    } else {
        println!(
            "Not everything works yet. Lanforge keeps trying: `lanforge status` shows how it goes."
        );
    }
    if verify::has_panel(done.lan_ip).await {
        println!("Open http://{}:8088 and log in as admin.", done.lan_ip);
    }
    if !parts.addresses && parts.dns {
        println!(
            "One step left: on your router, set the DNS server to {}.\n\
             Until then your devices do not use lanforge.",
            done.lan_ip
        );
    }
    if parts.addresses {
        println!("Devices already connected may need to reconnect to get a new address.");
    }
    Ok(())
}

/// Waits until the system leaves the port to `PPPoE` and has the ISP's VLAN on it.
async fn prepare_pppoe_port(
    client: &LanforgeClient,
    mut status: Box<SetupStatusResponse>,
    port: &str,
    vlan_id: Option<u16>,
) -> Result<Box<SetupStatusResponse>> {
    while let Some(problem) = checks::dhcp_on_pppoe_port(port) {
        println!();
        problem.print();
        checks::wait_for_enter()?;
    }
    while let Some(id) = vlan_id
        && !status
            .interfaces
            .iter()
            .any(|i| i.name == format!("{port}.{id}"))
    {
        println!();
        checks::no_vlan(port, id).print();
        checks::wait_for_enter()?;
        status = client.system_setup_status().await?;
    }
    Ok(status)
}

/// The firewall closes the internet port. Whether to go on and leave SSH open there.
fn keep_ssh_from_internet(ssh: Option<&SetupSsh>) -> Result<bool> {
    let port = ssh.map_or("", |s| s.interface.as_str());
    println!(
        "\nYou are connected through {port}, the port you chose for the internet.\n\
         SSH from the internet is normally blocked, and this connection would drop."
    );
    let back = "Go back and choose another port".to_string();
    let keep = format!("Keep SSH open on {port} (anyone on the internet can try to log in)");
    Ok(Select::new("What now?", vec![back, keep.clone()]).prompt()? == keep)
}

fn print_summary(payload: &SetupPayload, status: &SetupStatusResponse) {
    let parts = payload.parts;
    let off = || "off".to_string();
    let line = |name: &str, value: String| println!("  {name:<20}{value}");
    println!("\n{}", "Ready to apply:".bold());
    line("Home network", payload.lan_iface.clone());
    line(
        "Share the internet",
        payload.internet.as_ref().map_or_else(off, |i| match i {
            SetupInternet::Os { interface } => format!("from {interface}"),
            SetupInternet::Pppoe { username, .. } => format!("from {} as {username}", i.port()),
        }),
    );
    line(
        "Firewall",
        match &payload.ssh {
            _ if !parts.firewall => off(),
            Some(ssh) if ssh.interface != payload.lan_iface => format!(
                "on; SSH on {} stays open, everything else outside {} is blocked",
                ssh.interface, payload.lan_iface
            ),
            _ => format!("on; only {} can reach this machine", payload.lan_iface),
        },
    );
    let range = status
        .interfaces
        .iter()
        .find(|i| i.name == payload.lan_iface)
        .and_then(ipv4_of)
        .and_then(|(addr, prefix)| Dhcpv4Pool::default_range(addr, prefix));
    line(
        "Give out addresses",
        match range {
            _ if !parts.addresses => off(),
            Some((start, end)) => format!("{start} to {end}"),
            None => "on".to_string(),
        },
    );
    line(
        "DNS",
        match (parts.dns, parts.adblock) {
            (false, _) => off(),
            (true, false) => "on".to_string(),
            (true, true) => "on, blocking ads and trackers".to_string(),
        },
    );
    println!();
}

async fn apply_setup(client: &LanforgeClient, printer: &Printer, file: &str) -> Result<()> {
    start_and_ask(client).await?;
    let text = if file == "-" {
        let mut text = String::new();
        stdin().read_to_string(&mut text)?;
        text
    } else {
        fs::read_to_string(file).map_err(|e| eyre!("Cannot read {file}: {e}"))?
    };
    let payload: SetupPayload =
        serde_json::from_str(&text).map_err(|e| eyre!("{file} is not a valid setup: {e}"))?;
    let parts = payload.parts;
    let done = client.system_setup(payload).await?;
    if printer.json {
        return printer.print_json(&*done);
    }
    printer.success("Settings saved; the services are starting");
    for problem in checks::run(parts).into_iter().filter_map(Result::err) {
        problem.print();
    }
    Ok(())
}

fn ask_admin_password() -> Result<String> {
    loop {
        let password = Password::new("Choose a password for the web panel (user: admin):")
            .with_display_mode(PasswordDisplayMode::Masked)
            .without_confirmation()
            .prompt()?;
        if password.len() < 8 {
            println!("It needs at least 8 characters.");
            continue;
        }
        let again = Password::new("Repeat it:")
            .with_display_mode(PasswordDisplayMode::Masked)
            .without_confirmation()
            .prompt()?;
        if password == again {
            return Ok(password);
        }
        println!("They are not the same. Try again.");
    }
}

/// The SSH session this command runs in, by the port it arrives on.
fn ssh_session(status: &SetupStatusResponse) -> Option<SetupSsh> {
    // sudo drops the variable: look for it in the processes above this one.
    let connection = env::var("SSH_CONNECTION").ok().or_else(|| {
        let mut pid = process::id();
        while pid > 1 {
            let environ = fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
            let found = environ
                .split(|b| *b == 0)
                .find_map(|var| var.strip_prefix(b"SSH_CONNECTION="));
            if let Some(value) = found {
                return Some(String::from_utf8_lossy(value).into_owned());
            }
            pid = parent_of(pid)?;
        }
        None
    })?;
    let (addr, port) = ssh_server(&connection)?;
    let interface = status.interfaces.iter().find(|i| {
        i.ips
            .iter()
            .filter_map(|cidr| cidr.split('/').next()?.parse::<IpAddr>().ok())
            .any(|ip| ip == addr)
    })?;
    Some(SetupSsh {
        interface: interface.name.clone(),
        port,
    })
}

/// The server side of `SSH_CONNECTION` ("client port server port").
fn ssh_server(connection: &str) -> Option<(IpAddr, u16)> {
    let mut fields = connection.split_whitespace().skip(2);
    let addr = fields.next()?;
    // A link-local address carries its zone (`fe80::1%lan0`), an IPv4 one may come mapped.
    let addr: IpAddr = addr.split('%').next()?.parse().ok()?;
    Some((addr.to_canonical(), fields.next()?.parse().ok()?))
}

fn parent_of(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}
