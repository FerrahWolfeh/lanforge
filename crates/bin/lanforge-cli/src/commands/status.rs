use color_eyre::Result;
use colored::Colorize;
use std::fmt::Display;

use crate::client::LanforgeClient;
use crate::client::build_check::describe;
use crate::output::{Printer, format_bytes, format_duration_secs};
use lanforge_api::api::{MemoryResponse, StatusResponse};
use lanforge_types::build::BuildInfo;
use lanforge_types::system::{ServiceBanner, ServiceId, ServiceState};

#[derive(clap::Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusArgs {
    /// Show where the daemon's memory goes instead of the overview
    #[arg(long)]
    pub memory: bool,
}

impl StatusArgs {
    pub async fn execute(self, client: &LanforgeClient, printer: &Printer) -> Result<()> {
        if self.memory {
            let memory = client.memory().await?;
            if printer.json {
                return printer.print_json(&memory);
            }
            render_memory(&memory, printer);
            return Ok(());
        }
        let status = client.status().await?;

        if printer.json {
            return printer.print_json(&status);
        }

        render_status_dashboard(&status, printer);
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
pub fn render_status_dashboard(status: &StatusResponse, printer: &Printer) {
    println!();
    let symbol = if printer.ascii { "==" } else { "◆" };
    println!(
        " {} {} v{}  {}",
        symbol.cyan().bold(),
        "LANFORGE GATEWAY".bold().white(),
        BuildInfo::parse(&status.version)
            .map_or_else(|| status.version.clone(), |b| describe(&b))
            .bold()
            .cyan(),
        format!("(uptime: {})", format_duration_secs(status.uptime_secs)).dimmed()
    );

    // 1. System & Resources
    print_section_title("System", printer);
    print_kv(
        "Memory",
        format_bytes(status.resources.memory_rss_bytes),
        Some(format!(
            "Virtual: {}",
            format_bytes(status.resources.memory_vms_bytes)
        )),
    );
    print_kv(
        "Database",
        format!("{} (redb)", format_bytes(status.db.size_bytes)),
        Some(format!(
            "last flush: {}s ago · {}",
            status.db.last_flush_secs_ago, status.db.path
        )),
    );
    print_kv(
        "Connected",
        format!("{} online", status.devices.online),
        Some(format!(
            "{} total ({} static, {} dynamic)",
            status.devices.total,
            // `managed_cli` is a subset of `static_toml`.
            status.devices.static_toml,
            status.devices.dynamic
        )),
    );

    // 2. Network Interfaces
    print_section_title("Network", printer);
    let (wan_target, wan_desc) = resolve_wan_info(status);
    print_kv("WAN", wan_target, Some(wan_desc));

    let ipv4_desc = match (status.network.lan_ipv4, status.network.lan_ipv4_cidr) {
        (Some(ip), Some(cidr)) => format!("{ip}/{cidr}"),
        (Some(ip), None) => ip.to_string(),
        _ => "none".to_string(),
    };
    print_kv(
        "LAN",
        ipv4_desc,
        Some(format!("({})", status.network.lan_iface)),
    );

    if let Some(gua) = status.network.gua {
        print_kv("IPv6 GUA", gua.to_string(), None::<String>);
    }
    if let Some(ula) = status.network.ula {
        print_kv("IPv6 ULA", ula.to_string(), None::<String>);
    }

    // 3. Services Overview
    print_section_title("Services", printer);
    let banners = &status.service_banners;

    if banners.is_empty() {
        // Fallback when service_banners is empty
        println!("    No service banners reported by daemon.");
    } else {
        // Render each banner with a status bullet and clean one-line summary
        for banner in banners {
            let dot = printer.service_dot(banner.state.as_str());
            let summary = banner_line(banner);
            let uptime_str = if banner.state.as_str() == "inactive" || banner.uptime_secs == 0 {
                String::new()
            } else {
                format_duration_secs(banner.uptime_secs)
            };

            if uptime_str.is_empty() {
                println!(
                    "    {dot} {:<28} {}",
                    banner.name.white().bold(),
                    summary.dimmed()
                );
            } else {
                println!(
                    "    {dot} {:<28} {}  {}",
                    banner.name.white().bold(),
                    summary,
                    format!("({uptime_str})").dimmed()
                );
            }
        }
    }

    println!();
}

/// `lanforge status --memory`.
pub fn render_memory(memory: &MemoryResponse, printer: &Printer) {
    const WIDTH: usize = 24;
    print_section_title("Memory", printer);
    print_kv_in(
        WIDTH,
        "Resident",
        format_bytes(memory.rss_bytes),
        Some(format!(
            "anonymous {} · file {} (binary and lists, reclaimable)",
            format_bytes(memory.anon_bytes),
            format_bytes(memory.file_bytes)
        )),
    );
    if let Some(heap) = &memory.heap {
        print_kv_in(
            WIDTH,
            "Heap",
            format!("{} in use", format_bytes(heap.in_use_bytes)),
            Some(format!(
                "{} free (pages returned every minute) · {} in own mappings",
                format_bytes(heap.free_bytes),
                format_bytes(heap.mmap_bytes)
            )),
        );
    }
    print_kv_in(WIDTH, "Threads", memory.threads, None::<String>);
    for runtime in &memory.runtimes {
        print_kv_in(
            WIDTH,
            &format!("{} runtime", runtime.name),
            format!("{} tasks", runtime.alive_tasks),
            Some(format!("{} workers", runtime.workers)),
        );
    }

    let Some(db) = &memory.runtime_db else {
        return;
    };
    print_section_title("Runtime database", printer);
    print_kv_in(
        WIDTH,
        "Resident",
        format_bytes(db.resident_bytes),
        Some(format!(
            "file {} · {}",
            format_bytes(db.file_bytes),
            db.path
        )),
    );
    print_kv_in(
        WIDTH,
        "Query log",
        format!("{} queries", db.query_log_rows),
        None::<String>,
    );
    for table in db.tables.iter().filter(|t| t.stored_bytes > 0) {
        print_kv_in(
            WIDTH,
            table_label(&table.name),
            format_bytes(table.stored_bytes),
            Some(format!(
                "{} entries · {} unused",
                table.entries,
                format_bytes(table.fragmented_bytes)
            )),
        );
    }
    println!();
}

fn print_section_title(title: &str, printer: &Printer) {
    if printer.no_color {
        println!("\n  [{title}]");
    } else {
        println!("\n  {}", title.bold().cyan());
    }
}

fn print_kv(key: &str, value: impl Display, details: Option<impl Display>) {
    print_kv_in(14, key, value, details);
}

/// [`print_kv`] with a key column `width` characters wide.
fn print_kv_in(width: usize, key: &str, value: impl Display, details: Option<impl Display>) {
    match details {
        Some(det) => {
            println!(
                "    {:<width$} {}  {}",
                key.bold().white(),
                value,
                det.to_string().dimmed()
            );
        }
        None => {
            println!("    {:<width$} {}", key.bold().white(), value);
        }
    }
}

/// What a runtime database table holds, in the admin's words (as on the `WebUI` System page).
fn table_label(name: &str) -> &str {
    match name {
        "dns_query_blocks" => "DNS query log",
        "dns_stats_hourly" => "DNS analytics (hourly)",
        "dns_telemetry" => "DNS query rate",
        "log_events" => "Event log",
        "runtime_devices" => "Discovered devices",
        "dns_query_upstreams" => "Upstream names",
        "config" => "Saved counters",
        "meta" => "Schema version",
        other => other,
    }
}

fn resolve_wan_info(status: &StatusResponse) -> (String, String) {
    let summary = |id: ServiceId| {
        status
            .service_banners
            .iter()
            .find(|b| b.id == id)
            .and_then(|b| b.summary.clone())
    };
    if let Some(session) = summary(ServiceId::Pppoe) {
        return (session, "via PPPoE".to_string());
    }
    if let Some(wan) = summary(ServiceId::Wan) {
        return (wan, "WAN".to_string());
    }
    ("Offline".to_string(), "No active WAN gateway".to_string())
}

/// The banner's line (live data, or why the service is not running), else a dash. A degraded
/// service serves, so its line is live data: the reason is added.
fn banner_line(banner: &ServiceBanner) -> String {
    let why = banner
        .detail
        .as_ref()
        .filter(|_| banner.state == ServiceState::Degraded);
    match (&banner.summary, why) {
        (Some(line), Some(why)) => format!("{line} · {why}"),
        (Some(line), None) => line.clone(),
        (None, Some(why)) => why.to_string(),
        (None, None) => "—".to_string(),
    }
}
