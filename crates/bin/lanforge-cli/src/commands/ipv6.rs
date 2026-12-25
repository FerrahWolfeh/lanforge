use color_eyre::Result;
use colored::Colorize;
use lanforge_types::network::ipv6_pd::Ipv6PdStatus;

use crate::client::LanforgeClient;
use crate::output::{Printer, Tone, format_duration_secs};

#[derive(clap::Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct Ipv6Args {}

impl Ipv6Args {
    pub async fn execute(self, client: &LanforgeClient, printer: &Printer) -> Result<()> {
        let status = client.ipv6_pd().await?;
        if printer.json {
            return printer.print_json(&status);
        }
        render(&status, printer);
        Ok(())
    }
}

fn render(status: &Ipv6PdStatus, printer: &Printer) {
    let row = |label: &str, value: &str| println!("    {:<22} {value}", label.dimmed());

    let state = if status.config.enabled {
        status.state.as_str()
    } else {
        "off"
    };
    printer.title(Tone::of_service(status.state), "IPv6 prefix", state);
    if status.config.enabled {
        let (prefix, expires) = status.delegated.as_ref().map_or_else(
            || ("none yet".yellow().to_string(), None),
            |d| {
                let expires = d.valid_secs.map_or_else(
                    || "never".to_string(),
                    |secs| format!("in {}, unless renewed", format_duration_secs(secs)),
                );
                (
                    format!("{}/{}", d.prefix, d.prefix_len).cyan().to_string(),
                    Some(expires),
                )
            },
        );
        row("Prefix from the ISP:", &prefix);
        if let Some(expires) = expires {
            row("Expires:", &expires);
        }
        row(
            "Length asked for:",
            &format!("/{}", status.config.prefix_hint),
        );
    }
    row(
        "LAN address:",
        &status
            .lan_gua
            .map_or_else(|| "none".to_string(), |ip| ip.to_string()),
    );
    println!();
    if let Some(problem) = &status.problem {
        printer.warning(problem);
    }
}
