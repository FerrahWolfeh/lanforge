//! After "Apply": what really works. Every line is something tried, never a hope.

use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use color_eyre::Result;
use colored::Colorize;
use inquire::{Confirm, Password, PasswordDisplayMode, Text};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, sleep, timeout};

use lanforge_api::api::{SetupInternet, SetupPayload};
use lanforge_types::system::{PppoeSessionState, ServiceId, ServiceState};

use crate::client::LanforgeClient;

/// Time for the services to start; they take a second or two.
const START: Duration = Duration::from_secs(20);
/// Time for the ISP to answer: discovery alone retries for some 15 s.
const ISP: Duration = Duration::from_secs(45);
const PAUSE: Duration = Duration::from_millis(500);

fn fine(what: &str) {
    println!("  {} {what}", "✓".green().bold());
}

fn wrong(what: &str) {
    println!("  {} {what}", "✗".red().bold());
}

/// Asks `attempt` again until it has an answer or `limit` passes.
async fn within<T, F: Future<Output = Option<T>>>(
    limit: Duration,
    mut attempt: impl FnMut() -> F,
) -> Option<T> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(answer) = attempt().await {
            return Some(answer);
        }
        if Instant::now() >= deadline {
            return None;
        }
        sleep(PAUSE).await;
    }
}

/// Goes through what the user chose and says what works. Whether everything does.
pub async fn run(client: &LanforgeClient, setup: &SetupPayload, lan_ip: Ipv4Addr) -> Result<bool> {
    let parts = setup.parts;
    let mut all = true;
    if parts.firewall {
        all &= service(client, ServiceId::Nft, "Firewall is active", "The firewall").await;
    }
    if parts.addresses {
        let what = format!("Giving out addresses on {}", setup.lan_iface);
        all &= service(client, ServiceId::Dhcp4, &what, "Giving out addresses").await;
    }
    if parts.dns {
        if within(START, || ask_dns(lan_ip)).await.is_some() {
            fine("DNS is answering");
        } else {
            all = false;
            wrong("DNS does not answer: see `lanforge status`");
        }
    }
    if let Some(SetupInternet::Pppoe { username, .. }) = &setup.internet
        && !log_in(client, username).await?
    {
        return Ok(false);
    }
    if !parts.share_internet && !parts.dns {
        return Ok(all);
    }
    if within(START, reach_internet).await.is_none() {
        wrong("The internet does not answer");
        return Ok(false);
    }
    fine("Internet is reachable");
    // Only now can a failure to find a site be the resolver's.
    if parts.dns
        && within(START, || async { ask_dns(lan_ip).await?.then_some(()) })
            .await
            .is_none()
    {
        all = false;
        wrong("DNS answers, but does not find sites: the network may block 9.9.9.9");
    }
    Ok(all)
}

async fn service(client: &LanforgeClient, id: ServiceId, works: &str, name: &str) -> bool {
    let mut last = None;
    let deadline = Instant::now() + START;
    while Instant::now() < deadline {
        // The control socket itself goes away for a moment while the daemon starts for real.
        if let Ok(answer) = client.service_banners().await
            && let Some(banner) = answer.banners.into_iter().find(|b| b.id == id)
        {
            if matches!(banner.state, ServiceState::Online | ServiceState::Active) {
                fine(works);
                return true;
            }
            last = banner.detail.map(|d| d.to_string());
        }
        sleep(PAUSE).await;
    }
    let reason = last.unwrap_or_else(|| "it did not start".to_string());
    wrong(&format!("{name}: {reason}"));
    false
}

/// Waits for the `PPPoE` session. A refused login is asked again: the rest already works.
async fn log_in(client: &LanforgeClient, username: &str) -> Result<bool> {
    let mut username = username.to_string();
    loop {
        let session = within(ISP, || async {
            let status = client.pppoe_status().await.ok()?;
            if status.state == PppoeSessionState::Connected {
                return Some(true);
            }
            let refused = status.last_error?.contains("Authentication failed");
            refused.then_some(false)
        })
        .await;
        match session {
            Some(true) => {
                fine("Connected to the ISP");
                return Ok(true);
            }
            None => {
                wrong("The ISP does not answer. Check the cable and the VLAN number");
                return Ok(false);
            }
            Some(false) => wrong("The ISP refused the username or password"),
        }
        println!();
        if !Confirm::new("Try another username or password?")
            .with_default(true)
            .prompt()?
        {
            return Ok(false);
        }
        username = Text::new("Username:")
            .with_initial_value(&username)
            .prompt()?
            .trim()
            .to_string();
        let password = Password::new("Password:")
            .with_display_mode(PasswordDisplayMode::Masked)
            .without_confirmation()
            .prompt()?;
        let mut config = *client.pppoe_config().await?;
        config.username.clone_from(&username);
        config.password = password;
        client.update_pppoe_config(config).await?;
        // The refusal of the previous login stays in the status until the next attempt starts,
        // seconds later: the ISP first has to let go of the old session.
        within(ISP, || async {
            let status = client.pppoe_status().await.ok()?;
            status.last_error.is_none().then_some(())
        })
        .await;
    }
}

/// Asks the server at `ip` for a public site. Whether it found it; `None` without an answer.
async fn ask_dns(ip: Ipv4Addr) -> Option<bool> {
    // A recursive query (RFC 1035 §4.1) for `example.com A`.
    const QUERY: &[u8] =
        b"\x4c\x46\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    socket.connect((ip, 53)).await.ok()?;
    socket.send(QUERY).await.ok()?;
    let mut answer = [0; 512];
    let len = timeout(Duration::from_secs(3), socket.recv(&mut answer))
        .await
        .ok()?
        .ok()?;
    found(QUERY, &answer[..len])
}

/// Whether `answer` is a success with records; `None` when it does not answer `query`.
fn found(query: &[u8], answer: &[u8]) -> Option<bool> {
    let header = answer.get(..12)?;
    let is_answer = header[..2] == query[..2] && header[2] & 0x80 != 0;
    is_answer.then(|| matches!(header[3] & 0x0f, 0) && header[6..8] != [0, 0])
}

async fn reach_internet() -> Option<()> {
    for server in [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(1, 1, 1, 1)] {
        let attempt = timeout(Duration::from_secs(3), TcpStream::connect((server, 53)));
        if let Ok(Ok(_)) = attempt.await {
            return Some(());
        }
    }
    None
}

/// Whether this build has the web panel (an API-only one answers 404).
pub async fn has_panel(ip: Ipv4Addr) -> bool {
    let page = async {
        let mut stream = TcpStream::connect((ip, 8088)).await.ok()?;
        stream
            .write_all(format!("GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n").as_bytes())
            .await
            .ok()?;
        let mut status = [0; 12];
        stream.read_exact(&mut status).await.ok()?;
        status.ends_with(b" 200").then_some(())
    };
    timeout(Duration::from_secs(3), page)
        .await
        .ok()
        .flatten()
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_records_in_a_successful_answer_count_as_found() {
        let answer = |flags: [u8; 2], records| {
            let mut a = vec![0x4c, 0x46, flags[0], flags[1], 0, 1, 0, records];
            a.extend([0; 4]);
            found(b"\x4c\x46", &a)
        };
        assert_eq!(answer([0x81, 0x80], 2), Some(true));
        assert_eq!(answer([0x81, 0x80], 0), Some(false));
        // SERVFAIL: it answers, but has no way out.
        assert_eq!(answer([0x81, 0x82], 0), Some(false));
        // Our own query coming back is no answer.
        assert_eq!(answer([0x01, 0x00], 0), None);
        assert_eq!(found(b"\x4c\x46", b"\x4c\x46"), None);
    }
}
