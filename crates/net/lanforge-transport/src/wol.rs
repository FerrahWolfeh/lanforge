//! Wake-on-LAN (`WoL`) magic packet sender.
//!
//! Sends a `WoL` "magic packet" to wake up sleeping devices on the LAN.
//! For redundancy, the packet is sent to three targets:
//!
//! 1. **Limited broadcast** (`255.255.255.255:9`)
//! 2. **Directed broadcast** (e.g., `192.168.1.255:9`) — if provided
//! 3. **Unicast fallback** (device's last known IP) — if provided
//!
//! All go through one UDP socket bound to the target interface, with `SO_BROADCAST`.
//!
//! The magic packet format: 6 bytes of `0xFF` followed by 16 repetitions
//! of the target MAC address (total 102 bytes).

use lanforge_types::identifiers::MacAddr;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};

/// Builds a 102-byte Wake-on-LAN magic packet payload.
///
/// The payload consists of 6 bytes of `0xFF` synchronization stream followed by
/// 16 repetitions of the target 6-byte MAC address (RFC compliant format).
#[must_use]
pub fn build_magic_packet(mac: MacAddr) -> [u8; 102] {
    let mut packet = [0xFFu8; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        *chunk = mac.0;
    }
    packet
}

/// Sends a Wake-on-LAN magic packet for the given MAC address.
///
/// # Arguments
///
/// * `mac` — target device's MAC address
/// * `interface` — network interface name (e.g., `"eth0"`) for socket binding
/// * `directed_broadcast` — optional directed broadcast address (e.g., `192.168.1.255`)
/// * `unicast_ip` — optional fallback unicast IP (device's last known address)
///
/// # Errors
/// `interface` is empty, binding to it fails (no fallback to the routing table, which would
/// send the broadcast out the WAN), the socket cannot be set up, or no copy could be sent.
pub fn send_wol_magic_packet(
    mac: MacAddr,
    interface: &str,
    directed_broadcast: Option<Ipv4Addr>,
    unicast_ip: Option<Ipv4Addr>,
) -> io::Result<()> {
    let packet = build_magic_packet(mac);

    // Bound to the LAN interface or not sent at all: unbound, the limited broadcast follows the
    // routing table, which sends it out the default route (the WAN).
    if interface.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no interface to send the magic packet on",
        ));
    }
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_broadcast(true)?;
    socket.bind_device(Some(interface.as_bytes()))?;
    socket.bind(&SockAddr::from(SocketAddr::new(
        Ipv4Addr::UNSPECIFIED.into(),
        0,
    )))?;

    let targets = [
        Some(Ipv4Addr::BROADCAST),
        directed_broadcast.filter(|bc| *bc != Ipv4Addr::BROADCAST),
        unicast_ip,
    ];
    // Sent if any copy left; the error of the first failure otherwise.
    let mut first_error = None;
    let mut sent = false;
    for ip in targets.into_iter().flatten() {
        match socket.send_to(&packet, &SockAddr::from(SocketAddr::new(ip.into(), 9))) {
            Ok(_) => sent = true,
            Err(e) => {
                tracing::debug!(target = %ip, error = %e, "Wake-on-LAN copy not sent");
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        Some(e) if !sent => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_magic_packet() {
        let mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let packet = build_magic_packet(mac);

        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[0..6], &[0xFF; 6]);

        for i in 0..16 {
            let start = 6 + i * 6;
            assert_eq!(&packet[start..start + 6], mac.as_bytes());
        }
    }
}
