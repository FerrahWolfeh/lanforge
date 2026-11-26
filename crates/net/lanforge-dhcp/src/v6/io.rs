use lanforge_core::error::CoreError;
use lanforge_transport::{InertHandle, TransportMetrics, UdpTransport, sys};
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// Encapsulates UDP socket I/O and MAC address reading for the `DHCPv6` service.
#[derive(Clone)]
pub struct Dhcpv6Transport {
    inner: UdpTransport,
}

impl Dhcpv6Transport {
    /// Binds `[::]:port` on `iface` only and joins the `DHCPv6` servers group (`ff02::1:2`) there.
    ///
    /// # Errors
    /// The interface does not exist, the port cannot be bound, or the group cannot be joined: a
    /// server that never hears Solicits must not report itself running.
    pub fn new(iface: &str, port: u16) -> Result<Self, CoreError> {
        let inner =
            UdpTransport::bind_device(iface, SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))?;
        // The socket is bound to `iface`, so the name resolves.
        let ifindex = sys::if_name_to_index(iface).unwrap_or(0);
        inner.join_multicast_v6(&ALL_DHCP_RELAY_AGENTS_AND_SERVERS, ifindex)?;
        Ok(Self { inner })
    }

    /// Creates an in-memory inert transport for rootless testing and simulation.
    #[must_use]
    pub fn inert() -> (InertHandle<SocketAddr>, Self) {
        let (handle, inner) = UdpTransport::inert();
        (handle, Self { inner })
    }

    /// The traffic counters alone (no socket), for the service banner.
    #[must_use]
    pub fn metrics_handle(&self) -> Arc<TransportMetrics> {
        self.inner.metrics_handle()
    }

    /// Returns `true` if operating in inert testing mode.
    #[must_use]
    pub fn is_inert(&self) -> bool {
        self.inner.is_inert()
    }

    /// Receives a packet asynchronously from the UDP transport.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv(buf).await
    }

    /// Sends a `DHCPv6` reply to the destination address synchronously.
    pub fn send_reply(&self, packet: &[u8], dest: SocketAddr) -> io::Result<usize> {
        self.inner.try_send(packet, &dest)
    }
}

impl lanforge_transport::TransportStats for Dhcpv6Transport {
    fn snapshot(&self) -> lanforge_transport::TransportSnapshot {
        self.inner.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A LAN interface that does not exist fails the bind as `NoDevice` (it used to bind
    /// anyway and listen on every interface, reporting itself running).
    #[tokio::test]
    async fn a_missing_interface_fails_as_no_device() {
        let Err(err) = Dhcpv6Transport::new("lfnone0", 0) else {
            panic!("bound on an interface that does not exist");
        };
        assert_eq!(
            err.bind_error().map(|e| e.kind),
            Some(lanforge_transport::BindErrorKind::NoDevice),
            "{err}"
        );
    }
}
