use super::{ifreq_named, sockaddr_v4};
use crate::error::PppoeError;
use futures::TryStreamExt;
use lanforge_transport::sys;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::address::{AddressAttribute, AddressHeaderFlags};
use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use tracing::warn;

/// Metric of the default routes through the session. A route replaces the one with the same
/// destination and metric, whatever its interface: below 100, the metric `NetworkManager` gives an
/// Ethernet port, the session is preferred and the other uplink's route survives it.
const DEFAULT_ROUTE_METRIC: u32 = 50;

nix::ioctl_write_ptr_bad!(siocsifaddr, 0x8916, libc::ifreq);
nix::ioctl_write_ptr_bad!(siocsifdstaddr, 0x8918, libc::ifreq);
nix::ioctl_write_ptr_bad!(siocsifnetmask, 0x891c, libc::ifreq);
nix::ioctl_write_ptr_bad!(siocsifmtu, 0x8922, libc::ifreq);
nix::ioctl_read_bad!(siocgifflags, 0x8913, libc::ifreq);
nix::ioctl_write_ptr_bad!(siocsifflags, 0x8914, libc::ifreq);

#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub fn setup_interface_ifreq(
    ifname: &str,
    mtu: u16,
    local_ip: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
) -> Result<u32, PppoeError> {
    let c_ifname = CString::new(ifname)
        .map_err(|_| PppoeError::NegotiationFailed("Invalid interface name for CString".into()))?;
    let bytes = c_ifname.as_bytes();

    let sock = socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;

    // MTU: the negotiated PPPoE MRU (1492) on the ppp unit; other links keep 1500.
    let dev_mtu = if ifname.starts_with("ppp") { mtu } else { 1500 };
    let mut ifr = ifreq_named(bytes);
    ifr.ifr_ifru.ifru_mtu = libc::c_int::from(dev_mtu);
    // SAFETY: SIOCSIFMTU reads the `ifreq` we own (name + `ifru_mtu`) for the duration of the call.
    unsafe { siocsifmtu(sock.as_raw_fd(), &raw const ifr) }?;

    // Only adjust flags for virtual ppp interfaces (e.g. ppp0), leaving physical/veth WAN links untouched
    if ifname.starts_with("ppp") {
        let mut ifr_flags = ifreq_named(bytes);
        // SAFETY: SIOCGIFFLAGS reads the name and writes `ifru_flags` inside the `ifreq` we own.
        unsafe { siocgifflags(sock.as_raw_fd(), &raw mut ifr_flags) }?;
        // SAFETY: SIOCGIFFLAGS succeeded, so `ifru_flags` is the field the kernel filled in.
        let flags = unsafe { ifr_flags.ifr_ifru.ifru_flags };
        ifr_flags.ifr_ifru.ifru_flags =
            flags | (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_POINTOPOINT) as i16;
        // SAFETY: SIOCSIFFLAGS reads the `ifreq` we own (name + `ifru_flags`).
        unsafe { siocsifflags(sock.as_raw_fd(), &raw const ifr_flags) }?;
    }

    // Set Local & Peer IPv4 Address
    if let (Some(local), Some(peer)) = (local_ip, peer_ip) {
        let mut ifr_addr = ifreq_named(bytes);
        ifr_addr.ifr_ifru.ifru_addr = sockaddr_v4(local);
        // SAFETY: SIOCSIFADDR reads the `ifreq` we own (name + `ifru_addr`).
        unsafe { siocsifaddr(sock.as_raw_fd(), &raw const ifr_addr) }?;

        // Set /32 netmask (255.255.255.255) to prevent default classful subnet assignment
        let mut ifr_mask = ifreq_named(bytes);
        ifr_mask.ifr_ifru.ifru_netmask = sockaddr_v4(Ipv4Addr::BROADCAST);
        // SAFETY: SIOCSIFNETMASK reads the `ifreq` we own (name + `ifru_netmask`).
        unsafe { siocsifnetmask(sock.as_raw_fd(), &raw const ifr_mask) }?;

        if ifname.starts_with("ppp") {
            let mut ifr_dst = ifreq_named(bytes);
            ifr_dst.ifr_ifru.ifru_dstaddr = sockaddr_v4(peer);
            // SAFETY: SIOCSIFDSTADDR reads the `ifreq` we own (name + `ifru_dstaddr`).
            unsafe { siocsifdstaddr(sock.as_raw_fd(), &raw const ifr_dst) }?;
        }
    }

    let ifindex = sys::if_name_to_index(ifname).unwrap_or(0);
    Ok(ifindex)
}

pub async fn assign_ipv4_address(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    local: Ipv4Addr,
    peer: Option<Ipv4Addr>,
) {
    let mut req = handle.address().add(ifindex, IpAddr::V4(local), 32);
    if let Some(peer_ip) = peer {
        req.message_mut()
            .attributes
            .push(AddressAttribute::Address(IpAddr::V4(peer_ip)));
        req.message_mut()
            .attributes
            .push(AddressAttribute::Local(IpAddr::V4(local)));
    }
    let result = req.replace().execute().await;
    if let Err(e) = result
        && !e.to_string().contains("File exists")
    {
        warn!(error = %e, "Failed to assign IPv4 address via rtnetlink");
    }
}

/// Removes `addr` from interface `ifindex` (matched as the local or the peer address).
pub async fn delete_address(handle: &rtnetlink::Handle, ifindex: u32, addr: IpAddr) {
    let mut found = handle
        .address()
        .get()
        .set_link_index_filter(ifindex)
        .set_address_filter(addr)
        .execute();
    while let Ok(Some(msg)) = found.try_next().await {
        if let Err(e) = handle.address().del(msg).execute().await {
            warn!(error = %e, %addr, "Failed to remove a replaced address");
        }
    }
}

pub async fn add_ipv4_default_route(handle: &rtnetlink::Handle, ifindex: u32, peer: Ipv4Addr) {
    let route = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .gateway(peer)
        .output_interface(ifindex)
        .priority(DEFAULT_ROUTE_METRIC)
        .build();
    let result = handle.route().add(route).replace().execute().await;
    if let Err(e) = result
        && !e.to_string().contains("File exists")
    {
        warn!(error = %e, "Failed to install IPv4 default route");
    }
}

pub async fn add_ipv6_link_local(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    v6_ll: Ipv6Addr,
    peer_v6_ll: Option<Ipv6Addr>,
) {
    let mut req = handle.address().add(ifindex, IpAddr::V6(v6_ll), 64);
    req.message_mut().header.flags |= AddressHeaderFlags::Nodad;
    if let Some(peer) = peer_v6_ll {
        req.message_mut()
            .attributes
            .push(AddressAttribute::Address(IpAddr::V6(peer)));
        req.message_mut()
            .attributes
            .push(AddressAttribute::Local(IpAddr::V6(v6_ll)));
    }
    let result = req.execute().await;
    if let Err(e) = result
        && !e.to_string().contains("File exists")
    {
        warn!(error = %e, "Failed to assign IPv6 link-local address");
    }

    // IPv6 default route
    let mut route_builder = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
        .output_interface(ifindex)
        .priority(DEFAULT_ROUTE_METRIC);
    if let Some(peer) = peer_v6_ll {
        route_builder = route_builder.gateway(peer);
    }
    let route = route_builder.build();
    let _ = handle.route().add(route).replace().execute().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::process::Command;

    #[test]
    #[ignore = "needs CAP_NET_ADMIN (run inside `unshare -rn`)"]
    fn ifreq_setup_assigns_the_local_address() {
        let local = Ipv4Addr::new(10, 99, 0, 1);
        let ifindex =
            setup_interface_ifreq("lo", 1492, Some(local), Some(Ipv4Addr::new(10, 99, 0, 2)))
                .expect("ioctls on lo");
        assert_eq!(Some(ifindex), sys::if_name_to_index("lo"));
        // Binding succeeds only for a local address: proves the sockaddr_in bytes are in order.
        UdpSocket::bind((local, 0)).expect("10.99.0.1 must be assigned to lo");
        assert!(UdpSocket::bind((Ipv4Addr::new(1, 0, 99, 10), 0)).is_err());
    }

    #[tokio::test]
    #[ignore = "needs CAP_NET_ADMIN (run inside `unshare -rn`)"]
    async fn the_session_is_preferred_and_leaves_another_default_route_alone() {
        let ip = |args: &str| {
            let out = Command::new("ip")
                .args(args.split(' '))
                .output()
                .expect("ip");
            assert!(out.status.success(), "ip {args}: {out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        for (dev, net) in [("lfother", "10.98.0"), ("lfsession", "10.97.0")] {
            ip(&format!("link add {dev} type dummy"));
            ip(&format!("link set {dev} up"));
            ip(&format!("addr add {net}.1/24 dev {dev}"));
        }
        ip("-4 route add default via 10.98.0.2 dev lfother metric 100");
        ip("-6 route add default via fe80::98 dev lfother metric 100");

        let (conn, handle, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(conn);
        let ifindex = sys::if_name_to_index("lfsession").unwrap();
        add_ipv4_default_route(&handle, ifindex, Ipv4Addr::new(10, 97, 0, 2)).await;
        let (local, peer) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        add_ipv6_link_local(&handle, ifindex, local, Some(peer)).await;

        // The kernel lists the routes of a destination by metric, the preferred one first.
        for family in ["-4", "-6"] {
            let routes = ip(&format!("{family} route show default"));
            let devs: Vec<_> = routes
                .lines()
                .map(|l| (l.contains("dev lfsession"), l.contains("dev lfother")))
                .collect();
            assert_eq!(devs, [(true, false), (false, true)], "{routes}");
        }
    }
}
