//! The kernel side of a delegation: the router's address on the LAN and the `unreachable` route
//! that keeps unused parts of the prefix from looping back to the ISP (RFC 7084 WPD-5).
//!
//! [`KernelHost::ensure`] is the only operation. It compares what the kernel has with what the
//! lease calls for and fixes the difference, so a first lease, a renewal, a renumbering, a
//! daemon restart and a network manager that wiped the address are all the same call.
//!
//! What lanforge adds carries its own protocol number ([`PROTO`]). Only that is ever changed or
//! removed: addresses and routes of the OS are not ours.

use super::PdLease;
use futures::TryStreamExt;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::update::DelegatedGua;
use lanforge_types::utils::network::compute_eui64_ip;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::{
    AddressAttribute, AddressHeaderFlags, AddressMessage, AddressProtocol, CacheInfo,
};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteType,
};
use rtnetlink::{Error, Handle, RouteMessageBuilder};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use tokio::time::Instant;

/// `IFA_PROTO` / `rtm_protocol` of what lanforge adds; unassigned in `rt_protos`.
pub const PROTO: u8 = 76;
/// Behind any other route to the same prefix.
const UNREACHABLE_METRIC: u32 = 2048;
/// The kernel's remaining lifetimes may differ from the lease's by this much, in seconds.
const LIFETIME_SLACK: u32 = 5;
/// Longest a replaced prefix stays valid (RFC 4862 §5.5.3e, RFC 9096 L-13).
const DEPRECATED_VALID: u32 = 7200;

/// What a lease calls for on the LAN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanPrefix {
    /// The router's own address, in the first /64 of the delegation.
    pub gua: DelegatedGua,
    pub delegated: (Ipv6Addr, u8),
}

impl LanPrefix {
    /// The LAN interface takes subnet 0 and the EUI-64 of its MAC.
    #[must_use]
    pub fn new(lease: &PdLease, mac: &MacAddr, now: Instant) -> Self {
        // Rounded up: the kernel refuses a valid lifetime of 0, and must not drop the address
        // before the client says the lease ended.
        let left = |until: Option<Instant>| {
            until.map_or(u32::MAX, |at| {
                let millis = at.saturating_duration_since(now).as_millis();
                u32::try_from(millis.div_ceil(1000)).unwrap_or(u32::MAX - 1)
            })
        };
        Self {
            gua: DelegatedGua {
                address: compute_eui64_ip(&lease.prefix, mac),
                preferred: left(lease.preferred_until),
                valid: left(lease.valid_until),
            },
            delegated: (lease.prefix, lease.prefix_len),
        }
    }
}

/// A global IPv6 address found on the LAN interface.
struct Found {
    address: Ipv6Addr,
    preferred: u32,
    valid: u32,
    ours: bool,
}

impl Found {
    fn read(msg: &AddressMessage) -> Option<Self> {
        let mut found = Self {
            address: Ipv6Addr::UNSPECIFIED,
            preferred: u32::MAX,
            valid: u32::MAX,
            ours: false,
        };
        for attr in &msg.attributes {
            match attr {
                AddressAttribute::Address(IpAddr::V6(ip)) => found.address = *ip,
                AddressAttribute::CacheInfo(info) => {
                    (found.preferred, found.valid) = (info.ifa_preferred, info.ifa_valid);
                }
                AddressAttribute::Protocol(proto) => found.ours = u8::from(*proto) == PROTO,
                _ => {}
            }
        }
        (!found.address.is_unspecified()).then_some(found)
    }

    const fn matches(&self, want: &DelegatedGua) -> bool {
        self.ours
            && self.preferred.abs_diff(want.preferred) <= LIFETIME_SLACK
            && self.valid.abs_diff(want.valid) <= LIFETIME_SLACK
    }
}

/// The running kernel, over rtnetlink.
#[derive(Debug, Clone, Copy)]
pub struct KernelHost;

impl KernelHost {
    /// Makes the LAN interface `ifindex` carry `want` and nothing else of ours. Returns how many
    /// changes that took: 0 when the kernel was already right.
    ///
    /// A prefix that `want` replaces stays on the interface, deprecated, for up to 2 h: LAN hosts
    /// may still be talking to the router on it. With no `want` everything of ours goes.
    ///
    /// Uses a netlink socket of its own: the kernel refuses a second dump on one that is still
    /// answering the first, and the daemon's shared socket belongs to discovery.
    pub async fn ensure(&self, ifindex: u32, want: Option<&LanPrefix>) -> io::Result<usize> {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        let connection = tokio::spawn(connection);
        let done = Ensure { handle }.run(ifindex, want).await;
        connection.abort();
        done.map_err(io::Error::other)
    }
}

/// One run of [`KernelHost::ensure`].
struct Ensure {
    handle: Handle,
}

impl Ensure {
    async fn run(&self, ifindex: u32, want: Option<&LanPrefix>) -> Result<usize, Error> {
        let mut changes = self.ensure_route(want.map(|w| w.delegated)).await?;

        let mut present = false;
        let mut stream = self
            .handle
            .address()
            .get()
            .set_link_index_filter(ifindex)
            .execute();
        let mut stale = Vec::new();
        while let Some(msg) = stream.try_next().await? {
            let Some(found) = Found::read(&msg) else {
                continue;
            };
            match want {
                Some(w) if found.address == w.gua.address => present = found.matches(&w.gua),
                _ if found.ours => stale.push((found, msg)),
                _ => {}
            }
        }

        // The new address first: the LAN is never without one in between.
        if let Some(w) = want
            && !present
        {
            self.set_address(ifindex, w.gua).await?;
            changes += 1;
        }
        // Oldest first (the kernel lists the newest first): while the addresses go one by one, no
        // replaced prefix may look like the LAN's.
        for (found, msg) in stale.into_iter().rev() {
            if want.is_none() {
                self.handle.address().del(msg).execute().await?;
            } else if found.preferred > 0 {
                let deprecated = DelegatedGua {
                    address: found.address,
                    preferred: 0,
                    valid: found.valid.min(DEPRECATED_VALID),
                };
                self.set_address(ifindex, deprecated).await?;
            } else {
                continue;
            }
            changes += 1;
        }
        Ok(changes)
    }

    async fn set_address(&self, ifindex: u32, gua: DelegatedGua) -> Result<(), Error> {
        let mut req = self
            .handle
            .address()
            .add(ifindex, IpAddr::V6(gua.address), 64);
        let msg = req.message_mut();
        // The router is the authority for its own prefix: no waiting for DAD.
        msg.header.flags |= AddressHeaderFlags::Nodad;
        let mut lifetimes = CacheInfo::default();
        lifetimes.ifa_preferred = gua.preferred;
        lifetimes.ifa_valid = gua.valid;
        msg.attributes.push(AddressAttribute::CacheInfo(lifetimes));
        msg.attributes
            .push(AddressAttribute::Protocol(AddressProtocol::Other(PROTO)));
        req.replace().execute().await
    }

    /// One `unreachable` route of ours, for `want`. A /64 has no unused part.
    async fn ensure_route(&self, want: Option<(Ipv6Addr, u8)>) -> Result<usize, Error> {
        let want = want.filter(|(_, len)| *len < 64);
        let mut changes = 0;
        let mut present = false;
        let all = RouteMessageBuilder::<Ipv6Addr>::new().build();
        let mut stream = self.handle.route().get(all).execute();
        let mut stale = Vec::new();
        while let Some(msg) = stream.try_next().await? {
            if let Some(route) = own_unreachable(&msg) {
                if Some(route) == want {
                    present = true;
                } else {
                    stale.push(msg);
                }
            }
        }
        if let Some((prefix, len)) = want
            && !present
        {
            let route = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(prefix, len)
                .kind(RouteType::Unreachable)
                .protocol(RouteProtocol::Other(PROTO))
                .priority(UNREACHABLE_METRIC)
                .build();
            self.handle.route().add(route).replace().execute().await?;
            changes += 1;
        }
        for msg in stale {
            self.handle.route().del(msg).execute().await?;
            changes += 1;
        }
        Ok(changes)
    }
}

fn own_unreachable(msg: &RouteMessage) -> Option<(Ipv6Addr, u8)> {
    if msg.header.address_family != AddressFamily::Inet6
        || msg.header.kind != RouteType::Unreachable
        || u8::from(msg.header.protocol) != PROTO
    {
        return None;
    }
    msg.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
            Some((*ip, msg.header.destination_prefix_length))
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanforge_transport::sys;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use tokio::time::sleep;

    fn sh(cmd: &str) -> String {
        let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
        assert!(out.status.success(), "{cmd}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    /// The whole contract on a real kernel: what a lease calls for appears, a second call changes
    /// nothing, whatever a network manager removes comes back, a renumbering keeps the
    /// old address deprecated, the end of the lease removes all of ours, and the OS's own
    /// addresses and routes are never touched.
    ///
    /// Needs a network namespace: `unshare -rn <test binary> --ignored ensure_`.
    #[tokio::test]
    #[ignore = "needs a network namespace (unshare -rn)"]
    async fn ensure_makes_the_kernel_match_the_lease() {
        const MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
        const OS: [&str; 4] = [
            "inet6 fd00::1/64",
            "inet6 2001:db8:f::1/64",
            "unreachable 2001:db8:e00::/40",
            "unreachable 2001:db8:100::/56 dev lo proto static metric 1024",
        ];
        sh("ip link set lo up && ip link add d0 type dummy && ip link set d0 up");
        sh("ip -6 addr add fd00::1/64 dev d0 && ip -6 addr add 2001:db8:f::1/64 dev d0");
        sh("ip -6 route add unreachable 2001:db8:e00::/40 proto static");
        // Even a route of the OS to the very same prefix.
        sh("ip -6 route add unreachable 2001:db8:100::/56 proto static metric 1024");
        let ifindex = sys::if_name_to_index("d0").unwrap();

        let host = KernelHost;
        let want = |prefix: &str, prefix_len, valid| {
            let now = Instant::now();
            let lease = PdLease {
                server_duid: vec![],
                prefix: prefix.parse().unwrap(),
                prefix_len,
                renew_at: None,
                rebind_at: None,
                preferred_until: Some(now + Duration::from_millis(valid / 2)),
                valid_until: Some(now + Duration::from_millis(valid)),
            };
            LanPrefix::new(&lease, &MAC, now)
        };
        let addrs = || sh("ip -6 addr show dev d0 | paste -sd' '");
        let routes = || sh("ip -6 route show type unreachable");
        let assert_os_untouched = || {
            let all = addrs() + &routes();
            for thing in OS {
                assert!(all.contains(thing), "{thing} gone from {all}");
            }
        };

        // First lease.
        let old = want("2001:db8:100::", 56, 20_000_000);
        assert_eq!(host.ensure(ifindex, Some(&old)).await.unwrap(), 2);
        let ours = "2001:db8:100::ff:fe00:1/64";
        assert!(addrs().contains(ours), "{}", addrs());
        assert!(routes().contains("2001:db8:100::/56 dev lo proto 76 metric 2048"));
        assert!(sh("ip -6 route show dev d0").contains("2001:db8:100::/64"));
        assert_eq!(host.ensure(ifindex, Some(&old)).await.unwrap(), 0);

        // Wiped by a network manager.
        sh(&format!("ip -6 addr del {ours} dev d0"));
        sh("ip -6 route del unreachable 2001:db8:100::/56 metric 2048");
        assert_eq!(host.ensure(ifindex, Some(&old)).await.unwrap(), 2);
        assert!(addrs().contains(ours));

        // Renewed: only the lifetimes change.
        let renewed = want("2001:db8:100::", 56, 40_000_000);
        assert_eq!(host.ensure(ifindex, Some(&renewed)).await.unwrap(), 1);
        assert!(addrs().contains("valid_lft 40000sec") || addrs().contains("valid_lft 39999sec"));

        // Renumbered, to a lone /64: the old address is deprecated, 2 h at most.
        let new = want("2001:db8:200::", 64, 20_000_000);
        host.ensure(ifindex, Some(&new)).await.unwrap();
        assert!(addrs().contains("2001:db8:200::ff:fe00:1/64"));
        let old_line = sh("ip -6 -o addr show dev d0 to 2001:db8:100::/64");
        assert!(old_line.contains("deprecated"), "{old_line}");
        assert!(
            old_line.contains("valid_lft 7200sec") || old_line.contains("valid_lft 7199sec"),
            "{old_line}"
        );
        assert!(!routes().contains("proto 76"), "{}", routes());
        assert_eq!(host.ensure(ifindex, Some(&new)).await.unwrap(), 0);
        assert_os_untouched();

        // The last moments of a lease are still a lease.
        let ending = want("2001:db8:200::", 64, 400);
        assert_eq!(host.ensure(ifindex, Some(&ending)).await.unwrap(), 1);
        assert!(addrs().contains("2001:db8:200::ff:fe00:1/64"));

        // No lease: the replaced address goes first.
        let mut monitor = Command::new("ip")
            .args(["-6", "-o", "monitor", "address"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        assert_eq!(host.ensure(ifindex, None).await.unwrap(), 2);
        sleep(Duration::from_millis(100)).await;
        monitor.kill().unwrap();
        let seen = String::from_utf8(monitor.wait_with_output().unwrap().stdout).unwrap();
        let deleted = |prefix: &str| {
            let is_it = |l: &str| l.starts_with("Deleted") && l.contains(prefix);
            seen.lines().position(is_it).expect(&seen)
        };
        assert!(
            deleted("2001:db8:100::") < deleted("2001:db8:200::"),
            "{seen}"
        );
        assert!(!addrs().contains("ff:fe00:1/64"), "{}", addrs());
        assert_eq!(host.ensure(ifindex, None).await.unwrap(), 0);
        assert_os_untouched();
    }
}
