//! What the `PPPoE` service needs from the machine it runs on, injected like its transport:
//! [`KernelHost`] in production, a stand-in in rootless tests. The service itself holds no
//! simulation branches.

use crate::error::PppoeError;
use crate::handoff::SessionRecord;
use crate::ipcp::IpcpNegotiated;
use crate::kernel::sysctl::enable_interface_procfs;
use crate::kernel::{
    KernelSession, configure_interface, handoff_to_kernel, remove_addresses, set_mru, store,
};
use crate::lcp::LcpNegotiated;
use crate::session::PppoeSession;
use lanforge_transport::{Icmp6Transport, sys};
use lanforge_types::identifiers::MacAddr;
use std::fs::File;
use std::future::{Future, ready};
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::str;
use tracing::{debug, info, warn};

/// What still carries a kept session ([`PppoeHost::kept_session`]).
pub enum KeptLink {
    /// The kernel link, through copies of its descriptors.
    Kernel(KernelSession),
    /// The transport itself (test stand-ins, whose session channel is the link).
    Transport,
    /// Nothing: the descriptors did not come back or the interface is gone. The session can only
    /// be ended (PADT).
    Lost,
}

/// The host operations of a `PPPoE` session: interface lookup, link state, and the kernel side
/// of bringing the PPP link up.
pub trait PppoeHost: Send + Sync + 'static {
    /// Kernel index and MAC address of interface `name`; `None` if it does not exist.
    fn interface(&self, name: &str) -> Option<(u32, MacAddr)>;

    /// Carrier of interface `name`: `Some(true)` when the link is up, `None` when unknown.
    fn carrier(&self, name: &str) -> Option<bool>;

    /// Whether the kernel PPP driver (`/dev/ppp`) is available.
    fn ppp_available(&self) -> bool;

    /// Hands the negotiated session to the kernel and configures the PPP interface. Returns the
    /// interface name and the kernel session, which must live as long as the link.
    fn bring_up(
        &self,
        session: &PppoeSession,
        lcp: &LcpNegotiated,
        ipcp: &IpcpNegotiated,
    ) -> impl Future<Output = Result<(String, Option<KernelSession>), PppoeError>> + Send;

    /// Applies a link the peer renegotiated in place to the interface brought up for it: the
    /// MRU and the addresses that changed (`old` → `new`).
    fn reconfigure(
        &self,
        _interface: &str,
        _kernel: Option<&KernelSession>,
        _old: (&LcpNegotiated, &IpcpNegotiated),
        _new: (&LcpNegotiated, &IpcpNegotiated),
    ) -> impl Future<Output = Result<(), PppoeError>> + Send {
        ready(Ok(()))
    }

    /// A passive listener for the Router Advertisements the ISP sends on `interface`.
    fn ra_listener(&self, interface: &str) -> Option<Icmp6Transport>;

    /// Hands the session just brought up to a keeper that outlives this process, so the daemon
    /// can restart without ending it. `false`: nothing keeps it, it ends with the process.
    fn keep_session(&self, _kernel: Option<&KernelSession>, _record: &SessionRecord) -> bool {
        false
    }

    /// The session kept by a previous process (or service task), to take over.
    fn kept_session(&self) -> Option<(SessionRecord, KeptLink)> {
        None
    }

    /// Prepares the interface of a kept session that is taken over: what was running the link's
    /// IPv6 until now (systemd-networkd turns `accept_ra` off) may no longer do so.
    fn adopt_interface(&self, _interface: &str) {}

    /// Forgets the kept session: the keeper closes its copies and the link goes down once this
    /// process lets go of its own.
    fn release_session(&self) {}
}

/// The real host: sysfs, `/dev/ppp`, ioctls and rtnetlink.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelHost;

impl PppoeHost for KernelHost {
    fn interface(&self, name: &str) -> Option<(u32, MacAddr)> {
        let ifindex = sys::if_name_to_index(name)?;
        let mac = sys::if_hwaddr(name)?;
        Some((ifindex, MacAddr(mac)))
    }

    fn carrier(&self, name: &str) -> Option<bool> {
        if !Path::new("/sys/class/net").exists() {
            debug!(
                name,
                "No /sys/class/net: carrier unknown, assuming the link is up"
            );
            return Some(true);
        }
        read_carrier(name)
    }

    fn ppp_available(&self) -> bool {
        Path::new("/dev/ppp").exists()
    }

    async fn bring_up(
        &self,
        session: &PppoeSession,
        lcp: &LcpNegotiated,
        ipcp: &IpcpNegotiated,
    ) -> Result<(String, Option<KernelSession>), PppoeError> {
        info!("Performing kernel ppp_generic handoff...");
        let session_fd = session.try_clone_session_fd()?.ok_or_else(|| {
            PppoeError::NegotiationFailed("No session fd available for kernel handoff".into())
        })?;
        let kernel_session = handoff_to_kernel(session_fd, lcp.mru)?;
        session.attach_kernel_channel(
            kernel_session.ppp_chan_fd.try_clone()?,
            kernel_session.ppp_unit_fd.try_clone()?,
        )?;
        configure_interface(
            &kernel_session.interface_name,
            ipcp.local_ip,
            ipcp.peer_ip,
            ipcp.local_v6_ll,
            ipcp.peer_v6_ll,
            lcp.link_mtu(),
        )
        .await?;
        Ok((kernel_session.interface_name.clone(), Some(kernel_session)))
    }

    async fn reconfigure(
        &self,
        interface: &str,
        kernel: Option<&KernelSession>,
        (old_lcp, old_ipcp): (&LcpNegotiated, &IpcpNegotiated),
        (lcp, ipcp): (&LcpNegotiated, &IpcpNegotiated),
    ) -> Result<(), PppoeError> {
        if lcp.mru != old_lcp.mru
            && let Some(k) = kernel
        {
            set_mru(&k.ppp_unit_fd, lcp.mru)?;
        }
        let stale: Vec<IpAddr> = [
            old_ipcp
                .local_ip
                .filter(|ip| ipcp.local_ip != Some(*ip))
                .map(IpAddr::V4),
            old_ipcp
                .local_v6_ll
                .filter(|ip| ipcp.local_v6_ll != Some(*ip))
                .map(IpAddr::V6),
        ]
        .into_iter()
        .flatten()
        .collect();
        remove_addresses(interface, &stale).await;
        configure_interface(
            interface,
            ipcp.local_ip,
            ipcp.peer_ip,
            ipcp.local_v6_ll,
            ipcp.peer_v6_ll,
            lcp.link_mtu(),
        )
        .await
    }

    fn ra_listener(&self, interface: &str) -> Option<Icmp6Transport> {
        Icmp6Transport::bind_ra_listener(interface)
            .inspect_err(|e| {
                warn!(interface, error = %e, "Cannot listen for the ISP's RAs; IPv6 resolvers not followed");
            })
            .ok()
    }

    fn keep_session(&self, kernel: Option<&KernelSession>, record: &SessionRecord) -> bool {
        kernel.is_some_and(|k| store::keep(k, record))
    }

    fn kept_session(&self) -> Option<(SessionRecord, KeptLink)> {
        let (record, kernel) = store::kept()?;
        // The link must still be the one the record describes.
        let link = kernel
            .filter(|_| sys::if_name_to_index(&record.interface).is_some())
            .map_or(KeptLink::Lost, KeptLink::Kernel);
        Some((record, link))
    }

    fn adopt_interface(&self, interface: &str) {
        enable_interface_procfs(interface);
    }

    fn release_session(&self) {
        store::release();
    }
}

/// Extracts the base physical device name from a potential VLAN interface (e.g. "eth0.10" -> "eth0").
#[must_use]
pub fn resolve_parent_iface(iface: &str) -> &str {
    iface.split('.').next().unwrap_or(iface)
}

/// Reads the sysfs carrier status of the given network interface or its parent device.
#[must_use]
pub fn read_carrier(iface: &str) -> Option<bool> {
    let check = |name: &str| -> Option<bool> {
        let mut path_buf = [0u8; 64];
        let prefix = b"/sys/class/net/";
        let suffix = b"/carrier";
        let name_bytes = name.as_bytes();
        let total_len = prefix.len() + name_bytes.len() + suffix.len();
        if total_len > path_buf.len() {
            return None;
        }
        path_buf[..prefix.len()].copy_from_slice(prefix);
        path_buf[prefix.len()..prefix.len() + name_bytes.len()].copy_from_slice(name_bytes);
        path_buf[prefix.len() + name_bytes.len()..total_len].copy_from_slice(suffix);
        let path = str::from_utf8(&path_buf[..total_len]).ok()?;

        let mut buf = [0u8; 8];
        let mut file = File::open(path).ok()?;
        let n = file.read(&mut buf).ok()?;
        let s = str::from_utf8(&buf[..n]).ok()?.trim();
        match s {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        }
    };

    if let Some(c) = check(iface) {
        return Some(c);
    }
    let parent = resolve_parent_iface(iface);
    if parent != iface {
        return check(parent);
    }
    None
}
