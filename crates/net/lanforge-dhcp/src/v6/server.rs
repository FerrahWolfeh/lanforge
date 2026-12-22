//! `DHCPv6` `SARR` state machine (`RFC 8415`).
//!
//! Implements the full `DHCPv6` address and prefix delegation lifecycle:
//! `Solicit`→`Advertise`→`Request`→`Reply`, plus `Renew`, `Rebind`, `Release`, `Decline`,
//! and `Information-Request` handling.
//!
//! ## `SARR` State Machine
//!
//! ```mermaid
//! stateDiagram-v2
//!     [*] --> Idle
//!     Idle --> Solicit: Client multicast
//!     Solicit --> Advertise: Pool allocate IA_NA/IA_PD
//!     Advertise --> Request: Client selects
//!     Request --> Reply: Lease confirmed
//!     Reply --> Idle: Lease active
//!     Idle --> Renew: Client extends lease
//!     Renew --> Reply: Lifetime updated
//!     Idle --> Rebind: Client rebinds
//!     Rebind --> Reply
//!     Idle --> Release: Client releases
//!     Release --> Reply: Pool freed
//!     Idle --> Decline: Client declines
//!     Decline --> Reply: Status Code Decline
//!     Idle --> InfoReq: Options only
//!     InfoReq --> Reply: DNS/search domain
//! ```
//!
//! ## Decision Table
//!
//! | Message | Action | Response |
//! | :--- | :--- | :--- |
//! | Solicit | Allocate IA_NA/IA_PD from pool | Advertise (rapid commit) or Reply |
//! | Request | Confirm lease assignment | Reply |
//! | Renew | Extend lease lifetimes | Reply |
//! | Rebind | Rebind to any available server | Reply |
//! | Release | Free IA_NA/IA_PD | Reply |
//! | Decline | Mark address as conflicted | Reply |
//! | Information-Request | Provide DNS/search options | Reply |

const PROTECTED_OPTIONS: &[u16] = &[1, 2, 3, 5, 25];

/// Upper bound for T1 (renew), even when the leased lifetimes are longer or infinite.
///
/// Clients drop Reconfigure and the RA cannot deprecate a `DHCPv6` address, so after a PD
/// renumber a client keeps the withdrawn GUA as a preferred source (IPv6 black-holed) until it
/// renews: T1 is that outage. Renewing every 5 min is negligible on a home LAN.
const MAX_T1_SECS: u32 = 300;

use dhcproto::v6::{
    DhcpOption, DhcpOptions, IAAddr, IANA, IAPD, IAPrefix, Message, MessageType, OptionCode,
    Status, StatusCode, UnknownOption,
};
use dhcproto::{Encodable, Encoder, Name};
use lanforge_core::context::LanforgeContext;
use lanforge_types::device::Device;
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::network::Ipv6Prefix;
use lanforge_types::system::ServiceId;
use lanforge_types::utils::mac_from_eui64_link_local;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::str::FromStr;
use std::string::ToString;
use tracing::{debug, info};

use super::config::Dhcpv6Config;
use super::pool::Ipv6Pool;
use crate::identity::DeviceIdentity;
use crate::options::iter_custom_options;

use crate::traits::DhcpPool;

/// `IA_NA` and `IA_PD` identifiers assigned in a `DHCPv6` response.
///
/// Collected by the service wrapper to emit `DeviceUpdate` events.
#[derive(Default, Clone, Debug)]
pub struct AssignedIAs {
    /// `IA_NA` (Identity Association — Non-temporary Address) identifiers.
    pub na: Vec<u32>,
    /// `IA_PD` (Identity Association — Prefix Delegation) identifiers.
    pub pd: Vec<u32>,
    /// For released/declined `IA_NA`s: the addresses given back. The IA's other addresses
    /// stay bound.
    pub released_addrs: Vec<Ipv6Addr>,
}

impl AssignedIAs {
    /// Records `addr` of `IA_NA` `iaid` as given back by the client.
    fn release_addr(&mut self, iaid: u32, addr: Ipv6Addr) {
        if !self.na.contains(&iaid) {
            self.na.push(iaid);
        }
        self.released_addrs.push(addr);
    }
}

/// `(IAID, address)` of every `IA Address` inside every `IA_NA` of `msg`.
fn ia_na_addrs(msg: &Message) -> impl Iterator<Item = (u32, Ipv6Addr)> + '_ {
    msg.opts()
        .iter()
        .filter_map(|opt| match opt {
            DhcpOption::IANA(iana) => Some(iana),
            _ => None,
        })
        .flat_map(|iana| {
            iana.opts.iter().filter_map(move |opt| match opt {
                DhcpOption::IAAddr(a) => Some((iana.id, a.addr)),
                _ => None,
            })
        })
}

/// Outcome of processing a `DHCPv6` message.
#[allow(
    clippy::large_enum_variant,
    reason = "Reply is the normal outcome; boxing it would allocate on every answer"
)]
pub enum HandleResult<'a> {
    /// A reply packet is ready (encoded bytes, destination IP, learned DUID, MAC, assigned IAIDs, released IAIDs, message type).
    Reply(
        &'a [u8],
        Ipv6Addr,
        Option<Duid>,
        Option<MacAddr>,
        AssignedIAs,
        AssignedIAs,
        MessageType,
    ),
    /// No response necessary — message was malformed or directed to another server.
    Ignore,
}

/// Context for sending status codes to clients.
struct StatusContext<'a> {
    msg: &'a Message,
    client_duid: &'a Duid,
    peer: Ipv6Addr,
    mac: Option<MacAddr>,
}

/// Stateful `DHCPv6` server with multi-prefix address allocation.
///
/// Manages the full `SARR` lifecycle for `IA_NA` and `IA_PD` on a single interface.
/// Uses `DUIDs` (not `MACs`) as primary client identifiers per `RFC 8415`.
pub struct Dhcpv6Server {
    /// Server configuration (interface, lease time, pools, DNS).
    pub cfg: Dhcpv6Config,
    /// Multi-prefix IPv6 pool (`ULA` + `GUA`).
    pub pool: Ipv6Pool,
    /// DUID (DHCP Unique Identifier) of this server.
    pub server_duid: Duid,
    /// Global context for device lookups and state updates.
    pub ctx: LanforgeContext,
    /// Precompiled custom options to avoid runtime string decoding on the packet hot-path.
    pub precompiled_custom_options: Vec<(u16, Vec<u8>)>,
    /// Recent IP assignments keyed by (DUID, IAID) to propagate to context state.
    pub last_assignments: HashMap<(Duid, u32), Vec<Ipv6Addr>>,
    /// Recent prefix delegations keyed by (DUID, IAID), likewise.
    pub last_prefix_assignments: HashMap<(Duid, u32), (Ipv6Addr, u8)>,
    /// Index of the LAN interface served: its own address is the DNS server announced when none
    /// is configured.
    pub served_ifindex: Option<u32>,
}

impl Dhcpv6Server {
    #[must_use]
    pub fn new(cfg: Dhcpv6Config, pool: Ipv6Pool, server_duid: Duid, ctx: LanforgeContext) -> Self {
        let precompiled_custom_options =
            iter_custom_options(&cfg.options, PROTECTED_OPTIONS).collect();
        Self {
            cfg,
            pool,
            server_duid,
            ctx,
            precompiled_custom_options,
            last_assignments: HashMap::new(),
            last_prefix_assignments: HashMap::new(),
            served_ifindex: None,
        }
    }

    pub fn recompile_options(&mut self) {
        self.precompiled_custom_options =
            iter_custom_options(&self.cfg.options, PROTECTED_OPTIONS).collect();
    }

    /// What is left now (`preferred`, `valid`) of the GUA prefix the pool serves; zero once the
    /// LAN interface no longer has it. `None`: no GUA prefix was ever served.
    fn prefix_lifetimes(&self) -> Option<(u32, u32)> {
        let served = self.pool.gua_prefix?;
        let left = self
            .served_ifindex
            .and_then(|ifindex| self.ctx.get_interface_gua_prefix_at(ifindex))
            .filter(|(prefix, ..)| *prefix == served)
            .map_or((0, 0), |(_, preferred, valid)| (preferred, valid));
        Some(left)
    }

    fn is_static_client(&self, client_duid: &Duid, mac: Option<MacAddr>) -> bool {
        mac.or_else(|| self.ctx.get_mac_by_duid(client_duid))
            .and_then(|m| self.ctx.with_device(&m, Device::is_static))
            .unwrap_or(false)
    }

    /// Valid lifetime (seconds) of `addr` (a leased address or a delegated prefix) as given to
    /// the client `client_duid`/`mac`: the single source for the IA options and the expiry the
    /// service records. `u32::MAX` is infinite.
    #[must_use]
    pub fn valid_lifetime_for(
        &self,
        addr: Ipv6Addr,
        client_duid: &Duid,
        mac: Option<MacAddr>,
    ) -> u32 {
        self.addr_lifetimes(addr, self.is_static_client(client_duid, mac))
            .1
    }

    /// Lifetimes for one leased address or delegated prefix.
    ///
    /// Static hosts keep their fixed suffix forever on the ULA (a prefix we own), but an
    /// address built on the GUA can never outlive the delegated prefix it comes from: the ISP
    /// may withdraw it on any reconnect, and an infinite lease would pin the client to it.
    fn addr_lifetimes(&self, addr: Ipv6Addr, is_static: bool) -> (u32, u32) {
        let leased = (self.cfg.lease_time / 2, self.cfg.lease_time);
        let in_gua = self
            .pool
            .gua_prefix
            .is_some_and(|gua| gua == Ipv6Prefix::from_addr(addr));
        if is_static {
            return if in_gua {
                self.prefix_lifetimes().unwrap_or(leased)
            } else {
                (u32::MAX, u32::MAX)
            };
        }
        // The ULA is ours: it stays leased when the ISP withdraws its prefix.
        if addr.is_unique_local() {
            return leased;
        }
        self.prefix_lifetimes()
            .map_or(leased, |(preferred, valid)| {
                (leased.0.min(preferred), leased.1.min(valid))
            })
    }

    /// T1/T2 for an IA whose shortest preferred lifetime is `shortest_pref`.
    ///
    /// RFC 8415 ratios (0.5 / 0.8), with T1 capped at [`MAX_T1_SECS`] even for infinite
    /// lifetimes: clients do not accept Reconfigure in practice (`NetworkManager`), so renewing
    /// is the only way they learn about a renumbered GUA.
    fn ia_timers(shortest_pref: u32) -> (u32, u32) {
        let t1 = (shortest_pref / 2).min(MAX_T1_SECS);
        (t1, t1.saturating_mul(8) / 5)
    }

    fn add_ntp_options(&self, reply: &mut Message) {
        if self.cfg.ntp_servers.is_empty() {
            return;
        }
        let mut payload = Vec::new();
        for server in &self.cfg.ntp_servers {
            if let Ok(ip) = server.parse::<Ipv6Addr>() {
                // Suboption 1: IPv6 address
                payload.extend_from_slice(&1u16.to_be_bytes());
                payload.extend_from_slice(&16u16.to_be_bytes());
                payload.extend_from_slice(&ip.octets());
            } else {
                // Suboption 3: FQDN
                if let Some(name_bytes) = encode_fqdn(server)
                    && let Ok(len_u16) = u16::try_from(name_bytes.len())
                {
                    payload.extend_from_slice(&3u16.to_be_bytes());
                    payload.extend_from_slice(&len_u16.to_be_bytes());
                    payload.extend_from_slice(&name_bytes);
                }
            }
        }
        if !payload.is_empty() {
            reply
                .opts_mut()
                .insert(DhcpOption::Unknown(UnknownOption::new(56.into(), payload)));
        }
    }

    /// Processes a decoded `DHCPv6` message and returns a response (if any).
    pub fn handle_packet<'a>(
        &mut self,
        msg: &Message,
        peer: Ipv6Addr,
        resolved_mac: Option<MacAddr>,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let client_id_opt = msg.opts().get(OptionCode::ClientId);
        let client_duid = if let Some(DhcpOption::ClientId(duid_bytes)) = client_id_opt {
            Duid::from_slice(duid_bytes)
        } else {
            if msg.msg_type() != MessageType::InformationRequest {
                debug!("No ClientId option, ignoring");
                return HandleResult::Ignore;
            }
            Duid::from_slice(&[])
        };

        // Try to extract MAC address in increasing order of cost
        let mut mac = resolved_mac
            .or_else(|| client_duid.extract_mac())
            .or_else(|| {
                msg.opts().iter().find_map(|opt| {
                    if let DhcpOption::Unknown(u) = opt
                        && u.code() == 79.into()
                        && u.data().len() >= 8
                    {
                        return MacAddr::from_slice(&u.data()[2..8]);
                    }
                    None
                })
            })
            .or_else(|| mac_from_eui64_link_local(&peer));

        // 1. Try to recover MAC from DNS IP index, DUID index, or NDP cache
        if mac.is_none() {
            mac = self.ctx.with_state(|state| {
                state
                    .get_mac_by_ip(peer.into())
                    .or_else(|| {
                        let m = state.get_mac_by_duid(&client_duid)?;
                        if let Some(device) = state.devices.get(&m) {
                            let has_other_ll = device.v6.iter().any(|s| {
                                s.ip().is_some_and(|ip| {
                                    (ip.segments()[0] & 0xffc0) == 0xfe80 && ip != peer
                                })
                            });
                            if has_other_ll {
                                debug!(
                                    "Rejecting DUID-to-MAC fallback to {m} because peer IP {peer} does not match device's recorded link-local address."
                                );
                                return None;
                            }
                        }
                        Some(m)
                    })
            });
        }
        if mac.is_none() {
            mac = self.ctx.get_mac_from_ndp_cache(&peer);
        }

        // 2. Resolve identity (reads the device in place: only its hostname is copied)
        let identity = mac.map(|m| {
            let vendor = Self::get_vendor_class(msg);
            self.ctx
                .with_state(|state| DeviceIdentity::resolve(m, None, vendor, state.devices.get(&m)))
        });

        if mac.is_none() && msg.msg_type() != MessageType::InformationRequest {
            info!(
                "DHCPv6 from {peer}: MAC addr not resolved (DUID: {client_duid}). Proceeding anonymously...",
            );
        }

        match msg.msg_type() {
            MessageType::Solicit => {
                self.handle_solicit(msg, &client_duid, identity.as_ref(), peer, buf)
            }
            MessageType::Request => {
                self.handle_request(msg, client_duid, identity.as_ref(), peer, buf)
            }
            MessageType::Renew => self.handle_renew(msg, client_duid, identity.as_ref(), peer, buf),
            MessageType::Rebind => {
                self.handle_rebind(msg, client_duid, identity.as_ref(), peer, buf)
            }
            MessageType::Release => {
                self.handle_release(msg, &client_duid, identity.as_ref(), peer, buf)
            }
            MessageType::Decline => {
                self.handle_decline(msg, &client_duid, identity.as_ref(), peer, buf)
            }
            MessageType::InformationRequest => {
                self.handle_information_request(msg, &client_duid, peer, buf)
            }
            MessageType::Confirm => {
                self.handle_confirm(msg, &client_duid, identity.as_ref(), peer, buf)
            }
            other => {
                debug!("Ignoring message type: {other:?}");
                HandleResult::Ignore
            }
        }
    }

    fn handle_solicit<'a>(
        &mut self,
        msg: &Message,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let mac = identity.map(|i| i.mac);
        let is_rapid_commit = msg.opts().get(OptionCode::RapidCommit).is_some();
        let reply_type = if is_rapid_commit {
            MessageType::Reply
        } else {
            MessageType::Advertise
        };

        let mut reply = self.base_reply(msg, reply_type, client_duid);
        let mut learned_duid = None;

        reply.opts_mut().insert(DhcpOption::Preference(255));
        if is_rapid_commit {
            reply.opts_mut().insert(DhcpOption::RapidCommit);
        }

        // 1. Process IA_NA (Address Allocation)
        if let Some(DhcpOption::IANA(iana)) = msg.opts().get(OptionCode::IANA)
            && let Some(duid) =
                self.process_iana_solicit(&mut reply, iana, client_duid, identity, is_rapid_commit)
        {
            learned_duid = Some(duid);
        }

        // 2. Process IA_PD (Prefix Delegation)
        if let Some(DhcpOption::IAPD(iapd)) = msg.opts().get(OptionCode::IAPD)
            && let Some(duid) =
                self.process_iapd_solicit(&mut reply, iapd, client_duid, identity, is_rapid_commit)
        {
            learned_duid = Some(duid);
        }

        self.add_dns_options(&mut reply);
        self.add_ntp_options(&mut reply);
        self.add_boot_options(&mut reply, identity);
        self.add_custom_options(&mut reply);
        let mut ias = AssignedIAs::default();
        if let Some(DhcpOption::StatusCode(_)) = msg.opts().get(OptionCode::StatusCode) {
            // keep standard behavior
        }
        if let Some(DhcpOption::IANA(iana)) = msg.opts().get(OptionCode::IANA) {
            ias.na.push(iana.id);
        }
        if let Some(DhcpOption::IAPD(iapd)) = msg.opts().get(OptionCode::IAPD) {
            ias.pd.push(iapd.id);
        }

        HandleResult::Reply(
            encode_msg(&reply, buf),
            peer,
            learned_duid,
            mac,
            ias,
            AssignedIAs::default(),
            reply_type,
        )
    }

    fn process_iana_solicit(
        &mut self,
        reply: &mut Message,
        iana: &IANA,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        is_rapid_commit: bool,
    ) -> Option<Duid> {
        let mac = identity.map(|i| i.mac);
        let requested_ip = iana.opts.get(OptionCode::IAAddr).and_then(|opt| {
            if let DhcpOption::IAAddr(ia_addr) = opt {
                Some(ia_addr.addr)
            } else {
                None
            }
        });

        let ips = self
            .pool
            .allocate(&self.ctx, client_duid, iana.id, mac, requested_ip);

        if ips.is_empty() {
            let mut opts = DhcpOptions::new();
            opts.insert(DhcpOption::StatusCode(StatusCode {
                status: Status::NoAddrsAvail,
                msg: "No addresses available in pool".to_string(),
            }));
            reply.opts_mut().insert(DhcpOption::IANA(IANA {
                id: iana.id,
                t1: 0,
                t2: 0,
                opts,
            }));
            return None;
        }

        // A Rapid Commit Reply is the binding (RFC 8415 §18.3.1): record it like a Request,
        // or the lease is never stored and every Renew gets NoBinding. An Advertise binds
        // nothing.
        if is_rapid_commit {
            self.last_assignments
                .insert((client_duid.clone(), iana.id), ips.clone());
        }
        let is_static = self.is_static_client(client_duid, identity.map(|i| i.mac));
        let action = if is_rapid_commit {
            "REPLY (RC)"
        } else {
            "ADVERTISE"
        };
        let mut ia_opts = DhcpOptions::new();
        let ip_list: Vec<String> = ips.iter().map(ToString::to_string).collect();

        if let Some(id) = identity {
            info!("{id} is soliciting -> {action} [{}]", ip_list.join(", "));
        } else {
            info!("Anonymous soliciting -> {action} [{}]", ip_list.join(", "));
        }

        let mut shortest_pref = u32::MAX;
        for ip in &ips {
            let (pref, valid) = self.addr_lifetimes(*ip, is_static);
            shortest_pref = shortest_pref.min(pref);
            ia_opts.insert(DhcpOption::IAAddr(IAAddr {
                addr: *ip,
                preferred_life: pref,
                valid_life: valid,
                opts: DhcpOptions::new(),
            }));
        }

        let (t1, t2) = Self::ia_timers(shortest_pref);
        reply.opts_mut().insert(DhcpOption::IANA(IANA {
            id: iana.id,
            t1,
            t2,
            opts: ia_opts,
        }));
        Some(client_duid.clone())
    }

    fn process_iapd_solicit(
        &mut self,
        reply: &mut Message,
        iapd: &IAPD,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        is_rapid_commit: bool,
    ) -> Option<Duid> {
        if let Some((prefix, len)) =
            self.pool
                .allocate_prefix(&self.ctx, client_duid, iapd.id, None)
        {
            // A Rapid Commit Reply is the binding, as for IA_NA.
            if is_rapid_commit {
                self.last_prefix_assignments
                    .insert((client_duid.clone(), iapd.id), (prefix, len));
            }
            let is_static = self.is_static_client(client_duid, identity.map(|i| i.mac));
            let (pref, valid) = self.addr_lifetimes(prefix, is_static);
            info!("Delegating prefix {prefix}/{len} to {identity:?}");

            let mut ia_opts = DhcpOptions::new();
            ia_opts.insert(DhcpOption::IAPrefix(IAPrefix {
                prefix_ip: prefix,
                prefix_len: len,
                preferred_lifetime: pref,
                valid_lifetime: valid,
                opts: DhcpOptions::new(),
            }));

            let (t1, t2) = Self::ia_timers(pref);
            reply.opts_mut().insert(DhcpOption::IAPD(IAPD {
                id: iapd.id,
                t1,
                t2,
                opts: ia_opts,
            }));
            Some(client_duid.clone())
        } else {
            let mut opts = DhcpOptions::new();
            opts.insert(DhcpOption::StatusCode(StatusCode {
                status: Status::NoPrefixAvail,
                msg: "No prefixes available for delegation".to_string(),
            }));
            reply.opts_mut().insert(DhcpOption::IAPD(IAPD {
                id: iapd.id,
                t1: 0,
                t2: 0,
                opts,
            }));
            None
        }
    }

    fn process_request_iana(
        &mut self,
        iana: &IANA,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        mac: Option<MacAddr>,
        requested_ip: Option<Ipv6Addr>,
        reply: &mut Message,
    ) {
        let ips = self
            .pool
            .allocate(&self.ctx, client_duid, iana.id, mac, requested_ip);

        // RFC 8415 §18.3.2/§18.3.4: an IA the server assigns nothing to comes back with
        // NoAddrsAvail (and the addresses the client named, at zero lifetimes); leaving the IA
        // out tells the client nothing.
        if ips.is_empty() {
            let mut opts = DhcpOptions::new();
            for opt in iana.opts.iter() {
                if let DhcpOption::IAAddr(requested) = opt {
                    opts.insert(DhcpOption::IAAddr(IAAddr {
                        addr: requested.addr,
                        preferred_life: 0,
                        valid_life: 0,
                        opts: DhcpOptions::new(),
                    }));
                }
            }
            opts.insert(DhcpOption::StatusCode(StatusCode {
                status: Status::NoAddrsAvail,
                msg: "No addresses available in pool".to_string(),
            }));
            reply.opts_mut().insert(DhcpOption::IANA(IANA {
                id: iana.id,
                t1: 0,
                t2: 0,
                opts,
            }));
        } else {
            let previous = self
                .last_assignments
                .insert((client_duid.clone(), iana.id), ips.clone());
            let is_static = self.is_static_client(client_duid, identity.map(|i| i.mac));
            let mut ia_opts = DhcpOptions::new();
            let ip_list = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let who = identity.map_or_else(|| "anonymous device".to_string(), ToString::to_string);

            // A Renew every T1 (≤ 5 min) that changes nothing is not news.
            if previous.as_ref() == Some(&ips) {
                debug!("Renewed [{ip_list}] for {who}");
            } else {
                info!("Assigning [{ip_list}] to {who}");
            }

            let mut shortest_pref = u32::MAX;
            for ip in &ips {
                let (pref, valid) = self.addr_lifetimes(*ip, is_static);
                shortest_pref = shortest_pref.min(pref);
                ia_opts.insert(DhcpOption::IAAddr(IAAddr {
                    addr: *ip,
                    preferred_life: pref,
                    valid_life: valid,
                    opts: DhcpOptions::new(),
                }));
            }

            // RFC 8415 §18.2.3: Return preferred=0 and valid=0 for any requested IAAddr no longer valid for this link
            for opt in iana.opts.iter() {
                if let DhcpOption::IAAddr(requested) = opt
                    && !ips.contains(&requested.addr)
                {
                    ia_opts.insert(DhcpOption::IAAddr(IAAddr {
                        addr: requested.addr,
                        preferred_life: 0,
                        valid_life: 0,
                        opts: DhcpOptions::new(),
                    }));
                }
            }

            let (t1, t2) = Self::ia_timers(shortest_pref);
            reply.opts_mut().insert(DhcpOption::IANA(IANA {
                id: iana.id,
                t1,
                t2,
                opts: ia_opts,
            }));
        }
    }

    fn process_request_iapd(
        &mut self,
        iapd: &IAPD,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        reply: &mut Message,
    ) {
        if let Some((prefix, len)) =
            self.pool
                .allocate_prefix(&self.ctx, client_duid, iapd.id, None)
        {
            self.last_prefix_assignments
                .insert((client_duid.clone(), iapd.id), (prefix, len));
            let is_static = self.is_static_client(client_duid, identity.map(|i| i.mac));
            let (pref, valid) = self.addr_lifetimes(prefix, is_static);
            let mut ia_opts = DhcpOptions::new();
            ia_opts.insert(DhcpOption::IAPrefix(IAPrefix {
                prefix_ip: prefix,
                prefix_len: len,
                preferred_lifetime: pref,
                valid_lifetime: valid,
                opts: DhcpOptions::new(),
            }));
            let (t1, t2) = Self::ia_timers(pref);
            reply.opts_mut().insert(DhcpOption::IAPD(IAPD {
                id: iapd.id,
                t1,
                t2,
                opts: ia_opts,
            }));
        } else {
            // RFC 8415 §18.3.2: the IA_PD comes back with NoPrefixAvail.
            let mut opts = DhcpOptions::new();
            opts.insert(DhcpOption::StatusCode(StatusCode {
                status: Status::NoPrefixAvail,
                msg: "No prefixes available for delegation".to_string(),
            }));
            reply.opts_mut().insert(DhcpOption::IAPD(IAPD {
                id: iapd.id,
                t1: 0,
                t2: 0,
                opts,
            }));
        }
    }

    fn handle_request<'a>(
        &mut self,
        msg: &Message,
        client_duid: Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let mac = identity.map(|i| i.mac);
        if !self.check_server_id(msg) {
            return HandleResult::Ignore;
        }

        let mut reply = self.base_reply(msg, MessageType::Reply, &client_duid);

        if let Some(DhcpOption::IANA(iana)) = msg.opts().get(OptionCode::IANA) {
            let requested_ip = iana.opts.get(OptionCode::IAAddr).and_then(|opt| {
                if let DhcpOption::IAAddr(ia_addr) = opt {
                    Some(ia_addr.addr)
                } else {
                    None
                }
            });

            // RFC 8415 §18.3.2: a Request for an address that is not on-link gets NotOnLink.
            // Renew/Rebind (§18.3.4/§18.3.5) share this path but must instead return that
            // address with zero lifetimes next to the new ones (`process_request_iana`): that is
            // how a client holding an address from a withdrawn prefix moves to the new prefix.
            if msg.msg_type() == MessageType::Request
                && let Some(ip) = requested_ip
                && !self.pool.is_on_link(&ip)
            {
                return self.send_ia_status(
                    &StatusContext {
                        msg,
                        client_duid: &client_duid,
                        peer,
                        mac,
                    },
                    Status::NotOnLink,
                    "Requested address is not on-link",
                    iana.id,
                    false,
                    buf,
                );
            }

            self.process_request_iana(iana, &client_duid, identity, mac, requested_ip, &mut reply);
        }
        if let Some(DhcpOption::IAPD(iapd)) = msg.opts().get(OptionCode::IAPD) {
            self.process_request_iapd(iapd, &client_duid, identity, &mut reply);
        }

        self.add_dns_options(&mut reply);
        self.add_ntp_options(&mut reply);
        self.add_boot_options(&mut reply, identity);
        let mut ias = AssignedIAs::default();
        if let Some(DhcpOption::IANA(iana)) = msg.opts().get(OptionCode::IANA) {
            ias.na.push(iana.id);
        }
        if let Some(DhcpOption::IAPD(iapd)) = msg.opts().get(OptionCode::IAPD) {
            ias.pd.push(iapd.id);
        }

        HandleResult::Reply(
            encode_msg(&reply, buf),
            peer,
            Some(client_duid),
            mac,
            ias,
            AssignedIAs::default(),
            MessageType::Reply,
        )
    }

    fn handle_renew<'a>(
        &mut self,
        msg: &Message,
        client_duid: Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let mac = identity.map(|i| i.mac);
        if !self.check_server_id(msg) {
            return HandleResult::Ignore;
        }

        // RFC 8415 §18.2.3: If the server cannot find a binding for IA_NA/IA_PD,
        // it must respond with a Reply containing a NoBinding status.
        if let Some(DhcpOption::IANA(iana)) = msg.opts().get(OptionCode::IANA)
            && !self.pool.has_binding(&self.ctx, &client_duid, iana.id)
        {
            return self.send_ia_status(
                &StatusContext {
                    msg,
                    client_duid: &client_duid,
                    peer,
                    mac,
                },
                Status::NoBinding,
                "No binding found for this IA_NA",
                iana.id,
                false,
                buf,
            );
        }

        if let Some(DhcpOption::IAPD(iapd)) = msg.opts().get(OptionCode::IAPD)
            && !self
                .pool
                .has_prefix_binding(&self.ctx, &client_duid, iapd.id)
        {
            return self.send_ia_status(
                &StatusContext {
                    msg,
                    client_duid: &client_duid,
                    peer,
                    mac,
                },
                Status::NoBinding,
                "No binding found for this IA_PD",
                iapd.id,
                true,
                buf,
            );
        }

        self.handle_request(msg, client_duid, identity, peer, buf)
    }

    fn handle_rebind<'a>(
        &mut self,
        msg: &Message,
        client_duid: Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        // Rebind does not have a ServerId (multicast).
        // Same NoBinding logic as Renew (§18.2.4).
        if let Some(DhcpOption::IANA(iana)) = msg.opts().get(OptionCode::IANA)
            && !self.pool.has_binding(&self.ctx, &client_duid, iana.id)
        {
            // In Rebind, if we don't have a binding, do we ignore or respond NoBinding?
            // RFC 8415 §18.2.4 says the server must respond if it has a binding.
            // If we don't, we usually stay quiet to allow another server to respond.
            // EXCEPTION: If we know for sure the IP is not on-link.
            return HandleResult::Ignore;
        }
        self.handle_request(msg, client_duid, identity, peer, buf)
    }

    fn handle_release<'a>(
        &mut self,
        msg: &Message,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        if !self.check_server_id(msg) {
            return HandleResult::Ignore;
        }

        let mac = identity.map(|i| i.mac);
        let mut released_ias = AssignedIAs::default();

        // Every address of every IA_NA (RFC 8415 18.2.7), not just the first one.
        for (iaid, addr) in ia_na_addrs(msg) {
            // Validate client lease ownership
            if self.pool.has_binding(&self.ctx, client_duid, iaid) {
                let bindings = self.pool.lookup(&self.ctx, client_duid, iaid);
                if bindings.contains(&addr) {
                    if let Some(id) = identity {
                        info!("{id} released its address {addr}");
                    } else {
                        info!("Anonymous device released its address {addr}");
                    }
                    self.pool.release(&addr);
                    released_ias.release_addr(iaid, addr);
                } else {
                    tracing::warn!(
                        "RELEASE from {} for {} ignored: client does not own this lease.",
                        client_duid,
                        addr
                    );
                }
            } else {
                tracing::warn!(
                    "RELEASE from {} for {} ignored: no binding found for IAID {}.",
                    client_duid,
                    addr,
                    iaid
                );
            }
        }

        if let Some(DhcpOption::IAPD(iapd)) = msg.opts().get(OptionCode::IAPD) {
            // Validate client prefix lease ownership
            if self
                .pool
                .has_prefix_binding(&self.ctx, client_duid, iapd.id)
            {
                if let Some(id) = identity {
                    info!("{id} released prefix delegation for IAID {}", iapd.id);
                } else {
                    info!(
                        "Anonymous device released prefix delegation for IAID {}",
                        iapd.id
                    );
                }
                released_ias.pd.push(iapd.id);
            } else {
                tracing::warn!(
                    "RELEASE prefix delegation from {} for IAID {} ignored: no binding found.",
                    client_duid,
                    iapd.id
                );
            }
        }

        self.send_status_with_releases(
            &StatusContext {
                msg,
                client_duid,
                peer,
                mac,
            },
            MessageType::Reply,
            Status::Success,
            "Released",
            released_ias,
            buf,
        )
    }

    /// RFC 8415 18.3.3: a client back on a link asks whether its addresses still fit it.
    /// `Success` when every address is on-link, `NotOnLink` otherwise (the client starts over and
    /// leaves a withdrawn prefix at once instead of at T1); no Reply without an address.
    fn handle_confirm<'a>(
        &self,
        msg: &Message,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        // RFC 8415 16.5: a Confirm naming a server is discarded.
        if msg.opts().get(OptionCode::ServerId).is_some() {
            return HandleResult::Ignore;
        }
        let mut addrs = msg
            .opts()
            .iter()
            .filter_map(|opt| match opt {
                DhcpOption::IANA(iana) => Some(iana),
                _ => None,
            })
            .flat_map(|iana| iana.opts.iter())
            .filter_map(|opt| match opt {
                DhcpOption::IAAddr(a) => Some(a.addr),
                _ => None,
            })
            .peekable();
        if addrs.peek().is_none() {
            return HandleResult::Ignore;
        }
        let (status, text) = if addrs.all(|a| self.pool.is_on_link(&a)) {
            (Status::Success, "All addresses still on-link")
        } else {
            (Status::NotOnLink, "Some addresses are not on-link")
        };
        self.send_status_with_releases(
            &StatusContext {
                msg,
                client_duid,
                peer,
                mac: identity.map(|i| i.mac),
            },
            MessageType::Reply,
            status,
            text,
            AssignedIAs::default(),
            buf,
        )
    }

    fn handle_decline<'a>(
        &mut self,
        msg: &Message,
        client_duid: &Duid,
        identity: Option<&DeviceIdentity>,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        if !self.check_server_id(msg) {
            return HandleResult::Ignore;
        }

        let mac = identity.map(|i| i.mac);
        let mut released_ias = AssignedIAs::default();

        for (iaid, addr) in ia_na_addrs(msg) {
            // Validate client lease ownership
            if self.pool.has_binding(&self.ctx, client_duid, iaid) {
                let bindings = self.pool.lookup(&self.ctx, client_duid, iaid);
                if bindings.contains(&addr) {
                    if let Some(id) = identity {
                        info!("{id} declined address {addr} (DAD Failure)");
                    } else {
                        info!("Anonymous device declined address {addr} (DAD Failure)");
                    }
                    self.pool.decline(addr);
                    released_ias.release_addr(iaid, addr);
                } else {
                    tracing::warn!(
                        "DECLINE from {} for {} ignored: client does not own this lease.",
                        client_duid,
                        addr
                    );
                }
            } else {
                tracing::warn!(
                    "DECLINE from {} for {} ignored: no binding found for IAID {}.",
                    client_duid,
                    addr,
                    iaid
                );
            }
        }

        self.send_status_with_releases(
            &StatusContext {
                msg,
                client_duid,
                peer,
                mac,
            },
            MessageType::Reply,
            Status::Success,
            "Decline acknowledged",
            released_ias,
            buf,
        )
    }

    fn handle_information_request<'a>(
        &self,
        msg: &Message,
        client_duid: &Duid,
        peer: Ipv6Addr,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let mut reply = self.base_reply(msg, MessageType::Reply, client_duid);
        self.add_dns_options(&mut reply);
        self.add_ntp_options(&mut reply);
        self.add_boot_options(&mut reply, None);
        self.add_custom_options(&mut reply);
        HandleResult::Reply(
            encode_msg(&reply, buf),
            peer,
            None,
            None,
            AssignedIAs::default(),
            AssignedIAs::default(),
            MessageType::Reply,
        )
    }

    fn base_reply(&self, msg: &Message, msg_type: MessageType, client_duid: &Duid) -> Message {
        let mut reply = Message::new(msg_type);
        reply.set_xid(msg.xid());

        if !client_duid.bytes.is_empty() {
            reply
                .opts_mut()
                .insert(DhcpOption::ClientId(client_duid.bytes.to_vec()));
        }

        reply
            .opts_mut()
            .insert(DhcpOption::ServerId(self.server_duid.bytes.to_vec()));

        reply
    }

    fn check_server_id(&self, msg: &Message) -> bool {
        // RFC 8415 §18.2.4: REBIND messages are multicast and do not include a Server Identifier.
        if msg.msg_type() == MessageType::Rebind {
            return true;
        }
        match msg.opts().get(OptionCode::ServerId) {
            Some(DhcpOption::ServerId(sid)) => sid.as_slice() == self.server_duid.bytes.as_ref(),
            _ => false,
        }
    }

    fn send_status_with_releases<'a>(
        &self,
        ctx: &StatusContext<'_>,
        msg_type: MessageType,
        status: Status,
        text: &str,
        released_ias: AssignedIAs,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let mut reply = self.base_reply(ctx.msg, msg_type, ctx.client_duid);
        reply.opts_mut().insert(DhcpOption::StatusCode(StatusCode {
            status,
            msg: text.to_string(),
        }));
        HandleResult::Reply(
            encode_msg(&reply, buf),
            ctx.peer,
            Some(ctx.client_duid.clone()),
            ctx.mac,
            AssignedIAs::default(),
            released_ias,
            msg_type,
        )
    }

    fn send_ia_status<'a>(
        &self,
        ctx: &StatusContext<'_>,
        status: Status,
        text: &str,
        iaid: u32,
        is_pd: bool,
        buf: &'a mut Vec<u8>,
    ) -> HandleResult<'a> {
        let mut reply = self.base_reply(ctx.msg, MessageType::Reply, ctx.client_duid);
        let mut opts = DhcpOptions::new();
        opts.insert(DhcpOption::StatusCode(StatusCode {
            status,
            msg: text.to_string(),
        }));

        if is_pd {
            reply.opts_mut().insert(DhcpOption::IAPD(IAPD {
                id: iaid,
                t1: 0,
                t2: 0,
                opts,
            }));
        } else {
            reply.opts_mut().insert(DhcpOption::IANA(IANA {
                id: iaid,
                t1: 0,
                t2: 0,
                opts,
            }));
        }

        let mut ias = AssignedIAs::default();
        if is_pd {
            ias.pd.push(iaid);
        } else {
            ias.na.push(iaid);
        }

        HandleResult::Reply(
            encode_msg(&reply, buf),
            ctx.peer,
            Some(ctx.client_duid.clone()),
            ctx.mac,
            ias,
            AssignedIAs::default(),
            MessageType::Reply,
        )
    }

    fn add_dns_options(&self, reply: &mut Message) {
        let servers = self.announced_dns();
        if !servers.is_empty() {
            reply
                .opts_mut()
                .insert(DhcpOption::DomainNameServers(servers));
        }
        if !self.cfg.search_domains.is_empty() {
            let names: Vec<Name> = self
                .cfg
                .search_domains
                .iter()
                .filter_map(|d| Name::from_str(d).ok())
                .collect();
            reply.opts_mut().insert(DhcpOption::DomainSearchList(names));
        }
    }

    /// The DNS servers for option 23: the configured ones; with none, this router while its DNS
    /// serves (the address the admin gave the LAN interface: its ULA, stable when the delegated
    /// prefix changes, else its GUA); with the local DNS off (disabled or not built), the ISP's
    /// IPv6 resolvers from the live `PPPoE` session, as `DHCPv4` does. While an enabled local DNS
    /// is down, none: a client keeps what it gets for the whole lease, out of the local names
    /// and filters.
    fn announced_dns(&self) -> Vec<Ipv6Addr> {
        if !self.cfg.dns_servers.is_empty() {
            return self.cfg.dns_servers.clone();
        }
        let listen = self.ctx.get_dns_listen();
        if self.cfg.local_dns && listen.enabled && !listen.listen.as_slice().is_empty() {
            return self
                .served_ifindex
                .filter(|_| self.ctx.get_service_state(ServiceId::Dns).is_serving())
                .and_then(|ifindex| {
                    let lan = self.ctx.get_interface_state(ifindex);
                    lan.ula.or(lan.gua)
                })
                .into_iter()
                .collect();
        }
        self.ctx
            .pppoe_status()
            .map_or_default(|s| s.ipv6_dns_servers().collect())
    }

    fn add_boot_options(&self, reply: &mut Message, identity: Option<&DeviceIdentity>) {
        let mac = identity.map(|i| i.mac);
        let boot_file = mac
            .and_then(|m| self.ctx.with_device(&m, |d| d.boot_file.clone()))
            .flatten()
            .or_else(|| self.cfg.boot_file.clone());

        if let Some(file) = boot_file {
            let url = if file.starts_with("http://") || file.starts_with("https://") {
                file
            } else {
                // For DHCPv6 HTTP Boot, we construct a URL.
                let server_ip = self
                    .cfg
                    .ula_prefix
                    .unwrap_or(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
                format!("http://[{server_ip}]:8080/boot/{file}")
            };

            // Option 59 (Bootfile URL)
            reply
                .opts_mut()
                .insert(DhcpOption::Unknown(UnknownOption::new(
                    59.into(),
                    url.into_bytes(),
                )));
        }
    }

    fn add_custom_options(&self, reply: &mut Message) {
        if !self.precompiled_custom_options.is_empty() {
            for (code, data) in &self.precompiled_custom_options {
                reply
                    .opts_mut()
                    .insert(DhcpOption::Unknown(UnknownOption::new(
                        (*code).into(),
                        data.clone(),
                    )));
            }
        } else if !self.cfg.options.is_empty() {
            for (code, data) in iter_custom_options(&self.cfg.options, PROTECTED_OPTIONS) {
                reply
                    .opts_mut()
                    .insert(DhcpOption::Unknown(UnknownOption::new(code.into(), data)));
            }
        }
    }

    /// Returns the last assignment for a given DUID and IAID.
    #[must_use]
    pub fn last_assignment_for(&self, duid: &Duid, iaid: u32) -> Vec<Ipv6Addr> {
        if let Some(ips) = self.last_assignments.get(&(duid.clone(), iaid)) {
            return ips.clone();
        }
        self.pool.lookup(&self.ctx, duid, iaid)
    }

    /// The prefix just bound to `duid`'s `IA_PD` `iaid` (the state has it only after this
    /// binding is applied), else the one the state holds.
    #[must_use]
    pub fn last_prefix_for(&self, duid: &Duid, iaid: u32) -> Option<(Ipv6Addr, u8)> {
        self.last_prefix_assignments
            .get(&(duid.clone(), iaid))
            .copied()
            .or_else(|| self.pool.lookup_prefix(&self.ctx, duid, iaid))
    }

    fn get_vendor_class(msg: &Message) -> Option<String> {
        match msg.opts().get(OptionCode::VendorClass) {
            Some(DhcpOption::VendorClass(v)) => {
                let strings: Vec<String> = v
                    .data
                    .iter()
                    .filter_map(|b| String::from_utf8(b.clone()).ok())
                    .map(|s| s.replace('\0', "").trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if strings.is_empty() {
                    None
                } else {
                    Some(strings.join(" "))
                }
            }
            _ => None,
        }
    }
}

fn encode_msg<'a>(msg: &Message, buf: &'a mut Vec<u8>) -> &'a [u8] {
    buf.clear();
    let mut enc = Encoder::new(buf);
    msg.encode(&mut enc)
        .expect("Encoding DHCPv6 message should not fail");
    buf.as_slice()
}

fn encode_fqdn(fqdn: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for label in fqdn.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() {
            return None;
        }
        let len = b.len().min(63);
        let len_u8 = u8::try_from(len).unwrap_or(0);
        out.push(len_u8);
        out.extend_from_slice(&b[..len]);
    }
    out.push(0u8); // domain terminator
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_tests::common::init_test_context;
    use dhcproto::{
        Decodable, Decoder,
        v6::{DhcpOptions, IANA, IAPD, OptionCode},
    };
    use lanforge_types::{
        device::{Ipv6AddrOrSuffix, Origin},
        network::{Ipv6Suffix, dhcp::Dhcpv6Pool},
        system::{PppoeSessionState, PppoeStatusResponse, ServiceState},
        update::{CliHostUpdate, DeviceUpdate, FieldUpdate, InterfaceState, V6LeaseUpdate},
    };
    use std::iter;
    use std::{collections::HashMap, time::Duration};
    use std::{
        net::{IpAddr, Ipv6Addr},
        time::SystemTime,
    };
    use tokio::time;

    fn dummy_server() -> Dhcpv6Server {
        let ctx = init_test_context().0;

        let ula = "fd97:f00d:cafe:3731::".parse::<Ipv6Addr>().unwrap();
        let start = "fd97:f00d:cafe:3731::100".parse::<Ipv6Addr>().unwrap();
        let end = "fd97:f00d:cafe:3731::200".parse::<Ipv6Addr>().unwrap();

        let state = InterfaceState {
            v4: None,
            link_local: None,
            gua: None,
            ula: Some(ula),
            gua_preferred: 3600,
            gua_valid: 3600,
            mac: None,
        };

        // Use instance apply instead of global singleton
        let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
            ifindex: 0,
            state: Box::new(state),
        });

        let cfg = Dhcpv6Config {
            enabled: true,
            iface: "lo".to_string(),
            lease_time: 86400,
            ula_prefix: Some(ula),
            ula_prefix_len: 64,
            port: 547,
            pools: vec![Dhcpv6Pool {
                range_start: Some(Ipv6AddrOrSuffix::Full(start)),
                range_end: Some(Ipv6AddrOrSuffix::Full(end)),
                ..Default::default()
            }],
            dns_servers: Vec::new(),
            local_dns: true,
            search_domains: Vec::new(),
            boot_file: None,
            options: HashMap::new(),
            ntp_servers: Vec::new(),
        };
        let pool = Ipv6Pool::new(&cfg.pools, cfg.ula_prefix, 64);
        let server_duid = Duid::new(vec![
            0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
        Dhcpv6Server::new(cfg, pool, server_duid, ctx)
    }

    fn dummy_client_duid() -> Duid {
        Duid::new(vec![
            0x00, 0x03, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        ])
    }

    /// The DNS servers `server` announces in a reply.
    fn announced_dns(server: &Dhcpv6Server) -> Option<Vec<Ipv6Addr>> {
        let mut reply = Message::new(MessageType::Reply);
        server.add_dns_options(&mut reply);
        match reply.opts().get(OptionCode::DomainNameServers) {
            Some(DhcpOption::DomainNameServers(servers)) => Some(servers.clone()),
            _ => None,
        }
    }

    fn set_lan(server: &Dhcpv6Server, ula: Option<Ipv6Addr>, gua: Option<Ipv6Addr>) {
        let _ = server.ctx.apply(DeviceUpdate::InterfaceIpsChanged {
            ifindex: 0,
            state: Box::new(InterfaceState {
                v4: None,
                link_local: None,
                gua,
                ula,
                gua_preferred: 3600,
                gua_valid: 3600,
                mac: None,
            }),
        });
    }

    /// With no `[dhcp.v6] dns` the clients get this router's own LAN address (ULA first, else
    /// GUA) while its DNS serves, read per reply: a live options update that carries the empty
    /// configured list cannot leave them without a DNS server, as it did when the address was
    /// only filled in at boot.
    #[test]
    fn unconfigured_dns_announces_the_router_while_dns_serves() {
        let mut server = dummy_server();
        server.served_ifindex = Some(0);
        let ula: Ipv6Addr = "fd97:f00d:cafe:3731::1".parse().unwrap();
        let gua: Ipv6Addr = "2804:14c:1:2::1".parse().unwrap();
        set_lan(&server, Some(ula), Some(gua));

        server
            .ctx
            .set_service_state(ServiceId::Dns, ServiceState::Online);
        assert_eq!(announced_dns(&server), Some(vec![ula]), "ULA first");

        set_lan(&server, None, Some(gua));
        assert_eq!(announced_dns(&server), Some(vec![gua]), "GUA without a ULA");

        set_lan(&server, None, None);
        assert_eq!(announced_dns(&server), None, "no address, no option");

        set_lan(&server, Some(ula), Some(gua));
        server
            .ctx
            .set_service_state(ServiceId::Dns, ServiceState::Degraded);
        assert_eq!(
            announced_dns(&server),
            Some(vec![ula]),
            "degraded still answers"
        );
        server
            .ctx
            .set_service_state(ServiceId::Dns, ServiceState::Inactive);
        assert_eq!(announced_dns(&server), None, "DNS not serving");

        // Built without the DNS server: the ISP's IPv6 resolvers from the live session.
        let isp: Ipv6Addr = "2804:14d:1::2".parse().unwrap();
        server.ctx.set_pppoe_status(Some(PppoeStatusResponse {
            state: PppoeSessionState::Connected,
            dns_servers: vec![IpAddr::V6(isp)],
            ..Default::default()
        }));
        server.cfg.local_dns = false;
        assert_eq!(announced_dns(&server), Some(vec![isp]), "no DNS built in");

        let configured: Ipv6Addr = "2001:db8::53".parse().unwrap();
        server.cfg.dns_servers = vec![configured];
        assert_eq!(
            announced_dns(&server),
            Some(vec![configured]),
            "configured wins"
        );
    }

    fn dummy_mac() -> MacAddr {
        MacAddr([0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
    }

    fn peer_ip() -> Ipv6Addr {
        "fe80::1".parse().unwrap()
    }

    fn build_solicit(with_rapid_commit: bool) -> Message {
        let mut msg = Message::new(MessageType::Solicit);
        msg.opts_mut().insert(DhcpOption::IANA(IANA {
            id: 12345,
            t1: 0,
            t2: 0,
            opts: DhcpOptions::new(),
        }));
        if with_rapid_commit {
            msg.opts_mut().insert(DhcpOption::RapidCommit);
        }
        msg
    }

    fn decode_reply(bytes: &[u8]) -> Message {
        Message::decode(&mut Decoder::new(bytes)).expect("Should decode valid DHCPv6 reply")
    }

    /// The status code inside the first `IA_NA` of a reply (panics on anything else).
    fn iana_status(res: &HandleResult<'_>) -> Status {
        let HandleResult::Reply(bytes, ..) = res else {
            panic!("Expected a Reply");
        };
        let reply = decode_reply(bytes);
        let Some(DhcpOption::IANA(iana)) = reply.opts().get(OptionCode::IANA) else {
            panic!("Missing IANA in Reply");
        };
        let Some(DhcpOption::StatusCode(status)) = iana.opts.get(OptionCode::StatusCode) else {
            panic!("Missing StatusCode in IANA");
        };
        status.status
    }

    /// The status code inside the first `IA_PD` of a reply (panics on anything else).
    fn iapd_status(res: &HandleResult<'_>) -> Status {
        let HandleResult::Reply(bytes, ..) = res else {
            panic!("Expected a Reply");
        };
        let reply = decode_reply(bytes);
        let Some(DhcpOption::IAPD(iapd)) = reply.opts().get(OptionCode::IAPD) else {
            panic!("Missing IA_PD in Reply");
        };
        let Some(DhcpOption::StatusCode(status)) = iapd.opts.get(OptionCode::StatusCode) else {
            panic!("Missing StatusCode in IA_PD");
        };
        status.status
    }

    /// Error statuses inside the IA (RFC 8415 §18.3): `NoAddrsAvail` / `NoPrefixAvail` for a
    /// SOLICIT or REQUEST with nothing to give (a REQUEST used to leave the IAs out), `NotOnLink` for a REQUEST for an off-link address, `NoBinding` for a
    /// RENEW of an unknown IA.
    #[test]
    fn requests_that_cannot_be_served_get_an_ia_error_status() {
        let identity = DeviceIdentity::new(dummy_mac(), None, None);
        let mut resp_vec = Vec::with_capacity(1024);

        let cfg = Dhcpv6Config {
            enabled: true,
            iface: "lo".to_string(),
            lease_time: 86400,
            ula_prefix: None,
            ula_prefix_len: 64,
            port: 547,
            pools: Vec::new(),
            dns_servers: Vec::new(),
            local_dns: true,
            search_domains: Vec::new(),
            boot_file: None,
            options: HashMap::new(),
            ntp_servers: Vec::new(),
        };
        let pool = Ipv6Pool::new(&Vec::new(), None, 64);
        let mut empty =
            Dhcpv6Server::new(cfg, pool, Duid::new(vec![1, 2, 3]), init_test_context().0);
        let res = empty.handle_solicit(
            &build_solicit(true),
            &dummy_client_duid(),
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );
        assert_eq!(iana_status(&res), Status::NoAddrsAvail);

        let mut msg = Message::new(MessageType::Request);
        msg.opts_mut()
            .insert(DhcpOption::ServerId(empty.server_duid.bytes.to_vec()));
        msg.opts_mut().insert(DhcpOption::IANA(IANA {
            id: 1,
            t1: 0,
            t2: 0,
            opts: DhcpOptions::new(),
        }));
        msg.opts_mut().insert(DhcpOption::IAPD(IAPD {
            id: 2,
            t1: 0,
            t2: 0,
            opts: DhcpOptions::new(),
        }));
        let mut resp_vec = Vec::with_capacity(1024);
        let res = empty.handle_request(
            &msg,
            dummy_client_duid(),
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );
        assert_eq!(iana_status(&res), Status::NoAddrsAvail);
        assert_eq!(iapd_status(&res), Status::NoPrefixAvail);

        let mut srv = dummy_server();
        let wrong_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut ia_opts = DhcpOptions::new();
        ia_opts.insert(DhcpOption::IAAddr(IAAddr {
            addr: wrong_ip,
            preferred_life: 0,
            valid_life: 0,
            opts: DhcpOptions::new(),
        }));
        let mut msg = Message::new(MessageType::Request);
        msg.opts_mut()
            .insert(DhcpOption::ServerId(srv.server_duid.bytes.to_vec()));
        msg.opts_mut().insert(DhcpOption::IANA(IANA {
            id: 1,
            t1: 0,
            t2: 0,
            opts: ia_opts,
        }));
        let mut resp_vec = Vec::with_capacity(1024);
        let res = srv.handle_request(
            &msg,
            dummy_client_duid(),
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );
        assert_eq!(iana_status(&res), Status::NotOnLink);

        let mut msg = Message::new(MessageType::Renew);
        msg.opts_mut()
            .insert(DhcpOption::ServerId(srv.server_duid.bytes.to_vec()));
        msg.opts_mut().insert(DhcpOption::IANA(IANA {
            id: 9991,
            t1: 0,
            t2: 0,
            opts: DhcpOptions::new(),
        }));
        let mut resp_vec = Vec::with_capacity(1024);
        let res = srv.handle_renew(
            &msg,
            dummy_client_duid(),
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );
        assert_eq!(iana_status(&res), Status::NoBinding);
    }

    /// RFC 8415 §18.3.7: a DECLINE for an address the client holds is acknowledged, the IA is
    /// reported as released and the address is quarantined, so it is not offered again once the
    /// client's binding is gone. The binding is committed to the context first, as the service
    /// does after the REPLY (without it the server logs "no binding found" and ignores the
    /// address). As in `DHCPv4` the quarantine ends after 2 h; it used to last until a restart.
    #[tokio::test(start_paused = true)]
    async fn decline_quarantines_the_address_of_a_committed_binding() {
        let mut srv = dummy_server();
        let ip: Ipv6Addr = "fd97:f00d:cafe:3731::101".parse().unwrap();
        let duid = dummy_client_duid();
        let mac = dummy_mac();
        // A one-address pool: after the client is gone the address is the only candidate, so
        // a second client getting nothing proves it is quarantined (not merely taken).
        srv.pool = Ipv6Pool::new(
            &[Dhcpv6Pool {
                range_start: Some(Ipv6AddrOrSuffix::Full(ip)),
                range_end: Some(Ipv6AddrOrSuffix::Full(ip)),
                ..Default::default()
            }],
            srv.cfg.ula_prefix,
            64,
        );
        assert_eq!(
            srv.pool.allocate(&srv.ctx, &duid, 1, Some(mac), None),
            vec![ip]
        );
        let _ = srv
            .ctx
            .apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
                mac: Some(mac),
                duid: duid.clone(),
                iaid: 1,
                ips: iter::once(ip).collect(),
                expires: SystemTime::now() + Duration::from_hours(1),
            })));
        assert!(srv.pool.has_binding(&srv.ctx, &duid, 1));

        let mut msg = Message::new(MessageType::Decline);
        msg.opts_mut()
            .insert(DhcpOption::ServerId(srv.server_duid.bytes.to_vec()));
        let mut ia_opts = DhcpOptions::new();
        ia_opts.insert(DhcpOption::IAAddr(IAAddr {
            addr: ip,
            preferred_life: 0,
            valid_life: 0,
            opts: DhcpOptions::new(),
        }));
        msg.opts_mut().insert(DhcpOption::IANA(IANA {
            id: 1,
            t1: 0,
            t2: 0,
            opts: ia_opts,
        }));

        let mut resp_vec = Vec::with_capacity(1024);
        let identity = DeviceIdentity::new(mac, None, None);
        let res = srv.handle_decline(&msg, &duid, Some(&identity), peer_ip(), &mut resp_vec);
        let HandleResult::Reply(bytes, _, _, _, _, released, _) = res else {
            panic!("Expected Decline acknowledgment");
        };
        assert_eq!(
            released.na,
            vec![1],
            "the declined IA is reported as released"
        );
        let reply = decode_reply(bytes);
        assert_eq!(reply.msg_type(), MessageType::Reply);
        assert!(reply.opts().get(OptionCode::StatusCode).is_some());

        // The binding is dropped (what the service does with `released`); the address stays
        // out of the pool for everyone else.
        let _ = srv.ctx.apply(DeviceUpdate::HostRemoved { mac });
        let other = Duid::new(vec![0, 3, 0, 1, 9, 9, 9, 9, 9, 9]);
        let ips = srv
            .pool
            .allocate(&srv.ctx, &other, 2, Some(MacAddr([9; 6])), None);
        assert!(
            ips.is_empty(),
            "declined {ip} must not be offered again, got {ips:?}"
        );
        time::advance(Duration::from_hours(2)).await;
        assert_eq!(
            srv.pool
                .allocate(&srv.ctx, &other, 2, Some(MacAddr([9; 6])), None),
            vec![ip],
            "the quarantine ends"
        );
    }

    /// A GUA is never leased for longer than the delegated prefix it lives under; the ULA, which
    /// is ours, follows the configured lease time whatever the delegation has left.
    #[test]
    fn lifetime_capping_respects_wan_prefix() {
        let ia_addr_lifetimes = |srv: &mut Dhcpv6Server| {
            let mut resp_vec = Vec::with_capacity(1024);
            let identity = DeviceIdentity::new(dummy_mac(), None, None);
            let res = srv.handle_solicit(
                &build_solicit(true),
                &dummy_client_duid(),
                Some(&identity),
                peer_ip(),
                &mut resp_vec,
            );
            let HandleResult::Reply(bytes, ..) = res else {
                panic!("Expected Reply");
            };
            let reply = decode_reply(bytes);
            let Some(DhcpOption::IANA(iana)) = reply.opts().get(OptionCode::IANA) else {
                panic!("Missing IANA in Reply");
            };
            let mut leases: Vec<_> = iana
                .opts
                .get_all(OptionCode::IAAddr)
                .into_iter()
                .flatten()
                .filter_map(|opt| match opt {
                    DhcpOption::IAAddr(a) => {
                        Some((a.addr.is_unique_local(), a.preferred_life, a.valid_life))
                    }
                    _ => None,
                })
                .collect();
            leases.sort_unstable();
            leases
        };

        let mut srv = dummy_server();
        assert_eq!(ia_addr_lifetimes(&mut srv), [(true, 43200, 86400)]);

        let mut srv = dummy_server();
        let gua: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        srv.served_ifindex = Some(0);
        srv.pool.set_gua_prefix(Ipv6Prefix::from_addr(gua));
        set_lan(&srv, None, Some(gua));
        assert_eq!(
            ia_addr_lifetimes(&mut srv),
            [(false, 3600, 3600), (true, 43200, 86400)],
        );
    }

    #[test]
    fn information_request_yields_reply_without_ia_na() {
        let srv = dummy_server();
        let msg = Message::new(MessageType::InformationRequest);
        let mut resp_vec = Vec::with_capacity(1024);
        let res =
            srv.handle_information_request(&msg, &dummy_client_duid(), peer_ip(), &mut resp_vec);

        match res {
            HandleResult::Reply(bytes, _, _, _, _, _, _) => {
                let reply = decode_reply(bytes);
                assert_eq!(reply.msg_type(), MessageType::Reply);
                assert!(reply.opts().get(OptionCode::IANA).is_none());
            }
            HandleResult::Ignore => panic!("Expected Reply"),
        }
    }

    #[test]
    fn solicit_with_iapd_yields_prefix_delegation() {
        let ula = "fd97:f00d:cafe::".parse::<Ipv6Addr>().unwrap();
        let cfg = Dhcpv6Config {
            enabled: true,
            iface: "lo".to_string(),
            lease_time: 86400,
            ula_prefix: Some(ula),
            ula_prefix_len: 48,
            port: 547,
            pools: Vec::new(),
            dns_servers: Vec::new(),
            local_dns: true,
            search_domains: Vec::new(),
            boot_file: None,
            options: HashMap::new(),
            ntp_servers: Vec::new(),
        };
        let pool = Ipv6Pool::new(&Vec::new(), Some(ula), 48);
        let ctx = init_test_context().0;
        let mut srv = Dhcpv6Server::new(cfg, pool, dummy_client_duid(), ctx);

        let mut msg = Message::new(MessageType::Solicit);
        msg.opts_mut().insert(DhcpOption::IAPD(IAPD {
            id: 888,
            t1: 0,
            t2: 0,
            opts: DhcpOptions::new(),
        }));

        let mut resp_vec = Vec::with_capacity(1024);
        let identity = DeviceIdentity::new(dummy_mac(), None, None);
        let res = srv.handle_solicit(
            &msg,
            &dummy_client_duid(),
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );

        match res {
            HandleResult::Reply(bytes, _, _, _, _, _, _) => {
                let reply = decode_reply(bytes);
                if let Some(DhcpOption::IAPD(iapd)) = reply.opts().get(OptionCode::IAPD) {
                    assert_eq!(iapd.id, 888);
                    if let Some(DhcpOption::IAPrefix(pref)) = iapd.opts.get(OptionCode::IAPrefix) {
                        assert_eq!(pref.prefix_len, 64);
                        assert!(!pref.prefix_ip.is_unspecified());
                    } else {
                        panic!("Missing IAPrefix in IAPD reply");
                    }
                } else {
                    panic!("Missing IAPD in reply");
                }
            }
            HandleResult::Ignore => panic!("Expected Reply with IA_PD"),
        }
    }

    #[test]
    fn test_boot_options() {
        let mut srv = dummy_server();
        let mac = dummy_mac();
        let bootfile_url = |srv: &Dhcpv6Server, identity: Option<&DeviceIdentity>| {
            let mut reply = Message::new(MessageType::Reply);
            srv.add_boot_options(&mut reply, identity);
            match reply.opts().get(OptionCode::Unknown(59)) {
                Some(DhcpOption::Unknown(opt)) => Some(opt.data().to_vec()),
                Some(other) => panic!("unexpected option 59 shape: {other:?}"),
                None => None,
            }
        };
        assert_eq!(bootfile_url(&srv, None), None, "no boot file configured");

        // 1. Global config: a full URL is passed through (Bootfile URL, RFC 5970).
        srv.cfg.boot_file = Some("http://[fd00::1]/boot/ipxe.efi".into());
        assert_eq!(
            bootfile_url(&srv, None),
            Some(b"http://[fd00::1]/boot/ipxe.efi".to_vec())
        );

        // 1b. A bare file name is turned into a URL on the ULA.
        srv.cfg.boot_file = Some("ipxe.efi".into());
        assert_eq!(
            bootfile_url(&srv, None),
            Some(b"http://[fd97:f00d:cafe:3731::]:8080/boot/ipxe.efi".to_vec())
        );
        srv.cfg.boot_file = Some("http://[fd00::1]/boot/ipxe.efi".into());

        // 2. A per-device boot file wins over the global one, only for that device.
        let _ = srv.ctx.apply(DeviceUpdate::CliHostUpdated {
            mac,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::Set("host".to_string()),
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::NoChange,
                v6_suffix: FieldUpdate::NoChange,
                origin: Origin::Static,
                boot_file: FieldUpdate::Set("http://custom/boot.efi".to_string()),
                class: FieldUpdate::NoChange,
            }),
        });
        let identity = DeviceIdentity::new(mac, None, None);
        assert_eq!(
            bootfile_url(&srv, Some(&identity)),
            Some(b"http://custom/boot.efi".to_vec())
        );
        let other = DeviceIdentity::new(MacAddr([9; 6]), None, None);
        assert_eq!(
            bootfile_url(&srv, Some(&other)),
            Some(b"http://[fd00::1]/boot/ipxe.efi".to_vec())
        );
    }

    /// A RELEASE or DECLINE from a DUID that does not own the binding releases nothing.
    #[test]
    fn rogue_v6_release_and_decline_release_nothing() {
        let mut srv = dummy_server();
        let ctx = srv.ctx.clone();
        let duid_legit = Duid::new(vec![1, 2, 3]);
        let duid_rogue = Duid::new(vec![9, 9, 9]);
        let ip = "fd00::100".parse().unwrap();
        let iaid = 777;

        let _ = ctx.apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
            mac: Some(dummy_mac()),
            duid: duid_legit,
            iaid,
            ips: iter::once(ip).collect(),
            expires: SystemTime::now() + Duration::from_hours(1),
        })));

        for kind in [MessageType::Release, MessageType::Decline] {
            let mut msg = Message::new(kind);
            msg.opts_mut()
                .insert(DhcpOption::ServerId(srv.server_duid.bytes.to_vec()));
            msg.opts_mut()
                .insert(DhcpOption::ClientId(duid_rogue.bytes.to_vec()));
            let mut iana_opts = DhcpOptions::new();
            iana_opts.insert(DhcpOption::IAAddr(IAAddr {
                addr: ip,
                preferred_life: 3600,
                valid_life: 3600,
                opts: DhcpOptions::new(),
            }));
            msg.opts_mut().insert(DhcpOption::IANA(IANA {
                id: iaid,
                t1: 1800,
                t2: 2880,
                opts: iana_opts,
            }));

            let mut resp_vec = Vec::new();
            let res = if kind == MessageType::Release {
                srv.handle_release(&msg, &duid_rogue, None, peer_ip(), &mut resp_vec)
            } else {
                srv.handle_decline(&msg, &duid_rogue, None, peer_ip(), &mut resp_vec)
            };
            let HandleResult::Reply(_, _, _, _, _, released, _) = res else {
                panic!("Expected Reply for rogue {kind:?}");
            };
            assert!(
                released.na.is_empty(),
                "Rogue {kind:?} should not release anything"
            );
        }
    }

    #[test]
    fn v6_custom_options_overwriting_is_prevented() {
        let mut srv = dummy_server();
        srv.cfg.options.insert(1, "hex:01".to_string()); // Client ID override attempt
        srv.cfg.options.insert(2, "hex:02".to_string()); // Server ID override attempt
        srv.cfg.options.insert(99, "s:hello".to_string()); // allowed custom option

        let mut reply = Message::new(MessageType::Reply);
        srv.add_custom_options(&mut reply);

        // Option 1 and 2 must NOT be present in custom options output
        assert!(reply.opts().get(OptionCode::Unknown(1)).is_none());
        assert!(reply.opts().get(OptionCode::Unknown(2)).is_none());
        // Option 99 must be present
        assert!(reply.opts().get(OptionCode::Unknown(99)).is_some());
    }

    #[test]
    fn test_dhcpv6_ntp_and_static_lease() {
        let mut srv = dummy_server();
        // Add some NTP servers to the config to test
        srv.cfg.ntp_servers = vec![
            "time.cloudflare.com".to_string(),
            "2001:4860:4806:8::".to_string(),
        ];

        let client_duid = dummy_client_duid();
        let mac = dummy_mac();
        let identity = DeviceIdentity::new(mac, None, None);
        let msg = build_solicit(true);
        let mut resp_vec = Vec::with_capacity(1024);

        let res = srv.handle_solicit(
            &msg,
            &client_duid,
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );
        if let HandleResult::Reply(bytes, _, _, _, _, _, _) = res {
            let reply = decode_reply(bytes);
            let ntp_opt = reply.opts().get(OptionCode::Unknown(56));
            assert!(ntp_opt.is_some());
        } else {
            panic!("Expected Reply");
        }

        // Test static lease (infinite lifetime)
        let _ = srv.ctx.apply(DeviceUpdate::CliHostUpdated {
            mac,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::Set("static-v6".to_string()),
                duid: FieldUpdate::Set(client_duid.clone()),
                v4_static: FieldUpdate::NoChange,
                v6_suffix: FieldUpdate::Set(Ipv6AddrOrSuffix::Suffix(Ipv6Suffix([
                    0, 0, 0, 0, 0, 0, 0, 10,
                ]))),
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                class: FieldUpdate::NoChange,
            }),
        });

        let mut resp_vec = Vec::with_capacity(1024);
        let res = srv.handle_solicit(
            &msg,
            &client_duid,
            Some(&identity),
            peer_ip(),
            &mut resp_vec,
        );
        if let HandleResult::Reply(bytes, _, _, _, _, _, _) = res {
            let reply = decode_reply(bytes);
            if let Some(DhcpOption::IANA(iana)) = reply.opts().get(OptionCode::IANA) {
                // Static ULA lease stays infinite, but T1/T2 are capped so the client still
                // renews (and follows a renumbered GUA).
                assert_eq!(iana.t1, MAX_T1_SECS);
                assert_eq!(iana.t2, MAX_T1_SECS * 8 / 5);
                if let Some(DhcpOption::IAAddr(ia_addr)) = iana.opts.get(OptionCode::IAAddr) {
                    assert_eq!(ia_addr.preferred_life, u32::MAX);
                    assert_eq!(ia_addr.valid_life, u32::MAX);
                } else {
                    panic!("Missing IAAddr in IANA");
                }
            } else {
                panic!("Missing IANA in Reply");
            }
        } else {
            panic!("Expected Reply");
        }
    }
}
