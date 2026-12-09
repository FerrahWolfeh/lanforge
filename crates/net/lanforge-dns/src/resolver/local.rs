//! Local DNS resolver backed by the `LanforgeContext`.

use arc_swap::{ArcSwap, Guard};
use lanforge_types::device::Device;
use lanforge_types::identifiers::{DeviceIdentifier, MacAddr};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::config::DnsConfig;
use crate::error::DnsError;
use crate::resolver::recursive::UpstreamStrategy;
use crate::utils::{
    extract_local_hostname, fast_lowercase, parse_arpa, parse_arpa_prefix, parse_arpa_wire,
};
use lanforge_core::context::LanforgeContext;
use lanforge_dns_wire::{
    PtrResponseArgs, SoaResponseArgs, WireHeader, WireLabelIter, WireOptScanner, WireQuestion,
    WireResponseWriter,
};
use lanforge_types::network::IpSubnet;
use lanforge_types::network::dns::{DnsClass, DnsRData, DnsRecord, DnsRecordType};

/// Address ranges whose reverse zones are served here as empty zones (RFC 6303 §4: private,
/// loopback, link-local, documentation, ULA; RFC 7793: shared address space 100.64.0.0/10).
const PRIVATE_REVERSE_ZONES: [IpSubnet; 16] = [
    v4(0, 0, 0, 0, 8),
    v4(10, 0, 0, 0, 8),
    v4(100, 64, 0, 0, 10),
    v4(127, 0, 0, 0, 8),
    v4(169, 254, 0, 0, 16),
    v4(172, 16, 0, 0, 12),
    v4(192, 0, 2, 0, 24),
    v4(192, 168, 0, 0, 16),
    v4(198, 51, 100, 0, 24),
    v4(203, 0, 113, 0, 24),
    v4(255, 255, 255, 255, 32),
    v6(Ipv6Addr::UNSPECIFIED, 128),
    v6(Ipv6Addr::LOCALHOST, 128),
    v6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 8),
    v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
];

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> IpSubnet {
    IpSubnet {
        addr: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        prefix_len,
    }
}

const fn v6(addr: Ipv6Addr, prefix_len: u8) -> IpSubnet {
    IpSubnet {
        addr: IpAddr::V6(addr),
        prefix_len,
    }
}

/// The site's domains as the hot path uses them: wire labels to match names under them, and the
/// first one, which PTR answers name hosts in. Swapped whole when the site's domains change.
#[derive(Debug)]
pub struct LocalZone {
    pub domains: Vec<String>,
    pub labels: Vec<Vec<Vec<u8>>>,
    pub primary: Arc<str>,
}

impl LocalZone {
    /// The zone of `domains`; none given means `lan`.
    #[must_use]
    pub fn new(domains: &[String]) -> Self {
        let domains = if domains.is_empty() {
            vec!["lan".to_string()]
        } else {
            domains.to_vec()
        };
        let labels = domains
            .iter()
            .map(|d| d.split('.').map(|l| l.as_bytes().to_vec()).collect())
            .collect();
        Self {
            primary: Arc::from(domains[0].as_str()),
            labels,
            domains,
        }
    }
}

/// Where a query name sits relative to the site's domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SitePlace<'a> {
    /// A site domain itself (`lan`). Each variant under a site domain carries the index of
    /// that domain in [`LocalZone::domains`].
    Apex(usize),
    /// One label under a site domain (`archie.lan`): a LAN host name.
    Host(&'a [u8], usize),
    /// Deeper under a site domain (`x.archie.lan`): the LAN serves no such names.
    Deeper(usize),
    /// Not under any site domain.
    Outside,
}

impl LocalZone {
    /// Where the name of `labels` sits relative to the site's domains.
    #[must_use]
    pub fn place<'a>(&self, labels: WireLabelIter<'a>) -> SitePlace<'a> {
        let name: SmallVec<[&[u8]; 8]> = labels.collect();
        for (zone, domain) in self.labels.iter().enumerate() {
            let Some(below) = name.len().checked_sub(domain.len()) else {
                continue;
            };
            let under = name[below..]
                .iter()
                .zip(domain)
                .all(|(a, b)| a.eq_ignore_ascii_case(b));
            if under {
                return match below {
                    0 => SitePlace::Apex(zone),
                    1 => SitePlace::Host(name[0], zone),
                    _ => SitePlace::Deeper(zone),
                };
            }
        }
        SitePlace::Outside
    }
}

/// Resolves local DNS queries (A/AAAA/PTR) using the `LanforgeContext`.
pub struct LocalResolver {
    pub cfg: Arc<DnsConfig>,
    pub ctx: LanforgeContext,
    zone: ArcSwap<LocalZone>,
}

impl LocalResolver {
    /// A resolver for `cfg.search_domains`; [`Self::set_domains`] changes them in place.
    #[must_use]
    pub fn new(cfg: Arc<DnsConfig>, ctx: LanforgeContext) -> Self {
        let zone = ArcSwap::from_pointee(LocalZone::new(&cfg.search_domains));
        Self { cfg, ctx, zone }
    }

    /// The site's domains in use now.
    #[must_use]
    pub fn zone(&self) -> Guard<Arc<LocalZone>> {
        self.zone.load()
    }

    /// Answers for `domains` from the next query on; queries in flight finish with the old ones.
    pub fn set_domains(&self, domains: &[String]) {
        self.zone.store(Arc::new(LocalZone::new(domains)));
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    #[must_use]
    pub fn resolve_ip(
        &self,
        hostname: &str,
        qtype: DnsRecordType,
    ) -> Option<SmallVec<[IpAddr; 8]>> {
        self.resolve_ip_status(hostname, qtype).0
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    #[must_use]
    pub fn resolve_ip_status(
        &self,
        hostname: &str,
        qtype: DnsRecordType,
    ) -> (Option<SmallVec<[IpAddr; 8]>>, bool) {
        if !matches!(
            qtype,
            DnsRecordType::A | DnsRecordType::AAAA | DnsRecordType::ANY
        ) {
            return (None, false);
        }

        let parsed_mac = MacAddr::parse(hostname);
        let resolved_mac = self.ctx.with_state(|state| {
            if let Some(ref mac) = parsed_mac
                && state.devices.contains_key(mac)
            {
                return Some(*mac);
            }
            // A name a forward or rewrite targets stays with its device (`state/names.rs`).
            if let Some(mac) = state.bound_device(hostname) {
                return Some(mac);
            }
            if let Some(mac) = state.indices.name_index.get(hostname).copied() {
                return Some(mac);
            }
            None
        });

        let mac = match resolved_mac {
            Some(m) => Some(m),
            None => {
                let threshold =
                    Duration::from_secs(u64::from(self.cfg.last_seen_threshold_days) * 86400);
                self.ctx.find_mac_by_hostname_jit(hostname, Some(threshold))
            }
        };

        if let Some(mac) = mac {
            let target_idx = self.ctx.target_ifindex();
            return self.ctx.with_state(|state| {
                if let Some(device) = state.devices.get(&mac) {
                    let (sys_gua, sys_ula) = if let Some(idx) = target_idx {
                        let ips = state.get_interface_ips(idx);
                        (ips.gua, ips.ula)
                    } else {
                        (None, None)
                    };
                    let gua = sys_gua.or(self.cfg.gua_prefix);
                    let ula = sys_ula.or(self.cfg.ula_prefix);
                    let mut ips = device.all_addresses_sorted(gua, ula);
                    ips.retain(|ip| match ip {
                        IpAddr::V4(_) => matches!(qtype, DnsRecordType::A | DnsRecordType::ANY),
                        IpAddr::V6(_) => matches!(qtype, DnsRecordType::AAAA | DnsRecordType::ANY),
                    });
                    let ret = if ips.is_empty() { None } else { Some(ips) };
                    (ret, true)
                } else {
                    (None, false)
                }
            });
        }

        (None, false)
    }

    #[must_use]
    pub fn resolve_device(
        &self,
        id: &DeviceIdentifier,
        qtype: DnsRecordType,
    ) -> Option<SmallVec<[IpAddr; 8]>> {
        match id {
            DeviceIdentifier::Mac(mac) => self
                .ctx
                .with_device(mac, |device| {
                    self.collect_device_ips_filtered(device, qtype)
                })
                .flatten(),
            DeviceIdentifier::Name(name) => self.resolve_ip(name, qtype),
        }
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn resolve_ptr(&self, qname: &str) -> Result<Option<(String, String)>, DnsError> {
        let Some(target_ip) = parse_arpa(qname) else {
            return Ok(None);
        };

        let result = self.ctx.with_state(|state| {
            let mac = state.get_mac_by_ip(target_ip)?;
            let device = state.devices.get(&mac)?;
            let (host, domain) = self.get_ptr_parts(device);
            Some((host.into_owned(), domain.into_owned()))
        });

        Ok(result)
    }

    #[must_use]
    pub fn get_ptr_parts<'d>(&self, device: &'d Device) -> (Cow<'d, str>, Cow<'_, str>) {
        let host = if device.hostname.name.is_empty() {
            Cow::Borrowed(device.dns_fallback.as_str())
        } else {
            let name = &device.hostname.name;
            if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                Cow::Borrowed(name.as_str())
            } else {
                Cow::Owned(name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "-"))
            }
        };

        let domain = self.zone().primary.to_string();
        (host, Cow::Owned(domain))
    }

    #[must_use]
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn collect_device_ips_filtered(
        &self,
        device: &Device,
        qtype: DnsRecordType,
    ) -> Option<SmallVec<[IpAddr; 8]>> {
        if !matches!(
            qtype,
            DnsRecordType::A | DnsRecordType::AAAA | DnsRecordType::ANY
        ) {
            return None;
        }

        let mut ips = self.collect_device_ips(device);
        ips.retain(|ip| match ip {
            IpAddr::V4(_) => matches!(qtype, DnsRecordType::A | DnsRecordType::ANY),
            IpAddr::V6(_) => matches!(qtype, DnsRecordType::AAAA | DnsRecordType::ANY),
        });

        if ips.is_empty() { None } else { Some(ips) }
    }

    #[must_use]
    pub fn resolve_local(&self, qname: &str, qtype: DnsRecordType) -> Option<Vec<DnsRecord>> {
        let zone = self.zone();
        let hostname = extract_local_hostname(qname, &zone.labels)?;
        self.ctx.with_state(|state| {
            let mac = state.indices.name_index.get(hostname)?;
            let device = state.devices.get(mac)?;
            self.resolve_local_with_device(qname, device, qtype)
        })
    }

    #[must_use]
    pub fn resolve_local_with_device(
        &self,
        qname: &str,
        device: &Device,
        qtype: DnsRecordType,
    ) -> Option<Vec<DnsRecord>> {
        if !matches!(
            qtype,
            DnsRecordType::A | DnsRecordType::AAAA | DnsRecordType::ANY
        ) {
            return None;
        }

        let ips = self.collect_device_ips(device);
        let mut records = Vec::new();
        let qname_arc: Arc<str> = Arc::from(qname);

        for ip in ips {
            match ip {
                IpAddr::V4(v4) if matches!(qtype, DnsRecordType::A | DnsRecordType::ANY) => {
                    records.push(DnsRecord {
                        name: Arc::clone(&qname_arc),
                        rtype: DnsRecordType::A,
                        rclass: DnsClass::IN,
                        ttl: self.cfg.ttl,
                        rdata: DnsRData::A(v4),
                    });
                }
                IpAddr::V6(v6) if matches!(qtype, DnsRecordType::AAAA | DnsRecordType::ANY) => {
                    records.push(DnsRecord {
                        name: Arc::clone(&qname_arc),
                        rtype: DnsRecordType::AAAA,
                        rclass: DnsClass::IN,
                        ttl: self.cfg.ttl,
                        rdata: DnsRData::AAAA(v6),
                    });
                }
                _ => {}
            }
        }

        if records.is_empty() {
            None
        } else {
            Some(records)
        }
    }

    #[must_use]
    pub fn collect_device_ips(&self, device: &Device) -> SmallVec<[IpAddr; 8]> {
        let (sys_gua, sys_ula) = if let Some(idx) = self.ctx.target_ifindex() {
            self.ctx.with_state(|state| {
                let ips = state.get_interface_ips(idx);
                (ips.gua, ips.ula)
            })
        } else {
            (None, None)
        };
        let gua = sys_gua.or(self.cfg.gua_prefix);
        let ula = sys_ula.or(self.cfg.ula_prefix);
        device.all_addresses_sorted(gua, ula)
    }

    /// Answers what the router owns, whatever the type; `false` sends the query on.
    ///
    /// Names under the site's domains never leave the router (dnsmasq's `local=/lan/`): a host
    /// the LAN knows answers its addresses, or NODATA for any other type; a host it does not
    /// know, or a deeper name, is NXDOMAIN; the domain itself is NODATA (an NXDOMAIN there
    /// would deny every name under it, RFC 8020). Those negative answers carry the site domain's
    /// SOA so resolvers may cache them (RFC 2308 §3), and the domain answers a query for its SOA.
    /// A dotless name is looked up as a LAN host and never forwarded either (dnsmasq's
    /// `domain-needed`) — an `IoT` device looping on `:0` is answered here — except the root and TLD delegation lookups (NS/SOA/DS/DNSKEY of a name
    /// that is not a LAN host, e.g. `. NS`, `com. DS`). Reverse names (PTR) of LAN addresses
    /// are answered when known, else forwarded (private ranges: see
    /// [`Self::reply_private_reverse`]).
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn resolve_local_wire(
        &self,
        data: &[u8],
        header: &WireHeader,
        question: &WireQuestion<'_>,
        has_upstreams: bool,
        resp: &mut Vec<u8>,
    ) -> bool {
        let qtype = DnsRecordType::from(question.qtype());
        let zone = self.zone();
        let place = zone.place(question.labels());
        // The site domain the name is under; a dotless name is not in any zone the router owns.
        let apex = match place {
            SitePlace::Apex(i) | SitePlace::Host(_, i) | SitePlace::Deeper(i) => {
                Some(zone.domains[i].as_str())
            }
            SitePlace::Outside => None,
        };
        let reply = |rcode: u8, answer: bool, resp: &mut Vec<u8>| {
            let edns = WireOptScanner::scan(data, header, question);
            match apex {
                Some(zone) => WireResponseWriter::write_soa_response(
                    SoaResponseArgs {
                        query_data: data,
                        question,
                        rcode,
                        zone,
                        ttl: self.cfg.ttl,
                        answer,
                        edns,
                        ra: has_upstreams,
                    },
                    resp,
                ),
                None => WireResponseWriter::write_error_response(
                    data,
                    question,
                    rcode,
                    edns,
                    has_upstreams,
                    resp,
                ),
            }
            true
        };

        let host = match place {
            SitePlace::Apex(_) => return reply(0, qtype == DnsRecordType::SOA, resp),
            SitePlace::Deeper(_) => return reply(3, false, resp),
            SitePlace::Host(label, _) => label,
            SitePlace::Outside => {
                let mut labels = question.labels();
                match (labels.next(), labels.next()) {
                    (Some(label), None) => label,
                    _ => {
                        return qtype == DnsRecordType::PTR
                            && self.reply_ptr(data, header, question, has_upstreams, resp);
                    }
                }
            }
        };
        let raw = String::from_utf8_lossy(host);
        let host = fast_lowercase(&raw);

        if matches!(
            qtype,
            DnsRecordType::A | DnsRecordType::AAAA | DnsRecordType::ANY
        ) {
            let (ips, device_exists) = self.resolve_ip_status(&host, qtype);
            if let Some(ips) = ips {
                WireResponseWriter::write_ip_response(
                    data,
                    question,
                    &ips,
                    self.cfg.ttl,
                    WireOptScanner::scan(data, header, question),
                    has_upstreams,
                    resp,
                );
                return true;
            }
            return reply(if device_exists { 0 } else { 3 }, false, resp);
        }

        let (ips, device_exists) = self.resolve_ip_status(&host, DnsRecordType::A);
        let known = ips.is_some() || device_exists;
        let delegation = matches!(
            qtype,
            DnsRecordType::NS
                | DnsRecordType::SOA
                | DnsRecordType::Unknown(43) // DS
                | DnsRecordType::Unknown(48) // DNSKEY
        );
        if place == SitePlace::Outside && delegation && !known {
            return false;
        }
        reply(if known { 0 } else { 3 }, false, resp)
    }

    /// The empty-zone answer for a name in a private reverse zone ([`PRIVATE_REVERSE_ZONES`],
    /// RFC 6303 §3) that no configured route takes: NXDOMAIN below the zone apex, NODATA at
    /// it (its SOA answers), with the zone's SOA so resolvers cache it. `false` sends it on.
    pub fn reply_private_reverse(
        &self,
        data: &[u8],
        header: &WireHeader,
        question: &WireQuestion<'_>,
        routes: &UpstreamStrategy,
        has_upstreams: bool,
        resp: &mut Vec<u8>,
    ) -> bool {
        let Some((prefix, bits)) = parse_arpa_prefix(question.labels()) else {
            return false;
        };
        // A zone is cut at a label boundary: an octet, or a nibble in `ip6.arpa`.
        let unit = if prefix.is_ipv4() { 8 } else { 4 };
        let Some(apex_bits) = PRIVATE_REVERSE_ZONES.iter().find_map(|zone| {
            let apex_bits = zone.prefix_len.div_ceil(unit) * unit;
            (bits >= apex_bits && zone.contains(prefix)).then_some(apex_bits)
        }) else {
            return false;
        };
        if routes.routes(question) {
            return false;
        }
        let labels: Vec<&[u8]> = question.labels().collect();
        let keep = usize::from(apex_bits / unit) + 2;
        let zone = labels[labels.len() - keep..]
            .iter()
            .map(|l| String::from_utf8_lossy(l))
            .collect::<Vec<_>>()
            .join(".");
        let at_apex = bits == apex_bits;
        WireResponseWriter::write_soa_response(
            SoaResponseArgs {
                query_data: data,
                question,
                rcode: if at_apex { 0 } else { 3 },
                zone: &zone,
                ttl: self.cfg.ttl,
                answer: at_apex && question.qtype() == u16::from(DnsRecordType::SOA),
                edns: WireOptScanner::scan(data, header, question),
                ra: has_upstreams,
            },
            resp,
        );
        true
    }

    /// The PTR answer for a reverse name of a LAN address, when the router knows it.
    fn reply_ptr(
        &self,
        data: &[u8],
        header: &WireHeader,
        question: &WireQuestion<'_>,
        has_upstreams: bool,
        resp: &mut Vec<u8>,
    ) -> bool {
        let Some(target_ip) = parse_arpa_wire(question.labels()) else {
            return false;
        };
        let ptr_res = self.ctx.with_state(|state| {
            let mac = state.get_mac_by_ip(target_ip)?;
            let device = state.devices.get(&mac)?;
            let (host, domain) = self.get_ptr_parts(device);
            Some((host.into_owned(), domain.into_owned()))
        });
        let Some((host, domain)) = ptr_res else {
            return false;
        };
        WireResponseWriter::write_ptr_response(
            PtrResponseArgs {
                query_data: data,
                question,
                host: &host,
                domain: &domain,
                ttl: self.cfg.ttl,
                edns: WireOptScanner::scan(data, header, question),
                ra: has_upstreams,
            },
            resp,
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_tests::common::{init_test_context, mock_config, register_test_device};
    use lanforge_types::device::{Ipv6AddrOrSuffix, Origin};
    use lanforge_types::identifiers::MacAddr;
    use lanforge_types::update::{CliHostUpdate, DeviceUpdate, FieldUpdate};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    #[test]
    fn should_resolve_device_by_hostname_and_mac() {
        let ctx = init_test_context();
        let mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11]);
        let ip = Ipv4Addr::new(10, 0, 0, 42);

        let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
            mac,
            ip,
            expires: SystemTime::now() + Duration::from_secs(3600),
        });
        let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
            mac,
            hostname: "printer".to_string(),
        });

        let resolver = LocalResolver::new(Arc::new(mock_config()), ctx);

        // Resolve by hostname
        let ips = resolver
            .resolve_ip("printer", DnsRecordType::A)
            .expect("Must resolve printer");
        assert_eq!(ips.as_slice(), &[IpAddr::V4(ip)]);

        // Resolve by MAC string
        let mac_str = mac.to_string();
        let ips_mac = resolver
            .resolve_ip(&mac_str, DnsRecordType::A)
            .expect("Must resolve MAC");
        assert_eq!(ips_mac.as_slice(), &[IpAddr::V4(ip)]);

        // Unknown device
        assert!(resolver.resolve_ip("unknown", DnsRecordType::A).is_none());
    }

    #[test]
    fn should_resolve_ptr_for_known_ip() {
        let ctx = init_test_context();
        let mac = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x22]);
        let ip = Ipv4Addr::new(10, 0, 0, 99);

        let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
            mac,
            ip,
            expires: SystemTime::now() + Duration::from_secs(3600),
        });
        let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
            mac,
            hostname: "nas-box".to_string(),
        });

        let resolver = LocalResolver::new(Arc::new(mock_config()), ctx);

        let ptr_query = "99.0.0.10.in-addr.arpa";
        let (host, domain) = resolver
            .resolve_ptr(ptr_query)
            .unwrap()
            .expect("Must resolve PTR");
        assert_eq!(host, "nas-box");
        assert_eq!(domain, "lan");
    }

    /// PTR names are accepted with or without the trailing dot, for IPv4 and for IPv6 nibbles.
    #[test]
    fn ptr_accepts_trailing_dot_for_v4_and_v6() {
        let ctx = init_test_context();
        register_test_device(
            &ctx,
            "printer",
            MacAddr([1, 2, 3, 4, 5, 2]),
            Ipv4Addr::new(192, 168, 1, 20),
        );
        let mac_v6 = MacAddr([1, 2, 3, 4, 5, 3]);
        let _ = ctx.apply(DeviceUpdate::SlaacObserved {
            mac: mac_v6,
            addr: "2001:db8::beef".parse().unwrap(),
            is_active: true,
        });
        let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
            mac: mac_v6,
            hostname: "ipv6-host".to_string(),
        });
        let resolver = LocalResolver::new(Arc::new(mock_config()), ctx);

        let v6 = "f.e.e.b.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        for (qname, host) in [
            ("20.1.168.192.in-addr.arpa", "printer"),
            ("20.1.168.192.in-addr.arpa.", "printer"),
            (v6, "ipv6-host"),
            (&format!("{v6}."), "ipv6-host"),
        ] {
            let (found, domain) = resolver
                .resolve_ptr(qname)
                .unwrap()
                .unwrap_or_else(|| panic!("PTR must resolve: {qname}"));
            assert_eq!((found.as_str(), domain.as_str()), (host, "lan"), "{qname}");
        }
    }

    /// Every configured search domain (and the bare name) resolves to the same host.
    #[test]
    fn every_search_domain_resolves_the_host() {
        let ctx = init_test_context();
        let mut cfg = mock_config();
        cfg.search_domains = vec!["lan".to_string(), "local".to_string()];
        register_test_device(
            &ctx,
            "workstation",
            MacAddr([1, 2, 3, 4, 5, 3]),
            Ipv4Addr::new(192, 168, 1, 50),
        );
        let resolver = LocalResolver::new(Arc::new(cfg), ctx);
        for name in ["workstation.lan", "workstation.local", "workstation"] {
            assert!(
                resolver.resolve_local(name, DnsRecordType::A).is_some(),
                "{name}"
            );
        }
    }

    /// AAAA answers merge the static suffix under both prefixes with the observed SLAAC
    /// addresses, and never leak link-local or loopback addresses.
    #[test]
    fn aaaa_merges_static_suffix_and_observed_but_not_link_local() {
        let ctx = init_test_context();
        let mut cfg = mock_config();
        cfg.ula_prefix = Some("fd00:1234::".parse().unwrap());
        cfg.gua_prefix = Some("2001:db8:abcd::".parse().unwrap());
        let resolver = LocalResolver::new(Arc::new(cfg), ctx.clone());
        let mac = MacAddr([0, 0, 0, 0, 0, 0xFF]);

        let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
            mac,
            hostname: "hybrid".to_string(),
        });
        let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
            mac,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::NoChange,
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::NoChange,
                v6_suffix: FieldUpdate::Set(Ipv6AddrOrSuffix::parse("::dead:beef").unwrap()),
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                dns_fallback: FieldUpdate::NoChange,
                class: FieldUpdate::NoChange,
            }),
        });
        let observed: Ipv6Addr = "2001:db8:abcd::1111".parse().unwrap();
        for addr in [
            observed,
            "fe80::8647:9ff:fe85:d212".parse().unwrap(),
            Ipv6Addr::LOCALHOST,
        ] {
            let _ = ctx.apply(DeviceUpdate::SlaacObserved {
                mac,
                addr,
                is_active: true,
            });
        }

        let results = resolver.resolve_ip("hybrid", DnsRecordType::AAAA).unwrap();
        let mut got: Vec<_> = results.iter().copied().collect();
        got.sort();
        let mut want: Vec<IpAddr> = [
            "fd00:1234::dead:beef",
            "2001:db8:abcd::dead:beef",
            "2001:db8:abcd::1111",
        ]
        .iter()
        .map(|a| IpAddr::V6(a.parse().unwrap()))
        .collect();
        want.sort();
        assert_eq!(got, want);

        // No current GUA prefix (PD withdrawn, or not yet known after a restart): an observed
        // global address belongs to a prefix that may be gone, so only the ULA is answered.
        let mut no_gua = mock_config();
        no_gua.ula_prefix = Some("fd00:1234::".parse().unwrap());
        let resolver = LocalResolver::new(Arc::new(no_gua), ctx);
        let results = resolver.resolve_ip("hybrid", DnsRecordType::AAAA).unwrap();
        assert_eq!(
            results.as_slice(),
            [IpAddr::V6("fd00:1234::dead:beef".parse().unwrap())]
        );
    }

    /// The site's domains change in place: the PTR domain follows the first one, and
    /// an empty list falls back to `lan`.
    #[test]
    fn set_domains_swaps_the_zone() {
        let resolver = LocalResolver::new(Arc::new(mock_config()), init_test_context());
        assert_eq!(&*resolver.zone().primary, "lan");

        resolver.set_domains(&["home.arpa".to_string(), "lan".to_string()]);
        let zone = resolver.zone();
        assert_eq!(&*zone.primary, "home.arpa");
        assert_eq!(zone.labels[0], [b"home".to_vec(), b"arpa".to_vec()]);

        resolver.set_domains(&[]);
        assert_eq!(resolver.zone().domains, ["lan"]);
    }
}
