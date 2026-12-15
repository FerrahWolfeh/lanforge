//! RA packet construction and `ICMPv6` checksum (`RFC 4861 §4.2`).
//!
//! Manual assembly of `ICMPv6` `Router Advertisement` packets with options.
//! Used by the `RaService` to build raw bytes for injection via raw sockets.
//!
//! ## RA Packet Structure
//!
//! ```text
//! [ ICMPv6 Header: Type=134, Code=0, Checksum ]
//! [ RA Fixed Fields: HopLimit, M/O/Prf flags, RouterLifetime ]
//! [ Option 1: Source Link-Layer Address (MAC) ]
//! [ Option 5: MTU (if configured) ]
//! [ Option 3: Prefix Information (one per prefix, SLAAC) ]
//! [ Option 25: RDNSS (DNS servers) ]
//! [ Option 31: DNSSL (search domains) ]
//! ```

use lanforge_types::network::ra::{PrefixSource, RAPrefix};

use std::net::Ipv6Addr;
use std::time::Duration;

use crate::RaConfig;

/// `ICMPv6` type for `Router Advertisement` (`134` per `RFC 4861`).
pub const ICMPV6_TYPE_RA: u8 = 134;

// ---------------------------------------------------------------------------
// RA Packet Assembly (RFC 4861 §4.2)
// ---------------------------------------------------------------------------

/// Builds a complete RA packet as raw bytes.
///
/// # Arguments
///
/// * `cfg` — RA service configuration (prefixes, DNS, flags, lifetimes)
/// * `mac` — source link-layer address (router's MAC)
/// * `gua_prefix` — current `GUA` prefix for `AutoGua` prefix resolution
/// * `default_dns` — the resolvers advertised as RDNSS when `cfg` names no RDNSS server: this
///   router while its DNS serves, or the ISP's when the local DNS is off (chosen by the caller)
///
/// # Returns
///
/// A `Vec<u8>` containing the full `ICMPv6` `RA` packet with checksum calculated.
/// The caller must prepend an IPv6 header (src=link-local, dst=`ff02::1`, `next_hdr=58`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_ra_packet(
    cfg: &RaConfig,
    mac: [u8; 6],
    gua_prefix: Option<(&Ipv6Addr, u32, u32)>,
    ula_prefix: Option<&Ipv6Addr>,
    deprecated_prefixes: &[(Ipv6Addr, u32)],
    default_dns: &[Ipv6Addr],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(256);

    // ── ICMPv6 Header ────────────────────────────────────────────────────
    p.push(ICMPV6_TYPE_RA);
    p.push(0u8); // code = 0
    p.extend([0u8; 2]); // checksum placeholder

    // ── RA Fixed Fields ──────────────────────────────────────────────────
    p.push(cfg.hop_limit);

    // Flags byte (RFC 4861 §4.2 + RFC 4191 §2.1):
    //   bit 7 (0x80): M — Managed Address Configuration
    //   bit 6 (0x40): O — Other Configuration
    //   bits 3–4:     Prf — Default Router Preference
    let flags: u8 = if cfg.managed { 0x80 } else { 0 }
        | if cfg.other_config { 0x40 } else { 0 }
        | cfg.priority.bits();
    p.push(flags);

    let rl = cfg.effective_router_lifetime().as_secs().min(9000) as u16;
    p.extend(rl.to_be_bytes());
    p.extend(cfg.reachable_time.to_be_bytes());
    p.extend(cfg.retrans_timer.to_be_bytes());

    // ── Option 1: Source Link-Layer Address (RFC 4861 §4.6.1) ─────────────
    // Mandatory in multicast RAs; allows clients to update their NDP cache.
    p.push(1u8); // type
    p.push(1u8); // length = 1 × 8 bytes
    p.extend_from_slice(&mac);

    // ── Option 5: MTU (RFC 4861 §4.6.4) ───────────────────────────────────
    // Announces MTU when the WAN bandwidth has a value lower than 1500 (e.g., PPPoE = 1492).
    // Without this option, clients assume 1500 and may suffer silent fragmentation.
    if let Some(mtu) = cfg.mtu {
        p.push(5u8); // type
        p.push(1u8); // length = 8 bytes
        p.extend([0u8; 2]); // reserved
        p.extend(mtu.to_be_bytes());
    }

    // ── Option 3: Prefix Information (RFC 4861 §4.6.2) ────────────────────
    for pc in &cfg.prefixes {
        let (addr, valid_lt, pref_lt) = match pc.source {
            PrefixSource::Static | PrefixSource::Ula => (
                pc.resolved_address(),
                pc.valid_lifetime.as_u32(),
                pc.preferred_lifetime.as_u32(),
            ),
            PrefixSource::AutoUla => {
                let addr = pc.resolved_address().or_else(|| ula_prefix.copied());
                (
                    addr,
                    pc.valid_lifetime.as_u32(),
                    pc.preferred_lifetime.as_u32(),
                )
            }
            PrefixSource::AutoGua => {
                if let Some((addr, preferred, valid)) = gua_prefix {
                    (Some(*addr), valid, preferred)
                } else {
                    (None, 0, 0)
                }
            }
        };
        if let Some(addr) = addr {
            push_prefix_option_raw(
                &mut p,
                &addr,
                pc.prefix_len,
                PrefixOptionFlags {
                    on_link: pc.on_link,
                    autonomous: pc.autonomous,
                    router_addr: pc.router_addr,
                },
                valid_lt,
                pref_lt,
            );
        }
    }

    // ── Deprecated Prefixes (RFC 4861 §6.2.4 / §6.2.6) ───────────────────
    // Same length and L/A flags the prefix was advertised with (the config entry it came
    // from), so a deprecation never turns on SLAAC for a prefix that had A=0. Never R: the
    // address is the prefix, not this router's.
    for &(addr, remaining_valid) in deprecated_prefixes {
        let is_ula = addr.segments()[0] & 0xfe00 == 0xfc00;
        let source = cfg.prefixes.iter().find(|pc| match pc.source {
            PrefixSource::AutoGua => !is_ula,
            PrefixSource::AutoUla | PrefixSource::Ula => is_ula,
            PrefixSource::Static => false,
        });
        let (len, on_link, autonomous) = source.map_or((64, true, true), |pc| {
            (pc.prefix_len, pc.on_link, pc.autonomous)
        });
        push_prefix_option_raw(
            &mut p,
            &addr,
            len,
            PrefixOptionFlags {
                on_link,
                autonomous,
                router_addr: false,
            },
            remaining_valid,
            0,
        );
    }

    // ── Option 25: RDNSS (RFC 8106 §3.1) ─────────────────────────────────
    let configured = cfg.rdnss.iter().any(|r| !r.servers.is_empty());
    let defaults = (!configured).then_some((default_dns, None));
    let sets = cfg
        .rdnss
        .iter()
        .map(|r| (r.servers.as_slice(), r.lifetime))
        .chain(defaults);
    for (servers, lifetime) in sets {
        if servers.is_empty() {
            continue;
        }
        let n = servers.len();
        p.push(25u8);
        // length in 8B units: 1 (8B header) + 2 per server (16B each)
        p.push(u8::try_from(1 + 2 * n).unwrap_or(u8::MAX));
        p.extend([0u8; 2]); // reserved
        p.extend(get_dns_lifetime(lifetime, cfg.max_interval).to_be_bytes());
        for srv in servers {
            p.extend_from_slice(&srv.octets());
        }
    }

    // ── Option 31: DNSSL (RFC 8106 §3.2) ─────────────────────────────────
    for dnssl in &cfg.dnssl {
        if dnssl.domains.is_empty() {
            continue;
        }
        let start_opt = p.len();
        p.push(31u8); // type
        p.push(0u8); // length placeholder
        p.extend([0u8; 2]); // reserved
        p.extend(get_dns_lifetime(dnssl.lifetime, cfg.max_interval).to_be_bytes());

        let start_data = p.len();
        encode_dns_wire_into(&dnssl.domains, &mut p);
        let data_len = p.len() - start_data;
        let total = 8 + data_len;
        let padded = (total + 7) & !7;
        let pad_bytes = padded - total;
        p.resize(p.len() + pad_bytes, 0u8); // zero padding
        p[start_opt + 1] = u8::try_from(padded / 8).unwrap_or(u8::MAX);
    }

    p
}

/// Resolves the effective lifetime of a DNS option, defaulting to 2 × `max_interval` if not set.
fn get_dns_lifetime(configured_lifetime: Option<u32>, max_interval: Duration) -> u32 {
    configured_lifetime
        .unwrap_or_else(|| u32::try_from(max_interval.as_secs() * 2).unwrap_or(u32::MAX))
}

/// Zeros out the host bits of an IPv6 address based on the prefix length using bitwise mask.
#[must_use]
pub fn mask_ipv6_address(addr: &Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len >= 128 {
        return *addr;
    }
    if prefix_len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = !0u128 << (128 - prefix_len);
    let ip_val = u128::from(*addr);
    Ipv6Addr::from(ip_val & mask)
}

/// RFC 4861 §4.6.2 / RFC 3775 Prefix Information Option flags (L, A, R).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixOptionFlags {
    /// On-link flag (L, bit 7).
    pub on_link: bool,
    /// Autonomous address-configuration flag (A, bit 6).
    pub autonomous: bool,
    /// Router address flag (R, bit 5, RFC 3775).
    pub router_addr: bool,
}

impl PrefixOptionFlags {
    fn to_byte(self) -> u8 {
        (u8::from(self.on_link) << 7)
            | (u8::from(self.autonomous) << 6)
            | (u8::from(self.router_addr) << 5)
    }
}

/// Pushes a Prefix Information Option (type 3) onto the RA packet using scalar attributes.
pub fn push_prefix_option_raw(
    p: &mut Vec<u8>,
    addr: &Ipv6Addr,
    prefix_len: u8,
    flags: PrefixOptionFlags,
    valid_lifetime: u32,
    preferred_lifetime: u32,
) {
    p.push(3u8); // type
    p.push(4u8); // length = 4 × 8 = 32 bytes
    p.push(prefix_len);
    p.push(flags.to_byte());

    p.extend(valid_lifetime.to_be_bytes());
    p.extend(preferred_lifetime.to_be_bytes());
    p.extend([0u8; 4]); // reserved

    // Zero out host bits based on prefix_len.
    let octets = mask_ipv6_address(addr, prefix_len).octets();
    p.extend_from_slice(&octets);
}

/// Pushes a Prefix Information Option (type 3) onto the RA packet.
///
/// Follows RFC 4861 §4.6.2: sets L/A/R flags, prefix length, lifetimes,
/// and rounds the prefix to 64 bits for SLAAC compatibility.
pub fn push_prefix_option(p: &mut Vec<u8>, addr: &Ipv6Addr, cfg: &RAPrefix) {
    push_prefix_option_raw(
        p,
        addr,
        cfg.prefix_len,
        PrefixOptionFlags {
            on_link: cfg.on_link,
            autonomous: cfg.autonomous,
            router_addr: cfg.router_addr,
        },
        cfg.valid_lifetime.as_u32(),
        cfg.preferred_lifetime.as_u32(),
    );
}

/// Encodes domain names in DNS wire format (RFC 1035 §3.1) directly into an existing buffer.
pub fn encode_dns_wire_into(domains: &[String], out: &mut Vec<u8>) {
    for domain in domains {
        for label in domain.trim_end_matches('.').split('.') {
            let b = label.as_bytes();
            out.push(u8::try_from(b.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(b);
        }
        out.push(0u8); // domain terminator
    }
}

/// Encodes domain names in DNS wire format (RFC 1035 §3.1).
///
/// Each label is prefixed by its length. Terminated by a zero byte.
/// Used for the DNSSL option (RFC 8106 §3.2).
///
/// # Example
///
/// `["home.arpa"]` → `b"\x04home\x04arpa\x00"`
#[must_use]
pub fn encode_dns_wire(domains: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_dns_wire_into(domains, &mut out);
    out
}

// ---------------------------------------------------------------------------
// ICMPv6 Checksum — RFC 4443 §2.3
// ---------------------------------------------------------------------------

/// Computes the `ICMPv6` checksum per `RFC 4443 §2.3`.
///
/// Uses the `IPv6` pseudo-header (`src`, `dst`, `upper-layer-packet-length`, `next-header=58`)
/// plus the `ICMPv6` payload. The checksum field in the payload must be zeroed.
/// Receivers detecting an incorrect checksum MUST discard the packet silently.
#[must_use]
pub fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, payload: &[u8]) -> u16 {
    let mut acc = 0u32;

    for seg in src.segments() {
        acc += u32::from(seg);
    }
    for seg in dst.segments() {
        acc += u32::from(seg);
    }

    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    acc += len >> 16;
    acc += len & 0xFFFF;
    acc += 58u32; // next-header = ICMPv6

    let iter = payload.as_chunks::<2>();
    for chunk in iter.0 {
        acc += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [tail] = iter.1 {
        acc += u32::from(*tail) << 8; // right-aligned zero padding
    }

    // One's complement folding
    while acc >> 16 != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !u16::try_from(acc).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

/// Test-only RA option walker shared with the service integration tests.
#[cfg(test)]
pub(crate) mod test_support {
    /// Walks the TLV options of an RA (after the 16-byte `ICMPv6` + RA header) and returns each
    /// whole option as `(type, bytes)`. Panics on a zero or overrunning length, so a malformed
    /// option chain fails the test instead of being skipped over.
    #[must_use]
    pub fn ra_options(ra: &[u8]) -> Vec<(u8, &[u8])> {
        let mut out = Vec::new();
        let mut idx = 16;
        while idx < ra.len() {
            let len = usize::from(ra[idx + 1]) * 8;
            assert!(
                len >= 8 && idx + len <= ra.len(),
                "malformed option at {idx}"
            );
            out.push((ra[idx], &ra[idx..idx + len]));
            idx += len;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use lanforge_types::network::ra::RdnssConfig;

    use super::test_support::ra_options;
    use super::*;
    use Duration;

    #[test]
    fn checksum_verifies_to_zero_for_even_and_odd_lengths() {
        // RFC 4443 §2.3: recomputing over a packet that carries its checksum gives 0; an odd
        // byte count is padded with a zero byte on the right.
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst: Ipv6Addr = "ff02::1".parse().unwrap();
        let even = vec![134u8, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut odd = even.clone();
        odd.push(0xFF);
        for mut pkt in [even, odd] {
            let csum = icmpv6_checksum(&src, &dst, &pkt);
            assert_ne!(csum, 0);
            pkt[2..4].copy_from_slice(&csum.to_be_bytes());
            assert_eq!(icmpv6_checksum(&src, &dst, &pkt), 0, "len {}", pkt.len());
        }
    }

    #[test]
    fn config_validation_bounds() {
        assert!(RaConfig::default().validate().is_ok());

        let mut cfg = RaConfig {
            max_interval: Duration::from_secs(3), // below 4 s
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.max_interval = Duration::from_secs(1801); // above 1800 s
        assert!(cfg.validate().is_err());
        cfg.max_interval = Duration::from_secs(200);
        assert!(cfg.validate().is_ok());

        let mut cfg = RaConfig {
            lifetime: Some(Duration::from_secs(50)),
            ..Default::default()
        };
        assert!(cfg.validate().is_err(), "router lifetime too low");
        cfg.lifetime = Some(Duration::from_secs(0));
        assert!(cfg.validate().is_ok(), "zero means not a default router");
        cfg.lifetime = Some(Duration::from_secs(9001));
        assert!(cfg.validate().is_err(), "router lifetime too high");
        cfg.lifetime = None;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn dns_wire_encoding() {
        assert_eq!(
            encode_dns_wire(&["home.arpa".to_string()]),
            b"\x04home\x04arpa\x00"
        );
        assert_eq!(
            encode_dns_wire(&["a.b.c".to_string()]),
            b"\x01a\x01b\x01c\x00"
        );
    }

    /// The RA's fixed fields and option chain (RFC 4861 §4.2, §4.6): flags, the mandatory
    /// SLLA first, the MTU option only when configured, one PIO per prefix with host bits
    /// zeroed, and no RDNSS/DNSSL option when their lists are empty.
    #[test]
    fn build_packet_structure_and_options() {
        let mac = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let gua: Ipv6Addr = "2001:db8:cafe:1::abcd:ef01".parse().unwrap();
        let masked: Ipv6Addr = "2001:db8:cafe:1::".parse().unwrap();
        assert_eq!(mask_ipv6_address(&gua, 64), masked);

        let base = RaConfig {
            managed: true,
            other_config: true,
            prefixes: vec![RAPrefix::ula("fd00::"), RAPrefix::gua_dynamic()],
            ..Default::default()
        };
        let pkt = build_ra_packet(&base, mac, Some((&gua, 1800, 3600)), None, &[], &[]);
        assert_eq!((pkt[0], pkt[1]), (ICMPV6_TYPE_RA, 0));
        assert_eq!(pkt[5] & 0xC0, 0xC0, "M and O set");

        let opts = ra_options(&pkt);
        let kinds: Vec<u8> = opts.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            kinds,
            [1, 3, 3],
            "SLLA, then one PIO per prefix, nothing else"
        );
        assert_eq!(&opts[0].1[2..8], &mac);
        let gua_pio = opts[2].1;
        assert_eq!(gua_pio[2], 64);
        assert_eq!(
            Ipv6Addr::from(<[u8; 16]>::try_from(&gua_pio[16..32]).unwrap()),
            masked
        );

        // MTU option (e.g. 1492 for PPPoE): reserved(2) + MTU(4), right after the SLLA.
        let with_mtu = RaConfig {
            mtu: Some(1492),
            ..base
        };
        let pkt = build_ra_packet(&with_mtu, mac, Some((&gua, 1800, 3600)), None, &[], &[]);
        let opts = ra_options(&pkt);
        assert_eq!(opts[1].0, 5);
        assert_eq!(opts[1].1, [5u8, 1, 0, 0, 0, 0, 0x05, 0xD4]);

        // A deprecated prefix keeps the length and L/A flags of the entry it was advertised
        // by (A=0 here: DHCPv6-only), and never R (its address is not this router's).
        let mut dhcp_only = RAPrefix::gua_dynamic();
        dhcp_only.autonomous = false;
        let cfg = RaConfig {
            prefixes: vec![RAPrefix::ula("fd00::"), dhcp_only],
            ..Default::default()
        };
        let old_gua: Ipv6Addr = "2001:db8:dead:1::".parse().unwrap();
        let pkt = build_ra_packet(&cfg, mac, None, None, &[(old_gua, 600)], &[]);
        let old_pio = ra_options(&pkt)
            .into_iter()
            .filter(|(kind, _)| *kind == 3)
            .map(|(_, o)| o)
            .find(|o| Ipv6Addr::from(<[u8; 16]>::try_from(&o[16..32]).unwrap()) == old_gua)
            .expect("deprecated PIO");
        assert_eq!((old_pio[2], old_pio[3]), (64, 0x80), "/64, L only");
        assert_eq!(
            &old_pio[4..12],
            &[0, 0, 0x02, 0x58, 0, 0, 0, 0],
            "valid 600, pref 0"
        );
    }

    /// Without configured RDNSS servers the router's own address is advertised (while DNS
    /// serves); configured servers always win.
    #[test]
    fn router_dns_fills_in_only_when_no_rdnss_is_configured() {
        let router: Ipv6Addr = "fd97:f00d:cafe:3731::1".parse().unwrap();
        let rdnss_servers = |pkt: &[u8]| -> Vec<Ipv6Addr> {
            ra_options(pkt)
                .into_iter()
                .filter(|(kind, _)| *kind == 25)
                .flat_map(|(_, opt)| opt[8..].chunks(16))
                .map(|c| Ipv6Addr::from(<[u8; 16]>::try_from(c).unwrap()))
                .collect()
        };
        let mac = [0x11; 6];

        let none = RaConfig::default();
        assert_eq!(
            rdnss_servers(&build_ra_packet(&none, mac, None, None, &[], &[router])),
            [router]
        );
        assert_eq!(
            rdnss_servers(&build_ra_packet(&none, mac, None, None, &[], &[])),
            Vec::<Ipv6Addr>::new()
        );

        let configured: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let cfg = RaConfig {
            rdnss: vec![RdnssConfig::new(vec![configured])],
            ..Default::default()
        };
        assert_eq!(
            rdnss_servers(&build_ra_packet(&cfg, mac, None, None, &[], &[router])),
            [configured]
        );
    }
}
