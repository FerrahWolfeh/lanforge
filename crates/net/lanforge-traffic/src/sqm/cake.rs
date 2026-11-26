use lanforge_types::network::{SqmConfig, SqmDiffserv, SqmOverhead};
use rtnetlink::packet_core::DefaultNla;
use rtnetlink::packet_route::tc::TcOption;

/// Traffic direction for CAKE qdisc argument generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqmDirection {
    /// Download direction (applied on the IFB mirror, adds `wash ingress`).
    Ingress,
    /// Upload direction (applied directly on the WAN interface).
    Egress,
}

/// WAN link framing used to resolve `SqmOverhead::Auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WanFraming {
    /// Plain Ethernet WAN (`ethernet`).
    Ethernet,
    /// `PPPoE` session link (`overhead 46 mpu 84 noatm`).
    Pppoe,
}

impl WanFraming {
    /// Framing of a WAN link by interface name: kernel PPP links (`ppp*`) carry `PPPoE`.
    #[must_use]
    pub fn of_interface(ifname: &str) -> Self {
        if ifname.starts_with("ppp") {
            Self::Pppoe
        } else {
            Self::Ethernet
        }
    }

    /// The overhead profile CAKE gets on this link: `configured`, with `Auto` resolved.
    #[must_use]
    pub const fn overhead(self, configured: SqmOverhead) -> SqmOverhead {
        match (configured, self) {
            (SqmOverhead::Auto, Self::Pppoe) => SqmOverhead::Pppoe,
            (SqmOverhead::Auto, Self::Ethernet) => SqmOverhead::Ethernet,
            (other, _) => other,
        }
    }
}

/// Generates arguments for the CAKE qdisc.
#[must_use]
pub fn build_cake_args(
    cfg: &SqmConfig,
    bandwidth_mbps: u32,
    direction: SqmDirection,
    framing: WanFraming,
) -> Vec<String> {
    let mut args = Vec::new();

    // Bandwidth
    if bandwidth_mbps > 0 {
        args.push("bandwidth".to_string());
        args.push(format!("{bandwidth_mbps}mbit"));
    } else {
        args.push("unlimited".to_string());
    }

    // Diffserv profile
    match cfg.diffserv {
        SqmDiffserv::Diffserv4 => args.push("diffserv4".to_string()),
        SqmDiffserv::Diffserv3 => args.push("diffserv3".to_string()),
        SqmDiffserv::Besteffort => args.push("besteffort".to_string()),
    }

    // Per-host fairness (nat keyword enables conntrack lookups)
    if cfg.per_host_isolation {
        args.push("nat".to_string());
    }

    // Wash untrusted DSCP markings on ingress
    if direction == SqmDirection::Ingress {
        args.push("wash".to_string());
        args.push("ingress".to_string());
    }

    // RTT parameter if custom
    if let Some(rtt) = cfg.rtt_ms {
        args.push("rtt".to_string());
        args.push(format!("{rtt}ms"));
    }

    // tc's `overhead N` sets the value and keywords such as `ethernet` add to it: the old
    // `overhead 34 ethernet` became 72 on the owner's box. Spell the totals out instead.
    match framing.overhead(cfg.overhead) {
        // CAKE on the PPP link sees bare IP packets: Ethernet on the wire (preamble 8 + header
        // 14 + FCS 4 + inter-frame gap 12 = 38) plus PPPoE 6 + PPP protocol 2.
        SqmOverhead::Pppoe => {
            args.extend(["overhead", "46", "mpu", "84", "noatm"].map(String::from));
        }
        // An Ethernet WAN: `ethernet` is overhead 38 mpu 84 noatm.
        SqmOverhead::Ethernet => {
            args.push("ethernet".to_string());
        }
        SqmOverhead::Docsis => {
            args.push("docsis".to_string());
        }
        SqmOverhead::None | SqmOverhead::Auto => {}
    }

    // Custom raw arguments if provided
    if let Some(ref raw) = cfg.raw_cake_args {
        for token in raw.split_whitespace() {
            args.push(token.to_string());
        }
    }

    args
}

// `TCA_CAKE_*` option attributes from the kernel's `include/uapi/linux/pkt_sched.h`.
pub(crate) const TCA_CAKE_BASE_RATE64: u16 = 2;
pub(crate) const TCA_CAKE_DIFFSERV_MODE: u16 = 3;
const TCA_CAKE_ATM: u16 = 4;
const TCA_CAKE_FLOW_MODE: u16 = 5;
const TCA_CAKE_OVERHEAD: u16 = 6;
const TCA_CAKE_RTT: u16 = 7;
const TCA_CAKE_TARGET: u16 = 8;
const TCA_CAKE_AUTORATE: u16 = 9;
const TCA_CAKE_MEMORY: u16 = 10;
const TCA_CAKE_NAT: u16 = 11;
const TCA_CAKE_RAW: u16 = 12;
const TCA_CAKE_WASH: u16 = 13;
const TCA_CAKE_MPU: u16 = 14;
const TCA_CAKE_INGRESS: u16 = 15;
const TCA_CAKE_ACK_FILTER: u16 = 16;
const TCA_CAKE_SPLIT_GSO: u16 = 17;
const TCA_CAKE_FWMARK: u16 = 18;

pub(crate) const CAKE_DIFFSERV_DIFFSERV3: u32 = 0;
pub(crate) const CAKE_DIFFSERV_DIFFSERV4: u32 = 1;
const CAKE_DIFFSERV_DIFFSERV8: u32 = 2;
pub(crate) const CAKE_DIFFSERV_BESTEFFORT: u32 = 3;
const CAKE_DIFFSERV_PRECEDENCE: u32 = 4;

const CAKE_ATM_NONE: u32 = 0;
const CAKE_ATM_ATM: u32 = 1;
const CAKE_ATM_PTM: u32 = 2;

const CAKE_ACK_NONE: u32 = 0;
const CAKE_ACK_FILTER: u32 = 1;
const CAKE_ACK_AGGRESSIVE: u32 = 2;

/// RTT presets: name, target and interval in microseconds.
const PRESETS: [(&str, u32, u32); 8] = [
    ("datacentre", 5, 100),
    ("lan", 50, 1_000),
    ("metro", 500, 10_000),
    ("regional", 1_500, 30_000),
    ("internet", 5_000, 100_000),
    ("oceanic", 15_000, 300_000),
    ("satellite", 50_000, 1_000_000),
    ("interplanetary", 50_000_000, 1_000_000_000),
];

/// Flow isolation keywords, in `CAKE_FLOW_*` order.
const FLOW_MODES: [&str; 8] = [
    "flowblind",
    "srchost",
    "dsthost",
    "hosts",
    "flows",
    "dual-srchost",
    "dual-dsthost",
    "triple-isolate",
];

/// ATM framing keywords: name and the overhead they add.
const ATM_FRAMINGS: [(&str, i32); 8] = [
    ("ipoa-vcmux", 8),
    ("ipoa-llcsnap", 16),
    ("bridged-vcmux", 24),
    ("bridged-llcsnap", 32),
    ("pppoa-vcmux", 10),
    ("pppoa-llc", 14),
    ("pppoe-vcmux", 32),
    ("pppoe-llcsnap", 40),
];

/// CAKE's `TCA_OPTIONS`, read from `tc qdisc ... cake` arguments.
///
/// Parsed exactly as iproute2's `q_cake.c` does (later keywords override earlier ones, framing
/// keywords add to the overhead), so `raw_cake_args` keeps the meaning it had when `tc` applied
/// them. `None` and zero leave the kernel's default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CakeOptions {
    /// Bytes per second; `Some(0)` is `unlimited`.
    base_rate: Option<u64>,
    diffserv: Option<u32>,
    atm: Option<u32>,
    flow_mode: Option<u32>,
    overhead: Option<i32>,
    /// `raw`: count the packet as the kernel sees it.
    raw: bool,
    mpu: u32,
    /// Microseconds.
    rtt: u32,
    /// Microseconds.
    target: u32,
    autorate: Option<u32>,
    /// Bytes.
    memory: u32,
    fwmark: u32,
    nat: Option<u32>,
    wash: Option<u32>,
    split_gso: Option<u32>,
    ingress: Option<u32>,
    ack_filter: Option<u32>,
}

impl CakeOptions {
    /// Reads `tc` CAKE arguments; the error names the argument `tc` would have refused.
    pub fn parse<S: AsRef<str>>(args: &[S]) -> Result<Self, String> {
        let mut opts = Self::default();
        let mut preset_set = false;
        let mut args = args.iter().map(AsRef::as_ref);
        while let Some(arg) = args.next() {
            if opts.keyword(arg) {
                continue;
            }
            if let Some(&(_, target, rtt)) = PRESETS.iter().find(|p| p.0 == arg) {
                if preset_set {
                    return Err(format!("`{arg}`: only one RTT preset is allowed"));
                }
                preset_set = true;
                (opts.target, opts.rtt) = (target, rtt);
                continue;
            }
            let v = match arg {
                "bandwidth" | "rtt" | "overhead" | "mpu" | "memlimit" | "fwmark" => args
                    .next()
                    .ok_or_else(|| format!("`{arg}` needs a value"))?,
                _ => return Err(format!("unknown CAKE argument `{arg}`")),
            };
            let bad = || format!("bad {arg} `{v}`");
            match arg {
                "bandwidth" => {
                    // `tc` sends no rate for `bandwidth 0`, so a replace keeps the old one.
                    opts.base_rate = Some(parse_rate(v).ok_or_else(bad)?).filter(|r| *r > 0);
                    opts.autorate = Some(0);
                }
                "rtt" => {
                    opts.rtt = parse_time(v).ok_or_else(bad)?;
                    opts.target = (opts.rtt / 20).max(1);
                }
                "overhead" => {
                    let n = v.parse().ok().filter(|n| (-64..=256).contains(n));
                    opts.overhead = Some(n.ok_or_else(bad)?);
                }
                "mpu" => opts.mpu = v.parse().ok().filter(|n| *n <= 256).ok_or_else(bad)?,
                "memlimit" => opts.memory = parse_size(v).ok_or_else(bad)?,
                _ => opts.fwmark = parse_u32(v).ok_or_else(bad)?,
            }
        }
        Ok(opts)
    }

    /// Applies a keyword that takes no value; `false` when `arg` is not one.
    fn keyword(&mut self, arg: &str) -> bool {
        match arg {
            "unlimited" => {
                self.base_rate = Some(0);
                self.autorate = Some(0);
            }
            "autorate-ingress" => self.autorate = Some(1),
            "besteffort" => self.diffserv = Some(CAKE_DIFFSERV_BESTEFFORT),
            "precedence" => self.diffserv = Some(CAKE_DIFFSERV_PRECEDENCE),
            "diffserv8" => self.diffserv = Some(CAKE_DIFFSERV_DIFFSERV8),
            "diffserv4" | "diffserv" => self.diffserv = Some(CAKE_DIFFSERV_DIFFSERV4),
            "diffserv3" => self.diffserv = Some(CAKE_DIFFSERV_DIFFSERV3),
            "nowash" => self.wash = Some(0),
            "wash" => self.wash = Some(1),
            "split-gso" => self.split_gso = Some(1),
            "no-split-gso" => self.split_gso = Some(0),
            "nat" => self.nat = Some(1),
            "nonat" => self.nat = Some(0),
            "ptm" => self.atm = Some(CAKE_ATM_PTM),
            "atm" => self.atm = Some(CAKE_ATM_ATM),
            "noatm" => self.atm = Some(CAKE_ATM_NONE),
            "raw" => {
                self.atm = Some(CAKE_ATM_NONE);
                self.overhead = Some(0);
                self.raw = true;
            }
            // One whole ATM cell plus ATM framing: safe when the real overhead is unknown.
            "conservative" => {
                self.atm = Some(CAKE_ATM_ATM);
                self.overhead = Some(48);
            }
            "pppoe-ptm" => self.add_overhead(Some(CAKE_ATM_PTM), 30),
            "bridged-ptm" => self.add_overhead(Some(CAKE_ATM_PTM), 22),
            // Ignored by `tc` since CAKE compensates for the link header itself.
            "via-ethernet" => {}
            "ethernet" => {
                self.add_overhead(None, 38);
                self.mpu = 84;
            }
            "ether-vlan" => self.add_overhead(None, 4),
            "docsis" => {
                self.add_overhead(Some(CAKE_ATM_NONE), 18);
                self.mpu = 64;
            }
            "ingress" => self.ingress = Some(1),
            "egress" => self.ingress = Some(0),
            "no-ack-filter" => self.ack_filter = Some(CAKE_ACK_NONE),
            "ack-filter" => self.ack_filter = Some(CAKE_ACK_FILTER),
            "ack-filter-aggressive" => self.ack_filter = Some(CAKE_ACK_AGGRESSIVE),
            _ => {
                if let Some(mode) = FLOW_MODES.iter().position(|m| *m == arg) {
                    self.flow_mode = u32::try_from(mode).ok();
                } else if let Some(&(_, bytes)) = ATM_FRAMINGS.iter().find(|f| f.0 == arg) {
                    self.add_overhead(Some(CAKE_ATM_ATM), bytes);
                } else {
                    return false;
                }
            }
        }
        true
    }

    /// Framing keywords add to the overhead set so far (`tc` semantics).
    fn add_overhead(&mut self, atm: Option<u32>, bytes: i32) {
        if atm.is_some() {
            self.atm = atm;
        }
        self.overhead = Some(self.overhead.unwrap_or(0) + bytes);
    }

    /// The nested `TCA_OPTIONS` attributes, in the order `tc` sends them.
    #[must_use]
    pub fn attributes(&self) -> Vec<TcOption> {
        let u32s = [
            (TCA_CAKE_DIFFSERV_MODE, self.diffserv),
            (TCA_CAKE_ATM, self.atm),
            (TCA_CAKE_FLOW_MODE, self.flow_mode),
        ];
        let u32s_after_overhead = [
            (TCA_CAKE_RAW, self.raw.then_some(0)),
            (TCA_CAKE_MPU, nonzero(self.mpu)),
            (TCA_CAKE_RTT, nonzero(self.rtt)),
            (TCA_CAKE_TARGET, nonzero(self.target)),
            (TCA_CAKE_AUTORATE, self.autorate),
            (TCA_CAKE_MEMORY, nonzero(self.memory)),
            (TCA_CAKE_FWMARK, nonzero(self.fwmark)),
            (TCA_CAKE_NAT, self.nat),
            (TCA_CAKE_WASH, self.wash),
            (TCA_CAKE_SPLIT_GSO, self.split_gso),
            (TCA_CAKE_INGRESS, self.ingress),
            (TCA_CAKE_ACK_FILTER, self.ack_filter),
        ];
        let nla = |kind, value: &[u8]| TcOption::Other(DefaultNla::new(kind, value.to_vec()));
        let words = |list: &[(u16, Option<u32>)]| {
            list.iter()
                .filter_map(|&(kind, v)| v.map(|v| nla(kind, &v.to_ne_bytes())))
                .collect::<Vec<_>>()
        };

        let mut attrs = Vec::with_capacity(16);
        if let Some(rate) = self.base_rate {
            attrs.push(nla(TCA_CAKE_BASE_RATE64, &rate.to_ne_bytes()));
        }
        attrs.extend(words(&u32s));
        if let Some(overhead) = self.overhead {
            attrs.push(nla(TCA_CAKE_OVERHEAD, &overhead.to_ne_bytes()));
        }
        attrs.extend(words(&u32s_after_overhead));
        attrs
    }
}

const fn nonzero(v: u32) -> Option<u32> {
    if v == 0 { None } else { Some(v) }
}

/// Splits `"12.5mbit"` into `12.5` and `"mbit"`.
fn split_number(s: &str) -> Option<(f64, &str)> {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    Some((s[..end].parse().ok()?, &s[end..]))
}

/// A `tc` rate (bare number = bit/s) in bytes per second.
fn parse_rate(s: &str) -> Option<u64> {
    const SUFFIXES: [(&str, f64); 18] = [
        ("bit", 1.),
        ("kibit", 1024.),
        ("kbit", 1e3),
        ("mibit", 1_048_576.),
        ("mbit", 1e6),
        ("gibit", 1_073_741_824.),
        ("gbit", 1e9),
        ("tibit", 1_099_511_627_776.),
        ("tbit", 1e12),
        ("bps", 8.),
        ("kibps", 8. * 1024.),
        ("kbps", 8e3),
        ("mibps", 8. * 1_048_576.),
        ("mbps", 8e6),
        ("gibps", 8. * 1_073_741_824.),
        ("gbps", 8e9),
        ("tibps", 8. * 1_099_511_627_776.),
        ("tbps", 8e12),
    ];
    let (n, unit) = split_number(s)?;
    let scale = if unit.is_empty() {
        1.
    } else {
        SUFFIXES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(unit))?
            .1
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some((n * scale / 8.) as u64)
}

/// A `tc` time (bare number = microseconds) in microseconds.
fn parse_time(s: &str) -> Option<u32> {
    let (n, unit) = split_number(s)?;
    let scale = match unit.to_ascii_lowercase().as_str() {
        "s" | "sec" | "secs" => 1e6,
        "ms" | "msec" | "msecs" => 1e3,
        "" | "us" | "usec" | "usecs" => 1.,
        _ => return None,
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some((n * scale) as u32)
}

/// A `tc` size (bare number = bytes; `k`/`m`/`g` are binary) in bytes.
fn parse_size(s: &str) -> Option<u32> {
    let (n, unit) = split_number(s)?;
    let scale = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1.,
        "k" | "kb" => 1024.,
        "m" | "mb" => 1_048_576.,
        "g" | "gb" => 1_073_741_824.,
        "kbit" => 128.,
        "mbit" => 131_072.,
        "gbit" => 134_217_728.,
        _ => return None,
    };
    let bytes = n * scale;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (bytes.fract() == 0. && bytes <= f64::from(u32::MAX)).then_some(bytes as u32)
}

/// A C-style integer: `0x` hex, leading `0` octal, else decimal.
fn parse_u32(s: &str) -> Option<u32> {
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None if s.len() > 1 && s.starts_with('0') => (&s[1..], 8),
        None => (s, 10),
    };
    u32::from_str_radix(digits, radix).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_cake_args_egress_pppoe() {
        let cfg = SqmConfig {
            enabled: true,
            interface: "auto".into(),
            download_mbps: 500,
            upload_mbps: 250,
            overhead: SqmOverhead::Auto,
            diffserv: SqmDiffserv::Diffserv4,
            per_host_isolation: true,
            rtt_ms: None,
            ingress_device: "auto".into(),
            raw_cake_args: None,
        };

        let args = build_cake_args(
            &cfg,
            cfg.upload_mbps,
            SqmDirection::Egress,
            WanFraming::Pppoe,
        );
        assert_eq!(
            args,
            vec![
                "bandwidth",
                "250mbit",
                "diffserv4",
                "nat",
                "overhead",
                "46",
                "mpu",
                "84",
                "noatm"
            ]
        );
    }

    #[test]
    fn test_build_cake_args_ingress() {
        let cfg = SqmConfig {
            enabled: true,
            interface: "wan0".into(),
            download_mbps: 100,
            upload_mbps: 50,
            overhead: SqmOverhead::Ethernet,
            diffserv: SqmDiffserv::Diffserv4,
            per_host_isolation: true,
            rtt_ms: Some(20),
            ingress_device: "auto".into(),
            raw_cake_args: None,
        };

        let args = build_cake_args(
            &cfg,
            cfg.download_mbps,
            SqmDirection::Ingress,
            WanFraming::Ethernet,
        );
        assert!(args.contains(&"wash".to_string()));
        assert!(args.contains(&"ingress".to_string()));
        assert!(args.contains(&"rtt".to_string()));
        assert!(args.contains(&"20ms".to_string()));
        assert!(args.contains(&"ethernet".to_string()));
        assert!(
            !args.contains(&"overhead".to_string()),
            "`overhead N ethernet` adds the two: {args:?}"
        );
    }

    /// `tc` semantics the encoder must keep for `raw_cake_args`.
    #[test]
    fn cake_options_parse_like_tc() {
        let parse = |args: &str| CakeOptions::parse(&args.split_whitespace().collect::<Vec<_>>());
        let ok = |args: &str| parse(args).unwrap_or_else(|e| panic!("{args}: {e}"));

        // Framing keywords add to the overhead; `overhead N` replaces it.
        assert_eq!(ok("overhead 10 ethernet ether-vlan").overhead, Some(52));
        assert_eq!(ok("ethernet overhead 10").overhead, Some(10));
        assert_eq!(ok("ethernet").mpu, 84);
        let adsl = ok("pppoe-llcsnap");
        assert_eq!((adsl.overhead, adsl.atm), (Some(40), Some(CAKE_ATM_ATM)));
        // `raw` stays raw even when framing follows.
        let raw = ok("raw ethernet");
        assert_eq!((raw.raw, raw.overhead), (true, Some(38)));
        // Units: rates are bits (bare = bit/s), sizes binary, times microseconds.
        assert_eq!(ok("bandwidth 1.5gbit").base_rate, Some(187_500_000));
        assert_eq!(ok("bandwidth 8000").base_rate, Some(1000));
        assert_eq!(ok("bandwidth 0").base_rate, None);
        assert_eq!(ok("unlimited").base_rate, Some(0));
        assert_eq!(ok("memlimit 32kb").memory, 32_768);
        assert_eq!(ok("fwmark 0x10").fwmark, 16);
        let rtt = ok("rtt 20ms");
        assert_eq!((rtt.rtt, rtt.target), (20_000, 1_000));
        let lan = ok("rtt 20ms lan");
        assert_eq!((lan.rtt, lan.target), (1_000, 50));

        for bad in [
            "ack-filter bogus",
            "lan metro",
            "bandwidth",
            "bandwidth 10furlongs",
            "overhead 300",
            "mpu -1",
            "memlimit 5gb",
        ] {
            assert!(parse(bad).is_err(), "`{bad}` must be refused like tc does");
        }
    }

    #[test]
    fn framing_follows_the_interface_name() {
        assert_eq!(WanFraming::of_interface("ppp0"), WanFraming::Pppoe);
        assert_eq!(WanFraming::of_interface("wan0"), WanFraming::Ethernet);
        assert_eq!(WanFraming::of_interface("enp1s0"), WanFraming::Ethernet);
    }
}
