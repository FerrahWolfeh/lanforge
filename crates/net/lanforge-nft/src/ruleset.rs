use lanforge_types::identifiers::DeviceIdentifier;
use lanforge_types::network::firewall::{
    DynamicPortRequest, FirewallConfig, FirewallMode, FirewallPolicy, FirewallZone, ForwardAddrs,
    ForwardTarget, L4Protocol, PortForwardRule,
};
use nftables::batch::Batch;
use nftables::expr::{
    CT, Expression, Fib, FibFlag, FibResult, Meta, MetaKey, NamedExpression, Payload, PayloadField,
    Prefix, TcpOption,
};
use nftables::schema::{Chain, FlowTable, NfListObject, Nftables, Rule, Table};
use nftables::stmt::{
    Counter, Flow, Limit, Mangle, Match, NAT, NATFamily, Operator, SetOp, Statement,
};
use nftables::types::{NfChainPolicy, NfChainType, NfFamily, NfHook};
use std::borrow::Cow;
use std::collections::HashMap;
use std::iter;
use std::net::{IpAddr, Ipv4Addr};
use tracing::warn;

fn is_external_zone(name: &str) -> bool {
    name == "external" || name == "wan"
}

/// A rule comment as nft takes it: past 128 bytes `nft` refuses (or aborts on) the whole batch,
/// so a long description would keep the old ruleset forever. Cut at a character boundary.
fn rule_comment(comment: &str) -> Cow<'static, str> {
    const MAX: usize = 128;
    let mut end = comment.len().min(MAX);
    while !comment.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(comment[..end].to_string())
}

const fn protocol_l4_names(proto: L4Protocol) -> &'static [&'static str] {
    match proto {
        L4Protocol::Tcp => &["tcp"],
        L4Protocol::Udp => &["udp"],
        L4Protocol::Both => &["tcp", "udp"],
    }
}

/// Builder that compiles a high-level `FirewallConfig` into an atomic `nftables` batch.
pub struct RulesetBuilder<'a> {
    cfg: &'a FirewallConfig,
    active_wan: Option<&'a str>,
    /// The WAN's IPv4 address, the one hairpin rules match; `None` while it is not known.
    wan_v4: Option<Ipv4Addr>,
    primary_lan: Option<&'a str>,
    dynamic_ports: &'a [DynamicPortRequest],
    /// Current addresses of the devices port forwards name (`dev:`); a device missing here has
    /// none to forward to.
    device_addrs: Option<&'a HashMap<DeviceIdentifier, ForwardAddrs>>,
    /// The lockdown ruleset: nothing from the WAN is forwarded, echo requests included.
    lockdown: bool,
}

impl<'a> RulesetBuilder<'a> {
    #[must_use]
    pub const fn new(cfg: &'a FirewallConfig) -> Self {
        Self {
            cfg,
            active_wan: None,
            wan_v4: None,
            primary_lan: None,
            dynamic_ports: &[],
            device_addrs: None,
            lockdown: false,
        }
    }

    /// The addresses `dev:` port forward targets resolve to now.
    #[must_use]
    pub const fn with_device_addrs(
        mut self,
        addrs: &'a HashMap<DeviceIdentifier, ForwardAddrs>,
    ) -> Self {
        self.device_addrs = Some(addrs);
        self
    }

    /// Every port forward with one concrete address: an address target as is, a device target
    /// once per current address of the families the rule forwards.
    fn concrete_forwards(&self) -> Vec<(&'a PortForwardRule, IpAddr)> {
        let mut out = Vec::with_capacity(self.cfg.port_forwards.len());
        for pf in &self.cfg.port_forwards {
            match &pf.internal_ip {
                ForwardTarget::Ip(ip) => out.push((pf, *ip)),
                ForwardTarget::Device(id) => {
                    let Some(addrs) = self.device_addrs.and_then(|m| m.get(id)) else {
                        continue;
                    };
                    let (v4, v6) = pf.families();
                    if v4 && let Some(ip) = addrs.v4 {
                        out.push((pf, ip.into()));
                    }
                    if v6 {
                        out.extend(addrs.v6.iter().map(|ip| (pf, IpAddr::from(*ip))));
                    }
                }
            }
        }
        out
    }

    #[must_use]
    pub const fn with_active_wan(mut self, wan: Option<&'a str>) -> Self {
        self.active_wan = wan;
        self
    }

    #[must_use]
    pub const fn with_wan_v4(mut self, addr: Option<Ipv4Addr>) -> Self {
        self.wan_v4 = addr;
        self
    }

    #[must_use]
    pub const fn with_primary_lan(mut self, lan: Option<&'a str>) -> Self {
        self.primary_lan = lan;
        self
    }

    #[must_use]
    pub const fn with_dynamic_ports(mut self, ports: &'a [DynamicPortRequest]) -> Self {
        self.dynamic_ports = ports;
        self
    }

    /// Resolves effective table name (default: "lanforge").
    #[must_use]
    pub fn table_name(&self) -> &str {
        let t = self.cfg.table_name.trim();
        if t.is_empty() { "lanforge" } else { t }
    }

    /// Resolves all active interfaces associated with a zone name.
    #[must_use]
    pub fn resolve_zone_interfaces(&self, zone_name: &str) -> Vec<String> {
        let mut ifaces = Vec::new();
        for zone in &self.cfg.zones {
            if zone.name == zone_name {
                for iface in &zone.interfaces {
                    if iface.starts_with("ifb") || ifaces.contains(iface) {
                        continue;
                    }
                    // nft refuses the whole ruleset for a bare `*`: the firewall would keep an
                    // old ruleset forever. Left out, and refused by the API's pre-flight check.
                    if let Some(issue) = FirewallZone::pattern_issue(iface) {
                        warn!(zone = %zone.name, interface = %iface, issue, "Firewall zone interface left out");
                        continue;
                    }
                    // Only a zone facing the WAN may hold it: in any other zone it would get the
                    // zone's policy, the DNS/IKE bypasses and DNAT acceptance (`ppp*` in
                    // `internal` opened the WAN). The pattern is left out while it matches.
                    if !zone.faces_wan()
                        && let Some(wan) = self.active_wan
                        && FirewallZone::pattern_matches(iface, wan)
                    {
                        warn!(zone = %zone.name, interface = %iface, wan, "Firewall zone interface matches the WAN; left out");
                        continue;
                    }
                    ifaces.push(iface.clone());
                }
                // Auto-bind active WAN interface to external zone
                if (zone.name == "external" || zone.name == "wan")
                    && let Some(wan) = self.active_wan
                    && !ifaces.iter().any(|i| i == wan)
                {
                    ifaces.push(wan.to_string());
                }
                // Auto-bind primary LAN interface to internal zone
                if (zone.name == "internal" || zone.name == "lan")
                    && let Some(lan) = self.primary_lan
                    && !ifaces.iter().any(|i| i == lan)
                {
                    ifaces.push(lan.to_string());
                }
            }
        }
        ifaces
    }

    /// The interfaces of the WAN zone, whichever of its names (`external`, or `wan` in older
    /// files) it has: only `external` was looked up, so a `wan` zone got no masquerade.
    #[must_use]
    pub fn resolve_external_interfaces(&self) -> Vec<String> {
        let mut ifaces = Vec::new();
        for zone in self.cfg.zones.iter().filter(|z| z.is_external()) {
            for iface in self.resolve_zone_interfaces(&zone.name) {
                if !ifaces.contains(&iface) {
                    ifaces.push(iface);
                }
            }
        }
        ifaces
    }

    /// Resolves all internal (non-external) interfaces across configured zones.
    #[must_use]
    pub fn resolve_internal_interfaces(&self) -> Vec<String> {
        let mut ifaces = Vec::new();
        // By what the zone does, not its name: an uplink zone called `isp` got the bypasses
        // (an open resolver on the WAN) and DNAT acceptance.
        for zone in &self.cfg.zones {
            if !zone.faces_wan() {
                for iface in self.resolve_zone_interfaces(&zone.name) {
                    if !iface.is_empty() && !ifaces.contains(&iface) {
                        ifaces.push(iface);
                    }
                }
            }
        }
        if let Some(lan) = self.primary_lan
            && !lan.is_empty()
            && !ifaces.iter().any(|i| i == lan)
        {
            ifaces.push(lan.to_string());
        }
        ifaces
    }

    #[allow(clippy::ptr_arg)]
    fn make_rule(
        table: &Cow<'static, str>,
        chain: &'static str,
        stmts: Vec<Statement<'static>>,
    ) -> NfListObject<'static> {
        NfListObject::Rule(Rule {
            family: NfFamily::INet,
            table: table.clone(),
            chain: Cow::Borrowed(chain),
            expr: stmts.into(),
            handle: None,
            index: None,
            comment: None,
        })
    }

    fn iifname_is(iface: &str) -> Statement<'static> {
        Statement::Match(Match {
            left: Expression::Named(NamedExpression::Meta(Meta {
                key: MetaKey::Iifname,
            })),
            right: Expression::String(iface.to_string().into()),
            op: Operator::EQ,
        })
    }

    fn oifname_is(iface: &str) -> Statement<'static> {
        Statement::Match(Match {
            left: Expression::Named(NamedExpression::Meta(Meta {
                key: MetaKey::Oifname,
            })),
            right: Expression::String(iface.to_string().into()),
            op: Operator::EQ,
        })
    }

    fn udp_dport_is(port: u32) -> Statement<'static> {
        Statement::Match(Match {
            left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                PayloadField {
                    protocol: "udp".into(),
                    field: "dport".into(),
                },
            ))),
            right: Expression::Number(port),
            op: Operator::EQ,
        })
    }

    #[must_use]
    fn has_mtu_fix(&self) -> bool {
        self.cfg.zones.iter().any(|z| z.mtu_fix) || self.active_wan.is_some()
    }

    /// `tcp option maxseg size > max`: clamping only ever lowers the MSS. Setting it
    /// unconditionally would raise a smaller MSS announced by the peer (VPN, tunnel, PMTU-aware
    /// stack) above what its path can carry.
    fn mss_above(max: u32) -> Statement<'static> {
        Statement::Match(Match {
            left: Expression::Named(NamedExpression::TcpOption(TcpOption {
                name: "maxseg".into(),
                field: Some("size".into()),
            })),
            right: Expression::Number(max),
            // nftables 0.6 swaps the names: `Operator::LT` serializes as `>`.
            op: Operator::LT,
        })
    }

    #[allow(clippy::ptr_arg)]
    fn add_mss_clamping_rules(
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        chain: &'static str,
    ) {
        batch.add(Self::make_rule(
            table,
            chain,
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "ip".into(),
                            field: "protocol".into(),
                        },
                    ))),
                    right: Expression::String("tcp".into()),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "tcp".into(),
                            field: "flags".into(),
                        },
                    ))),
                    right: Expression::String("syn".into()),
                    op: Operator::IN,
                }),
                Self::mss_above(1452),
                Statement::Mangle(Mangle {
                    key: Expression::Named(NamedExpression::TcpOption(TcpOption {
                        name: "maxseg".into(),
                        field: Some("size".into()),
                    })),
                    value: Expression::Number(1452),
                }),
            ],
        ));

        batch.add(Self::make_rule(
            table,
            chain,
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Meta(Meta {
                        key: MetaKey::Nfproto,
                    })),
                    right: Expression::String("ipv6".into()),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Meta(Meta {
                        key: MetaKey::L4proto,
                    })),
                    right: Expression::String("tcp".into()),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "tcp".into(),
                            field: "flags".into(),
                        },
                    ))),
                    right: Expression::String("syn".into()),
                    op: Operator::IN,
                }),
                Self::mss_above(1432),
                Statement::Mangle(Mangle {
                    key: Expression::Named(NamedExpression::TcpOption(TcpOption {
                        name: "maxseg".into(),
                        field: Some("size".into()),
                    })),
                    value: Expression::Number(1432),
                }),
            ],
        ));
    }

    #[allow(clippy::ptr_arg)]
    fn build_input_icmpv6_rfc4890(batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        for icmpv6_type in [
            "destination-unreachable",
            "packet-too-big",
            "time-exceeded",
            "parameter-problem",
            "nd-router-solicit",
            "nd-router-advert",
            "nd-neighbor-solicit",
            "nd-neighbor-advert",
            "mld-listener-query",
            "mld-listener-report",
            "mld2-listener-report",
            "mld-listener-done",
        ] {
            batch.add(Self::make_rule(
                table,
                "input",
                vec![
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::L4proto,
                        })),
                        right: Expression::String("ipv6-icmp".into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                            PayloadField {
                                protocol: "icmpv6".into(),
                                field: "type".into(),
                            },
                        ))),
                        right: Expression::String(icmpv6_type.into()),
                        op: Operator::EQ,
                    }),
                    Statement::Accept(None),
                ],
            ));
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_input_icmp(batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        // Rule: ICMP rate-limited echo-request (10/sec)
        batch.add(Self::make_rule(
            table,
            "input",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "ip".into(),
                            field: "protocol".into(),
                        },
                    ))),
                    right: Expression::String("icmp".into()),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "icmp".into(),
                            field: "type".into(),
                        },
                    ))),
                    right: Expression::String("echo-request".into()),
                    op: Operator::EQ,
                }),
                Statement::Limit(Limit {
                    rate: 10,
                    rate_unit: Some("packets".into()),
                    per: Some("second".into()),
                    burst: Some(5),
                    burst_unit: None,
                    inv: None,
                }),
                Statement::Accept(None),
            ],
        ));

        // Rule: ICMPv6 rate-limited echo-request (20/sec)
        batch.add(Self::make_rule(
            table,
            "input",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Meta(Meta {
                        key: MetaKey::L4proto,
                    })),
                    right: Expression::String("ipv6-icmp".into()),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "icmpv6".into(),
                            field: "type".into(),
                        },
                    ))),
                    right: Expression::String("echo-request".into()),
                    op: Operator::EQ,
                }),
                Statement::Limit(Limit {
                    rate: 20,
                    rate_unit: Some("packets".into()),
                    per: Some("second".into()),
                    burst: Some(10),
                    burst_unit: None,
                    inv: None,
                }),
                Statement::Accept(None),
            ],
        ));

        // Rule: RFC 4890 Essential ICMPv6 types (ND, Packet Too Big, MLD, etc.)
        Self::build_input_icmpv6_rfc4890(batch, table);
    }

    #[allow(clippy::ptr_arg)]
    fn build_input_bypasses(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        // Bypasses are for LAN/trusted clients only: an interface-less match would also open
        // these ports on the WAN (open resolver, IKE exposed).
        for iface in internal_ifaces {
            // Rule: Bypass DNS (UDP/TCP 53) directly to router host
            if self.cfg.bypass_dns {
                for proto in ["udp", "tcp"] {
                    batch.add(Self::make_rule(
                        table,
                        "input",
                        vec![
                            Self::iifname_is(iface),
                            Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Payload(
                                    Payload::PayloadField(PayloadField {
                                        protocol: proto.into(),
                                        field: "dport".into(),
                                    }),
                                )),
                                right: Expression::Number(53),
                                op: Operator::EQ,
                            }),
                            Statement::Accept(None),
                        ],
                    ));
                }
            }

            // Rule: Bypass VoWiFi (IKEv2 / IPsec ports 500, 4500)
            if self.cfg.bypass_vowifi {
                for port in [500, 4500] {
                    batch.add(Self::make_rule(
                        table,
                        "input",
                        vec![
                            Self::iifname_is(iface),
                            Self::udp_dport_is(port),
                            Statement::Accept(None),
                        ],
                    ));
                }
            }
        }

        Self::build_input_dhcpv6_client(batch, table);
    }

    /// `DHCPv6` client replies (the ISP's prefix delegation, `IA_PD`): IPv6 only, server port
    /// 547 to client port 546, to a link-local address. A client sends from its link-local
    /// address (RFC 8415 §16), so servers and relays answer there, whatever their own source
    /// address; and no router forwards a packet to a link-local address, so nothing beyond the
    /// link can reach the client port. Replies to a client's unicast request are `established`.
    /// The rule accepted UDP 546 on every interface and family, from anywhere.
    #[allow(clippy::ptr_arg)]
    fn build_input_dhcpv6_client(batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        let port = |field: &'static str, number: u32| {
            Statement::Match(Match {
                left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                    PayloadField {
                        protocol: "udp".into(),
                        field: field.into(),
                    },
                ))),
                right: Expression::Number(number),
                op: Operator::EQ,
            })
        };
        batch.add(Self::make_rule(
            table,
            "input",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: "ip6".into(),
                            field: "daddr".into(),
                        },
                    ))),
                    right: Expression::Named(NamedExpression::Prefix(Prefix {
                        addr: Box::new(Expression::String("fe80::".into())),
                        len: 10,
                    })),
                    op: Operator::EQ,
                }),
                port("sport", 547),
                port("dport", 546),
                Statement::Accept(None),
            ],
        ));
    }

    /// Strict reverse-path filter (RFC 3704 §2.2, BCP 38) on every zone interface, the WAN
    /// included: a packet whose source the router would not route back out of the interface it
    /// came in on is spoofed and dropped. On the WAN the default route takes every internet
    /// source, so what drops there is the LAN's own addresses (and delegated prefix) coming in
    /// from outside. Raw priority: a spoofed packet never creates conntrack state.
    ///
    /// Two sources have no route by design and pass: `0.0.0.0` for a `DHCPv4` client's
    /// broadcast to the server port (RFC 2131 §4.1), and `::` for `ICMPv6` only (duplicate
    /// address detection, RFC 4862 §5.4.2; MLD reports before a link-local exists, RFC 3810
    /// §5.2.13). Recent kernels let both through the `fib` lookup already (checked on 7.3);
    /// the explicit rules keep that independent of the kernel version. Link-local sources pass
    /// the lookup through the interface's `fe80::/64` route.
    /// The check is skipped for the router's own traffic (`lo`) and for interfaces in no zone.
    #[allow(clippy::ptr_arg)]
    fn build_rpfilter_chain(&self, batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        let mut ifaces: Vec<String> = Vec::new();
        for zone in &self.cfg.zones {
            for iface in self.resolve_zone_interfaces(&zone.name) {
                if !ifaces.contains(&iface) {
                    ifaces.push(iface);
                }
            }
        }
        if ifaces.is_empty() {
            return;
        }

        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "rpfilter".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::Filter),
            hook: Some(NfHook::Prerouting),
            prio: Some(-300),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        let field = |protocol: &'static str, field: &'static str, right: Expression<'static>| {
            Statement::Match(Match {
                left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                    PayloadField {
                        protocol: protocol.into(),
                        field: field.into(),
                    },
                ))),
                right,
                op: Operator::EQ,
            })
        };
        batch.add(Self::make_rule(
            table,
            "rpfilter",
            vec![
                field("ip", "saddr", Expression::String("0.0.0.0".into())),
                field("udp", "sport", Expression::Number(68)),
                field("udp", "dport", Expression::Number(67)),
                Statement::Accept(None),
            ],
        ));
        batch.add(Self::make_rule(
            table,
            "rpfilter",
            vec![
                field("ip6", "saddr", Expression::String("::".into())),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Meta(Meta {
                        key: MetaKey::L4proto,
                    })),
                    right: Expression::String("ipv6-icmp".into()),
                    op: Operator::EQ,
                }),
                Statement::Accept(None),
            ],
        ));

        for iface in &ifaces {
            batch.add(Self::make_rule(
                table,
                "rpfilter",
                vec![
                    Self::iifname_is(iface),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Fib(Fib {
                            result: FibResult::Oif,
                            flags: [FibFlag::Saddr, FibFlag::Iif].into_iter().collect(),
                        })),
                        right: Expression::Boolean(false),
                        op: Operator::EQ,
                    }),
                    Statement::Counter(Counter::Anonymous(None)),
                    Statement::Drop(None),
                ],
            ));
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_input_host_rules(&self, batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        for zone in &self.cfg.zones {
            let ifaces = self.resolve_zone_interfaces(&zone.name);
            for iface in &ifaces {
                for rule in &zone.open_ports {
                    Self::add_port_rule(
                        batch,
                        table,
                        "input",
                        iface,
                        rule.port,
                        rule.protocol,
                        rule.comment.as_deref(),
                    );
                }

                // Dynamic ports registered for this zone
                for dyn_port in self.dynamic_ports {
                    if dyn_port.zone == zone.name {
                        Self::add_port_rule(
                            batch,
                            table,
                            "input",
                            iface,
                            dyn_port.port,
                            dyn_port.protocol,
                            dyn_port.comment.as_deref(),
                        );
                    }
                }

                // Zone-level ingress policy overrides
                let policy_stmt = match zone.input_policy {
                    FirewallPolicy::Accept => Statement::Accept(None),
                    FirewallPolicy::Drop => Statement::Drop(None),
                    FirewallPolicy::Reject => Statement::Reject(None),
                };

                batch.add(Self::make_rule(
                    table,
                    "input",
                    vec![
                        Statement::Match(Match {
                            left: Expression::Named(NamedExpression::Meta(Meta {
                                key: MetaKey::Iifname,
                            })),
                            right: Expression::String(iface.clone().into()),
                            op: Operator::EQ,
                        }),
                        policy_stmt,
                    ],
                ));
            }
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_input_chain(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        let input_policy = match self.cfg.default_input_policy {
            FirewallPolicy::Accept => NfChainPolicy::Accept,
            FirewallPolicy::Drop | FirewallPolicy::Reject => NfChainPolicy::Drop,
        };

        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "input".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::Filter),
            hook: Some(NfHook::Input),
            prio: Some(0),
            dev: None,
            policy: Some(input_policy),
        }));

        // Rule: lo accept
        batch.add(Self::make_rule(
            table,
            "input",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Meta(Meta {
                        key: MetaKey::Iifname,
                    })),
                    right: Expression::String("lo".into()),
                    op: Operator::EQ,
                }),
                Statement::Accept(None),
            ],
        ));

        // Rule: ct state established,related accept
        batch.add(Self::make_rule(
            table,
            "input",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::CT(CT {
                        key: "state".into(),
                        family: None,
                        dir: None,
                    })),
                    right: Expression::List(vec![
                        Expression::String("established".into()),
                        Expression::String("related".into()),
                    ]),
                    op: Operator::IN,
                }),
                Statement::Accept(None),
            ],
        ));

        // Rule: ct state invalid drop
        batch.add(Self::make_rule(
            table,
            "input",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::CT(CT {
                        key: "state".into(),
                        family: None,
                        dir: None,
                    })),
                    right: Expression::String("invalid".into()),
                    op: Operator::EQ,
                }),
                Statement::Drop(None),
            ],
        ));

        Self::build_input_icmp(batch, table);
        self.build_input_bypasses(batch, table, internal_ifaces);
        self.build_input_host_rules(batch, table);
    }

    #[allow(clippy::ptr_arg)]
    fn build_forward_dnat_and_pinholes(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        // A forward lets its source zone through to its target and port only. DNAT'd traffic
        // between internal zones needs nothing more: the zone matrix decides it like any other
        // (an accept for every DNAT'd connection let an isolated zone reach whatever another
        // table, such as a container runtime's, DNATs to).
        for (pf, target) in self.concrete_forwards() {
            let mut src_ifaces = self.resolve_zone_interfaces(&pf.src_zone);
            // Hairpin: internal clients reach the IPv4 forward through the router's address, as
            // the WAN does (`build_prerouting_nat`), whatever their zone may forward to.
            if pf.enable_hairpin && target.is_ipv4() {
                for iface in internal_ifaces {
                    if !src_ifaces.contains(iface) {
                        src_ifaces.push(iface.clone());
                    }
                }
            }
            let protos = protocol_l4_names(pf.protocol);

            for src in &src_ifaces {
                for &proto in protos {
                    let mut stmts = vec![Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Iifname,
                        })),
                        right: Expression::String(src.clone().into()),
                        op: Operator::EQ,
                    })];

                    match target {
                        IpAddr::V4(v4) => {
                            stmts.push(Statement::Match(Match {
                                left: Expression::Named(NamedExpression::CT(CT {
                                    key: "status".into(),
                                    family: None,
                                    dir: None,
                                })),
                                right: Expression::String("dnat".into()),
                                op: Operator::IN,
                            }));
                            stmts.push(Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Payload(
                                    Payload::PayloadField(PayloadField {
                                        protocol: "ip".into(),
                                        field: "daddr".into(),
                                    }),
                                )),
                                right: Expression::String(v4.to_string().into()),
                                op: Operator::EQ,
                            }));
                        }
                        IpAddr::V6(v6) => {
                            stmts.push(Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Payload(
                                    Payload::PayloadField(PayloadField {
                                        protocol: "ip6".into(),
                                        field: "daddr".into(),
                                    }),
                                )),
                                right: Expression::String(v6.to_string().into()),
                                op: Operator::EQ,
                            }));
                        }
                    }

                    stmts.push(Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                            PayloadField {
                                protocol: (*proto).into(),
                                field: "dport".into(),
                            },
                        ))),
                        right: Expression::Number(u32::from(pf.internal_port)),
                        op: Operator::EQ,
                    }));

                    stmts.push(Statement::Accept(None));
                    batch.add(Self::make_rule(table, "forward", stmts));
                }
            }
        }
    }

    /// Forwarded ICMP: error messages (PMTUD needs Packet Too Big, RFC 4890 §4.3.1) from anywhere;
    /// an echo request only from the WAN (D-26). Between internal zones an echo follows the zone
    /// matrix, so an isolated zone cannot ping the others; echo replies are `established`. The
    /// lockdown forwards no echo request from the WAN either.
    #[allow(clippy::ptr_arg)]
    fn build_forward_icmp(&self, batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        let v4 = || {
            Statement::Match(Match {
                left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                    PayloadField {
                        protocol: "ip".into(),
                        field: "protocol".into(),
                    },
                ))),
                right: Expression::String("icmp".into()),
                op: Operator::EQ,
            })
        };
        let v6 = || {
            Statement::Match(Match {
                left: Expression::Named(NamedExpression::Meta(Meta {
                    key: MetaKey::L4proto,
                })),
                right: Expression::String("ipv6-icmp".into()),
                op: Operator::EQ,
            })
        };
        let type_is = |protocol: &'static str, name: &'static str| {
            Statement::Match(Match {
                left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                    PayloadField {
                        protocol: protocol.into(),
                        field: "type".into(),
                    },
                ))),
                right: Expression::String(name.into()),
                op: Operator::EQ,
            })
        };

        for name in ["destination-unreachable", "time-exceeded"] {
            batch.add(Self::make_rule(
                table,
                "forward",
                vec![v4(), type_is("icmp", name), Statement::Accept(None)],
            ));
        }
        for name in [
            "destination-unreachable",
            "packet-too-big",
            "time-exceeded",
            "parameter-problem",
        ] {
            batch.add(Self::make_rule(
                table,
                "forward",
                vec![v6(), type_is("icmpv6", name), Statement::Accept(None)],
            ));
        }

        if self.lockdown {
            return;
        }
        let mut wan_ifaces: Vec<String> = Vec::new();
        for zone in self.cfg.zones.iter().filter(|z| z.faces_wan()) {
            for iface in self.resolve_zone_interfaces(&zone.name) {
                if !wan_ifaces.contains(&iface) {
                    wan_ifaces.push(iface);
                }
            }
        }
        for wan in &wan_ifaces {
            batch.add(Self::make_rule(
                table,
                "forward",
                vec![
                    Self::iifname_is(wan),
                    v4(),
                    type_is("icmp", "echo-request"),
                    Statement::Accept(None),
                ],
            ));
            batch.add(Self::make_rule(
                table,
                "forward",
                vec![
                    Self::iifname_is(wan),
                    v6(),
                    type_is("icmpv6", "echo-request"),
                    Statement::Accept(None),
                ],
            ));
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_forward_zone_matrix(&self, batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        // Inter-zone forwarding matrix
        for fwd in &self.cfg.forwardings {
            let src_ifaces = self.resolve_zone_interfaces(&fwd.from);
            let dst_ifaces = self.resolve_zone_interfaces(&fwd.to);
            for src in &src_ifaces {
                for dst in &dst_ifaces {
                    batch.add(Self::make_rule(
                        table,
                        "forward",
                        vec![
                            Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Meta(Meta {
                                    key: MetaKey::Iifname,
                                })),
                                right: Expression::String(src.clone().into()),
                                op: Operator::EQ,
                            }),
                            Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Meta(Meta {
                                    key: MetaKey::Oifname,
                                })),
                                right: Expression::String(dst.clone().into()),
                                op: Operator::EQ,
                            }),
                            Statement::Accept(None),
                        ],
                    ));
                }
            }
        }

        // Intra-zone forwarding (when zone forward_policy is Accept)
        for zone in &self.cfg.zones {
            if zone.forward_policy == FirewallPolicy::Accept {
                let ifaces = self.resolve_zone_interfaces(&zone.name);
                for src in &ifaces {
                    for dst in &ifaces {
                        batch.add(Self::make_rule(
                            table,
                            "forward",
                            vec![
                                Statement::Match(Match {
                                    left: Expression::Named(NamedExpression::Meta(Meta {
                                        key: MetaKey::Iifname,
                                    })),
                                    right: Expression::String(src.clone().into()),
                                    op: Operator::EQ,
                                }),
                                Statement::Match(Match {
                                    left: Expression::Named(NamedExpression::Meta(Meta {
                                        key: MetaKey::Oifname,
                                    })),
                                    right: Expression::String(dst.clone().into()),
                                    op: Operator::EQ,
                                }),
                                Statement::Accept(None),
                            ],
                        ));
                    }
                }
            }
        }
    }

    /// `VoWiFi` forward bypass: LAN phones reaching the carrier ePDG, out of the WAN only (to
    /// any destination it let an isolated zone reach IKE ports on every other zone). Replies
    /// are `established`; nothing from the WAN may open IKE towards the LAN.
    #[allow(clippy::ptr_arg)]
    fn build_forward_vowifi_bypass(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        if !self.cfg.bypass_vowifi {
            return;
        }
        let wan_ifaces: Vec<String> = self
            .cfg
            .zones
            .iter()
            .filter(|z| z.faces_wan())
            .flat_map(|z| self.resolve_zone_interfaces(&z.name))
            .collect();
        for iface in internal_ifaces {
            for wan in &wan_ifaces {
                for port in [500, 4500] {
                    batch.add(Self::make_rule(
                        table,
                        "forward",
                        vec![
                            Self::iifname_is(iface),
                            Self::oifname_is(wan),
                            Self::udp_dport_is(port),
                            Statement::Accept(None),
                        ],
                    ));
                }
            }
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_forward_chain(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        has_flowtable: bool,
        flowtable_name: &str,
        internal_ifaces: &[String],
        has_mtu_fix: bool,
    ) {
        let forward_policy = match self.cfg.default_forward_policy {
            FirewallPolicy::Accept => NfChainPolicy::Accept,
            FirewallPolicy::Drop | FirewallPolicy::Reject => NfChainPolicy::Drop,
        };

        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "forward".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::Filter),
            hook: Some(NfHook::Forward),
            prio: Some(0),
            dev: None,
            policy: Some(forward_policy),
        }));

        // MSS clamping comes first: every accept below ends evaluation, so a clamp after them
        // missed the SYN of a port forward or pinhole and every SYN-ACK (`established`).
        if has_mtu_fix {
            Self::add_mss_clamping_rules(batch, table, "forward");
        }

        // Flowtable offload before the established accept, which would end evaluation first: the
        // kernel only offloads a confirmed connection, so this never lets a new one bypass the
        // rules below.
        if has_flowtable {
            for proto in ["tcp", "udp"] {
                batch.add(Self::make_rule(
                    table,
                    "forward",
                    vec![
                        Statement::Match(Match {
                            left: Expression::Named(NamedExpression::Meta(Meta {
                                key: MetaKey::L4proto,
                            })),
                            right: Expression::String(proto.into()),
                            op: Operator::EQ,
                        }),
                        Statement::Flow(Flow {
                            op: SetOp::Add,
                            flowtable: format!("@{flowtable_name}").into(),
                        }),
                    ],
                ));
            }
        }

        // Rule: ct state established,related accept
        batch.add(Self::make_rule(
            table,
            "forward",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::CT(CT {
                        key: "state".into(),
                        family: None,
                        dir: None,
                    })),
                    right: Expression::List(vec![
                        Expression::String("established".into()),
                        Expression::String("related".into()),
                    ]),
                    op: Operator::IN,
                }),
                Statement::Accept(None),
            ],
        ));

        // Rule: ct state invalid drop
        batch.add(Self::make_rule(
            table,
            "forward",
            vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::CT(CT {
                        key: "state".into(),
                        family: None,
                        dir: None,
                    })),
                    right: Expression::String("invalid".into()),
                    op: Operator::EQ,
                }),
                Statement::Drop(None),
            ],
        ));

        // DNAT and explicit pinholes
        self.build_forward_dnat_and_pinholes(batch, table, internal_ifaces);

        self.build_forward_vowifi_bypass(batch, table, internal_ifaces);

        // ICMP / ICMPv6
        self.build_forward_icmp(batch, table);

        // Zone forwarding matrix
        self.build_forward_zone_matrix(batch, table);
    }

    #[allow(clippy::ptr_arg)]
    fn build_output_chain(
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        has_mtu_fix: bool,
    ) {
        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "output".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::Filter),
            hook: Some(NfHook::Output),
            prio: Some(0),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        if has_mtu_fix {
            Self::add_mss_clamping_rules(batch, table, "output");
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_prerouting_nat(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        // Only IPv4 forwards are NATed; an IPv6 pinhole is routed (forward chain only).
        let v4_forwards: Vec<_> = self
            .concrete_forwards()
            .into_iter()
            .filter_map(|(pf, ip)| match ip {
                IpAddr::V4(v4) => Some((pf, v4)),
                IpAddr::V6(_) => None,
            })
            .collect();
        if v4_forwards.is_empty() {
            return;
        }

        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "prerouting".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::NAT),
            hook: Some(NfHook::Prerouting),
            prio: Some(-100),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        for (pf, target) in v4_forwards {
            let src_ifaces = self.resolve_zone_interfaces(&pf.src_zone);
            let protos = protocol_l4_names(pf.protocol);

            for iface in &src_ifaces {
                for &proto in protos {
                    Self::add_dnat_rule(batch, table, iface, proto, pf, target, None);
                }
            }

            // Hairpin NAT: internal clients requesting external port
            let to_wan = self.hairpin_destination();
            if pf.enable_hairpin {
                for int_iface in internal_ifaces {
                    for &proto in protos {
                        let to_wan = Some(to_wan.clone());
                        Self::add_dnat_rule(batch, table, int_iface, proto, pf, target, to_wan);
                    }
                }
            }
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_postrouting_nat(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        let external_ifaces = self.resolve_external_interfaces();
        let has_hairpin = self.cfg.port_forwards.iter().any(|p| p.enable_hairpin);
        let has_masquerade =
            !external_ifaces.is_empty() || self.cfg.zones.iter().any(|z| z.masquerade);

        if !has_masquerade && !has_hairpin {
            return;
        }

        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "postrouting".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::NAT),
            hook: Some(NfHook::Postrouting),
            prio: Some(100),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        // WAN IPv4 Masquerade
        for ext in &external_ifaces {
            batch.add(Self::make_rule(
                table,
                "postrouting",
                vec![
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Nfproto,
                        })),
                        right: Expression::String("ipv4".into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Oifname,
                        })),
                        right: Expression::String(ext.clone().into()),
                        op: Operator::EQ,
                    }),
                    Statement::Masquerade(None),
                ],
            ));
        }

        // Zones with explicit masquerade enabled
        for zone in &self.cfg.zones {
            if zone.masquerade && !zone.is_external() {
                // Through the same checks as every other zone interface: a bare `*` refused the
                // whole ruleset.
                for iface in self.resolve_zone_interfaces(&zone.name) {
                    batch.add(Self::make_rule(
                        table,
                        "postrouting",
                        vec![
                            Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Meta(Meta {
                                    key: MetaKey::Nfproto,
                                })),
                                right: Expression::String("ipv4".into()),
                                op: Operator::EQ,
                            }),
                            Statement::Match(Match {
                                left: Expression::Named(NamedExpression::Meta(Meta {
                                    key: MetaKey::Oifname,
                                })),
                                right: Expression::String(iface.into()),
                                op: Operator::EQ,
                            }),
                            Statement::Masquerade(None),
                        ],
                    ));
                }
            }
        }

        // Hairpin NAT Masquerade
        if has_hairpin {
            Self::build_postrouting_hairpin_nat(batch, table, internal_ifaces);
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_postrouting_hairpin_nat(
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        for int_iface in internal_ifaces {
            batch.add(Self::make_rule(
                table,
                "postrouting",
                vec![
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Iifname,
                        })),
                        right: Expression::String(int_iface.clone().into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Oifname,
                        })),
                        right: Expression::String(int_iface.clone().into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::CT(CT {
                            key: "status".into(),
                            family: None,
                            dir: None,
                        })),
                        right: Expression::String("dnat".into()),
                        op: Operator::IN,
                    }),
                    Statement::Masquerade(None),
                ],
            ));
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_nat_chains(
        &self,
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        internal_ifaces: &[String],
    ) {
        self.build_prerouting_nat(batch, table, internal_ifaces);
        self.build_postrouting_nat(batch, table, internal_ifaces);
    }

    /// `add table` + `delete table` + `add table`: the table is rebuilt from nothing in the same
    /// transaction (a failure keeps the old one). A `flush table` only empties the chains: a base
    /// chain the new ruleset declares with another priority (full and minimal mode) makes the
    /// kernel refuse the whole batch, and a chain the new ruleset no longer has (`input` in
    /// minimal mode) stays hooked with its old policy.
    #[allow(clippy::ptr_arg)]
    fn fresh_table(batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        let table = || Table {
            family: NfFamily::INet,
            name: table.clone(),
            handle: None,
        };
        batch.add(NfListObject::Table(table()));
        batch.delete(NfListObject::Table(table()));
        batch.add(NfListObject::Table(table()));
    }

    /// Compiles the complete declarative ruleset.
    #[must_use]
    pub fn build(&self) -> Nftables<'static> {
        let table: Cow<'static, str> = if self.table_name() == "lanforge" {
            Cow::Borrowed("lanforge")
        } else {
            Cow::Owned(self.table_name().to_string())
        };
        let mut batch = Batch::new();

        // 1. Table: built from scratch in the same transaction
        Self::fresh_table(&mut batch, &table);

        if !self.cfg.enabled || self.cfg.mode == FirewallMode::Disabled {
            return batch.to_nftables();
        }

        // 2. Flowtable (if flow offload is enabled and WAN or LAN interfaces exist)
        let internal_ifaces = self.resolve_internal_interfaces();
        let mut flow_devices: Vec<String> = Vec::new();
        if let Some(wan) = self.active_wan
            && !wan.is_empty()
            && !flow_devices.iter().any(|d| d == wan)
        {
            flow_devices.push(wan.to_string());
        }
        for iface in &internal_ifaces {
            if !iface.starts_with("ifb") && !flow_devices.iter().any(|d| d == iface) {
                flow_devices.push(iface.clone());
            }
        }

        if self.cfg.mode == FirewallMode::Minimal {
            return self.build_minimal(&table, &flow_devices);
        }

        let flowtable_name = "f";
        let has_flowtable = self.cfg.flow_offload && !flow_devices.is_empty();
        if has_flowtable {
            let dev: Vec<Cow<'static, str>> = flow_devices.into_iter().map(Into::into).collect();

            batch.add(NfListObject::FlowTable(FlowTable {
                family: NfFamily::INet,
                table: table.clone(),
                name: flowtable_name.into(),
                handle: None,
                hook: Some(NfHook::Ingress),
                prio: Some(0),
                dev: Some(dev.into()),
            }));
        }

        let has_mtu_fix = self.has_mtu_fix();

        // 3. Anti-spoofing (reverse-path filter), then chain INPUT (host protection)
        self.build_rpfilter_chain(&mut batch, &table);
        self.build_input_chain(&mut batch, &table, &internal_ifaces);

        // 4. Chain FORWARD (Gateway routing)
        self.build_forward_chain(
            &mut batch,
            &table,
            has_flowtable,
            flowtable_name,
            &internal_ifaces,
            has_mtu_fix,
        );

        // 5. Chain OUTPUT (Local host egress protection & MSS clamping)
        Self::build_output_chain(&mut batch, &table, has_mtu_fix);

        // 6. NAT Chains: PREROUTING & POSTROUTING
        self.build_nat_chains(&mut batch, &table, &internal_ifaces);

        batch.to_nftables()
    }

    /// Compiles the ruleset left in the kernel when the firewall stops (`FirewallStopAction::Lockdown`).
    ///
    /// Same zones and LAN rules as the live ruleset, but the WAN is a closed wall: no port
    /// forwards or pinholes, no external host rules (but those marked `keep_on_stop`) or
    /// forwardings, and none of the
    /// interface-less DNS/VoWiFi bypasses. Default policies are forced to drop so the WAN stays
    /// closed even when its interface is unknown. Flow offload is left out: the lockdown must not
    /// fail to apply on a device the flowtable rejects.
    #[must_use]
    pub fn build_lockdown(&self) -> Nftables<'static> {
        let mut cfg = self.cfg.clone();
        cfg.enabled = true;
        cfg.mode = FirewallMode::Full;
        cfg.flow_offload = false;
        cfg.bypass_dns = false;
        cfg.bypass_vowifi = false;
        cfg.default_input_policy = FirewallPolicy::Drop;
        cfg.default_forward_policy = FirewallPolicy::Drop;
        cfg.port_forwards.clear();
        let wan_zones: Vec<String> = cfg
            .zones
            .iter()
            .filter(|z| z.faces_wan())
            .map(|z| z.name.clone())
            .collect();
        let faces_wan = |name: &str| is_external_zone(name) || wan_zones.iter().any(|z| z == name);
        cfg.forwardings.retain(|f| !faces_wan(&f.from));
        for zone in cfg.zones.iter_mut().filter(|z| z.faces_wan()) {
            zone.open_ports.retain(|rule| rule.keep_on_stop);
            zone.input_policy = FirewallPolicy::Drop;
            zone.forward_policy = FirewallPolicy::Drop;
        }
        let dynamic_ports: Vec<DynamicPortRequest> = self
            .dynamic_ports
            .iter()
            .filter(|p| !faces_wan(&p.zone))
            .cloned()
            .collect();

        RulesetBuilder {
            lockdown: true,
            ..RulesetBuilder::new(&cfg)
                .with_active_wan(self.active_wan)
                .with_primary_lan(self.primary_lan)
                .with_dynamic_ports(&dynamic_ports)
        }
        .build()
    }

    #[allow(clippy::ptr_arg)]
    fn add_port_rule(
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        chain: &'static str,
        iface: &str,
        port: u16,
        protocol: L4Protocol,
        comment: Option<&str>,
    ) {
        let protos = protocol_l4_names(protocol);

        for &proto in protos {
            batch.add(NfListObject::Rule(Rule {
                family: NfFamily::INet,
                table: table.clone(),
                chain: Cow::Borrowed(chain),
                expr: vec![
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Iifname,
                        })),
                        right: Expression::String(iface.to_string().into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                            PayloadField {
                                protocol: proto.into(),
                                field: "dport".into(),
                            },
                        ))),
                        right: Expression::Number(u32::from(port)),
                        op: Operator::EQ,
                    }),
                    Statement::Accept(None),
                ]
                .into(),
                handle: None,
                index: None,
                comment: comment.map(rule_comment),
            }));
        }
    }

    /// Which of the router's own addresses a hairpin rule takes: the WAN address. `type local`
    /// alone also took the LAN address, and skipping only the ingress interface's addresses still
    /// took the others (a tailnet address), so a forward of port 22 or 8088 sent the LAN's
    /// connections to the router to the target. Skipping the ingress interface
    /// (`fib daddr . iif type != local`) is what is left while the WAN address is not known.
    fn hairpin_destination(&self) -> Statement<'static> {
        let (left, right, op) = self.wan_v4.map_or_else(
            || {
                (
                    NamedExpression::Fib(Fib {
                        result: FibResult::Type,
                        flags: [FibFlag::Daddr, FibFlag::Iif].into_iter().collect(),
                    }),
                    "local".to_string(),
                    Operator::NEQ,
                )
            },
            |wan| {
                (
                    NamedExpression::Payload(Payload::PayloadField(PayloadField {
                        protocol: "ip".into(),
                        field: "daddr".into(),
                    })),
                    wan.to_string(),
                    Operator::EQ,
                )
            },
        );
        Statement::Match(Match {
            left: Expression::Named(left),
            right: Expression::String(right.into()),
            op,
        })
    }

    /// One IPv4 port forward on `iface`: only traffic addressed to this router itself
    /// (`fib daddr type local`) is rewritten. Without it the WAN rule caught traffic routed to
    /// other addresses and the hairpin rule caught every LAN connection to that port of any
    /// internet host. A hairpin rule also has `to_wan` ([`Self::hairpin_destination`]).
    #[allow(clippy::ptr_arg, clippy::too_many_arguments)]
    fn add_dnat_rule(
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        iface: &str,
        proto: &'static str,
        rule: &PortForwardRule,
        target: Ipv4Addr,
        to_wan: Option<Statement<'static>>,
    ) {
        batch.add(NfListObject::Rule(Rule {
            family: NfFamily::INet,
            table: table.clone(),
            chain: Cow::Borrowed("prerouting"),
            expr: vec![
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Meta(Meta {
                        key: MetaKey::Iifname,
                    })),
                    right: Expression::String(iface.to_string().into()),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Fib(Fib {
                        result: FibResult::Type,
                        flags: iter::once(FibFlag::Daddr).collect(),
                    })),
                    right: Expression::String("local".into()),
                    op: Operator::EQ,
                }),
            ]
            .into_iter()
            .chain(to_wan)
            .chain([
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                        PayloadField {
                            protocol: proto.into(),
                            field: "dport".into(),
                        },
                    ))),
                    right: Expression::Number(u32::from(rule.external_port)),
                    op: Operator::EQ,
                }),
                Statement::DNAT(Some(NAT {
                    addr: Some(Expression::String(target.to_string().into())),
                    family: Some(NATFamily::IP),
                    port: Some(Expression::Number(u32::from(rule.internal_port))),
                    flags: None,
                })),
            ])
            .collect::<Vec<_>>()
            .into(),
            handle: None,
            index: None,
            comment: rule.comment.as_deref().map(rule_comment),
        }));
    }

    #[allow(clippy::ptr_arg)]
    fn build_minimal_forward(
        batch: &mut Batch<'static>,
        table: &Cow<'static, str>,
        has_flowtable: bool,
        flowtable_name: &str,
    ) {
        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "forward".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::Filter),
            hook: Some(NfHook::Forward),
            prio: Some(-10),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        if has_flowtable {
            for proto in ["tcp", "udp"] {
                batch.add(Self::make_rule(
                    table,
                    "forward",
                    vec![
                        Statement::Match(Match {
                            left: Expression::Named(NamedExpression::Meta(Meta {
                                key: MetaKey::L4proto,
                            })),
                            right: Expression::String(proto.into()),
                            op: Operator::EQ,
                        }),
                        Statement::Flow(Flow {
                            op: SetOp::Add,
                            flowtable: format!("@{flowtable_name}").into(),
                        }),
                    ],
                ));
            }
        }

        Self::add_mss_clamping_rules(batch, table, "forward");
    }

    #[allow(clippy::ptr_arg)]
    fn build_minimal_output(batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "output".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::Filter),
            hook: Some(NfHook::Output),
            prio: Some(-10),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        Self::add_mss_clamping_rules(batch, table, "output");
    }

    #[allow(clippy::ptr_arg)]
    fn build_minimal_postrouting(&self, batch: &mut Batch<'static>, table: &Cow<'static, str>) {
        let external_ifaces = self.resolve_external_interfaces();
        if external_ifaces.is_empty() {
            return;
        }

        batch.add(NfListObject::Chain(Chain {
            family: NfFamily::INet,
            table: table.clone(),
            name: "postrouting".into(),
            newname: None,
            handle: None,
            _type: Some(NfChainType::NAT),
            hook: Some(NfHook::Postrouting),
            prio: Some(100),
            dev: None,
            policy: Some(NfChainPolicy::Accept),
        }));

        for ext in &external_ifaces {
            batch.add(Self::make_rule(
                table,
                "postrouting",
                vec![
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Nfproto,
                        })),
                        right: Expression::String("ipv4".into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Oifname,
                        })),
                        right: Expression::String(ext.clone().into()),
                        op: Operator::EQ,
                    }),
                    Statement::Masquerade(None),
                ],
            ));
        }
    }

    #[allow(clippy::ptr_arg)]
    fn build_minimal(
        &self,
        table: &Cow<'static, str>,
        flow_devices: &[String],
    ) -> Nftables<'static> {
        let mut batch = Batch::new();

        Self::fresh_table(&mut batch, table);

        let flowtable_name = "f";
        let has_flowtable = self.cfg.flow_offload && !flow_devices.is_empty();
        if has_flowtable {
            let dev: Vec<Cow<'static, str>> =
                flow_devices.iter().cloned().map(Into::into).collect();

            batch.add(NfListObject::FlowTable(FlowTable {
                family: NfFamily::INet,
                table: table.clone(),
                name: flowtable_name.into(),
                handle: None,
                hook: Some(NfHook::Ingress),
                prio: Some(0),
                dev: Some(dev.into()),
            }));
        }

        Self::build_minimal_forward(&mut batch, table, has_flowtable, flowtable_name);
        Self::build_minimal_output(&mut batch, table);
        self.build_minimal_postrouting(&mut batch, table);

        batch.to_nftables()
    }
}
