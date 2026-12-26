use super::common::{
    Rule, chain_names, has_flowtable, iface_names, in_chain, input_opens, mentions_dport, objects,
    rules,
};
use crate::ruleset::RulesetBuilder;
use lanforge_types::network::firewall::{
    DynamicPortRequest, FirewallConfig, FirewallMode, FirewallPolicy, FirewallZone, HostPortRule,
    L4Protocol, PortForwardRule, ZoneForwarding,
};
use nftables::schema::{NfCmd, NfListObject, NfObject, Nftables};
use nftables::types::NfChainPolicy;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The ruleset with ppp0 as WAN and lan0 as the primary LAN.
fn build(cfg: &FirewallConfig) -> Nftables<'static> {
    RulesetBuilder::new(cfg)
        .with_active_wan(Some("ppp0"))
        .with_primary_lan(Some("lan0"))
        .build()
}

fn zone_mut<'a>(cfg: &'a mut FirewallConfig, name: &str) -> &'a mut FirewallZone {
    cfg.zones.iter_mut().find(|z| z.name == name).unwrap()
}

fn forward_rule(ip: &str, external: u16, internal: u16, hairpin: bool) -> PortForwardRule {
    PortForwardRule {
        comment: None,
        src_zone: "external".into(),
        internal_ip: ip.parse().unwrap(),
        external_port: external,
        internal_port: internal,
        protocol: L4Protocol::Tcp,
        enable_hairpin: hairpin,
        family: None,
    }
}

fn zone(name: &str, iface: &str) -> FirewallZone {
    FirewallZone {
        name: name.into(),
        interfaces: vec![iface.into()],
        open_ports: Vec::new(),
        input_policy: FirewallPolicy::Drop,
        forward_policy: FirewallPolicy::Drop,
        masquerade: false,
        mtu_fix: false,
    }
}

/// The zone's catch-all policy rule in `input`: `iifname X <verdict>` and nothing else.
fn input_zone_policy<'a>(rules: &'a [Rule], iface: &str) -> Vec<(usize, &'a str)> {
    rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.chain == "input" && r.expr.len() == 2 && r.iif(iface))
        .filter_map(|(i, r)| Some((i, r.verdict()?)))
        .collect()
}

#[test]
fn test_sanity_strict_external_wan_drop_policy() {
    let cfg = FirewallConfig::default();
    let ruleset = RulesetBuilder::new(&cfg)
        .with_active_wan(Some("ppp0"))
        .with_primary_lan(Some("lan0"))
        .build();

    let mut found_input_policy_drop = false;
    let mut found_forward_policy_drop = false;

    for obj in ruleset.objects.as_ref() {
        let chain = match obj {
            NfObject::CmdObject(NfCmd::Add(NfListObject::Chain(c)))
            | NfObject::ListObject(NfListObject::Chain(c)) => Some(c),
            _ => None,
        };

        if let Some(chain) = chain {
            if chain.name == "input" {
                assert_eq!(
                    chain.policy,
                    Some(NfChainPolicy::Drop),
                    "Input chain default policy must be Drop"
                );
                found_input_policy_drop = true;
            } else if chain.name == "forward" {
                assert_eq!(
                    chain.policy,
                    Some(NfChainPolicy::Drop),
                    "Forward chain default policy must be Drop"
                );
                found_forward_policy_drop = true;
            }
        }
    }

    assert!(
        found_input_policy_drop,
        "Input chain with policy Drop must exist"
    );
    assert!(
        found_forward_policy_drop,
        "Forward chain with policy Drop must exist"
    );
}

/// AGENTS.md §4: the WAN is a closed wall. In `input` and `forward`, an `accept` that does not
/// match the ingress interface also matches the WAN, so it is only allowed for conntrack state,
/// ICMP/ICMPv6 control messages and `DHCPv6` client replies (PD renewal). Everything else must name
/// the (internal) interface it comes from.
#[test]
fn test_sanity_no_interface_less_accept_reaches_wan() {
    let cfg = FirewallConfig::default();
    assert!(
        cfg.bypass_dns && cfg.bypass_vowifi,
        "defaults exercise both bypasses"
    );
    let ruleset = RulesetBuilder::new(&cfg)
        .with_active_wan(Some("ppp0"))
        .with_primary_lan(Some("lan0"))
        .build();
    let v = serde_json::to_value(&ruleset).unwrap();

    let mut offenders = Vec::new();
    for cmd in v["nftables"].as_array().unwrap() {
        let Some(rule) = cmd.get("add").and_then(|a| a.get("rule")) else {
            continue;
        };
        let chain = rule["chain"].as_str().unwrap();
        if chain != "input" && chain != "forward" {
            continue;
        }
        let expr = rule["expr"].to_string();
        if !expr.contains("\"accept\"") || expr.contains("\"iifname\"") {
            continue;
        }
        let allowed = expr.contains("\"established\"")
            || expr.contains("\"icmp\"")
            || expr.contains("\"icmpv6\"")
            // DHCPv6 client replies, only to a link-local address (no router forwards those).
            || (expr.contains("\"right\":546}") && expr.contains("\"fe80::\""));
        if !allowed {
            offenders.push(format!("{chain}: {expr}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "accept rules open to the WAN:\n{}",
        offenders.join("\n")
    );
}

/// D-26: a forwarded echo request is accepted ahead of the zone matrix only from the WAN, so an
/// isolated zone (a guest network allowed only to the internet) cannot ping the other zones.
/// Error messages stay open in every direction (PMTUD).
#[test]
fn test_forwarded_echo_request_only_from_the_wan() {
    let mut cfg = FirewallConfig::default();
    cfg.zones.push(zone("guest", "vlan20"));
    let rs = rules(&build(&cfg));
    let echo: Vec<&Rule> = in_chain(&rs, "forward")
        .filter(|r| {
            r.verdict() == Some("accept")
                && (r.payload("icmp", "type", "echo-request")
                    || r.payload("icmpv6", "type", "echo-request"))
        })
        .collect();
    assert_eq!(echo.len(), 2, "v4 + v6 echo from ppp0: {echo:?}");
    for r in &echo {
        assert_eq!(r.iifname(), Some("ppp0"), "{:?}", r.expr);
    }
    assert!(
        in_chain(&rs, "forward").any(|r| r.iifname().is_none()
            && r.payload("icmpv6", "type", "packet-too-big")
            && r.verdict() == Some("accept")),
        "Packet Too Big is forwarded from anywhere"
    );
}

/// The owner's two forwards (IPv4 DNAT to the NAS, IPv6 pinhole to it), hairpin on as the file
/// defaults it.
fn nas_forwards_config() -> FirewallConfig {
    let mut cfg = FirewallConfig::default();
    for to in ["192.168.0.128", "2001:db8:cafe:3731::501"] {
        cfg.port_forwards.push(PortForwardRule {
            comment: Some("qBittorrent".into()),
            src_zone: "external".into(),
            internal_ip: to.parse().unwrap(),
            external_port: 6881,
            internal_port: 6881,
            protocol: L4Protocol::Tcp,
            enable_hairpin: true,
            family: None,
        });
    }
    cfg
}

/// DNAT'd traffic is let through only to a forward's target and port: from the forward's source
/// zone, and with hairpin from the internal zones. It used to be accepted unconditionally from
/// every non-WAN interface, so an isolated zone (a guest network that may only reach the
/// internet) reached whatever any table DNATed to, such as a container runtime's published ports.
/// Between zones that may forward, the zone matrix lets it through like any other traffic. An
/// IPv6 pinhole matches the target directly, with no DNAT involved.
#[test]
fn test_dnat_is_accepted_only_to_forward_targets() {
    let mut cfg = nas_forwards_config();
    cfg.zones.push(zone("guest", "guest0"));
    cfg.forwardings.push(ZoneForwarding {
        from: "guest".into(),
        to: "external".into(),
    });
    let rs = rules(&build(&cfg));

    for chain in ["input", "forward"] {
        let blanket: Vec<&Rule> = in_chain(&rs, chain)
            .filter(|r| r.ct_dnat() && r.verdict() == Some("accept"))
            .filter(|r| !(r.any_payload_field("daddr") && r.dport(6881)))
            .collect();
        assert!(
            blanket.is_empty(),
            "{chain}: dnat accept beyond a forward: {blanket:?}"
        );
    }

    let forwarded: Vec<&Rule> = in_chain(&rs, "forward")
        .filter(|r| r.verdict() == Some("accept") && r.any_payload_field("daddr"))
        .collect();
    for iface in ["ppp0", "guest0", "lan0", "tailscale0", "podman*"] {
        assert!(
            forwarded
                .iter()
                .any(|r| r.iif(iface) && r.ct_dnat() && r.payload("ip", "daddr", "192.168.0.128")),
            "{iface}: the IPv4 forward (hairpin from internal zones) reaches its target"
        );
    }
    // The guest's only ways out: its forwarding to the WAN and the hairpin to the forward.
    let guest: Vec<&Rule> = in_chain(&rs, "forward")
        .filter(|r| r.iif("guest0") && r.verdict() == Some("accept"))
        .collect();
    for r in &guest {
        assert!(
            r.meta("oifname", "ppp0") || (r.ct_dnat() && r.dport(6881)),
            "guest0 forwards only to the WAN and the forward target: {:?}",
            r.expr
        );
    }
    assert!(
        guest.iter().any(|r| r.meta("oifname", "ppp0")),
        "guest0 reaches the WAN"
    );

    let wan: Vec<&Rule> = in_chain(&rs, "forward")
        .filter(|r| r.iif("ppp0") && r.verdict() == Some("accept"))
        .collect();
    for r in &wan {
        let echo = r.payload("icmp", "type", "echo-request")
            || r.payload("icmpv6", "type", "echo-request");
        assert!(
            echo || (r.any_payload_field("daddr") && r.dport(6881)),
            "the WAN is let through only to an explicit target (or a ping, D-26): {:?}",
            r.expr
        );
    }
    assert!(
        wan.iter()
            .any(|r| !r.ct_dnat() && r.payload("ip6", "daddr", "2001:db8:cafe:3731::501")),
        "IPv6 pinhole: routed to the target"
    );
}

/// An IPv6 pinhole is routed (AGENTS.md §4): no NAT. A DNAT for it matched the port on every
/// address of the LAN prefix and rewrote it to the target, so any LAN address "answered" on
/// that port from the WAN (seen on the box: a SYN to the desktop's GUA got a SYN-ACK from the
/// NAS), and a ULA target looked reachable. Masquerade never touches IPv6.
#[test]
fn test_ipv6_pinhole_is_routed_never_nat66() {
    let rs = rules(&build(&nas_forwards_config()));

    let dnats: Vec<&Rule> = rs.iter().filter(|r| r.stmt("dnat").is_some()).collect();
    assert!(!dnats.is_empty(), "the IPv4 forward still DNATs");
    for r in dnats {
        assert_eq!(
            r.stmt("dnat").unwrap()["family"],
            "ip",
            "IPv6 forwards must not DNAT: {:?}",
            r.expr
        );
    }
    // The WAN masquerade is IPv4 only; the hairpin one only touches already DNAT'd (IPv4) flows.
    let masq: Vec<&Rule> = rs
        .iter()
        .filter(|r| r.stmt("masquerade").is_some())
        .collect();
    assert!(!masq.is_empty());
    for r in masq {
        assert!(
            r.meta("nfproto", "ipv4") || r.ct_dnat(),
            "masquerade must be scoped to IPv4: {:?}",
            r.expr
        );
    }
}

/// A DNAT only rewrites traffic for this router's own addresses (`fib daddr type local`). Without
/// it the hairpin rule on the LAN rewrote every LAN connection to port 6881 of any internet host
/// to the NAS, and the WAN rule rewrote traffic routed to other addresses.
#[test]
fn test_dnat_only_for_the_routers_own_addresses() {
    let rs = rules(&build(&nas_forwards_config()));
    let dnats: Vec<&Rule> = rs.iter().filter(|r| r.stmt("dnat").is_some()).collect();
    assert!(!dnats.is_empty());
    let open: Vec<_> = dnats.iter().filter(|r| !r.fib_local()).collect();
    assert!(
        open.is_empty(),
        "DNAT without a local-destination match: {open:#?}"
    );

    // Hairpin: `type local` also takes the router's LAN address, so a LAN connection to the
    // router itself on that port went to the target. Only the WAN rule may skip the iif check.
    let not_on_iif = |r: &Rule| {
        r.matching(|l, v| {
            l.pointer("/fib/flags")
                .and_then(Value::as_array)
                .is_some_and(|f| {
                    f.len() == 2 && f.contains(&json!("daddr")) && f.contains(&json!("iif"))
                })
                && v == "local"
        }) && r
            .expr
            .iter()
            .any(|s| s.pointer("/match/op") == Some(&json!("!=")))
    };
    let (wan, lan): (Vec<&&Rule>, Vec<&&Rule>) = dnats.iter().partition(|r| r.iif("ppp0"));
    assert!(!wan.is_empty() && !lan.is_empty(), "WAN and hairpin DNATs");
    for r in lan {
        assert!(
            not_on_iif(r),
            "hairpin DNAT takes the router's LAN address: {:?}",
            r.expr
        );
    }
    for r in wan {
        assert!(!not_on_iif(r), "{:?}", r.expr);
    }
}

fn default_with_internal(ifaces: &[&str]) -> FirewallConfig {
    let mut cfg = FirewallConfig::default();
    zone_mut(&mut cfg, "internal")
        .interfaces
        .extend(ifaces.iter().map(ToString::to_string));
    cfg
}

/// Zone interface patterns reaching the compiler. A config from the file arrives without the
/// API's pre-flight check, so the compiler leaves out what would be wrong itself:
/// - `ppp*` in `internal` is a prefix match that takes `ppp0`: it gave the WAN the internal
///   zone's accept policy, the DNS/IKE bypasses, DNAT acceptance and intra-zone forwarding to
///   the LAN (every LAN IPv6 host open to the internet). Without a WAN up nothing can be taken;
///   the pattern compiles and is left out again when the WAN comes up (recompile on `SessionUp`).
/// - A bare `*` or an empty name makes nft refuse the whole ruleset (the firewall then keeps an
///   older one).
/// - `podman*` was put back into `trusted` (accept input, routed to the LAN) when the admin had
///   removed it: any container on the router got the router and the LAN.
#[test]
fn test_sanity_zone_interface_patterns_are_left_out_when_unsafe() {
    let names = |cfg: &FirewallConfig, wan: Option<&str>| {
        let ruleset = RulesetBuilder::new(cfg)
            .with_active_wan(wan)
            .with_primary_lan(Some("lan0"))
            .build();
        iface_names(&rules(&ruleset))
    };

    let wan_taken = names(&default_with_internal(&["ppp*", "br0"]), Some("ppp0"));
    assert!(!wan_taken.contains("ppp*"), "{wan_taken:?}");
    assert!(
        wan_taken.contains("br0"),
        "the zone's other interfaces stay"
    );
    assert!(wan_taken.contains("lan0"), "the LAN stays internal");

    let no_wan = names(&default_with_internal(&["ppp*"]), None);
    assert!(
        no_wan.contains("ppp*"),
        "nothing to take while no WAN is up"
    );

    let broken = names(&default_with_internal(&["*", ""]), Some("ppp0"));
    assert!(!broken.contains("*"), "bare `*` reached the ruleset");
    assert!(!broken.contains(""), "empty name reached the ruleset");
    assert!(broken.contains("lan0"));

    // A masquerading zone goes through the same checks.
    let mut cfg = FirewallConfig::default();
    let mut uplink2 = zone("uplink2", "wwan0");
    uplink2.interfaces.push("*".into());
    uplink2.masquerade = true;
    cfg.zones.push(uplink2);
    let masq = names(&cfg, Some("ppp0"));
    assert!(masq.contains("wwan0"), "{masq:?}");
    assert!(!masq.contains("*"), "bare `*` reached the masquerade");

    let mut cfg = FirewallConfig::default();
    zone_mut(&mut cfg, "trusted")
        .interfaces
        .retain(|i| i != "podman*");
    let running = cfg.effective(None, false, "lan0");
    let trusted = names(&running, Some("ppp0"));
    assert!(
        !trusted.iter().any(|n| n.starts_with("podman")),
        "podman came back: {trusted:?}"
    );
    assert!(trusted.contains("tailscale0"));
}

/// The DNS (53) and VoWiFi IKE (500, 4500) bypasses open the router to LAN/trusted clients only:
/// on a WAN-facing interface they would be an open resolver and an exposed IKE responder.
#[test]
fn test_sanity_dns_and_vowifi_bypasses_follow_their_toggles() {
    let internal = ["lan0", "tailscale0", "podman*"];
    let on = rules(&build(&FirewallConfig {
        bypass_dns: true,
        bypass_vowifi: true,
        ..FirewallConfig::default()
    }));
    for iface in internal {
        assert!(input_opens(&on, iface, "udp", 53), "{iface}: dns udp");
        assert!(input_opens(&on, iface, "tcp", 53), "{iface}: dns tcp");
        for port in [500, 4500] {
            assert!(input_opens(&on, iface, "udp", port), "{iface}: ike {port}");
            // LAN phones reaching the carrier's ePDG, through the WAN only.
            let ike: Vec<&Rule> = in_chain(&on, "forward")
                .filter(|r| r.iif(iface) && r.payload("udp", "dport", port))
                .collect();
            assert!(!ike.is_empty(), "{iface}: forwarded ike {port}");
            assert!(
                ike.iter().all(|r| r.meta("oifname", "ppp0")),
                "{iface}: ike {port} forwarded beyond the WAN: {ike:?}"
            );
        }
    }
    for port in [53, 500, 4500] {
        assert!(
            !on.iter().any(|r| r.iif("ppp0") && r.dport(port)),
            "the WAN got a bypass for {port}"
        );
    }

    let off = rules(&build(&FirewallConfig {
        bypass_dns: false,
        bypass_vowifi: false,
        ..FirewallConfig::default()
    }));
    for port in [500, 4500] {
        assert!(
            !mentions_dport(&off, port),
            "port {port} bypass left behind"
        );
    }
    // The default zones also open the DNS host port: only the bypass rules go.
    let dns = |rs: &[Rule]| rs.iter().filter(|r| r.dport(53)).count();
    assert_eq!(
        dns(&on) - dns(&off),
        2 * internal.len(),
        "udp+tcp per interface"
    );
}

/// Host ports of a zone, the dynamic ones services register, and the zone's own policy. The
/// zone's policy rule comes after its ports (a `drop` ahead of them would hide every port) and
/// follows the configured verdict.
#[test]
fn test_sanity_host_ports_and_zone_policy_follow_the_config() {
    let mut cfg = FirewallConfig::default();
    zone_mut(&mut cfg, "internal").interfaces = vec!["eth0".into()];
    cfg.zones.push(zone("dmz", "eth2"));
    let port = |port, protocol| HostPortRule {
        port,
        protocol,
        comment: None,
        keep_on_stop: false,
    };

    zone_mut(&mut cfg, "internal")
        .open_ports
        .push(port(5432, L4Protocol::Tcp));
    let rs = rules(&build(&cfg));
    assert!(input_opens(&rs, "eth0", "tcp", 5432));
    assert!(!input_opens(&rs, "eth0", "udp", 5432), "tcp only");
    assert!(
        !input_opens(&rs, "eth2", "tcp", 5432),
        "only the zone's own interface"
    );
    assert!(!input_opens(&rs, "ppp0", "tcp", 5432), "never the WAN");

    // More ports, and a dynamic one the WebUI registers.
    {
        let internal = zone_mut(&mut cfg, "internal");
        internal.open_ports.push(port(8080, L4Protocol::Tcp));
        internal.open_ports.push(port(443, L4Protocol::Both));
    }
    let dynamic = [DynamicPortRequest {
        service: "webui".into(),
        zone: "internal".into(),
        port: 3000,
        protocol: L4Protocol::Both,
        comment: None,
    }];
    let rs = rules(
        &RulesetBuilder::new(&cfg)
            .with_active_wan(Some("ppp0"))
            .with_dynamic_ports(&dynamic)
            .build(),
    );
    for (proto, p) in [
        ("tcp", 5432),
        ("tcp", 8080),
        ("tcp", 443),
        ("udp", 443),
        ("tcp", 3000),
        ("udp", 3000),
    ] {
        assert!(input_opens(&rs, "eth0", proto, p), "{proto} {p}");
    }
    assert!(
        !input_opens(&rs, "eth2", "tcp", 3000),
        "dynamic ports stay in their zone"
    );

    // Remove one: the others stay.
    zone_mut(&mut cfg, "internal")
        .open_ports
        .retain(|p| p.port != 5432);
    let rs = rules(&build(&cfg));
    assert!(!mentions_dport(&rs, 5432));
    assert!(input_opens(&rs, "eth0", "tcp", 8080) && input_opens(&rs, "eth0", "udp", 443));

    // Zone policy: one catch-all per interface, after the zone's ports, with the set verdict.
    let ports_before_policy = |rs: &[Rule]| {
        let policy = input_zone_policy(rs, "eth0");
        assert_eq!(policy.len(), 1, "{policy:?}");
        let last_port = rs
            .iter()
            .rposition(|r| r.chain == "input" && r.iif("eth0") && r.dport(8080))
            .unwrap();
        assert!(
            last_port < policy[0].0,
            "the zone policy hides the zone's ports"
        );
    };
    ports_before_policy(&rs);
    for (policy, verdict) in [
        (FirewallPolicy::Drop, "drop"),
        (FirewallPolicy::Reject, "reject"),
        (FirewallPolicy::Accept, "accept"),
    ] {
        zone_mut(&mut cfg, "dmz").input_policy = policy;
        let rs = rules(&build(&cfg));
        let got: Vec<&str> = input_zone_policy(&rs, "eth2").iter().map(|p| p.1).collect();
        assert_eq!(got, [verdict]);
    }
}

/// Port forwards through their lifecycle: a WAN DNAT plus the hairpin one on every internal
/// interface (internal clients asking for the external port), the hairpin masquerade, and, once
/// edited or removed, nothing of the old forward left in any rule.
#[test]
fn test_sanity_port_forward_and_hairpin_follow_the_config() {
    let dnat_of = |rs: &[Rule]| -> Vec<(String, Value)> {
        in_chain(rs, "prerouting")
            .filter_map(|r| Some((r.iifname()?.to_string(), r.stmt("dnat")?.clone())))
            .collect()
    };

    let mut cfg = FirewallConfig::default();
    zone_mut(&mut cfg, "internal").interfaces = vec!["eth0".into()];
    cfg.zones.push(zone("guest", "vlan20"));
    cfg.forwardings.push(ZoneForwarding {
        from: "guest".into(),
        to: "external".into(),
    });
    cfg.port_forwards
        .push(forward_rule("192.168.1.100", 8080, 80, true));

    // A long description: nft refuses a comment past 128 bytes, and with it the whole batch.
    let long = "Plex café server ".repeat(20);
    cfg.port_forwards[0].comment = Some(long.clone());
    let built = build(&cfg);
    let comments: Vec<String> = objects(&built)
        .iter()
        .filter_map(|o| o.pointer("/add/rule/comment")?.as_str().map(String::from))
        .filter(|c| c.starts_with("Plex"))
        .collect();
    assert!(
        !comments.is_empty(),
        "the forward's rules carry its comment"
    );
    for c in &comments {
        assert!(c.len() <= 128 && long.starts_with(c.as_str()), "{c:?}");
    }

    let rs = rules(&built);
    let ifaces: BTreeSet<String> = dnat_of(&rs).into_iter().map(|d| d.0).collect();
    for iface in ["ppp0", "eth0", "lan0", "vlan20"] {
        assert!(ifaces.contains(iface), "{iface}: {ifaces:?}");
    }
    for r in in_chain(&rs, "prerouting") {
        assert!(r.payload("tcp", "dport", 8080), "{:?}", r.expr);
        let dnat = r.stmt("dnat").unwrap();
        assert_eq!(
            (&dnat["addr"], &dnat["port"]),
            (&json!("192.168.1.100"), &json!(80))
        );
    }
    assert!(
        in_chain(&rs, "postrouting").any(|r| r.iif("lan0")
            && r.meta("oifname", "lan0")
            && r.ct_dnat()
            && r.verdict() == Some("masquerade")),
        "hairpin masquerade"
    );
    assert!(
        in_chain(&rs, "postrouting")
            .any(|r| r.meta("oifname", "ppp0") && r.verdict() == Some("masquerade")),
        "WAN masquerade"
    );

    // Edit: another external port and target. Nothing of the old forward remains.
    cfg.port_forwards[0].external_port = 8443;
    cfg.port_forwards[0].internal_ip = "192.168.1.60".parse().unwrap();
    let rs = rules(&build(&cfg));
    assert!(
        !mentions_dport(&rs, 8080),
        "the old external port is still matched"
    );
    assert_eq!(dnat_of(&rs).len(), ifaces.len());
    for r in in_chain(&rs, "prerouting") {
        assert!(r.payload("tcp", "dport", 8443), "{:?}", r.expr);
        assert_eq!(r.stmt("dnat").unwrap()["addr"], "192.168.1.60");
    }
    assert!(
        !rs.iter().any(|r| r.payload("ip", "daddr", "192.168.1.100")),
        "the old target is still matched"
    );

    // Remove: no NAT chain for it, no hairpin masquerade.
    cfg.port_forwards.clear();
    let built = build(&cfg);
    let rs = rules(&built);
    assert!(!chain_names(&built).iter().any(|c| c == "prerouting"));
    assert!(!rs.iter().any(|r| r.stmt("dnat").is_some()));
    assert!(!mentions_dport(&rs, 8443));
    assert!(!in_chain(&rs, "postrouting").any(Rule::ct_dnat));
}

/// Modes: minimal filters nothing (no input chain, no reverse-path filter, accept policies) but
/// still masquerades the WAN; a disabled firewall or one with no zone interface compiles to an
/// empty table / no `rpfilter`.
#[test]
fn test_sanity_firewall_modes_compile_what_they_promise() {
    let minimal = build(&FirewallConfig {
        mode: FirewallMode::Minimal,
        flow_offload: true,
        ..FirewallConfig::default()
    });
    let names = chain_names(&minimal);
    for expected in ["forward", "output", "postrouting"] {
        assert!(names.iter().any(|n| n == expected), "{names:?}");
    }
    for refused in ["input", "rpfilter"] {
        assert!(!names.iter().any(|n| n == refused), "minimal has {refused}");
    }
    for chain in objects(&minimal)
        .iter()
        .filter_map(|o| o.pointer("/add/chain"))
        .filter(|c| c["name"] == "forward" || c["name"] == "output")
    {
        assert_eq!(chain["policy"], "accept", "{chain}");
        assert_eq!(chain["prio"], -10, "{chain}");
    }
    assert!(has_flowtable(&minimal));
    assert!(
        rules(&minimal)
            .iter()
            .any(|r| r.meta("oifname", "ppp0") && r.verdict() == Some("masquerade"))
    );

    // Full: `flow add` only offloads an established connection, so it must come before the
    // established accept, which ends evaluation.
    let full = rules(&build(&FirewallConfig {
        flow_offload: true,
        ..FirewallConfig::default()
    }));
    let forward: Vec<&Rule> = in_chain(&full, "forward").collect();
    let flow_add = forward.iter().position(|r| r.stmt("flow").is_some());
    let first_accept = forward.iter().position(|r| r.verdict() == Some("accept"));
    assert!(
        flow_add.is_some() && flow_add < first_accept,
        "flow add at {flow_add:?}, first accept at {first_accept:?}"
    );

    let disabled = build(&FirewallConfig {
        enabled: false,
        ..FirewallConfig::default()
    });
    assert!(chain_names(&disabled).is_empty() && rules(&disabled).is_empty());
    assert!(!has_flowtable(&disabled));

    let mut bare = FirewallConfig::default();
    for zone in &mut bare.zones {
        zone.interfaces.clear();
    }
    let bare = RulesetBuilder::new(&bare).build();
    assert!(!chain_names(&bare).iter().any(|n| n == "rpfilter"));
}

/// DHCPv6 client port: UDP 546 was accepted on every interface and both families, from
/// anywhere (the lockdown table too). Only IPv6 replies from port 547 to a link-local address
/// remain: what a DHCPv6 server or relay sends a client (RFC 8415 §16), unreachable from beyond
/// the link.
#[test]
fn test_sanity_dhcpv6_client_port_only_to_link_local() {
    let cfg = FirewallConfig::default();
    let builder = RulesetBuilder::new(&cfg)
        .with_active_wan(Some("ppp0"))
        .with_primary_lan(Some("lan0"));
    for ruleset in [builder.build(), builder.build_lockdown()] {
        let v = serde_json::to_value(&ruleset).unwrap();
        let rules: Vec<String> = v["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|cmd| cmd.get("add").and_then(|a| a.get("rule")))
            .map(|rule| rule["expr"].to_string())
            .filter(|expr| expr.contains("\"right\":546}"))
            .collect();
        assert_eq!(rules.len(), 1, "{rules:?}");
        let rule = &rules[0];
        assert!(
            rule.contains("\"ip6\"") && rule.contains("\"daddr\""),
            "{rule}"
        );
        assert!(
            rule.contains("\"addr\":\"fe80::\"") && rule.contains("\"len\":10"),
            "{rule}"
        );
        assert!(rule.contains("\"right\":547}"), "server port: {rule}");
    }
}

/// The default config with its `external` zone renamed `isp`: an uplink by what it does
/// (masquerade), not by name.
fn uplink_named_isp() -> FirewallConfig {
    let mut cfg = FirewallConfig::default();
    for zone in &mut cfg.zones {
        if zone.name == "external" {
            zone.name = "isp".into();
            zone.interfaces = vec!["ppp0".into()];
        }
    }
    for fwd in &mut cfg.forwardings {
        for end in [&mut fwd.from, &mut fwd.to] {
            if end == "external" {
                *end = "isp".into();
            }
        }
    }
    cfg
}

/// An uplink zone not called `external` counted as internal: its WAN interface got the DNS
/// and IKE bypasses (an open resolver) and DNAT acceptance. Then the WAN guard took the WAN out
/// of it, and with it the masquerade (no internet). It is a zone facing the WAN now.
#[test]
fn test_sanity_uplink_zone_with_another_name_faces_the_wan() {
    let cfg = uplink_named_isp();
    let builder = RulesetBuilder::new(&cfg)
        .with_active_wan(Some("ppp0"))
        .with_primary_lan(Some("lan0"));
    assert!(
        !builder
            .resolve_internal_interfaces()
            .iter()
            .any(|i| i == "ppp0"),
        "the uplink must not count as internal"
    );
    assert_eq!(
        builder.resolve_zone_interfaces("isp"),
        vec!["ppp0".to_string()]
    );

    let v = serde_json::to_value(builder.build()).unwrap();
    let rules: Vec<String> = v["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|cmd| cmd.get("add").and_then(|a| a.get("rule")))
        .map(ToString::to_string)
        .collect();
    assert!(
        rules
            .iter()
            .any(|r| r.contains("\"ppp0\"") && r.contains("masquerade")),
        "the uplink keeps its masquerade"
    );
    assert!(
        !rules.iter().any(|r| r.contains("\"ppp0\"")
            && r.contains("\"right\":53}")
            && r.contains("\"accept\"")),
        "no DNS bypass on the uplink"
    );
    assert!(
        !rules
            .iter()
            .any(|r| r.contains("\"ppp0\"") && r.contains("\"dnat\"") && r.contains("\"accept\"")),
        "no DNAT acceptance on the uplink"
    );

    // The legacy name of the WAN zone, `wan`: only `external` was looked up for the masquerade,
    // so LAN IPv4 had no internet in either mode.
    for mode in [FirewallMode::Full, FirewallMode::Minimal] {
        let mut cfg = FirewallConfig {
            mode,
            ..FirewallConfig::default()
        };
        zone_mut(&mut cfg, "external").name = "wan".into();
        for fwd in &mut cfg.forwardings {
            for end in [&mut fwd.from, &mut fwd.to] {
                if end == "external" {
                    *end = "wan".into();
                }
            }
        }
        assert!(
            super::common::rules(&build(&cfg))
                .iter()
                .any(|r| r.meta("oifname", "ppp0") && r.verdict() == Some("masquerade")),
            "{mode:?}: a `wan` zone masquerades"
        );
    }
}

/// The `rpfilter` chain's rules, as JSON expressions.
fn rpfilter_rules(ruleset: &Nftables<'static>) -> Vec<String> {
    rules(ruleset)
        .into_iter()
        .filter(|r| r.chain == "rpfilter")
        .map(|r| Value::Array(r.expr).to_string())
        .collect()
}

/// §2.2 anti-spoofing: nothing checked a packet's source against the interface it came in on,
/// so a LAN host could send as any address (another host, the internet) and the WAN could send
/// as the LAN. Strict reverse-path filter (RFC 3704 §2.2) on every zone interface, the WAN
/// too, in a raw-priority prerouting chain; the full and the lockdown ruleset alike. The only
/// sources with no route by design are exempt, and they come first: a DHCPv4 client's `0.0.0.0`
/// (only to the server port) and IPv6 `::` (only ICMPv6: DAD, MLD); nothing else.
#[test]
fn test_sanity_rpfilter_drops_spoofed_sources_on_every_zone_interface() {
    let cfg = FirewallConfig::default();
    let builder = RulesetBuilder::new(&cfg)
        .with_active_wan(Some("ppp0"))
        .with_primary_lan(Some("lan0"));
    for ruleset in [builder.build(), builder.build_lockdown()] {
        let chain = objects(&ruleset)
            .into_iter()
            .filter_map(|o| o.pointer("/add/chain").cloned())
            .find(|c| c["name"] == "rpfilter")
            .expect("rpfilter chain");
        assert_eq!(chain["hook"], "prerouting");
        assert_eq!(chain["prio"], -300, "before conntrack");
        assert_eq!(chain["policy"], "accept");

        let rules = rpfilter_rules(&ruleset);
        let drops: Vec<&String> = rules.iter().filter(|r| r.contains("\"drop\"")).collect();
        for iface in ["lan0", "ppp0", "tailscale0", "podman*"] {
            let rule = drops
                .iter()
                .find(|r| r.contains(&format!("\"right\":\"{iface}\"")))
                .unwrap_or_else(|| panic!("no rpfilter on {iface}: {rules:?}"));
            assert!(
                rule.contains(r#""fib":{"flags":["saddr","iif"],"result":"oif"}"#)
                    || rule.contains(r#""fib":{"flags":["iif","saddr"],"result":"oif"}"#),
                "{rule}"
            );
            assert!(rule.contains("\"right\":false"), "oif missing: {rule}");
            assert!(rule.contains("\"counter\""), "{rule}");
        }
        assert_eq!(drops.len(), 4, "one per zone interface: {drops:?}");
        assert!(
            !rules.iter().any(|r| r.contains("\"lo\"")),
            "the router's own traffic is not checked"
        );

        let accepts: Vec<&String> = rules.iter().filter(|r| r.contains("\"accept\"")).collect();
        assert_eq!(accepts.len(), 2, "{accepts:?}");
        let first_drop = rules.iter().position(|r| r.contains("\"drop\"")).unwrap();
        assert!(
            rules[..first_drop].iter().all(|r| r.contains("\"accept\"")),
            "exemptions come first: {rules:?}"
        );
        let dhcp = accepts
            .iter()
            .find(|r| r.contains("\"0.0.0.0\""))
            .expect("DHCPv4 exemption");
        assert!(
            dhcp.contains("\"right\":68}") && dhcp.contains("\"right\":67}"),
            "{dhcp}"
        );
        let unspecified = accepts
            .iter()
            .find(|r| r.contains("\"right\":\"::\""))
            .expect(":: exemption");
        assert!(unspecified.contains("\"ipv6-icmp\""), "{unspecified}");
    }
}

/// Every MSS clamp must only lower the MSS: a rule that sets `maxseg size` without first
/// matching `maxseg size > value` raises a smaller MSS announced by the peer (VPN, tunnel).
#[test]
fn test_mss_clamp_never_raises_a_smaller_mss() {
    for mode in [FirewallMode::Full, FirewallMode::Minimal] {
        let cfg = FirewallConfig {
            mode,
            ..FirewallConfig::default()
        };
        let ruleset = RulesetBuilder::new(&cfg)
            .with_primary_lan(Some("lan0"))
            .with_active_wan(Some("ppp0"))
            .build();
        let json = serde_json::to_value(&ruleset).unwrap();

        let mut clamps = 0;
        for obj in json["nftables"].as_array().unwrap() {
            let Some(expr) = obj.pointer("/add/rule/expr").and_then(|e| e.as_array()) else {
                continue;
            };
            let is_maxseg = |v: &serde_json::Value| {
                v.pointer("/tcp option/name") == Some(&"maxseg".into())
                    && v.pointer("/tcp option/field") == Some(&"size".into())
            };
            let Some(value) = expr.iter().find_map(|s| {
                let m = s.get("mangle")?;
                is_maxseg(&m["key"]).then(|| m["value"].clone())
            }) else {
                continue;
            };
            clamps += 1;
            let guarded = expr.iter().any(|s| {
                s.get("match")
                    .is_some_and(|m| is_maxseg(&m["left"]) && m["op"] == ">" && m["right"] == value)
            });
            assert!(
                guarded,
                "{mode:?}: MSS clamp without `> {value}` guard: {expr:?}"
            );
        }
        assert_eq!(
            clamps, 4,
            "{mode:?}: expected v4+v6 clamps in forward and output"
        );
    }
}

/// The forward clamp must see every SYN: the inbound SYN of a port forward or pinhole and the
/// SYN-ACK (`ct state established`) end evaluation at their accept, so the clamp comes before
/// any accept in `forward`.
#[test]
fn test_mss_clamp_precedes_every_forward_accept() {
    let mut cfg = nas_forwards_config();
    cfg.mode = FirewallMode::Full;
    let rs = rules(&build(&cfg));
    let forward: Vec<&Rule> = in_chain(&rs, "forward").collect();
    let is_clamp = |r: &Rule| r.stmt("mangle").is_some();
    let clamps: Vec<usize> = (0..forward.len())
        .filter(|&i| is_clamp(forward[i]))
        .collect();
    assert_eq!(clamps.len(), 2, "v4 + v6 clamps in forward");
    let first_accept = forward
        .iter()
        .position(|r| r.verdict() == Some("accept"))
        .expect("forward accepts something");
    assert!(
        forward
            .iter()
            .any(|r| r.payload("tcp", "dport", 6881) && r.verdict() == Some("accept")),
        "the forwards are accepted in forward"
    );
    assert!(
        clamps.iter().all(|&i| i < first_accept),
        "clamps at {clamps:?}, first accept at {first_accept}"
    );
}
