//! Rewrite rules through the serving pipeline.
//!
//! Which names a rule matches: a rule's domain is a name (`nas.home`: that name only) or
//! `*.<name>` (the name itself and every name below it, at any depth), never a partial label
//! (`*.corp.lan` does not match `evilcorp.lan`); DNS names compare case-insensitively
//! (RFC 4343); the first matching rule in file order answers.
//!
//! What a match answers: a name matched by a rewrite never leaves the router (owner rule,
//! 2026-10-28): a query type the rule does not answer gets NODATA (NOERROR, no answer), never
//! NXDOMAIN and never the upstream, so a rewrite of a public domain must not leak its public
//! records. `rtype` A/AAAA delimits what a rule answers; `dev:` answers from the device's
//! current IPs, then its fallback, then NODATA.

use super::common::*;
use crate::server::DnsContext;
use lanforge_dns_wire::{WireDecoder, WireEncoder};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::dns::adblock::{RewriteAnswer, RewriteRule};
use lanforge_types::network::dns::{
    DnsClass, DnsMessage, DnsQuestion, DnsRData, DnsRecordType, DnsResponseCode,
};
use lanforge_types::update::DeviceUpdate;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

fn rule(domain: &str, rtype: DnsRecordType, answer: &str) -> RewriteRule {
    RewriteRule {
        id: None,
        domain: domain.to_string(),
        rtype,
        answer: RewriteAnswer::from_str(answer).unwrap(),
    }
}

async fn ask(dns: &DnsContext, name: &str, qtype: DnsRecordType) -> DnsMessage {
    let mut query = DnsMessage::new();
    query.header.id = 7;
    query.header.qdcount = 1;
    query.questions.push(DnsQuestion {
        name: Arc::from(name),
        qtype,
        qclass: DnsClass::IN,
    });
    let bytes = WireEncoder::new().encode_message(&query);
    let mut resp = Vec::new();
    process_query_test(&bytes, dns, "127.0.0.1".parse().unwrap(), &mut resp)
        .await
        .unwrap();
    WireDecoder::new(&resp).decode_message().unwrap()
}

fn ips(resp: &DnsMessage) -> Vec<IpAddr> {
    resp.answers
        .iter()
        .map(|r| match r.rdata {
            DnsRData::A(ip) => IpAddr::V4(ip),
            DnsRData::AAAA(ip) => IpAddr::V6(ip),
            _ => panic!("not an address record: {r:?}"),
        })
        .collect()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn assert_nodata(resp: &DnsMessage, what: &str) {
    assert_eq!(resp.header.rcode, DnsResponseCode::NoError, "{what}: rcode");
    assert!(
        resp.answers.is_empty(),
        "{what}: answers {:?}",
        resp.answers
    );
    // With an SOA, so clients cache it (RFC 2308 §5).
    assert!(
        resp.authorities
            .iter()
            .any(|r| r.rtype == DnsRecordType::SOA),
        "{what}: no SOA in {:?}",
        resp.authorities
    );
}

/// A DNS context with only `rules` and no devices.
async fn dns_with(rules: Vec<RewriteRule>) -> DnsContext {
    let mut cfg = mock_config();
    cfg.rewrites = rules;
    mock_dns_context(init_test_context(), cfg).await
}

/// The addresses a name resolves to through the rewrites; empty when nothing answers (an
/// unmatched name has no upstream here and errors out).
async fn rewritten(dns: &DnsContext, name: &str) -> Vec<IpAddr> {
    let query = DnsPacketBuilder::query(name, DnsRecordType::A).build_bytes();
    let mut resp = Vec::new();
    let _ = process_query_test(&query, dns, "127.0.0.1".parse().unwrap(), &mut resp).await;
    WireDecoder::new(&resp)
        .decode_message()
        .map(|m| {
            m.answers
                .iter()
                .filter_map(|r| match r.rdata {
                    DnsRData::A(ip) => Some(IpAddr::V4(ip)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn rule_domains_match_exact_wildcard_and_case_insensitively() {
    let hit = [ip("10.9.9.9")];
    let dns = dns_with(vec![
        rule("Nas.Home", DnsRecordType::A, "10.9.9.9"),
        rule("*.Corp.LAN", DnsRecordType::A, "10.9.9.9"),
    ])
    .await;

    // An exact rule is that name only (any case).
    for name in ["nas.home", "NAS.HOME"] {
        assert_eq!(rewritten(&dns, name).await, hit, "{name}");
    }
    // A wildcard is its name and every name below it, never a partial label.
    for name in ["corp.lan", "a.corp.lan", "a.b.corp.lan", "X.CORP.LAN"] {
        assert_eq!(rewritten(&dns, name).await, hit, "{name}");
    }
    for other in [
        "x.nas.home",
        "nas.home2",
        "mynas.home",
        "home",
        "evilcorp.lan",
        "lan",
        "corp.lan.evil",
    ] {
        assert!(rewritten(&dns, other).await.is_empty(), "{other}");
    }
}

#[tokio::test]
async fn the_first_matching_rule_in_file_order_answers() {
    let dns = dns_with(vec![
        rule("*.corp.lan", DnsRecordType::A, "10.9.9.9"),
        rule("a.corp.lan", DnsRecordType::A, "10.1.1.1"),
    ])
    .await;
    assert_eq!(rewritten(&dns, "a.corp.lan").await, [ip("10.9.9.9")]);
}

async fn setup() -> DnsContext {
    let ctx = init_test_context();
    let mut cfg = mock_config();
    cfg.rewrites = vec![
        rule("static4.home", DnsRecordType::A, "192.168.1.50"),
        rule("dual.home", DnsRecordType::A, "192.168.1.60"),
        rule("dual.home", DnsRecordType::AAAA, "fd00::60"),
        rule("*.eonteam.xyz", DnsRecordType::Device, "dev:pixie"),
        rule("pixie-v4.home", DnsRecordType::A, "dev:pixie"),
        rule("printer.home", DnsRecordType::A, "dev:00:11:22:33:44:55"),
        rule("v4only.home", DnsRecordType::Device, "dev:nas-box"),
        rule("gone.home", DnsRecordType::Device, "dev:offline-nas"),
        rule(
            "gone-fb.home",
            DnsRecordType::Device,
            "dev:offline-nas|192.168.1.99",
        ),
        // `fallback = [v4, v6]` in the file: one rule per family
        rule(
            "fb2.home",
            DnsRecordType::Device,
            "dev:offline-nas|192.168.1.98",
        ),
        rule(
            "fb2.home",
            DnsRecordType::Device,
            "dev:offline-nas|fd00::98",
        ),
        rule(
            "fb2-v4.home",
            DnsRecordType::Device,
            "dev:nas-box|192.168.1.97",
        ),
        rule("fb2-v4.home", DnsRecordType::Device, "dev:nas-box|fd00::97"),
    ];
    let pixie = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
    register_test_device(&ctx, "pixie", pixie, Ipv4Addr::new(192, 168, 1, 2));
    let _ = ctx.apply(DeviceUpdate::SlaacObserved {
        mac: pixie,
        addr: Ipv6Addr::from_str("fd00::2").unwrap(),
        is_active: true,
    });
    let nas = MacAddr([0x02, 0, 0, 0, 0, 0x02]);
    register_test_device(&ctx, "nas-box", nas, Ipv4Addr::new(192, 168, 1, 10));
    let printer = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    register_test_device(&ctx, "printer-box", printer, Ipv4Addr::new(192, 168, 1, 20));
    mock_dns_context(ctx, cfg).await
}

#[tokio::test]
async fn a_static_rule_answers_nodata_for_the_other_family() {
    let dns = setup().await;
    let a = ask(&dns, "static4.home", DnsRecordType::A).await;
    assert_eq!(a.answers.len(), 1);
    assert_nodata(
        &ask(&dns, "static4.home", DnsRecordType::AAAA).await,
        "AAAA of an A rule",
    );
    assert_nodata(
        &ask(&dns, "static4.home", DnsRecordType::HTTPS).await,
        "HTTPS of an A rule",
    );
}

#[tokio::test]
async fn every_rule_of_a_name_is_tried_before_nodata() {
    let dns = setup().await;
    let aaaa = ask(&dns, "dual.home", DnsRecordType::AAAA).await;
    assert_eq!(aaaa.header.rcode, DnsResponseCode::NoError);
    assert_eq!(ips(&aaaa), [ip("fd00::60")]);
}

#[tokio::test]
async fn a_device_rewrite_follows_both_families_and_never_leaks_other_types() {
    let dns = setup().await;
    let a = ask(&dns, "git.eonteam.xyz", DnsRecordType::A).await;
    assert_eq!(ips(&a), [ip("192.168.1.2")]);
    assert_eq!(a.answers[0].ttl, 5, "dev: answers carry a short TTL");
    // A device is also addressable by MAC.
    let by_mac = ask(&dns, "printer.home", DnsRecordType::A).await;
    assert_eq!(ips(&by_mac), [ip("192.168.1.20")]);
    assert_eq!(by_mac.answers[0].ttl, 5);
    let aaaa = ask(&dns, "git.eonteam.xyz", DnsRecordType::AAAA).await;
    assert_eq!(ips(&aaaa), [ip("fd00::2")]);
    assert_nodata(
        &ask(&dns, "git.eonteam.xyz", DnsRecordType::HTTPS).await,
        "HTTPS of dev:",
    );
    assert_nodata(
        &ask(&dns, "git.eonteam.xyz", DnsRecordType::TXT).await,
        "TXT of dev:",
    );
}

#[tokio::test]
async fn rtype_delimits_a_device_rewrite() {
    let dns = setup().await;
    let a = ask(&dns, "pixie-v4.home", DnsRecordType::A).await;
    assert_eq!(a.answers.len(), 1);
    assert_nodata(
        &ask(&dns, "pixie-v4.home", DnsRecordType::AAAA).await,
        "AAAA of rtype A",
    );
}

#[tokio::test]
async fn a_device_without_the_family_or_offline_is_nodata_not_nxdomain() {
    let dns = setup().await;
    assert_nodata(
        &ask(&dns, "v4only.home", DnsRecordType::AAAA).await,
        "v4-only device, AAAA",
    );
    assert_nodata(
        &ask(&dns, "gone.home", DnsRecordType::A).await,
        "offline, no fallback",
    );
    let fb = ask(&dns, "gone-fb.home", DnsRecordType::A).await;
    assert_eq!(ips(&fb), [ip("192.168.1.99")]);
    assert_nodata(
        &ask(&dns, "gone-fb.home", DnsRecordType::AAAA).await,
        "v4 fallback, AAAA",
    );
}

#[tokio::test]
async fn a_fallback_per_family_answers_only_the_family_the_device_lacks() {
    let dns = setup().await;
    let a = ask(&dns, "fb2.home", DnsRecordType::A).await;
    assert_eq!(ips(&a), [ip("192.168.1.98")], "offline, A");
    let aaaa = ask(&dns, "fb2.home", DnsRecordType::AAAA).await;
    assert_eq!(ips(&aaaa), [ip("fd00::98")], "offline, AAAA");
    let a = ask(&dns, "fb2-v4.home", DnsRecordType::A).await;
    assert_eq!(ips(&a), [ip("192.168.1.10")], "v4-only device, A");
    let aaaa = ask(&dns, "fb2-v4.home", DnsRecordType::AAAA).await;
    assert_eq!(ips(&aaaa), [ip("fd00::97")], "v4-only device, AAAA");
    assert_nodata(
        &ask(&dns, "fb2.home", DnsRecordType::HTTPS).await,
        "HTTPS with two fallbacks",
    );
}
