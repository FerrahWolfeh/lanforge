//! A zone interface that takes the WAN (or matches every interface) must not reach the
//! ruleset through the API: both write routes refuse it.

use crate::ClientContext;
use lanforge_api::api::Response;
use lanforge_core::bus::EventBus;
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_types::network::firewall::FirewallConfig;
use lanforge_types::network::snapshot::WanSnapshot;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

/// A router with its `PPPoE` WAN up on `ppp0` and its LAN on `lan0`.
fn client_with_wan() -> ClientContext {
    let bus = Arc::new(EventBus::new());
    let ctx = LanforgeContext::new(bus, State::new(), None);
    ctx.set_target_interface_name("lan0".to_string());
    ctx.set_wan_snapshot(WanSnapshot {
        ifname: Some("ppp0".to_string()),
        ..WanSnapshot::default()
    });
    ClientContext {
        current_gua: None,
        uptime_secs: 10,
        ctx,
        active_clients: Arc::new(AtomicUsize::new(0)),
    }
}

/// The default config with `ifaces` added to zone `zone`.
fn with_interfaces(zone: &str, ifaces: &[&str]) -> FirewallConfig {
    let mut cfg = FirewallConfig::default();
    let z = cfg
        .zones
        .iter_mut()
        .find(|z| z.name == zone)
        .expect("default zone");
    z.interfaces.extend(ifaces.iter().map(ToString::to_string));
    cfg
}

async fn propose_errors(client: &ClientContext, cfg: FirewallConfig) -> Vec<String> {
    match client.handle_firewall_propose(cfg).await {
        Response::FirewallValidation(report) => {
            assert_eq!(report.valid, report.errors.is_empty());
            assert_eq!(report.valid, report.tx_id.is_some());
            report.errors
        }
        other => panic!("expected a validation report, got {other:?}"),
    }
}

/// Every config the guard must refuse (with the error it names) or accept, through `propose`.
#[tokio::test]
async fn propose_guards_wan_lan_and_interface_names() {
    let client = client_with_wan();

    // `ppp*` is a prefix match in nftables: it takes `ppp0`, which the ruleset binds to
    // `external` by itself (not written in the zone, so no plain overlap).
    let wildcard_takes_wan = with_interfaces("internal", &["ppp*"]);
    // The WAN not written in `external` either: only the active WAN shows the conflict.
    let mut trusted_names_wan = with_interfaces("trusted", &["ppp0"]);
    trusted_names_wan
        .zones
        .iter_mut()
        .find(|z| z.name == "external")
        .unwrap()
        .interfaces
        .clear();
    let mut overlap = with_interfaces("internal", &["en*"]);
    overlap
        .zones
        .iter_mut()
        .find(|z| z.name == "trusted")
        .unwrap()
        .interfaces
        .push("enp3s0".to_string());

    let mut refused = vec![
        (
            "wildcard taking the WAN",
            wildcard_takes_wan,
            "WAN interface 'ppp0'".to_string(),
        ),
        (
            "trusted naming the WAN",
            trusted_names_wan,
            "WAN interface 'ppp0'".to_string(),
        ),
        (
            "external holding the LAN",
            with_interfaces("external", &["lan*"]),
            "LAN interface 'lan0'".to_string(),
        ),
        (
            "wildcard overlapping a zone",
            overlap,
            "Interface overlap".to_string(),
        ),
    ];
    for bad in ["*", "", "eth 0", "a-name-longer-than-15"] {
        refused.push((
            "bad interface name",
            with_interfaces("internal", &[bad]),
            format!("interface '{bad}'"),
        ));
    }
    for (case, cfg, expect) in refused {
        let errors = propose_errors(&client, cfg).await;
        assert!(
            errors.iter().any(|e| e.contains(&expect)),
            "{case}: {errors:?}"
        );
    }

    // An uplink zone not called `external` (masquerading) may hold the WAN: the guard refused
    // it, so such a file could not be changed from the WebUI anymore.
    let mut uplink = FirewallConfig::default();
    for zone in &mut uplink.zones {
        if zone.name == "external" {
            zone.name = "isp".into();
            zone.interfaces = vec!["ppp0".into()];
        }
    }
    for fwd in &mut uplink.forwardings {
        for end in [&mut fwd.from, &mut fwd.to] {
            if end == "external" {
                *end = "isp".into();
            }
        }
    }
    for (case, cfg) in [
        ("default config", FirewallConfig::default()),
        ("uplink zone with another name", uplink),
    ] {
        let errors = propose_errors(&client, cfg).await;
        assert!(errors.is_empty(), "{case}: {errors:?}");
    }
}

/// The update route enforces what propose does, and still applies a valid config.
#[tokio::test]
async fn update_route_refuses_what_propose_refuses_and_applies_the_rest() {
    let client = client_with_wan();
    let resp = client
        .handle_update_firewall_config(with_interfaces("internal", &["ppp*"]))
        .await;
    assert!(
        matches!(&resp, Response::Rejected { error } if error.contains("WAN interface 'ppp0'")),
        "expected Response::Rejected, got {resp:?}"
    );
    assert!(
        client.ctx.get_firewall_config().is_none_or(|fw| fw
            .zones
            .iter()
            .all(|z| !z.interfaces.iter().any(|i| i == "ppp*"))),
        "a refused config must not be applied"
    );

    let resp = client
        .handle_update_firewall_config(with_interfaces("internal", &["br0"]))
        .await;
    assert!(matches!(resp, Response::Success(_)), "{resp:?}");
    assert!(client.ctx.get_firewall_config().is_some_and(|fw| {
        fw.zones
            .iter()
            .any(|z| z.interfaces.iter().any(|i| i == "br0"))
    }));
}
