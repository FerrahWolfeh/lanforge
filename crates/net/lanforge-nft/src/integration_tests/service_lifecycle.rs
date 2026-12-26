use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::common::{
    chains_in, iface_names, in_chain, input_opens, mentions_dport, payload_has_flowtable, rules_in,
};
use crate::{NftApplier, NftService, RecordingNft};
use lanforge_core::bus::SharedEvent;
use lanforge_core::bus::{EventBus, LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::error::CoreError;
use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
use lanforge_types::events::device::DeviceEvent;
use lanforge_types::events::firewall::{FirewallAppliedSummary, FirewallEvent};
use lanforge_types::events::network::NetworkEvent;
use lanforge_types::events::pppoe::{PppoeEvent, PppoeSessionUp};
use lanforge_types::network::firewall::{
    DynamicPortRequest, FirewallConfig, FirewallMode, FirewallPolicy, FirewallStopAction,
    FirewallZone, HostPortRule, L4Protocol, PortForwardRule, RulesetFormat,
};
use lanforge_types::network::snapshot::{WanSnapshot, WanState};
use lanforge_types::system::{ServiceId, ServiceState};
use lanforge_types::update::{DeviceUpdate, InterfaceState};
use nftables::helper::NftablesError;
use nftables::schema::Nftables;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

fn create_test_context() -> (LanforgeContext, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, None);

    // Seed default enabled firewall config
    ctx.update_firewall_config(FirewallConfig {
        enabled: true,
        mode: FirewallMode::Full,
        ..Default::default()
    });
    ctx.set_target_interface_name("lan0".to_string());

    (ctx, bus)
}

async fn wait_for_ruleset_applied(
    sub: &mut broadcast::Receiver<SharedEvent>,
) -> FirewallAppliedSummary {
    loop {
        let evt = timeout(Duration::from_millis(500), sub.recv())
            .await
            .expect("Timeout waiting for RulesetApplied")
            .expect("Recv error");
        if let LanforgeEvent::Firewall(FirewallEvent::RulesetApplied(summary)) = evt.event.clone() {
            return *summary;
        }
    }
}

/// `serve` on a clone of `service` (they share the recorder), once its subscriptions are made.
async fn spawn_serve(
    ctx: &LanforgeContext,
    service: &NftService<RecordingNft>,
) -> JoinHandle<Result<(), CoreError>> {
    let mut serving = service.clone();
    let ctx = ctx.clone();
    let handle = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Nft, ctx.clone());
        serving.serve(&ctx, &h).await
    });
    sleep(Duration::from_millis(50)).await;
    handle
}

/// A daemon shutdown ends `serve` cleanly.
async fn shut_down(ctx: &LanforgeContext, serve: JoinHandle<Result<(), CoreError>>) {
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::System(SystemEvent::Shutdown));
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("serve must return on Shutdown")
        .expect("join error")
        .expect("serve ok");
}

fn session_up(interface: &str, session_id: u16) -> LanforgeEvent {
    LanforgeEvent::Pppoe(PppoeEvent::SessionUp(Box::new(PppoeSessionUp {
        interface: interface.into(),
        ac_mac: None,
        ac_name: None,
        session_id,
        mru: 1492,
        ipv4: Some("100.64.0.10".parse().unwrap()),
        ipv4_peer: Some("100.64.0.1".parse().unwrap()),
        dns: vec!["1.1.1.1".parse().unwrap()],
        ipv6_link_local: true,
    })))
}

fn forward_to(ip: &str, port: u16) -> PortForwardRule {
    PortForwardRule {
        comment: None,
        src_zone: "external".into(),
        internal_ip: ip.parse::<IpAddr>().unwrap().into(),
        external_port: port,
        internal_port: port,
        protocol: L4Protocol::Tcp,
        enable_hairpin: false,
        family: None,
    }
}

/// The events the firewall follows while serving, one after the other on the same live table:
/// a dynamic port (registered, released), the WAN session (up, down, another interface), a
/// config change (mode and zones, then a port forward) and the admin switch. The ruleset is
/// recompiled in place each time; nothing ends the serve loop.
#[tokio::test(start_paused = true)]
async fn live_events_recompile_the_ruleset_in_place() {
    let (ctx, bus) = create_test_context();
    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::inert();
    service
        .init(&ctx)
        .await
        .expect("Init must succeed in inert mode");

    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(summary.table, "lanforge");
    let payload = service.last_applied_payload().expect("payload captured");
    let names = iface_names(&rules_in(&payload));
    assert!(
        names.contains("lan0") && !names.contains("ppp0"),
        "{names:?}"
    );

    let serve = spawn_serve(&ctx, &service).await;
    assert_eq!(ctx.get_service_state(ServiceId::Nft), ServiceState::Online);

    // A service registers a port of its zone, then releases it.
    ctx.register_service_port(DynamicPortRequest {
        service: "webui".into(),
        zone: "internal".into(),
        port: 3000,
        protocol: L4Protocol::Tcp,
        comment: None,
    });
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(summary.rules_count >= 1);
    let rules = rules_in(&service.last_applied_payload().unwrap());
    assert!(input_opens(&rules, "lan0", "tcp", 3000), "dynamic port");

    ctx.release_service_port("webui", 3000, L4Protocol::Tcp);
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let rules = rules_in(&service.last_applied_payload().unwrap());
    assert!(!mentions_dport(&rules, 3000), "released port");

    // WAN: up, down, and a different interface (the old one leaves every rule).
    let _ = bus.publish(session_up("ppp0", 1));
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(summary.wan_iface.as_deref(), Some("ppp0"));
    let names = iface_names(&rules_in(&service.last_applied_payload().unwrap()));
    assert!(names.contains("ppp0"), "{names:?}");

    let _ = bus.publish(LanforgeEvent::Pppoe(PppoeEvent::SessionDown {
        reason: "Peer disconnected".into(),
    }));
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(summary.wan_iface, None);
    let names = iface_names(&rules_in(&service.last_applied_payload().unwrap()));
    assert!(!names.contains("ppp0"), "{names:?}");

    let _ = bus.publish(session_up("ppp1", 2));
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(summary.wan_iface.as_deref(), Some("ppp1"));
    let names = iface_names(&rules_in(&service.last_applied_payload().unwrap()));
    assert!(
        names.contains("ppp1") && !names.contains("ppp0"),
        "{names:?}"
    );

    // Config: minimal mode (no input chain) with a new zone, then full again with a forward.
    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.mode = FirewallMode::Minimal;
    cfg.zones.push(FirewallZone {
        name: "dmz".into(),
        interfaces: vec!["eth2".into()],
        open_ports: Vec::new(),
        input_policy: FirewallPolicy::Drop,
        forward_policy: FirewallPolicy::Drop,
        masquerade: false,
        mtu_fix: false,
    });
    ctx.update_firewall_config(cfg);
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let chains = chains_in(&service.last_applied_payload().unwrap());
    assert!(
        !chains.iter().any(|(n, _)| n == "input"),
        "minimal mode must not create an input chain: {chains:?}"
    );

    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.mode = FirewallMode::Full;
    cfg.port_forwards.push(PortForwardRule {
        enable_hairpin: true,
        ..forward_to("192.168.1.55", 32400)
    });
    ctx.update_firewall_config(cfg);
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let payload = service.last_applied_payload().unwrap();
    assert!(chains_in(&payload).iter().any(|(n, _)| n == "input"));
    let rules = rules_in(&payload);
    assert!(
        in_chain(&rules, "prerouting").any(|r| r.iif("ppp1")
            && r.payload("tcp", "dport", 32400)
            && r.stmt("dnat").is_some_and(|d| d["addr"] == "192.168.1.55")),
        "the forward on the current WAN"
    );

    // Its hairpin takes the WAN address only: the router's other addresses (a tailnet one) stay
    // the router's. A new address on the same interface moves it.
    let hairpin_to = |service: &NftService<RecordingNft>, addr: &str| {
        let rules = rules_in(&service.last_applied_payload().unwrap());
        in_chain(&rules, "prerouting").any(|r| {
            r.iif("lan0")
                && r.fib_local()
                && r.payload("ip", "daddr", addr)
                && r.stmt("dnat").is_some()
        })
    };
    assert!(hairpin_to(&service, "100.64.0.10"));
    ctx.set_wan_snapshot(WanSnapshot {
        state: WanState::Up,
        ifname: Some("ppp1".into()),
        v4: Some(("100.64.0.77".parse().unwrap(), 32)),
        ..WanSnapshot::default()
    });
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(hairpin_to(&service, "100.64.0.77") && !hairpin_to(&service, "100.64.0.10"));

    // The admin switch: the table goes (the service states come from the supervisor's
    // condition, see the daemon's `service_state_model` tests), and comes back.
    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.enabled = false;
    ctx.update_firewall_config(cfg);
    sleep(Duration::from_millis(100)).await;
    assert!(
        service.last_applied_payload().is_none(),
        "a disabled firewall leaves no table behind"
    );

    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.enabled = true;
    ctx.update_firewall_config(cfg);
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(service.last_applied_payload().is_some());
    assert_eq!(ctx.get_service_state(ServiceId::Nft), ServiceState::Online);

    shut_down(&ctx, serve).await;
    service.cleanup(&ctx).await.expect("Cleanup must succeed");
}

const IIF_PPP0: &str = r#""key":"iifname"}},"op":"==","right":"ppp0""#;

/// An admin `stop` (or daemon shutdown) must leave the WAN closed: forwarding stays enabled in the
/// kernel, so removing the table would expose every LAN GUA and every host service on `ppp0`.
#[tokio::test(start_paused = true)]
async fn test_firewall_stop_locks_down_wan_instead_of_removing_table() {
    let (ctx, bus) = create_test_context();
    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.port_forwards = vec![
        PortForwardRule {
            comment: Some("v4 dnat".into()),
            src_zone: "external".into(),
            internal_ip: "192.168.1.10".parse().unwrap(),
            external_port: 8443,
            internal_port: 443,
            protocol: L4Protocol::Tcp,
            enable_hairpin: true,
            family: None,
        },
        PortForwardRule {
            comment: Some("v6 pinhole".into()),
            src_zone: "external".into(),
            internal_ip: "2001:db8::cafe".parse().unwrap(),
            external_port: 2200,
            internal_port: 2200,
            protocol: L4Protocol::Tcp,
            enable_hairpin: false,
            family: None,
        },
    ];
    let ext = cfg.zones.iter_mut().find(|z| z.name == "external").unwrap();
    ext.open_ports.push(HostPortRule {
        comment: Some("host ssh on wan".into()),
        port: 2222,
        protocol: L4Protocol::Tcp,
        keep_on_stop: false,
    });
    ext.open_ports.push(HostPortRule {
        comment: Some("the way in".into()),
        port: 2022,
        protocol: L4Protocol::Tcp,
        keep_on_stop: true,
    });
    ctx.update_firewall_config(cfg);

    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::inert();
    service.init(&ctx).await.expect("Init must succeed");
    let probe = service.clone();
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;

    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    // Like the supervisor runner, `cleanup` runs on the instance that served.
    let ctx_clone = ctx.clone();
    let serve_handle = tokio::spawn(async move {
        let h = ServiceHandle::with_command_channel(ServiceId::Nft, ctx_clone.clone(), cmd_rx);
        let res = service.serve(&ctx_clone, &h).await;
        (service, res)
    });
    sleep(Duration::from_millis(50)).await;

    let _ = bus.publish(session_up("ppp0", 1));
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(summary.wan_iface.as_deref(), Some("ppp0"));
    let full = probe.last_applied_payload().unwrap();
    assert!(
        full.contains("2001:db8::cafe") && full.contains("2222"),
        "fixture sanity"
    );

    // Restart reapplies the same ruleset in place: no unprotected window, the loop keeps going.
    cmd_tx
        .send(ServiceCommand::Restart)
        .await
        .expect("service alive");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(!serve_handle.is_finished(), "restart must not end serve");
    // The same ruleset (the `fib` flags of the rpfilter are a set: their order varies).
    let restarted = probe
        .last_applied_payload()
        .expect("restart must reapply over the live table, never delete it");
    assert_eq!(chains_in(&restarted), chains_in(&full));
    assert_eq!(rules_in(&restarted).len(), rules_in(&full).len());
    assert_eq!(
        iface_names(&rules_in(&restarted)),
        iface_names(&rules_in(&full))
    );
    assert_eq!(ctx.get_service_state(ServiceId::Nft), ServiceState::Online);

    cmd_tx
        .send(ServiceCommand::Stop)
        .await
        .expect("service alive");
    let (mut service, res) = timeout(Duration::from_secs(1), serve_handle)
        .await
        .expect("serve must return on Stop")
        .expect("join error");
    res.expect("serve ok");
    service.cleanup(&ctx).await.expect("Cleanup must succeed");

    let lockdown = probe
        .last_applied_payload()
        .expect("stop must leave a ruleset in the kernel, not delete the table");
    assert!(
        lockdown != full,
        "stop must replace the live ruleset with the lockdown one"
    );
    let rules: Vec<String> = rules_in(&lockdown)
        .into_iter()
        .map(|r| serde_json::Value::Array(r.expr).to_string())
        .collect();
    let chains = chains_in(&lockdown);

    for hook in ["input", "forward"] {
        assert!(
            chains.iter().any(|(n, p)| n == hook && p == "drop"),
            "{hook} chain must exist with policy drop: {chains:?}"
        );
    }
    for rule in &rules {
        for leaked in [
            "192.168.1.10",
            "2001:db8::cafe",
            "2222",
            "8443",
            "\"dnat\":{",
        ] {
            assert!(
                !rule.contains(leaked),
                "lockdown keeps a WAN opening ({leaked}): {rule}"
            );
        }
        if rule.contains(IIF_PPP0) && !rule.contains("\"right\":2022}") {
            assert!(
                !rule.contains("accept"),
                "lockdown accepts WAN ingress: {rule}"
            );
        }
        // DNS / VoWiFi bypasses match every interface, WAN included.
        if !rule.contains("iifname") {
            for port in ["\"right\":53}", "\"right\":500}", "\"right\":4500}"] {
                assert!(
                    !rule.contains(port),
                    "interface-less bypass survives lockdown: {rule}"
                );
            }
        }
    }
    let position = |what: &str| {
        rules
            .iter()
            .position(|r| r.contains(IIF_PPP0) && r.contains(what) && !r.contains("\"fib\""))
    };
    let kept = position("\"right\":2022}").expect("a port marked keep_on_stop stays open");
    assert!(rules[kept].contains("accept"));
    assert!(position("drop").is_some_and(|drop| kept < drop));
    assert!(
        rules
            .iter()
            .any(|r| r.contains(IIF_PPP0) && r.contains("drop")),
        "the WAN zone must be dropped explicitly, not only by chain policy"
    );
    assert!(
        rules
            .iter()
            .any(|r| r.contains("\"ppp0\"") && r.contains("masquerade")),
        "LAN must keep reaching the internet through the WAN"
    );
    assert!(
        rules.iter().any(|r| r.contains("\"right\":546}")),
        "DHCPv6 client replies must still reach the router (PD renewal)"
    );
    assert!(
        rules
            .iter()
            .any(|r| r.contains("\"lan0\"") && r.contains("accept")),
        "LAN must keep reaching the router (recovery path)"
    );
}

/// What `on_stop` leaves in the kernel: the lockdown table by default, nothing for `remove`. The
/// service records it so the admin can tell a stopped firewall that keeps the WAN closed from one
/// that left no table; a running ruleset clears it.
#[tokio::test(start_paused = true)]
async fn test_firewall_cleanup_leaves_what_on_stop_says() {
    let (ctx, bus) = create_test_context();
    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::inert();
    service.init(&ctx).await.expect("Init must succeed");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(ctx.firewall_left(), None, "a running ruleset");
    assert!(ctx.firewall_applied_ago().is_some());

    service.cleanup(&ctx).await.expect("Cleanup must succeed");
    assert_eq!(ctx.firewall_left(), Some(FirewallStopAction::Lockdown));
    assert!(
        service.last_applied_payload().is_some(),
        "the lockdown stays"
    );

    service.init(&ctx).await.expect("Init must succeed");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(ctx.firewall_left(), None, "started again");

    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.on_stop = FirewallStopAction::Remove;
    ctx.update_firewall_config(cfg);
    service.cleanup(&ctx).await.expect("Cleanup must succeed");
    assert_eq!(ctx.firewall_left(), Some(FirewallStopAction::Remove));
    assert_eq!(ctx.firewall_applied_ago(), None, "no ruleset runs");
    assert!(
        service.last_applied_payload().is_none(),
        "remove must leave no ruleset behind"
    );
}

/// AGENTS.md async hygiene: a lagged receiver must not silently drop state. A `RulesetChanged`
/// (or `PortOpenRequested`, bursty at boot) lost to a lagged firewall topic left the old ruleset in
/// the kernel — a new port forward simply never appeared. On lag the firewall must resync, once:
/// its own `RulesetApplied` lands on the same topic, and into a ring still full of the burst it
/// evicted the oldest unread event, so the receiver lagged again and reapplied forever.
///
/// Real time on purpose: the livelock keeps a blocking apply in flight, which stops a paused
/// clock from ever advancing.
#[tokio::test]
async fn test_firewall_resyncs_once_after_a_lagged_bus() {
    let (ctx, bus) = create_test_context();
    // External-zone port forwards only compile with a WAN interface.
    ctx.set_wan_snapshot(WanSnapshot {
        state: WanState::Up,
        ifname: Some("ppp0".into()),
        generation: 1,
        ..Default::default()
    });
    let mut service = NftService::inert();
    service.init(&ctx).await.expect("Init must succeed");
    let serve = spawn_serve(&ctx, &service).await;

    // The config change is announced, then buried under a burst the receiver cannot keep up with.
    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.port_forwards.push(forward_to("192.168.1.77", 7777));
    ctx.update_firewall_config(cfg);
    for _ in 0..1000 {
        let _ = bus.publish(LanforgeEvent::Firewall(FirewallEvent::RulesetApplied(
            Box::new(FirewallAppliedSummary {
                table: "noise".into(),
                wan_iface: None,
                rules_count: 0,
                flow_offload: false,
            }),
        )));
    }

    let applied = timeout(Duration::from_secs(2), async {
        loop {
            if service
                .last_applied_payload()
                .is_some_and(|p| mentions_dport(&rules_in(&p), 7777))
            {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        applied.is_ok(),
        "port forward lost to a lagged firewall topic"
    );

    // Settled: nothing is reapplied any more.
    let mut fw_sub = bus.subscribe_firewall();
    sleep(Duration::from_millis(200)).await;
    let mut reapplied = 0;
    while let Ok(evt) = fw_sub.try_recv() {
        if let LanforgeEvent::Firewall(FirewallEvent::RulesetApplied(s)) = evt.event.clone()
            && s.table == "lanforge"
        {
            reapplied += 1;
        }
    }
    assert!(reapplied <= 1, "the firewall keeps reapplying: {reapplied}");

    shut_down(&ctx, serve).await;
}

/// A firewall service up with ppp0 as WAN (read from the live snapshot: a firewall started while
/// the WAN is already up gets no `SessionUp`, and must not compile a ruleset without it),
/// `[firewall] flow_offload = true` and SQM as given.
async fn serve_with_offload(
    sqm: bool,
) -> (
    LanforgeContext,
    NftService<RecordingNft>,
    broadcast::Receiver<SharedEvent>,
) {
    let (ctx, bus) = create_test_context();
    ctx.set_wan_snapshot(WanSnapshot {
        state: WanState::Up,
        ifname: Some("ppp0".into()),
        generation: 1,
        ..Default::default()
    });
    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.flow_offload = true;
    ctx.update_firewall_config(cfg);
    set_sqm(&ctx, sqm);

    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::inert();
    service.init(&ctx).await.expect("Init must succeed");
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert_eq!(
        summary.wan_iface.as_deref(),
        Some("ppp0"),
        "startup ruleset must bind the live WAN"
    );
    let names = iface_names(&rules_in(&service.last_applied_payload().unwrap()));
    assert!(names.contains("ppp0"), "{names:?}");
    // Runs until the test (and its runtime) ends.
    spawn_serve(&ctx, &service).await;
    (ctx, service, fw_sub)
}

fn set_sqm(ctx: &LanforgeContext, enabled: bool) {
    let mut traffic = ctx.get_traffic_config().unwrap_or_default();
    traffic.sqm.enabled = enabled;
    ctx.update_traffic_config(traffic);
}

fn has_flowtable(service: &NftService<RecordingNft>) -> bool {
    payload_has_flowtable(&service.last_applied_payload().unwrap())
}

/// SQM decides the flowtable, live: CAKE only shapes what it sees, so under SQM the ruleset has
/// no flowtable (started under it, or changed by a firewall save with `flow_offload = true`) and
/// switching SQM off or on while the daemon runs (WebUI/API, only `[traffic]` changes) adds or
/// removes it at once. The admin's `flow_offload` setting is never touched, and a `[traffic]`
/// change that leaves SQM as it was does not recompile the firewall.
#[tokio::test(start_paused = true)]
async fn sqm_decides_the_flowtable_live() {
    let (ctx, probe, mut fw_sub) = serve_with_offload(true).await;
    assert!(!has_flowtable(&probe), "started under SQM: no flowtable");

    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.flow_offload = true;
    cfg.port_forwards.push(forward_to("192.168.1.77", 7777));
    ctx.update_firewall_config(cfg);
    wait_for_ruleset_applied(&mut fw_sub).await;
    let payload = probe.last_applied_payload().unwrap();
    assert!(
        mentions_dport(&rules_in(&payload), 7777),
        "the change is applied"
    );
    assert!(!has_flowtable(&probe), "SQM on: still no flowtable");

    let mut traffic = ctx.get_traffic_config().unwrap();
    traffic.sqm.download_mbps = 500;
    ctx.update_traffic_config(traffic);
    let recompiled = timeout(Duration::from_millis(300), async {
        loop {
            if let Ok(evt) = fw_sub.recv().await
                && matches!(
                    evt.event,
                    LanforgeEvent::Firewall(FirewallEvent::RulesetApplied(_))
                )
            {
                return;
            }
        }
    })
    .await;
    assert!(recompiled.is_err(), "no recompile for a bandwidth change");

    set_sqm(&ctx, false);
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(summary.flow_offload);
    assert!(has_flowtable(&probe), "SQM off: flowtable");

    set_sqm(&ctx, true);
    let summary = wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(!summary.flow_offload);
    assert!(!has_flowtable(&probe), "SQM switched on: flowtable gone");
    assert!(
        ctx.get_firewall_config().unwrap().flow_offload,
        "the admin's setting is kept"
    );
}

/// Sets the LAN interface (index 2) addresses the way netlink does: its GUA is the delegated
/// prefix `dev:` pinholes are built on.
fn set_lan_gua(ctx: &LanforgeContext, gua: &str) {
    let _ = ctx.apply(DeviceUpdate::InterfaceIpsChanged {
        ifindex: 2,
        state: Box::new(InterfaceState {
            link_local: Some("fe80::1".parse().unwrap()),
            gua: Some(gua.parse().unwrap()),
            ula: Some("fd97:f00d:cafe:3731::1".parse().unwrap()),
            gua_preferred: 3600,
            gua_valid: 7200,
            ..Default::default()
        }),
    });
}

/// A port forward to `dev:nas` (a static host: IPv4 reservation, fixed suffix `::501`) DNATs
/// IPv4 to the reservation and opens the IPv6 pinhole on the LAN's current GUA plus the suffix,
/// never the ULA. When the ISP renumbers the delegated prefix, the pinhole follows by itself.
#[tokio::test(start_paused = true)]
async fn test_dev_port_forward_follows_the_device_and_the_lan_prefix() {
    use lanforge_types::device::{Ipv6AddrOrSuffix, StaticHost};
    use lanforge_types::identifiers::MacAddr;

    let bus = Arc::new(EventBus::new());
    let ctx = LanforgeContext::new(Arc::clone(&bus), State::new(), Some(2));
    ctx.set_target_interface_name("lan0".to_string());
    let issues = ctx.apply_static_hosts(&[StaticHost {
        mac: MacAddr([0x02, 0, 0, 0, 0x05, 0x01]),
        hostname: "nas".to_string(),
        v4: Some("192.168.0.128".parse().unwrap()),
        v6: Some(Ipv6AddrOrSuffix::parse("::501").unwrap()),
        boot_file: None,
    }]);
    assert!(issues.is_empty(), "{issues:?}");
    set_lan_gua(&ctx, "2804:bdc:5086:e600::1");
    ctx.set_wan_snapshot(WanSnapshot {
        state: WanState::Up,
        ifname: Some("ppp0".into()),
        generation: 1,
        ..Default::default()
    });
    let mut cfg = FirewallConfig {
        enabled: true,
        mode: FirewallMode::Full,
        ..Default::default()
    };
    cfg.port_forwards.push(PortForwardRule {
        comment: Some("qBittorrent".into()),
        src_zone: "external".into(),
        internal_ip: "dev:nas".parse().unwrap(),
        external_port: 6881,
        internal_port: 6881,
        protocol: L4Protocol::Tcp,
        enable_hairpin: true,
        family: None,
    });
    ctx.update_firewall_config(cfg);

    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::inert();
    service.init(&ctx).await.expect("Init must succeed");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let payload = service.last_applied_payload().expect("applied");
    assert!(
        payload.contains("192.168.0.128"),
        "IPv4 DNAT to the reservation"
    );
    assert!(
        payload.contains("2804:bdc:5086:e600::501"),
        "IPv6 pinhole on the current GUA + suffix"
    );
    assert!(
        !payload.contains("fd97:f00d:cafe:3731::501"),
        "never the ULA"
    );

    // Serving: the ISP hands out a new prefix, the LAN interface follows.
    let ctx_clone = ctx.clone();
    let mut serving = service.clone();
    let serve = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Nft, ctx_clone.clone());
        serving.serve(&ctx_clone, &h).await
    });
    sleep(Duration::from_millis(50)).await;
    set_lan_gua(&ctx, "2804:bdc:50a1:e200::1");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let payload = service.last_applied_payload().expect("applied");
    assert!(
        payload.contains("2804:bdc:50a1:e200::501"),
        "the pinhole moved to the new prefix"
    );
    assert!(
        !payload.contains("2804:bdc:5086:e600::501"),
        "nothing left open on the withdrawn prefix"
    );

    // A burst overruns the service's receivers right behind the next renumbering (no await in
    // between): the prefix change is lost as `Lagged`, and the pinhole must follow anyway.
    set_lan_gua(&ctx, "2804:bdc:5133:ab00::1");
    for _ in 0..600 {
        let _ = bus.publish(LanforgeEvent::Network(NetworkEvent::RaTriggerRequested));
        let _ = bus.publish(LanforgeEvent::Device(DeviceEvent::NeighborBatchSummary {
            total: 0,
            new: 0,
            duration_ms: 0,
        }));
    }
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let payload = service.last_applied_payload().expect("applied");
    assert!(
        payload.contains("2804:bdc:5133:ab00::501"),
        "the pinhole follows a renumbering lost in a lag"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_millis(500), serve).await;
}

fn kernel_has_table(table: &str) -> bool {
    Command::new("nft")
        .args(["list", "table", "inet", table])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// The production applier end to end: `init` puts the table into the kernel and a stop with
/// `on_stop = "remove"` takes it out again.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and nft (run inside `unshare -rn`)"]
async fn kernel_applier_installs_and_removes_the_table() {
    let (ctx, bus) = create_test_context();
    ctx.update_firewall_config(FirewallConfig {
        enabled: true,
        mode: FirewallMode::Full,
        flow_offload: false, // a flowtable needs real devices
        on_stop: FirewallStopAction::Remove,
        ..Default::default()
    });
    let mut fw_sub = bus.subscribe_firewall();
    assert!(!kernel_has_table("lanforge"));

    let mut service = NftService::new();
    service.init(&ctx).await.expect("init applies the ruleset");
    wait_for_ruleset_applied(&mut fw_sub).await;
    assert!(
        kernel_has_table("lanforge"),
        "the ruleset must be in the kernel"
    );

    // Full -> minimal in place: minimal hooks `forward` at another priority and has no `input`.
    let minimal = FirewallConfig {
        mode: FirewallMode::Minimal,
        flow_offload: false,
        ..Default::default()
    };
    crate::KernelNft
        .apply(&crate::ruleset::RulesetBuilder::new(&minimal).build())
        .expect("the kernel takes minimal over full");
    let has_chain = |chain: &str| {
        Command::new("nft")
            .args(["list", "chain", "inet", "lanforge", chain])
            .output()
            .is_ok_and(|out| out.status.success())
    };
    assert!(has_chain("forward"));
    assert!(!has_chain("input"), "full mode's input chain stays hooked");

    service.cleanup(&ctx).await.expect("cleanup");
    assert!(
        !kernel_has_table("lanforge"),
        "on_stop = remove deletes the table"
    );
}

/// The kernel takes the reverse-path filter as compiled (`fib` lookup, `counter`, raw
/// priority), for the WAN and the LAN, with the two exemptions ahead of the drops.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and nft (run inside `unshare -rn`)"]
async fn kernel_takes_the_rpfilter_chain() {
    let (ctx, bus) = create_test_context();
    let mut cfg = FirewallConfig {
        flow_offload: false, // a flowtable needs real devices
        on_stop: FirewallStopAction::Remove,
        ..Default::default()
    };
    for zone in &mut cfg.zones {
        match zone.name.as_str() {
            "internal" => zone.interfaces = vec!["lan0".into()],
            "external" => zone.interfaces = vec!["ppp0".into()],
            _ => {}
        }
    }
    ctx.update_firewall_config(cfg);
    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::new();
    service.init(&ctx).await.expect("init applies the ruleset");
    wait_for_ruleset_applied(&mut fw_sub).await;

    let out = Command::new("nft")
        .args(["list", "chain", "inet", "lanforge", "rpfilter"])
        .output()
        .unwrap();
    let list = String::from_utf8(out.stdout).unwrap();
    assert!(
        list.contains("type filter hook prerouting priority raw; policy accept;"),
        "{list}"
    );
    // Recent nft prints the existence test `oif missing` as `check missing`.
    for iface in ["lan0", "ppp0"] {
        let rule = |result: &str| {
            format!(
                "iifname \"{iface}\" fib saddr . iif {result} missing counter packets 0 bytes 0 drop"
            )
        };
        assert!(
            list.contains(&rule("oif")) || list.contains(&rule("check")),
            "{list}"
        );
    }
    assert!(
        list.contains("ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept"),
        "{list}"
    );
    assert!(
        list.contains("ip6 saddr :: meta l4proto ipv6-icmp accept"),
        "{list}"
    );
    assert!(
        list.find("0.0.0.0").unwrap() < list.find("drop").unwrap(),
        "exemptions first: {list}"
    );

    service.cleanup(&ctx).await.expect("cleanup");
}

/// Refuses every batch while `failing` is set, like a kernel that rejects the ruleset.
#[derive(Clone, Default)]
struct FlakyNft {
    failing: Arc<AtomicBool>,
}

impl NftApplier for FlakyNft {
    fn apply(&self, _ruleset: &Nftables<'static>) -> Result<(), NftablesError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(NftablesError::NftFailed {
                program: "nft".into(),
                hint: "applying ruleset".into(),
                stdout: String::new(),
                stderr: "Error: Could not process rule".into(),
            });
        }
        Ok(())
    }

    fn apply_script(&self, _script: &str) -> Result<(), String> {
        Ok(())
    }

    fn list_table(&self, _table: &str, _format: RulesetFormat) -> Result<String, String> {
        Err("not recorded".into())
    }
}

/// A ruleset the kernel refused leaves the firewall `Degraded` (it used to stay `Online`). The
/// next ruleset that applies brings it back `Online` at once; and a refused ruleset is retried on
/// its own (backoff from 1 s): a transient refusal (a device a flowtable names not there yet,
/// `nft` busy) heals without waiting for an unrelated event.
#[tokio::test(start_paused = true)]
async fn test_firewall_degraded_while_the_ruleset_is_refused_and_retried() {
    const RETRY_MIN: Duration = Duration::from_secs(1);
    let (ctx, _bus) = create_test_context();
    let applier = FlakyNft::default();
    applier.failing.store(true, Ordering::SeqCst);

    let (status_tx, status_rx) = watch::channel(None);
    let mut service = NftService::with_applier(applier.clone());
    service.init(&ctx).await.expect("Init must succeed");
    let ctx_clone = ctx.clone();
    let serve_handle = tokio::spawn(async move {
        let h =
            ServiceHandle::new(ServiceId::Nft, ctx_clone.clone()).with_status_reporter(status_tx);
        service.serve(&ctx_clone, &h).await
    });

    let reported = |state: ServiceState| {
        let ctx = ctx.clone();
        let status_rx = status_rx.clone();
        async move {
            timeout(Duration::from_secs(3), async {
                while ctx.get_service_state(ServiceId::Nft) != state
                    || status_rx.borrow().as_ref().map(|(s, _)| *s) != Some(state)
                {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "expected {state:?}, got context {:?} / node {:?}",
                    ctx.get_service_state(ServiceId::Nft),
                    *status_rx.borrow()
                )
            });
        }
    };
    let flip_bypass_dns = || {
        let cfg = ctx.get_firewall_config().unwrap();
        ctx.update_firewall_config(FirewallConfig {
            bypass_dns: !cfg.bypass_dns,
            ..cfg
        });
    };
    reported(ServiceState::Degraded).await;

    // The next ruleset that applies heals it, well before the first retry.
    let refused_at = Instant::now();
    applier.failing.store(false, Ordering::SeqCst);
    flip_bypass_dns();
    reported(ServiceState::Online).await;
    assert!(
        refused_at.elapsed() < RETRY_MIN,
        "healed by the change, not a retry"
    );

    // Refused again, then accepted with nothing else happening: the retry applies it.
    applier.failing.store(true, Ordering::SeqCst);
    flip_bypass_dns();
    reported(ServiceState::Degraded).await;
    let refused_at = Instant::now();
    applier.failing.store(false, Ordering::SeqCst);
    reported(ServiceState::Online).await;
    assert!(
        refused_at.elapsed() >= RETRY_MIN - Duration::from_millis(100),
        "retried before its backoff: {:?}",
        refused_at.elapsed()
    );

    shut_down(&ctx, serve_handle).await;
}

/// The context with `custom_rules_file` set to `path`.
fn with_custom_rules(ctx: &LanforgeContext, path: &Path) {
    let mut cfg = ctx.get_firewall_config().unwrap();
    cfg.custom_rules_file = Some(path.display().to_string());
    ctx.update_firewall_config(cfg);
}

/// `custom_rules_file` goes in the same transaction as every ruleset (our table is rebuilt each
/// time, so on its own it left a gap without the admin's rules) and
/// `lanforge firewall reload` (`RulesetChanged`) re-reads an edited file. A refused or missing
/// file never touches our ruleset (it is applied, the firewall stays online: no `ApplyFailed`,
/// no retry loop). The lockdown table (firewall stopping) runs no custom rules: it keeps the WAN
/// closed.
#[tokio::test(start_paused = true)]
async fn custom_rules_file_runs_after_each_ruleset() {
    let (ctx, bus) = create_test_context();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("custom.nft");
    fs::write(
        &file,
        "add rule inet lanforge input tcp dport 2222 accept\n",
    )
    .unwrap();
    with_custom_rules(&ctx, &file);
    let mut fw_sub = bus.subscribe_firewall();

    let recorder = RecordingNft::default();
    let mut service = NftService::with_applier(recorder.clone());
    service.init(&ctx).await.expect("init");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    // One transaction: our table, then the file as written.
    let scripts = recorder.scripts();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    let ours = scripts[0]
        .strip_suffix("add rule inet lanforge input tcp dport 2222 accept\n")
        .expect("the file ends the script");
    assert!(ours.contains("add chain inet lanforge input {"), "{ours}");
    assert!(recorder.payload().is_none(), "no ruleset without the file");

    let serve = spawn_serve(&ctx, &service).await;
    fs::write(
        &file,
        "add rule inet lanforge input tcp dport 3333 accept\n",
    )
    .unwrap();
    let _ = bus.publish(LanforgeEvent::Firewall(FirewallEvent::RulesetChanged));
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    sleep(Duration::from_millis(50)).await;
    let last = recorder.scripts().pop().unwrap();
    assert!(last.ends_with("add rule inet lanforge input tcp dport 3333 accept\n"));
    assert!(!last.contains("2222"), "the table is rebuilt: {last}");
    shut_down(&ctx, serve).await;

    let scripts = recorder.scripts().len();
    service.cleanup(&ctx).await.expect("cleanup");
    assert!(
        recorder.payload().is_some(),
        "the lockdown table is in place"
    );
    assert_eq!(
        recorder.scripts().len(),
        scripts,
        "the lockdown runs no custom rules"
    );

    // A refused file, and a missing one.
    for refused in [true, false] {
        let (ctx, bus) = create_test_context();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("custom.nft");
        if refused {
            fs::write(&file, "this is not nft\n").unwrap();
        }
        with_custom_rules(&ctx, &file);
        let mut fw_sub = bus.subscribe_firewall();

        let recorder = RecordingNft::refusing_scripts();
        let mut service = NftService::with_applier(recorder.clone());
        service.init(&ctx).await.expect("init");
        let _ = wait_for_ruleset_applied(&mut fw_sub).await;
        assert!(recorder.payload().is_some(), "our ruleset is applied");
        assert_eq!(
            recorder.scripts().last().map(String::as_str),
            refused.then_some("this is not nft\n"),
            "a refused file is run apart for its own message; a missing one runs nothing"
        );
        while let Ok(evt) = fw_sub.try_recv() {
            assert!(
                !matches!(
                    evt.event,
                    LanforgeEvent::Firewall(FirewallEvent::ApplyFailed { .. })
                ),
                "the custom file is not the ruleset"
            );
        }
    }
}

/// The kernel path of a custom rules file: a good script adds its rule to our table, a bad
/// one is refused whole with nft's message and leaves the table as it was.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and nft (run inside `unshare -rn`)"]
async fn kernel_runs_a_custom_script_and_refuses_a_bad_one() {
    use crate::KernelNft;

    let (ctx, bus) = create_test_context();
    let mut fw_sub = bus.subscribe_firewall();
    let mut service = NftService::new();
    service.init(&ctx).await.expect("init applies the ruleset");
    let _ = wait_for_ruleset_applied(&mut fw_sub).await;
    let list = || {
        String::from_utf8(
            Command::new("nft")
                .args(["list", "chain", "inet", "lanforge", "input"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
    };

    KernelNft
        .apply_script("add rule inet lanforge input tcp dport 2222 accept\n")
        .expect("a good script applies");
    assert!(list().contains("tcp dport 2222 accept"));

    let err = KernelNft
        .apply_script("add rule inet lanforge input tcp dport 3333 accept\nnot nft at all\n")
        .expect_err("a bad script is refused");
    assert!(err.contains("Error"), "{err}");
    assert!(!list().contains("3333"), "a refused script applies nothing");
    assert!(list().contains("tcp dport 2222 accept"));

    service.cleanup(&ctx).await.expect("cleanup");
}

/// Both forms of a ruleset build the same table: ours in text (applied with a
/// `custom_rules_file`) lists exactly as ours in JSON.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and nft (run inside `unshare -rn`)"]
async fn kernel_builds_the_same_table_from_text_and_json() {
    use crate::{KernelNft, RulesetBuilder, text};

    for link in ["ppp0", "lan0"] {
        let added = Command::new("ip")
            .args(["link", "add", link, "type", "dummy"])
            .status();
        assert!(added.unwrap().success());
    }
    let mut full = FirewallConfig {
        flow_offload: true,
        ..FirewallConfig::default()
    };
    full.zones.push(FirewallZone {
        name: "guest".into(),
        interfaces: vec!["vlan*".into()],
        open_ports: Vec::new(),
        input_policy: FirewallPolicy::Reject,
        forward_policy: FirewallPolicy::Drop,
        masquerade: true,
        mtu_fix: true,
    });
    full.port_forwards = vec![
        PortForwardRule {
            enable_hairpin: true,
            comment: Some("Plex café; tv".into()),
            ..forward_to("192.168.1.55", 32400)
        },
        forward_to("2001:db8::55", 32400),
    ];
    let minimal = FirewallConfig {
        mode: FirewallMode::Minimal,
        flow_offload: true,
        ..FirewallConfig::default()
    };
    let builder = |cfg| {
        RulesetBuilder::new(cfg)
            .with_active_wan(Some("ppp0"))
            .with_primary_lan(Some("lan0"))
    };
    let wan = Some("203.0.113.7".parse().unwrap());
    for ruleset in [
        builder(&full).build(),
        builder(&full).with_wan_v4(wan).build(),
        builder(&minimal).build(),
        builder(&full).build_lockdown(),
    ] {
        let list = || {
            KernelNft
                .list_table("lanforge", RulesetFormat::Nft)
                .unwrap()
        };
        KernelNft.apply(&ruleset).expect("the JSON form applies");
        let json = list();
        KernelNft
            .apply_script(&text::script(&ruleset).expect("a text form"))
            .expect("the text form applies");
        assert!(json.contains("chain forward"), "{json}");
        assert_eq!(list(), json);
    }
}
