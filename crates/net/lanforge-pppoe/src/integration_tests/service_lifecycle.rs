use super::mock_bras;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::mock_bras::{MockBrasConfig, spawn_mock_bras};
use crate::backoff::REJECT_FLOOR;
use crate::discovery::DiscoveryResult;
use crate::handoff::SessionRecord;
use crate::host::KeptLink;
use crate::ipcp::IpcpNegotiated;
use crate::kernel::KernelSession;
use crate::lcp::LcpNegotiated;
use crate::session::PppoeSession;
use crate::{PppoeConfig, PppoeError, PppoeHost, PppoeService};
use lanforge_core::bus::SharedEvent;
use lanforge_core::bus::{EventBus, LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    AsyncService, LossPolicy, ServiceCommand, ServiceHandle, StatusReport,
};
use lanforge_transport::{ArpProber, Icmp6Transport, PppoeTransport};
use lanforge_types::events::pppoe::{PppoeEvent, PppoeSessionUp};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::pppoe::{AuthMethod, TerminalProbeConfig};
use lanforge_types::network::snapshot::{InterfaceSnapshot, LinkInfo, WanSnapshot, WanState};
use lanforge_types::system::{PppoeSessionState, ServiceId, ServiceState};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

/// Handle wired to a command channel, as the supervisor provides (admin stop/restart).
/// Stand-in for the machine: every interface exists with one fixed MAC, the link is up,
/// `/dev/ppp` is there, and bringing the session up yields `ppp0` without touching the kernel.
#[derive(Clone, Copy)]
struct TestHost;

impl PppoeHost for TestHost {
    fn interface(&self, _name: &str) -> Option<(u32, MacAddr)> {
        Some((2, MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02])))
    }

    fn carrier(&self, _name: &str) -> Option<bool> {
        Some(true)
    }

    fn ppp_available(&self) -> bool {
        true
    }

    async fn bring_up(
        &self,
        _session: &PppoeSession,
        _lcp: &LcpNegotiated,
        _ipcp: &IpcpNegotiated,
    ) -> Result<(String, Option<KernelSession>), PppoeError> {
        Ok(("ppp0".to_string(), None))
    }

    fn ra_listener(&self, _interface: &str) -> Option<Icmp6Transport> {
        None
    }
}

fn controlled_handle(ctx: &LanforgeContext) -> (ServiceHandle, mpsc::Sender<ServiceCommand>) {
    let (tx, rx) = mpsc::channel(8);
    (
        ServiceHandle::with_command_channel(ServiceId::Pppoe, ctx.clone(), rx),
        tx,
    )
}

fn create_test_context() -> (LanforgeContext, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, None);
    (ctx, bus)
}

async fn wait_for_pppoe_event<F, T>(sub: &mut broadcast::Receiver<SharedEvent>, filter: F) -> T
where
    F: Fn(&PppoeEvent) -> Option<T>,
{
    loop {
        // Longer than the release wait after a PADT (6 s), during which no event is published.
        let evt = timeout(Duration::from_secs(10), sub.recv())
            .await
            .expect("Timeout waiting for PPPoE event")
            .expect("Recv error");
        if let LanforgeEvent::Pppoe(ref pe) = evt.event
            && let Some(res) = filter(pe)
        {
            return res;
        }
    }
}

async fn wait_for_session_up(sub: &mut broadcast::Receiver<SharedEvent>) -> PppoeSessionUp {
    wait_for_pppoe_event(sub, |evt| match evt {
        PppoeEvent::SessionUp(session) => Some(*session.clone()),
        _ => None,
    })
    .await
}

async fn wait_for_session_down(sub: &mut broadcast::Receiver<SharedEvent>) -> String {
    wait_for_pppoe_event(sub, |evt| match evt {
        PppoeEvent::SessionDown { reason } => Some(reason.clone()),
        _ => None,
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn session_up_reports_status_through_handle_and_shuts_down() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());

    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(handle_inert, MockBrasConfig::default());

    let (status_tx, mut status_rx) = watch::channel::<StatusReport>(None);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let h = ServiceHandle::with_command_channel(ServiceId::Pppoe, ctx.clone(), cmd_rx)
        .with_status_reporter(status_tx);

    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost);
    let ctx_clone = ctx.clone();
    let handle = tokio::spawn(async move { service.serve(&ctx_clone, &h).await });

    // 1. Verify SessionUp is emitted with complete parameters
    let session = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(session.interface, "ppp0");
    assert_eq!(session.ipv4, Some(Ipv4Addr::new(100, 64, 0, 2)));
    assert_eq!(session.ipv4_peer, Some(Ipv4Addr::new(100, 64, 0, 1)));
    assert_eq!(session.dns.len(), 2);
    assert_eq!(session.mru, 1492);

    // 2. Verify state, handle status reporting, and readiness
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Online
    );
    {
        let status = ctx.pppoe_status().expect("status set");
        assert_eq!(status.state, PppoeSessionState::Connected);
        assert_eq!(status.local_ip, Some(Ipv4Addr::new(100, 64, 0, 2)));
    }

    let mut seen = Vec::new();
    timeout(Duration::from_secs(1), async {
        loop {
            if let Some((state, _)) = status_rx.borrow_and_update().clone() {
                if seen.last() != Some(&state) {
                    seen.push(state);
                }
                if state == ServiceState::Online {
                    return;
                }
            }
            if status_rx.changed().await.is_err() {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("handle never reported Online: {seen:?}"));
    assert_eq!(seen.last(), Some(&ServiceState::Online));

    // 3. Graceful shutdown
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let reason = wait_for_session_down(&mut pppoe_sub).await;
    assert_eq!(reason, "Graceful shutdown");

    // 4. Verify post-shutdown state
    assert!(ctx.pppoe_status().is_none());

    let res = timeout(Duration::from_secs(2), handle)
        .await
        .expect("join timeout")
        .expect("join handle error");
    assert!(res.is_ok());
}

#[tokio::test(start_paused = true)]
async fn config_change_reconnects_with_new_credentials_and_disable_stops() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "old_user".into(),
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    let (seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg.clone(), MockBrasConfig::default());

    // 1. Initial connect
    let _ = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Online
    );

    // 2. Change credentials in-place (Golden Rule of Isolation)
    ctx.update_pppoe_config(PppoeConfig {
        username: "new_user".into(),
        ..cfg
    });

    // 3. Old session is torn down, then new session is established in-place with new credentials
    let down_reason = wait_for_session_down(&mut pppoe_sub).await;
    assert!(down_reason.contains("Configuration updated"));

    let new_session = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(new_session.interface, "ppp0");
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Online
    );
    assert_eq!(seen.lock().unwrap().chap_names, ["old_user", "new_user"]);

    // 4. Disable PPPoE in-place
    let disabled_cfg = PppoeConfig {
        enabled: false,
        wan_iface: "eth1".into(),
        ..Default::default()
    };
    ctx.update_pppoe_config(disabled_cfg);

    let down_reason2 = wait_for_session_down(&mut pppoe_sub).await;
    assert!(down_reason2.contains("Configuration updated"));

    // 5. Service terminates cleanly with Inactive state
    let (_service, res) = timeout(Duration::from_secs(2), handle)
        .await
        .expect("join timeout")
        .expect("join handle error");
    assert!(res.is_ok());
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Inactive
    );
}

/// One `SessionDown` per `SessionUp`. An admin stop tears the session down in the serve loop and the
/// supervisor then calls `cleanup()`; the old heuristic also looked at the WAN snapshot, which the
/// `wan` service updates asynchronously, so the second teardown published a second `SessionDown` and
/// every consumer (firewall, traffic, DNS) reacted twice.
#[tokio::test(start_paused = true)]
async fn service_control_restart_and_stop_then_cleanup_emits_one_session_down() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "user_restart".into(),
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    let (_seen, cmd_tx, handle) = start_with_bras(&ctx, cfg, MockBrasConfig::default());

    // 1. Initial connect
    let _ = wait_for_session_up(&mut pppoe_sub).await;

    // 2. Issue Restart service control
    cmd_tx
        .send(ServiceCommand::Restart)
        .await
        .expect("service alive");

    // 3. Verify session bounce: SessionDown followed by SessionUp
    let down_reason = wait_for_session_down(&mut pppoe_sub).await;
    assert!(
        down_reason.contains("restarted"),
        "unexpected reason: {down_reason}"
    );

    let up = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Online
    );

    // What the `wan` service publishes on SessionUp; it has not processed SessionDown yet.
    ctx.set_wan_snapshot(WanSnapshot {
        state: WanState::Up,
        ifname: Some(up.interface),
        generation: 1,
        ..Default::default()
    });

    // 4. Issue Stop service control, then run cleanup() as the supervisor does
    cmd_tx
        .send(ServiceCommand::Stop)
        .await
        .expect("service alive");
    let (mut service, res) = timeout(Duration::from_secs(2), handle)
        .await
        .expect("serve returns on Stop")
        .expect("join");
    assert!(res.is_ok());
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Inactive
    );
    service.cleanup(&ctx).await.expect("cleanup");

    let mut downs = Vec::new();
    while let Ok(Ok(evt)) = timeout(Duration::from_millis(200), pppoe_sub.recv()).await {
        if let LanforgeEvent::Pppoe(PppoeEvent::SessionDown { reason }) = evt.event.clone() {
            downs.push(reason);
        }
    }
    assert_eq!(
        downs,
        ["Service stopped"],
        "exactly one SessionDown per session"
    );
}

/// Probing is for a dark WAN only: a concentrator that answers and rejects the credentials gets
/// no PADI before the reject floor has passed.
#[tokio::test(start_paused = true)]
async fn auth_failure_backs_off_to_reject_floor_without_probing() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "fail_auth".into(),
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    let bras = MockBrasConfig {
        auth_ok: false,
        ..Default::default()
    };
    let (seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);

    // 1. Expect AuthFailed event
    let reason = wait_for_pppoe_event(&mut pppoe_sub, |evt| match evt {
        PppoeEvent::AuthFailed { reason } => Some(reason.clone()),
        _ => None,
    })
    .await;
    assert!(reason.to_lowercase().contains("authentication failed"));

    // 2. Expect Reconnecting event, and no SessionDown: the session never came up.
    let (attempt, delay) = wait_for_pppoe_event(&mut pppoe_sub, |evt| match evt {
        PppoeEvent::SessionDown { reason } => panic!("SessionDown without SessionUp: {reason}"),
        PppoeEvent::Reconnecting {
            attempt,
            next_retry_secs,
        } => Some((*attempt, *next_retry_secs)),
        _ => None,
    })
    .await;
    // An explicit reject cannot be fixed by retrying fast: at least the reject floor, even with
    // `reconnect_delay_secs = 1`.
    assert_eq!(attempt, 1);
    assert!(
        delay >= REJECT_FLOOR.as_secs(),
        "rejected credentials retried after {delay}s"
    );

    // 3. No PADIs sent while waiting out the reject floor
    let padis = seen.lock().unwrap().padis;
    sleep(REJECT_FLOOR - Duration::from_secs(5)).await;
    assert_eq!(
        seen.lock().unwrap().padis,
        padis,
        "PADIs sent while waiting out a credential reject"
    );

    // 4. Graceful shutdown during reconnect delay
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let (_service, res) = timeout(Duration::from_secs(2), handle)
        .await
        .expect("join timeout")
        .expect("join handle error");
    assert!(res.is_ok());
}

#[tokio::test(start_paused = true)]
async fn test_pppoe_carrier_drop_and_recovery() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "carrier_drop".into(),
        lcp_echo_interval_secs: 1,
        lcp_echo_max_failures: 1,
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());

    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(
        handle_inert,
        MockBrasConfig {
            send_echo_replies: false,
            ..Default::default()
        },
    );

    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost);
    let ctx_clone = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Pppoe, ctx_clone.clone());
    let handle = tokio::spawn(async move { service.serve(&ctx_clone, &h).await });

    // 1. Initial connect
    let _ = wait_for_session_up(&mut pppoe_sub).await;

    // 2. Missing echo replies trigger keepalive timeout -> SessionDown
    let reason = wait_for_session_down(&mut pppoe_sub).await;
    assert!(reason.contains("carrier loss") || reason.contains("timeout"));

    // 3. Expect Reconnecting event
    let attempt = wait_for_pppoe_event(&mut pppoe_sub, |evt| match evt {
        PppoeEvent::Reconnecting { attempt, .. } => Some(*attempt),
        _ => None,
    })
    .await;
    assert_eq!(attempt, 1);

    // Clean exit
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = handle.await;
}

#[tokio::test(start_paused = true)]
async fn test_pppoe_disabled_at_startup_transitions_to_inactive() {
    let (ctx, _bus) = create_test_context();

    let cfg = PppoeConfig {
        enabled: false,
        ..Default::default()
    };

    let (_handle_inert, transport) = PppoeTransport::inert();
    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost);
    let h = ServiceHandle::new(ServiceId::Pppoe, ctx.clone());
    let res = service.serve(&ctx, &h).await;
    assert!(res.is_ok());

    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Inactive
    );
}

#[tokio::test(start_paused = true)]
async fn test_pppoe_with_terminal_probe_enabled_reports_terminal_status() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let (handle_prober, prober) = ArpProber::inert([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

    let responder = tokio::spawn(async move {
        if let Some(_req) = handle_prober.recv_payload().await {
            let target_mac = [0x3c, 0x84, 0x6a, 0xbc, 0x8c, 0xe5];
            let mut reply = Vec::with_capacity(42);
            reply.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            reply.extend_from_slice(&target_mac);
            reply.extend_from_slice(&[0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02]);
            reply.extend_from_slice(&target_mac);
            reply.extend_from_slice(&[192, 168, 1, 1]);
            reply.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            reply.extend_from_slice(&[0, 0, 0, 0]);
            handle_prober.inject(reply, ()).await;
        }
    });

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "wan0".into(),
        username: "client1".into(),
        terminal_probe: TerminalProbeConfig {
            enabled: true,
            target_ip: Ipv4Addr::new(192, 168, 1, 1),
            ..Default::default()
        },
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());

    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(handle_inert, MockBrasConfig::default());

    let mut service =
        PppoeService::with_host(cfg, ctx.clone(), transport, TestHost).with_prober(prober);
    let ctx_clone = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Pppoe, ctx_clone.clone());
    let handle = tokio::spawn(async move { service.serve(&ctx_clone, &h).await });

    let _ = wait_for_session_up(&mut pppoe_sub).await;
    let _ = responder.await;

    // Verify terminal status is reflected in global state
    {
        let status = ctx.pppoe_status().expect("status set");
        assert_eq!(status.terminal_reachable, Some(true));
        assert_eq!(
            status.terminal_mac,
            Some(MacAddr([0x3c, 0x84, 0x6a, 0xbc, 0x8c, 0xe5]))
        );
        assert!(status.terminal_rtt_us.is_some());
    }

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = handle.await;
}

/// A concentrator that drops the session seconds after it comes up must not be hammered: the
/// failure count survives a short-lived session and the retry delay grows (ISPs flag accounts that
/// reconnect in tight loops).
#[tokio::test(start_paused = true)]
async fn test_pppoe_flapping_session_backs_off() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "flap".into(),
        reconnect_delay_secs: 10,
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());

    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(
        handle_inert,
        MockBrasConfig {
            terminate_after: Some(Duration::from_secs(3)),
            ..Default::default()
        },
    );

    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost);
    let ctx_clone = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Pppoe, ctx_clone.clone());
    let handle = tokio::spawn(async move { service.serve(&ctx_clone, &h).await });

    // Virtual clock: minutes of backoff pass instantly.
    let mut seen = Vec::new();
    while seen.len() < 4 {
        let evt = timeout(Duration::from_secs(3600), pppoe_sub.recv())
            .await
            .expect("no Reconnecting within an hour")
            .expect("bus open");
        if let LanforgeEvent::Pppoe(PppoeEvent::Reconnecting {
            attempt,
            next_retry_secs,
        }) = evt.event
        {
            seen.push((attempt, next_retry_secs));
        }
    }

    let attempts: Vec<u32> = seen.iter().map(|(a, _)| *a).collect();
    assert_eq!(attempts, [1, 2, 3, 4], "flaps must accumulate: {seen:?}");
    for pair in seen.windows(2) {
        assert!(pair[1].1 > pair[0].1, "delay must grow: {seen:?}");
    }

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// AGENTS.md async hygiene: a lagged broadcast receiver skips, only a closed one ends the loop,
/// and D-1: losing a `Requires` dependency with `LossPolicy::Continue` must not touch the service.
#[tokio::test(start_paused = true)]
async fn session_survives_lagged_system_bus_and_dependency_notifications() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        ..Default::default()
    };
    let (_seen, cmd_tx, handle) = start_with_bras(&ctx, cfg, MockBrasConfig::default());
    wait_for_session_up(&mut pppoe_sub).await;

    // Far beyond the system topic capacity, without yielding: the keepalive receiver lags.
    for _ in 0..1000 {
        let _ = bus.publish(LanforgeEvent::System(SystemEvent::ServiceReady {
            id: ServiceId::Dns,
        }));
    }

    for cmd in [
        ServiceCommand::DependencyLost {
            id: ServiceId::Interfaces,
            policy: LossPolicy::Continue,
        },
        ServiceCommand::DependencyRestored {
            id: ServiceId::Interfaces,
        },
        ServiceCommand::Start,
    ] {
        cmd_tx.send(cmd).await.expect("service alive");
    }

    let churn = timeout(
        Duration::from_millis(500),
        wait_for_pppoe_event(&mut pppoe_sub, |evt| match evt {
            PppoeEvent::SessionDown { reason } => Some(format!("down: {reason}")),
            PppoeEvent::SessionUp(_) => Some("renegotiated".into()),
            _ => None,
        }),
    )
    .await;
    assert!(
        churn.is_err(),
        "session disturbed by lagged bus or notification: {churn:?}"
    );
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Online
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// RFC 2516 §5.5: either side may end the session with a PADT. Ignoring the concentrator's PADT
/// left the WAN dead until the LCP echo gave up (5 × 20 s by default) before reconnecting.
#[tokio::test(start_paused = true)]
async fn test_pppoe_reacts_to_padt_from_the_concentrator() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());

    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(
        handle_inert,
        MockBrasConfig {
            padt_after: Some(Duration::from_secs(1)),
            ..Default::default()
        },
    );

    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost);
    let ctx_clone = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Pppoe, ctx_clone.clone());
    let handle = tokio::spawn(async move { service.serve(&ctx_clone, &h).await });
    wait_for_session_up(&mut pppoe_sub).await;
    let up_at = Instant::now();

    let reason = timeout(Duration::from_secs(600), async {
        loop {
            if let Ok(evt) = pppoe_sub.recv().await
                && let LanforgeEvent::Pppoe(PppoeEvent::SessionDown { reason }) = evt.event.clone()
            {
                return reason;
            }
        }
    })
    .await
    .expect("session must go down");
    let after = up_at.elapsed();
    assert!(
        after < Duration::from_secs(5),
        "PADT noticed after {after:?} ({reason})"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// RFC 1661 §4.3: a Configure-Request on an opened link renegotiates it (This-Layer-Down, then
/// negotiation from that layer up). The request was only logged: the concentrator, back in
/// Req-Sent, stopped forwarding until the keepalive gave up and a new session (and a new
/// delegated prefix) was dialled. From LCP, authentication and the NCPs run again; from IPCP, the
/// NCPs only; both on the same session, which announces its new address.
#[tokio::test(start_paused = true)]
async fn a_peer_renegotiating_the_link_is_answered_on_the_same_session() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        ..Default::default()
    };
    let after_lcp = Ipv4Addr::new(100, 64, 0, 20);
    let after_ipcp = Ipv4Addr::new(100, 64, 0, 30);
    let (seen, _cmd_tx, handle) = start_with_bras(
        &ctx,
        cfg,
        MockBrasConfig {
            renegotiations: vec![
                (Duration::from_secs(1), true, after_lcp),
                (Duration::from_secs(1), false, after_ipcp),
            ],
            ..Default::default()
        },
    );

    let up = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(up.ipv4, Some(Ipv4Addr::new(100, 64, 0, 2)));
    let up = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(up.ipv4, Some(after_lcp), "renegotiated from LCP");
    let up = wait_for_session_up(&mut pppoe_sub).await;
    assert_eq!(up.ipv4, Some(after_ipcp), "renegotiated from IPCP");

    {
        let seen = seen.lock().unwrap();
        assert_eq!(
            (seen.padis, seen.padts),
            (1, 0),
            "one session, never torn down"
        );
        assert_eq!(
            seen.chap_names.len(),
            2,
            "LCP renegotiation authenticates again"
        );
    }
    let status = ctx.pppoe_status().expect("status");
    assert_eq!(status.state, PppoeSessionState::Connected);
    assert_eq!(status.local_ip, Some(after_ipcp));

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// Daemon readiness (`READY=1` to systemd) waits for every service to settle. WAN readiness is the
/// physical path to the modem/terminal, not the ISP session: a concentrator that does not answer
/// must not keep `PPPoE` unsettled, or `TimeoutStartSec` kills the daemon and the LAN (DHCP, DNS,
/// firewall) restart-loops with it.
#[tokio::test(start_paused = true)]
async fn test_pppoe_settles_before_the_session_is_up() {
    let (ctx, _bus) = create_test_context();

    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());

    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(
        handle_inert,
        MockBrasConfig {
            fail_discovery: true,
            ..Default::default()
        },
    );

    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost);
    let ctx_clone = ctx.clone();
    let (h, cmd_tx) = controlled_handle(&ctx);
    let handle = tokio::spawn(async move { service.serve(&ctx_clone, &h).await });

    let settled = timeout(Duration::from_secs(2), async {
        loop {
            let st = ctx.get_service_state(ServiceId::Pppoe);
            if matches!(st, ServiceState::Degraded | ServiceState::Online) {
                return st;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(
        settled,
        Ok(ServiceState::Degraded),
        "PPPoE must settle (Degraded) while the ISP does not answer"
    );

    cmd_tx
        .send(ServiceCommand::Stop)
        .await
        .expect("service alive");
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// The ISP's IPv6 resolvers come in RAs on the session link (RDNSS) after the session is up:
/// they join IPCP's IPv4 ones in the status and `DnsServersChanged` tells DNS; a zero lifetime
/// withdraws them.
#[tokio::test(start_paused = true)]
async fn test_pppoe_follows_the_isp_ipv6_resolvers_from_ra() {
    use lanforge_transport::Icmp6Transport;
    use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};

    /// An RA from the ISP router with one RDNSS option.
    fn ra(lifetime: u32, dns: Ipv6Addr) -> Vec<u8> {
        let mut m = vec![134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[25, 3, 0, 0]);
        m.extend_from_slice(&lifetime.to_be_bytes());
        m.extend_from_slice(&dns.octets());
        m
    }

    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    ctx.update_pppoe_config(cfg.clone());
    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(handle_inert, MockBrasConfig::default());
    let (ra_handle, ra_transport) = Icmp6Transport::inert();
    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, TestHost)
        .with_wan_ra_transport(ra_transport);
    let ctx_serve = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Pppoe, ctx_serve.clone());
    let serve = tokio::spawn(async move { service.serve(&ctx_serve, &h).await });

    let session = wait_for_session_up(&mut pppoe_sub).await;
    let ipcp_dns = session.dns.clone();
    assert_eq!(ipcp_dns.len(), 2);

    // The listener solicits an RA at once: after a takeover nothing else does, and the ISP's
    // periodic RA can be minutes away.
    let (rs, to) = timeout(Duration::from_secs(1), ra_handle.recv_reply())
        .await
        .expect("a Router Solicitation")
        .expect("open");
    assert_eq!((rs[0], rs[1]), (133, 0), "{rs:?}");
    assert_eq!(*to.ip(), "ff02::2".parse::<Ipv6Addr>().unwrap());

    let router: SocketAddrV6 = "[fe80::1]:0".parse().unwrap();
    let isp_v6: Ipv6Addr = "2001:db8::53".parse().unwrap();
    ra_handle.inject(ra(600, isp_v6), router).await;
    let servers = wait_for_pppoe_event(&mut pppoe_sub, |evt| match evt {
        PppoeEvent::DnsServersChanged { servers } => Some(servers.clone()),
        _ => None,
    })
    .await;
    let mut want = ipcp_dns.clone();
    want.push(IpAddr::V6(isp_v6));
    assert_eq!(servers, want, "IPCP IPv4 first, then the RA's IPv6");
    assert_eq!(ctx.pppoe_status().expect("status").dns_servers, want);

    ra_handle.inject(ra(0, isp_v6), router).await;
    let servers = wait_for_pppoe_event(&mut pppoe_sub, |evt| match evt {
        PppoeEvent::DnsServersChanged { servers } => Some(servers.clone()),
        _ => None,
    })
    .await;
    assert_eq!(servers, ipcp_dns, "lifetime 0 withdraws it");
    assert_eq!(ctx.pppoe_status().expect("status").dns_servers, ipcp_dns);

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    wait_for_session_down(&mut pppoe_sub).await;
    let _ = timeout(Duration::from_secs(2), serve).await;
}

/// What the concentrator saw, plus the serve task as the supervisor's runner holds it.
type Served<H = TestHost> = JoinHandle<(PppoeService<H>, Result<(), CoreError>)>;

/// Starts the service against a mock concentrator.
fn start_with_bras(
    ctx: &LanforgeContext,
    cfg: PppoeConfig,
    bras: MockBrasConfig,
) -> (
    Arc<Mutex<mock_bras::Seen>>,
    mpsc::Sender<ServiceCommand>,
    Served,
) {
    start_on_host(ctx, cfg, bras, TestHost)
}

/// [`start_with_bras`] on another host.
fn start_on_host<H: PppoeHost>(
    ctx: &LanforgeContext,
    cfg: PppoeConfig,
    bras: MockBrasConfig,
    host: H,
) -> (
    Arc<Mutex<mock_bras::Seen>>,
    mpsc::Sender<ServiceCommand>,
    Served<H>,
) {
    ctx.update_pppoe_config(cfg.clone());
    let (handle_inert, transport) = PppoeTransport::inert();
    let seen = Arc::clone(&bras.seen);
    let _bras = spawn_mock_bras(handle_inert, bras);
    let mut service = PppoeService::with_host(cfg, ctx.clone(), transport, host);
    let ctx_clone = ctx.clone();
    let (h, cmd_tx) = controlled_handle(ctx);
    let handle = tokio::spawn(async move {
        let res = service.serve(&ctx_clone, &h).await;
        (service, res)
    });
    (seen, cmd_tx, handle)
}

/// Runtime-only settings (LCP echo, reconnect pacing, PADT on stop) apply to the live session:
/// no reconnect, and the session ends by the new rules.
#[tokio::test(start_paused = true)]
async fn test_pppoe_runtime_settings_apply_without_reconnect() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        ..Default::default()
    };
    let (seen, cmd_tx, handle) = start_with_bras(&ctx, cfg.clone(), MockBrasConfig::default());
    wait_for_session_up(&mut pppoe_sub).await;

    ctx.update_pppoe_config(PppoeConfig {
        lcp_echo_interval_secs: 7,
        lcp_echo_max_failures: 9,
        reconnect_delay_secs: 30,
        discovery_padi_retries: 2,
        send_padt_on_shutdown: false,
        ..cfg
    });
    // Nothing may happen to the session: no SessionDown, no new login.
    let quiet = timeout(Duration::from_millis(500), async {
        loop {
            if let Ok(evt) = pppoe_sub.recv().await
                && let LanforgeEvent::Pppoe(PppoeEvent::SessionDown { reason }) = evt.event.clone()
            {
                return reason;
            }
        }
    })
    .await;
    assert!(quiet.is_err(), "session dropped: {quiet:?}");
    assert_eq!(seen.lock().unwrap().chap_names, ["client1"]);

    // The switch is about stopping: a bounce still ends its session with a PADT, or the
    // concentrator keeps it and the next discovery runs into it.
    cmd_tx
        .send(ServiceCommand::Restart)
        .await
        .expect("service alive");
    session_up_within(&mut pppoe_sub, Duration::from_secs(15)).await;
    let bounce_padts = seen.lock().unwrap().padts;
    assert!(bounce_padts > 0, "the bounce sent no PADT");

    cmd_tx
        .send(ServiceCommand::Stop)
        .await
        .expect("service alive");
    let (_, res) = timeout(Duration::from_secs(2), handle)
        .await
        .expect("serve returns on Stop")
        .expect("join");
    assert!(res.is_ok());
    assert_eq!(
        seen.lock().unwrap().padts,
        bounce_padts,
        "PADT sent on stop although switched off"
    );
}

/// A change that lands while the session is still being negotiated (discovery, LCP, auth) is not
/// lost: the keepalive used to open a fresh subscription, already "up to date", and the session
/// stayed on the old credentials until the next drop.
#[tokio::test(start_paused = true)]
async fn test_pppoe_change_during_negotiation_is_not_lost() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "old_user".into(),
        reconnect_delay_secs: 1,
        ..Default::default()
    };
    let bras = MockBrasConfig {
        pado_delay: Some(Duration::from_millis(300)),
        ..Default::default()
    };
    let (seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg.clone(), bras);
    timeout(Duration::from_secs(2), async {
        while ctx
            .pppoe_status()
            .is_none_or(|s| s.state != PppoeSessionState::Discovering)
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("discovery starts");
    ctx.update_pppoe_config(PppoeConfig {
        username: "new_user".into(),
        ..cfg
    });

    // Budget: the reconnect waits the 6 s release after its own PADT.
    let names = timeout(Duration::from_secs(15), async {
        loop {
            wait_for_session_up(&mut pppoe_sub).await;
            let names = seen.lock().unwrap().chap_names.clone();
            if names.last().is_some_and(|n| n == "new_user") {
                return names;
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "never logged in with the new user: {:?}",
            seen.lock().unwrap().chap_names
        )
    });
    assert!(names.len() <= 2, "{names:?}");
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// The next `SessionUp`, however long the gaps between events (virtual clock).
async fn session_up_within(
    sub: &mut broadcast::Receiver<SharedEvent>,
    limit: Duration,
) -> PppoeSessionUp {
    timeout(limit, async {
        loop {
            if let Ok(evt) = sub.recv().await
                && let LanforgeEvent::Pppoe(PppoeEvent::SessionUp(up)) = evt.event.clone()
            {
                return *up;
            }
        }
    })
    .await
    .expect("session comes up")
}

/// Owner logs (MX204 BNG, two restarts): the old instance's PADT went out, the new instance's
/// PADR got the same session ID back within a second, LCP opened and no Challenge came; only an
/// attempt a regular backoff later got a fresh ID. The half-open session must be retried within
/// seconds, and discovery waits the 6 s release window after its own PADT so a concentrator
/// holding the ID for 5 s gives out a half-open session only once.
#[tokio::test(start_paused = true)]
async fn half_open_session_retries_quickly_after_release_wait() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 10,
        ..Default::default()
    };
    let bras = MockBrasConfig {
        session_id: 0x0042,
        half_open: Some((0x1222, Duration::from_secs(5))),
        ..Default::default()
    };
    let started = Instant::now();
    let (seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);

    let up = session_up_within(&mut pppoe_sub, Duration::from_secs(60)).await;
    let took = started.elapsed();
    assert_eq!(
        up.session_id, 0x0042,
        "the fresh session, not the half-open one"
    );
    // Old code: 14.8 s. Now: 5 s Challenge window + 6 s release wait + reconnect.
    assert!(took <= Duration::from_secs(12), "WAN down for {took:?}");
    let (half_open, padts) = {
        let seen = seen.lock().unwrap();
        (seen.half_open_sessions, seen.padts)
    };
    assert_eq!(
        half_open, 1,
        "the retry came before the concentrator let go"
    );
    assert!(
        padts >= 1,
        "the half-open session is terminated ({padts} PADTs)"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// The concentrator holds the ID longer than the release wait: the next PADS with the same ID is
/// terminated on sight instead of waiting another 5 s for a Challenge.
#[tokio::test(start_paused = true)]
async fn the_same_half_open_session_is_not_negotiated_twice() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 10,
        ..Default::default()
    };
    let bras = MockBrasConfig {
        session_id: 0x0042,
        half_open: Some((0x1222, Duration::from_secs(8))),
        ..Default::default()
    };
    let (seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);

    let up = session_up_within(&mut pppoe_sub, Duration::from_secs(120)).await;
    assert_eq!(up.session_id, 0x0042);
    let (half_open, padts) = {
        let seen = seen.lock().unwrap();
        (seen.half_open_sessions, seen.padts)
    };
    assert!(half_open >= 2, "{half_open} half-open sessions");
    assert!(
        padts >= half_open,
        "every half-open one is terminated ({padts} PADTs for {half_open})"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// Some concentrators always hand the same session ID to the same MAC. A refused half-open ID
/// is negotiated on the next attempt (not refused forever), and an admin reconnect (`Restart`)
/// waits for the release instead of rediscovering straight after its own PADT.
#[tokio::test(start_paused = true)]
async fn a_concentrator_reusing_one_session_id_still_connects_and_reconnects() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 10,
        ..Default::default()
    };
    let bras = MockBrasConfig {
        session_id: 0x0042,
        half_open: Some((0x0042, Duration::from_secs(2))),
        ..Default::default()
    };
    let (seen, cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);

    let up = session_up_within(&mut pppoe_sub, Duration::from_secs(120)).await;
    assert_eq!(up.session_id, 0x0042);
    let before = seen.lock().unwrap().half_open_sessions;

    cmd_tx.send(ServiceCommand::Restart).await.unwrap();
    let up = session_up_within(&mut pppoe_sub, Duration::from_secs(60)).await;
    assert_eq!(up.session_id, 0x0042);
    let after = seen.lock().unwrap().half_open_sessions;
    assert_eq!(
        after, before,
        "the reconnect hit the session its own PADT ended"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// [`TestHost`] with a keeper that outlives a service instance, like systemd's fd store outlives
/// the daemon process: what one instance keeps, the next one finds.
#[derive(Clone, Default)]
struct KeepingHost {
    kept: Arc<Mutex<Option<SessionRecord>>>,
    releases: Arc<Mutex<usize>>,
    /// Interfaces prepared for a takeover.
    adopted: Arc<Mutex<Vec<String>>>,
    /// The record comes back without its link (descriptors refused by the store).
    link_lost: bool,
}

impl KeepingHost {
    fn kept(&self) -> Option<SessionRecord> {
        self.kept.lock().unwrap().clone()
    }
}

impl PppoeHost for KeepingHost {
    fn interface(&self, name: &str) -> Option<(u32, MacAddr)> {
        TestHost.interface(name)
    }

    fn carrier(&self, name: &str) -> Option<bool> {
        TestHost.carrier(name)
    }

    fn ppp_available(&self) -> bool {
        true
    }

    async fn bring_up(
        &self,
        session: &PppoeSession,
        lcp: &LcpNegotiated,
        ipcp: &IpcpNegotiated,
    ) -> Result<(String, Option<KernelSession>), PppoeError> {
        TestHost.bring_up(session, lcp, ipcp).await
    }

    fn ra_listener(&self, _interface: &str) -> Option<Icmp6Transport> {
        None
    }

    fn keep_session(&self, _kernel: Option<&KernelSession>, record: &SessionRecord) -> bool {
        *self.kept.lock().unwrap() = Some(record.clone());
        true
    }

    fn kept_session(&self) -> Option<(SessionRecord, KeptLink)> {
        let link = if self.link_lost {
            KeptLink::Lost
        } else {
            KeptLink::Transport
        };
        self.kept().map(|r| (r, link))
    }

    fn adopt_interface(&self, interface: &str) {
        self.adopted.lock().unwrap().push(interface.to_string());
    }

    fn release_session(&self) {
        *self.kept.lock().unwrap() = None;
        *self.releases.lock().unwrap() += 1;
    }
}

/// Frames one teardown sends (`send_padt` repeats the PADT three times).
const ONE_PADT: usize = 3;

fn handoff_cfg() -> PppoeConfig {
    PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 10,
        ..Default::default()
    }
}

/// One daemon process: a context and a PPPoE service on `transport` (shared between "processes",
/// like the wire to the concentrator) and `host` (shared, like the fd store).
fn start_instance(
    cfg: &PppoeConfig,
    transport: &PppoeTransport,
    host: &KeepingHost,
) -> (
    LanforgeContext,
    Arc<EventBus>,
    broadcast::Receiver<SharedEvent>,
    JoinHandle<PppoeService<KeepingHost>>,
) {
    let (ctx, bus) = create_test_context();
    let sub = bus.subscribe_pppoe();
    ctx.update_pppoe_config(cfg.clone());
    let mut service =
        PppoeService::with_host(cfg.clone(), ctx.clone(), transport.clone(), host.clone());
    let ctx_clone = ctx.clone();
    let handle = tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Pppoe, ctx_clone.clone());
        let _ = service.serve(&ctx_clone, &h).await;
        service
    });
    (ctx, bus, sub, handle)
}

/// The daemon's shutdown as the supervisor runs it: terminate, broadcast, then `cleanup()`.
async fn shut_down(
    ctx: &LanforgeContext,
    bus: &EventBus,
    handle: JoinHandle<PppoeService<KeepingHost>>,
    restarting: bool,
) {
    ctx.set_restarting(restarting);
    ctx.terminate();
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let mut service = timeout(Duration::from_secs(5), handle)
        .await
        .expect("serve ends")
        .expect("serve task");
    let _ = service.cleanup(ctx).await;
}

fn session_downs(sub: &mut broadcast::Receiver<SharedEvent>) -> usize {
    let mut n = 0;
    while let Ok(evt) = sub.try_recv() {
        if matches!(
            evt.event,
            LanforgeEvent::Pppoe(PppoeEvent::SessionDown { .. })
        ) {
            n += 1;
        }
    }
    n
}

/// A daemon restart (systemd `restart` job) leaves the session up: no PADT, no `SessionDown`, and
/// the next process takes it over without a discovery, announcing the same session. A stop then
/// ends it as before: PADT, and the keeper lets go.
#[tokio::test(start_paused = true)]
async fn a_restart_hands_the_session_to_the_next_instance() {
    let cfg = handoff_cfg();
    let bras = MockBrasConfig::default();
    let seen = Arc::clone(&bras.seen);
    let (handle_inert, transport) = PppoeTransport::inert();
    let _bras = spawn_mock_bras(handle_inert, bras);
    let host = KeepingHost::default();

    let (ctx, bus, mut sub, handle) = start_instance(&cfg, &transport, &host);
    let first = wait_for_session_up(&mut sub).await;
    let record = host.kept().expect("the live session is kept");
    assert_eq!(record.session_id, first.session_id);
    shut_down(&ctx, &bus, handle, true).await;

    assert_eq!(seen.lock().unwrap().padts, 0, "no PADT on a restart");
    assert_eq!(session_downs(&mut sub), 0, "the session did not go down");
    assert_eq!(host.kept(), Some(record), "still kept for the next process");
    assert!(host.adopted.lock().unwrap().is_empty());

    let started = Instant::now();
    let (ctx, bus, mut sub, handle) = start_instance(&cfg, &transport, &host);
    let second = session_up_within(&mut sub, Duration::from_secs(5)).await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(second.session_id, first.session_id);
    assert_eq!(second.interface, first.interface);
    assert_eq!(
        *host.adopted.lock().unwrap(),
        vec![first.interface],
        "the interface accepts RAs again, whoever ran it before"
    );
    assert_eq!(second.ipv4, first.ipv4);
    assert_eq!(second.dns, first.dns);
    assert_eq!(
        seen.lock().unwrap().padis,
        1,
        "no discovery for the kept session"
    );
    assert_eq!(
        ctx.get_service_state(ServiceId::Pppoe),
        ServiceState::Online
    );

    shut_down(&ctx, &bus, handle, false).await;
    assert_eq!(
        seen.lock().unwrap().padts,
        ONE_PADT,
        "a stop sends the PADT"
    );
    assert_eq!(session_downs(&mut sub), 1);
    assert_eq!(host.kept(), None, "a stop lets the keeper go");
}

/// A kept session is redialled (and the old one terminated with a PADT) when the concentrator
/// stops answering echoes, when credentials changed across the restart, or when SELinux refused
/// the link descriptors and kept only the record.
#[tokio::test(start_paused = true)]
async fn kept_session_redials_when_silent_mismatched_or_link_lost() {
    let cfg = handoff_cfg();

    // 1. Silent concentrator (no echo replies).
    {
        let bras = MockBrasConfig {
            send_echo_replies: false,
            ..Default::default()
        };
        let seen = Arc::clone(&bras.seen);
        let (handle_inert, transport) = PppoeTransport::inert();
        let _bras = spawn_mock_bras(handle_inert, bras);
        let host = KeepingHost::default();
        *host.kept.lock().unwrap() = Some(kept_record(&cfg, 0x0077));

        let (ctx, bus, mut sub, handle) = start_instance(&cfg, &transport, &host);
        let up = session_up_within(&mut sub, Duration::from_secs(30)).await;
        assert_eq!(up.session_id, 0x0042, "a newly dialled session");
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.padts, ONE_PADT, "the silent session is terminated");
            assert_eq!(seen.padis, 1);
        }
        assert_eq!(*host.releases.lock().unwrap(), 1);
        assert_eq!(host.kept().map(|r| r.session_id), Some(0x0042));
        shut_down(&ctx, &bus, handle, false).await;
    }

    // 2. Credentials changed across restart.
    {
        let bras = MockBrasConfig::default();
        let seen = Arc::clone(&bras.seen);
        let (handle_inert, transport) = PppoeTransport::inert();
        let _bras = spawn_mock_bras(handle_inert, bras);
        let host = KeepingHost::default();
        let old = PppoeConfig {
            username: "old-user".into(),
            ..cfg.clone()
        };
        *host.kept.lock().unwrap() = Some(kept_record(&old, 0x0077));

        let (ctx, bus, mut sub, handle) = start_instance(&cfg, &transport, &host);
        let up = session_up_within(&mut sub, Duration::from_secs(30)).await;
        assert_eq!(up.session_id, 0x0042);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.padts, ONE_PADT, "the old session is terminated");
            assert_eq!(seen.chap_names, vec!["client1".to_string()]);
        }
        shut_down(&ctx, &bus, handle, false).await;
    }

    // 3. Record kept without its link descriptors (e.g. SELinux refused fd store).
    {
        let bras = MockBrasConfig::default();
        let seen = Arc::clone(&bras.seen);
        let (handle_inert, transport) = PppoeTransport::inert();
        let _bras = spawn_mock_bras(handle_inert, bras);
        let host = KeepingHost {
            link_lost: true,
            ..KeepingHost::default()
        };
        *host.kept.lock().unwrap() = Some(kept_record(&cfg, 0x0077));

        let (ctx, bus, mut sub, handle) = start_instance(&cfg, &transport, &host);
        let up = session_up_within(&mut sub, Duration::from_secs(30)).await;
        assert_eq!(up.session_id, 0x0042, "a newly dialled session");
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.padts, ONE_PADT, "the lost session is terminated");
            assert_eq!(seen.padis, 1);
        }
        assert_eq!(*host.releases.lock().unwrap(), 1);
        shut_down(&ctx, &bus, handle, false).await;
    }
}

/// The record a previous process kept for session `session_id`, dialled with `cfg`.
fn kept_record(cfg: &PppoeConfig, session_id: u16) -> SessionRecord {
    let bras = MockBrasConfig::default();
    SessionRecord::new(
        cfg,
        TestHost.interface(&cfg.wan_iface).unwrap().1,
        &DiscoveryResult {
            ac_mac: bras.ac_mac,
            ac_name: Some(bras.ac_name),
            session_id,
        },
        &LcpNegotiated {
            mru: 1492,
            peer_mru: 1492,
            local_magic: 0x1111_2222,
            peer_magic: 0x8765_4321,
            auth_method: AuthMethod::ChapMd5,
            early_frames: Vec::new(),
        },
        &IpcpNegotiated {
            local_ip: Some(bras.local_ip),
            peer_ip: Some(bras.peer_ip),
            dns: bras.dns.iter().map(|&d| d.into()).collect(),
            local_v6_ll: None,
            peer_v6_ll: None,
        },
        "ppp0",
        0,
        0,
    )
}

/// An ISP link that stops answering LCP echoes and recovers before the threshold: each missed reply
/// is reported (`KeepaliveWarning`, missed/threshold, as `lanforge watch` prints it), the recovery
/// closes the run (`KeepaliveRestored`), and the session stays up. Nothing published either before.
#[tokio::test(start_paused = true)]
async fn missed_echo_replies_are_reported_and_their_recovery_too() {
    let (ctx, bus) = create_test_context();
    let mut sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        lcp_echo_interval_secs: 1,
        lcp_echo_max_failures: 5,
        ..Default::default()
    };
    let bras = MockBrasConfig::default();
    let muted = Arc::clone(&bras.echo_muted);
    let (_seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);
    wait_for_session_up(&mut sub).await;

    muted.store(true, Ordering::Relaxed);
    for expected in 1..=2u32 {
        let (missed, max) = wait_for_pppoe_event(&mut sub, |evt| match evt {
            PppoeEvent::KeepaliveWarning {
                consecutive_failures,
                max_failures,
            } => Some((*consecutive_failures, *max_failures)),
            PppoeEvent::SessionDown { reason } => panic!("session dropped: {reason}"),
            _ => None,
        })
        .await;
        assert_eq!((missed, max), (expected, 5));
    }

    muted.store(false, Ordering::Relaxed);
    wait_for_pppoe_event(&mut sub, |evt| match evt {
        PppoeEvent::KeepaliveRestored => Some(()),
        PppoeEvent::KeepaliveWarning { .. } => None,
        PppoeEvent::SessionDown { reason } => panic!("session dropped: {reason}"),
        _ => None,
    })
    .await;
    assert_eq!(
        ctx.pppoe_status().map(|s| s.state),
        Some(PppoeSessionState::Connected)
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// The next `Reconnecting` event, however long the attempts in between take.
async fn next_reconnecting(sub: &mut broadcast::Receiver<SharedEvent>) -> u64 {
    timeout(Duration::from_secs(900), async {
        loop {
            if let Ok(evt) = sub.recv().await
                && let LanforgeEvent::Pppoe(PppoeEvent::Reconnecting {
                    next_retry_secs, ..
                }) = evt.event
            {
                return next_retry_secs;
            }
        }
    })
    .await
    .expect("a reconnect is scheduled")
}

/// Owner's fibre cut (2026-11-17): the ONT stayed up and no concentrator answered for hours.
/// Full attempts on a growing backoff logged a discovery round every few minutes and left the
/// session down for up to ~6 minutes after the WAN came back. A dark WAN is now only polled with
/// a single PADI, quietly, and the session returns within seconds of the first PADO.
#[tokio::test(start_paused = true)]
async fn a_dark_wan_is_polled_quietly_and_the_session_returns_with_it() {
    let (ctx, bus) = create_test_context();
    let mut pppoe_sub = bus.subscribe_pppoe();
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        reconnect_delay_secs: 10,
        ..Default::default()
    };
    let dark = Arc::new(AtomicBool::new(true));
    let bras = MockBrasConfig {
        discovery_muted: Arc::clone(&dark),
        ..Default::default()
    };
    let (seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);

    // The first attempt finds no concentrator.
    next_reconnecting(&mut pppoe_sub).await;
    let padis = seen.lock().unwrap().padis;

    // Ten dark minutes: no further attempt (each one publishes Reconnecting), one PADI per 20 s.
    let attempt = timeout(Duration::from_secs(600), next_reconnecting(&mut pppoe_sub)).await;
    assert!(
        attempt.is_err(),
        "a full attempt ran while the WAN was dark"
    );
    let probes = seen.lock().unwrap().padis - padis;
    assert!((25..=35).contains(&probes), "{probes} PADIs in 10 minutes");

    // The fibre is spliced.
    dark.store(false, Ordering::SeqCst);
    let back = Instant::now();
    session_up_within(&mut pppoe_sub, Duration::from_secs(120)).await;
    let took = back.elapsed();
    assert!(
        took <= Duration::from_secs(30),
        "WAN back, session down for another {took:?}"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// The interfaces snapshot with the WAN link `eth1` (the `TestHost` default) and its carrier.
fn set_wan_carrier(ctx: &LanforgeContext, carrier: bool, generation: u64) {
    ctx.set_interfaces_snapshot(InterfaceSnapshot {
        links: [LinkInfo {
            ifindex: 2,
            name: "eth1".into(),
            carrier,
            addrs: Default::default(),
        }]
        .into_iter()
        .collect(),
        generation,
    });
}

/// The first `SessionDown` (its reason) and when it came; panics after `within`.
async fn session_down_within(
    sub: &mut broadcast::Receiver<SharedEvent>,
    within: Duration,
) -> (String, Instant) {
    timeout(within, async {
        loop {
            if let Ok(evt) = sub.recv().await
                && let LanforgeEvent::Pppoe(PppoeEvent::SessionDown { reason }) = evt.event.clone()
            {
                return (reason, Instant::now());
            }
        }
    })
    .await
    .expect("SessionDown in time")
}

/// Owner's router (2026-11-17): the cable between the ONT and the router was out for 44 s. The
/// concentrator dropped the session meanwhile, but with echoes every 20 s and 5 allowed misses it
/// took 71 s after the carrier was back to give up on it. When the carrier returns, the session
/// is now confirmed with fast echoes and a dead one is redialled within seconds.
#[tokio::test(start_paused = true)]
async fn a_session_lost_while_the_cable_was_out_is_redialled_once_it_is_back() {
    let (ctx, bus) = create_test_context();
    let mut sub = bus.subscribe_pppoe();
    set_wan_carrier(&ctx, true, 1);
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        lcp_echo_interval_secs: 20,
        lcp_echo_max_failures: 5,
        ..Default::default()
    };
    let bras = MockBrasConfig::default();
    let muted = Arc::clone(&bras.echo_muted);
    let (_seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);
    wait_for_session_up(&mut sub).await;

    // Cable out for 44 s; the concentrator forgets the session.
    sleep(Duration::from_secs(5)).await;
    set_wan_carrier(&ctx, false, 2);
    muted.store(true, Ordering::Relaxed);
    sleep(Duration::from_secs(44)).await;

    set_wan_carrier(&ctx, true, 3);
    let back = Instant::now();
    let (reason, down) = session_down_within(&mut sub, Duration::from_secs(120)).await;
    let after = down - back;
    assert!(
        after <= Duration::from_secs(7),
        "dead session kept {after:?} after the carrier returned ({reason})"
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// A short flap whose session survived: the fast confirmation gets its reply and the session
/// stays up on the regular schedule (no reconnect, no new delegated prefix). As on the owner's
/// router, the path carries traffic a moment after the carrier: an echo sent the instant the
/// link returned was lost and reported a missed reply for a healthy session.
#[tokio::test(start_paused = true)]
async fn a_short_carrier_flap_keeps_a_live_session() {
    let (ctx, bus) = create_test_context();
    let mut sub = bus.subscribe_pppoe();
    set_wan_carrier(&ctx, true, 1);
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        lcp_echo_interval_secs: 20,
        lcp_echo_max_failures: 5,
        ..Default::default()
    };
    let bras = MockBrasConfig::default();
    let muted = Arc::clone(&bras.echo_muted);
    let (_seen, _cmd_tx, handle) = start_with_bras(&ctx, cfg, bras);
    wait_for_session_up(&mut sub).await;

    set_wan_carrier(&ctx, false, 2);
    muted.store(true, Ordering::Relaxed);
    sleep(Duration::from_secs(2)).await;
    set_wan_carrier(&ctx, true, 3);
    sleep(Duration::from_millis(500)).await;
    muted.store(false, Ordering::Relaxed);

    let quiet = timeout(Duration::from_secs(300), async {
        loop {
            if let Ok(evt) = sub.recv().await
                && let LanforgeEvent::Pppoe(
                    PppoeEvent::SessionDown { .. } | PppoeEvent::KeepaliveWarning { .. },
                ) = evt.event
            {
                return evt.event.clone();
            }
        }
    })
    .await;
    assert!(quiet.is_err(), "live session disturbed: {quiet:?}");
    assert_eq!(
        ctx.pppoe_status().map(|s| s.state),
        Some(PppoeSessionState::Connected)
    );

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// [`TestHost`] with the WAN cable out until `plugged`; counts the carrier (sysfs) reads.
#[derive(Clone, Default)]
struct UnpluggedHost {
    plugged: Arc<AtomicBool>,
    carrier_reads: Arc<AtomicUsize>,
}

impl PppoeHost for UnpluggedHost {
    fn interface(&self, name: &str) -> Option<(u32, MacAddr)> {
        TestHost.interface(name)
    }

    fn carrier(&self, _name: &str) -> Option<bool> {
        self.carrier_reads.fetch_add(1, Ordering::Relaxed);
        Some(self.plugged.load(Ordering::Relaxed))
    }

    fn ppp_available(&self) -> bool {
        true
    }

    async fn bring_up(
        &self,
        session: &PppoeSession,
        lcp: &LcpNegotiated,
        ipcp: &IpcpNegotiated,
    ) -> Result<(String, Option<KernelSession>), PppoeError> {
        TestHost.bring_up(session, lcp, ipcp).await
    }

    fn ra_listener(&self, _interface: &str) -> Option<Icmp6Transport> {
        None
    }
}

/// A router booted with the WAN cable out waits for the link without polling sysfs every second
/// (it did, for as long as the cable stayed out), and dials as soon as the link comes up.
#[tokio::test(start_paused = true)]
async fn a_router_without_wan_carrier_waits_for_the_link_without_polling() {
    let (ctx, bus) = create_test_context();
    let mut sub = bus.subscribe_pppoe();
    set_wan_carrier(&ctx, false, 1);
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "client1".into(),
        ..Default::default()
    };
    let host = UnpluggedHost::default();
    let (_seen, _cmd_tx, handle) =
        start_on_host(&ctx, cfg, MockBrasConfig::default(), host.clone());

    sleep(Duration::from_secs(120)).await;
    assert_eq!(
        ctx.pppoe_status().map(|s| s.state),
        Some(PppoeSessionState::WaitingForCarrier)
    );
    let reads = host.carrier_reads.load(Ordering::Relaxed);
    assert!(reads <= 5, "{reads} carrier reads in 2 min without a link");

    host.plugged.store(true, Ordering::Relaxed);
    set_wan_carrier(&ctx, true, 2);
    session_up_within(&mut sub, Duration::from_secs(5)).await;

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}

/// A configuration change while the service waits for the carrier (or the terminal) re-dials with
/// the new settings at once. It ended the wait as a failed attempt: `Reconnecting`, a failure
/// counted and the full backoff slept, so a password fixed while the WAN was dark dialled only
/// after that delay once the link came back.
#[tokio::test(start_paused = true)]
async fn a_config_change_while_waiting_for_the_carrier_is_no_failure() {
    let (ctx, bus) = create_test_context();
    let mut sub = bus.subscribe_pppoe();
    set_wan_carrier(&ctx, false, 1);
    let cfg = PppoeConfig {
        enabled: true,
        wan_iface: "eth1".into(),
        username: "old_user".into(),
        reconnect_delay_secs: 30,
        ..Default::default()
    };
    let host = UnpluggedHost::default();
    let (seen, _cmd_tx, handle) =
        start_on_host(&ctx, cfg.clone(), MockBrasConfig::default(), host.clone());
    sleep(Duration::from_secs(5)).await;
    assert_eq!(
        ctx.pppoe_status().map(|s| s.state),
        Some(PppoeSessionState::WaitingForCarrier)
    );

    ctx.update_pppoe_config(PppoeConfig {
        username: "new_user".into(),
        ..cfg
    });
    sleep(Duration::from_millis(100)).await;
    host.plugged.store(true, Ordering::Relaxed);
    set_wan_carrier(&ctx, true, 2);

    let reconnecting = timeout(Duration::from_secs(5), async {
        loop {
            match sub.recv().await.map(|e| e.event.clone()) {
                Ok(LanforgeEvent::Pppoe(PppoeEvent::SessionUp(_))) => return false,
                Ok(LanforgeEvent::Pppoe(PppoeEvent::Reconnecting { .. })) => return true,
                _ => {}
            }
        }
    })
    .await
    .expect("the session comes up within 5 s of the carrier");
    assert!(
        !reconnecting,
        "the config change counted as a failed attempt"
    );
    assert_eq!(seen.lock().unwrap().chap_names, ["new_user"]);

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let _ = timeout(Duration::from_secs(2), handle).await;
}
