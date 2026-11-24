//! Service control: the D-20 stop-impact dry-run (the serving services that `Require` the target)
//! and the refusal to stop the control socket.

use std::sync::Arc;

use crate::ClientContext;
use lanforge_api::api::{Response, StopOutcome};
use lanforge_core::bus::EventBus;
use lanforge_core::bus::{LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::service::{Edge, LossPolicy};
use lanforge_types::system::{ServiceAction, ServiceId, ServiceState};

static DEGRADES: &[Edge] = &[Edge::requires(ServiceId::Interfaces, LossPolicy::Degrade)];
static CONTINUES: &[Edge] = &[
    Edge::requires(ServiceId::Interfaces, LossPolicy::Continue),
    Edge::wants(ServiceId::Wan),
];
static PAUSES: &[Edge] = &[Edge::requires(ServiceId::Interfaces, LossPolicy::Pause)];
static WANTS_ONLY: &[Edge] = &[
    Edge::wants(ServiceId::Interfaces),
    Edge::after(ServiceId::Db),
];

fn ctx() -> LanforgeContext {
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    for (id, name, deps, state) in [
        (
            ServiceId::Interfaces,
            "Interfaces",
            &[][..],
            ServiceState::Online,
        ),
        (
            ServiceId::Dhcp4,
            "DHCPv4 Server",
            DEGRADES,
            ServiceState::Online,
        ),
        (
            ServiceId::Ra,
            "Router Advertisements",
            CONTINUES,
            ServiceState::Degraded,
        ),
        (ServiceId::Traffic, "Traffic", PAUSES, ServiceState::Online),
        // Dormant: nothing to affect.
        (
            ServiceId::Tftp,
            "TFTP Server",
            DEGRADES,
            ServiceState::Inactive,
        ),
        // Only Wants/After: losing it changes nothing in DNS.
        (ServiceId::Dns, "DNS", WANTS_ONLY, ServiceState::Online),
    ] {
        ctx.register_service(id, name, deps, None);
        ctx.set_service_state(id, state);
    }
    ctx
}

#[tokio::test]
async fn stop_impact_lists_serving_dependents_that_require_the_service() {
    let client = ClientContext::new(ctx());
    let Response::ServiceStopImpact(impact) =
        client.handle_service_stop_impact("interfaces".into()).await
    else {
        panic!("expected a stop impact");
    };
    assert_eq!(impact.id, ServiceId::Interfaces);
    let got: Vec<(ServiceId, StopOutcome)> =
        impact.affected.iter().map(|e| (e.id, e.outcome)).collect();
    let mut want = vec![
        (ServiceId::Dhcp4, StopOutcome::Degraded),
        (ServiceId::Ra, StopOutcome::KeepsRunning),
        (ServiceId::Traffic, StopOutcome::Paused),
    ];
    want.sort_by_key(|(id, _)| id.as_str());
    assert_eq!(got, want);
    assert!(impact.affected.iter().any(|e| e.name == "DHCPv4 Server"));

    // A leaf nothing requires has no impact; an unknown id is a client error.
    let Response::ServiceStopImpact(impact) = client.handle_service_stop_impact("dns".into()).await
    else {
        panic!("expected a stop impact");
    };
    assert!(impact.affected.is_empty());
    assert!(matches!(
        client
            .handle_service_stop_impact("no-such-service".into())
            .await,
        Response::Rejected { .. }
    ));
}

/// Stopping `PPPoE` takes the internet down although nothing `Requires` it: the warning its
/// service declares comes with the dry-run while it serves, and not when it is not running.
#[tokio::test]
async fn stop_impact_carries_the_service_warning_while_it_serves() {
    const WARNING: &str = "the internet goes down";
    let ctx = ctx();
    ctx.register_service(ServiceId::Pppoe, "PPPoE Client", &[], Some(WARNING));
    ctx.set_service_state(ServiceId::Pppoe, ServiceState::Online);
    let client = ClientContext::new(ctx.clone());
    let Response::ServiceStopImpact(impact) =
        client.handle_service_stop_impact("pppoe".into()).await
    else {
        panic!("expected a stop impact");
    };
    assert!(impact.affected.is_empty());
    assert_eq!(impact.warning.as_deref(), Some(WARNING));

    ctx.set_service_state(ServiceId::Pppoe, ServiceState::Inactive);
    let Response::ServiceStopImpact(impact) =
        client.handle_service_stop_impact("pppoe".into()).await
    else {
        panic!("expected a stop impact");
    };
    assert_eq!(impact.warning, None);
}

/// The control socket is the recovery path (D-11): a `stop` of it is refused (4xx) and never
/// reaches the supervisor, while a restart and other services' stops go through.
#[tokio::test]
async fn service_control_refuses_stopping_the_control_socket() {
    let client = ClientContext::new(ctx());
    let mut sys_rx = client.ctx.bus().subscribe_system();

    for id in ["control", "uds"] {
        let resp = client
            .handle_service_control(id.to_string(), ServiceAction::Stop)
            .await;
        assert!(
            matches!(resp, Response::Rejected { .. }),
            "stop {id}: {resp:?}"
        );
    }
    assert!(sys_rx.try_recv().is_err(), "a refused stop reached the bus");

    for (id, action, target) in [
        ("control", ServiceAction::Restart, ServiceId::Uds),
        ("tftp", ServiceAction::Stop, ServiceId::Tftp),
    ] {
        let resp = client.handle_service_control(id.to_string(), action).await;
        assert!(
            matches!(resp, Response::Success(_)),
            "{action:?} {id}: {resp:?}"
        );
        let event = sys_rx.try_recv().expect("control event published");
        assert!(
            matches!(
                event.event,
                LanforgeEvent::System(SystemEvent::ServiceControl { id, action: a })
                    if id == target && a == action
            ),
            "unexpected event: {:?}",
            event.event
        );
    }

    let resp = client
        .handle_service_control("nope".to_string(), ServiceAction::Stop)
        .await;
    assert!(
        matches!(resp, Response::Rejected { .. }),
        "bad id: {resp:?}"
    );
}
