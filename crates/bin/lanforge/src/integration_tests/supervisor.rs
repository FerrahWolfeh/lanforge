//! Graph supervisor behaviour through the real `ServiceRegistry`: dependency edges, loss
//! policies, conditions, admin control, retry/backoff and link conditions.
//!
//! Every test runs on virtual time (`start_paused`): sleeps and timeouts cost nothing, and a
//! test that waits for something that never happens fails at its `timeout` instead of hanging.

use std::future::pending;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::registry::ServiceRegistry;
use crate::supervisor::GraphSupervisor;
use crate::synthetic::WanService;
use lanforge_core::bus::{EventBus, LanforgeEvent, SystemEvent};
use lanforge_core::context::state::State;
use lanforge_core::context::{ConfigPatch, LanforgeContext};
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, Condition, DegradedReason, DormantReason, Edge, LanforgeService,
    LossPolicy, RestartPolicy, RuntimeClass, ServiceCommand, ServiceHandle, ServiceSpec,
};
use lanforge_types::config::ConfigDomain;
use lanforge_types::network::firewall::FirewallConfig;
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::snapshot::{InterfaceSnapshot, LinkInfo};
use lanforge_types::system::{
    PppoeSessionState, PppoeStatusResponse, ServiceAction, ServiceId, ServiceState, StateDetail,
};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn init_test_ctx() -> LanforgeContext {
    let bus = Arc::new(EventBus::new());
    LanforgeContext::new(bus, State::new(), None)
}

fn dummy_spec(id: ServiceId, deps: &'static [Edge], condition: Condition) -> ServiceSpec {
    ServiceSpec {
        id,
        display_name: id.as_str(),
        runtime: RuntimeClass::Shared,
        restart: RestartPolicy {
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(10),
            max_retries: 3,
            healthy_uptime: Duration::from_millis(50),
        },
        shutdown_timeout: Duration::from_millis(50),
        deps,
        condition,
    }
}

/// Configurable test service. It counts its starts, optionally waits on a gate, then reports
/// ready (or degraded) and serves until stopped.
#[derive(Clone)]
struct Counted {
    id: ServiceId,
    deps: &'static [Edge],
    condition: Condition,
    runs: Arc<AtomicU32>,
    /// `serve` blocks on this before reporting ready.
    gate: Option<Arc<Notify>>,
    /// After the gate opens, exit with an error instead of going ready.
    fail_at_gate: bool,
    /// Report `degraded()` instead of `ready()`.
    degraded: bool,
    /// Ignore `Stop` (never calls `run_until_stopped`), so only the supervisor's timeout ends it.
    deaf: bool,
    /// Records the id from `on_shutdown`, and again once `cleanup` ends.
    stops: Option<Arc<Mutex<Vec<ServiceId>>>>,
    /// How long `cleanup` takes.
    cleanup: Duration,
    /// How long `serve` takes to wind down once stopped; recorded in `stops` when done.
    wind_down: Duration,
}

impl Counted {
    fn new(id: ServiceId, deps: &'static [Edge]) -> Self {
        Self {
            id,
            deps,
            condition: Condition::ALWAYS,
            runs: Arc::new(AtomicU32::new(0)),
            gate: None,
            fail_at_gate: false,
            degraded: false,
            deaf: false,
            stops: None,
            cleanup: Duration::ZERO,
            wind_down: Duration::ZERO,
        }
    }

    fn runs(&self) -> u32 {
        self.runs.load(Ordering::SeqCst)
    }

    fn register(&self, registry: &mut ServiceRegistry, ctx: &LanforgeContext) {
        let template = self.clone();
        registry.register(ctx, move || template.clone());
    }
}

impl LanforgeService for Counted {
    fn spec(&self) -> ServiceSpec {
        dummy_spec(self.id, self.deps, self.condition.clone())
    }
    fn on_shutdown(&mut self) -> Result<(), CoreError> {
        if let Some(stops) = &self.stops {
            stops.lock().unwrap().push(self.id);
        }
        Ok(())
    }
}

impl AsyncService for Counted {
    async fn serve(&mut self, _ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.gate {
            gate.notified().await;
            if self.fail_at_gate {
                return Err(CoreError::Generic("settled as error".into()));
            }
        }
        if self.degraded {
            h.degraded(DegradedReason::custom("database unavailable"));
        } else {
            h.ready();
        }
        if self.deaf {
            return pending().await;
        }
        h.run_until_stopped(pending::<Result<(), CoreError>>())
            .await?;
        if !self.wind_down.is_zero() {
            sleep(self.wind_down).await;
            if let Some(stops) = &self.stops {
                stops.lock().unwrap().push(self.id);
            }
        }
        Ok(())
    }

    async fn cleanup(&mut self, _ctx: &LanforgeContext) -> Result<(), CoreError> {
        if !self.cleanup.is_zero() {
            sleep(self.cleanup).await;
            if let Some(stops) = &self.stops {
                stops.lock().unwrap().push(self.id);
            }
        }
        Ok(())
    }
}

/// Exits right away on every start: `Ok` settles it `Inactive`, an error walks the backoff and
/// retry budget.
struct Exiting {
    id: ServiceId,
    condition: Condition,
    runs: Arc<AtomicU32>,
    backoff: Duration,
    retries: u32,
    ok: bool,
}
impl LanforgeService for Exiting {
    fn spec(&self) -> ServiceSpec {
        let mut spec = dummy_spec(self.id, &[], self.condition.clone());
        spec.restart.base_backoff = self.backoff;
        spec.restart.max_backoff = self.backoff;
        spec.restart.max_retries = self.retries;
        spec
    }
}
impl AsyncService for Exiting {
    async fn serve(&mut self, _ctx: &LanforgeContext, _h: &ServiceHandle) -> Result<(), CoreError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if self.ok {
            Ok(())
        } else {
            Err(CoreError::Generic("persistent failure".into()))
        }
    }
}

fn register_exiting(
    registry: &mut ServiceRegistry,
    ctx: &LanforgeContext,
    id: ServiceId,
    condition: Condition,
    backoff: Duration,
    retries: u32,
    ok: bool,
) -> Arc<AtomicU32> {
    let runs = Arc::new(AtomicU32::new(0));
    let factory_runs = Arc::clone(&runs);
    registry.register(ctx, move || Exiting {
        id,
        condition: condition.clone(),
        runs: Arc::clone(&factory_runs),
        backoff,
        retries,
        ok,
    });
    runs
}

async fn wait_status(
    ctx: &LanforgeContext,
    id: ServiceId,
    state: ServiceState,
    detail: Option<StateDetail>,
) {
    timeout(Duration::from_secs(1), async {
        while ctx.get_service_state(id) != state || ctx.get_service_detail(id) != detail {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{id}: expected {state:?}/{detail:?}, got {:?}/{:?}",
            ctx.get_service_state(id),
            ctx.get_service_detail(id)
        )
    });
}

async fn wait_node_state(supervisor: &GraphSupervisor, id: ServiceId, state: ServiceState) {
    timeout(Duration::from_secs(1), async {
        while supervisor.status_of(id).map(|s| s.state) != Some(state) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{id}: node expected {state:?}, got {:?}",
            supervisor.status_of(id).map(|s| s.state)
        )
    });
}

async fn wait_runs(runs: &AtomicU32, at_least: u32, what: &str) {
    timeout(Duration::from_secs(1), async {
        while runs.load(Ordering::SeqCst) < at_least {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

async fn shutdown(supervisor: GraphSupervisor, ctx: &LanforgeContext) {
    timeout(
        Duration::from_secs(2),
        supervisor.shutdown(ctx, Duration::from_millis(200)),
    )
    .await
    .expect("shutdown must complete");
}

fn control(ctx: &LanforgeContext, id: ServiceId, action: ServiceAction) {
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::System(SystemEvent::ServiceControl {
            id,
            action,
        }));
}

// ---------------------------------------------------------------------------
// Service lifecycle: clean exit, retry exhaustion, self-reported state
// ---------------------------------------------------------------------------

/// A clean exit settles `Inactive` without entering the backoff loop; a persistently failing
/// service burns its retry budget, settles in `Error`, and neither takes the daemon (or its
/// healthy neighbour) down.
#[tokio::test(start_paused = true)]
async fn clean_exit_settles_and_retry_exhaustion_keeps_the_daemon() {
    let ctx = init_test_ctx();
    let mut registry = ServiceRegistry::new();
    let clean_runs = register_exiting(
        &mut registry,
        &ctx,
        ServiceId::Tftp,
        Condition::ALWAYS,
        Duration::from_millis(1),
        3,
        true,
    );
    let failing_runs = register_exiting(
        &mut registry,
        &ctx,
        ServiceId::Traffic,
        Condition::ALWAYS,
        Duration::from_millis(1),
        3,
        false,
    );
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_status(
        &ctx,
        ServiceId::Tftp,
        ServiceState::Inactive,
        Some(StateDetail::Exited),
    )
    .await;
    timeout(Duration::from_secs(2), async {
        while !matches!(
            ctx.get_service_detail(ServiceId::Traffic),
            Some(StateDetail::Failed { attempts: 3, .. })
        ) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the failing service must exhaust its retries");

    // Long after both settled: nothing keeps restarting.
    sleep(Duration::from_secs(1)).await;
    assert_eq!(
        clean_runs.load(Ordering::SeqCst),
        1,
        "no backoff loop on Ok(())"
    );
    assert_eq!(
        ctx.get_service_state(ServiceId::Tftp),
        ServiceState::Inactive
    );
    assert_eq!(
        ctx.get_service_state(ServiceId::Traffic),
        ServiceState::Error
    );
    assert_eq!(failing_runs.load(Ordering::SeqCst), 3);
    assert!(ctx.is_running(), "retry exhaustion must not end the daemon");

    shutdown(supervisor, &ctx).await;
}

/// Goes Online, then Degraded, then Online again, one step per `step` notification.
struct Flapping {
    step: Arc<Notify>,
}
impl LanforgeService for Flapping {
    fn spec(&self) -> ServiceSpec {
        dummy_spec(ServiceId::Dns, &[], Condition::ALWAYS)
    }
}
impl AsyncService for Flapping {
    async fn serve(&mut self, _ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        h.ready();
        self.step.notified().await;
        h.degraded(DegradedReason::custom("upstream down"));
        self.step.notified().await;
        h.ready();
        h.run_until_stopped(pending::<Result<(), CoreError>>())
            .await
            .map(|_| ())
    }
}

/// Dependents follow the node watch, not the context. A service's own `degraded()` after its first
/// `ready()` reached only the context (the runner synced the node on the first `ServiceReady` only),
/// and `ready()` after `degraded()` was a no-op: the node said Online while the service was
/// degraded, and a recovered service stayed Degraded.
#[tokio::test(start_paused = true)]
async fn self_reported_state_reaches_the_node_every_time() {
    let ctx = init_test_ctx();
    let step = Arc::new(Notify::new());
    let mut registry = ServiceRegistry::new();
    let s = Arc::clone(&step);
    registry.register(&ctx, move || Flapping {
        step: Arc::clone(&s),
    });
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_node_state(&supervisor, ServiceId::Dns, ServiceState::Online).await;
    step.notify_one();
    wait_node_state(&supervisor, ServiceId::Dns, ServiceState::Degraded).await;
    assert_eq!(
        ctx.get_service_state(ServiceId::Dns),
        ServiceState::Degraded
    );
    step.notify_one();
    wait_node_state(&supervisor, ServiceId::Dns, ServiceState::Online).await;
    assert_eq!(ctx.get_service_state(ServiceId::Dns), ServiceState::Online);
    assert_eq!(ctx.get_service_detail(ServiceId::Dns), None);

    shutdown(supervisor, &ctx).await;
}

// ---------------------------------------------------------------------------
// Edges: Requires / Wants / After, dormancy, shutdown order
// ---------------------------------------------------------------------------

/// `Requires` holds the dependent back (reporting what it waits for) until the dependency is
/// Online.
#[tokio::test(start_paused = true)]
async fn requires_blocks_until_online() {
    static HTTP_DEPS: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Continue)];
    let ctx = init_test_ctx();
    let gate = Arc::new(Notify::new());
    let mut db = Counted::new(ServiceId::Db, &[]);
    db.gate = Some(Arc::clone(&gate));
    let http = Counted::new(ServiceId::Http, HTTP_DEPS);
    let mut registry = ServiceRegistry::new();
    db.register(&mut registry, &ctx);
    http.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_status(
        &ctx,
        ServiceId::Http,
        ServiceState::Starting,
        Some(StateDetail::WaitingFor(ServiceId::Db)),
    )
    .await;
    assert_eq!(http.runs(), 0, "http must wait for db to be Online");

    gate.notify_one();
    wait_status(&ctx, ServiceId::Http, ServiceState::Online, None).await;
    assert_eq!(http.runs(), 1);

    shutdown(supervisor, &ctx).await;
}

/// `Wants` never blocks: the dependent starts while the wanted service is still starting.
#[tokio::test(start_paused = true)]
async fn wants_does_not_block() {
    static HTTP_DEPS: &[Edge] = &[Edge::wants(ServiceId::Db)];
    let ctx = init_test_ctx();
    let mut db = Counted::new(ServiceId::Db, &[]);
    db.gate = Some(Arc::new(Notify::new())); // never opened: db stays Starting
    let http = Counted::new(ServiceId::Http, HTTP_DEPS);
    let mut registry = ServiceRegistry::new();
    db.register(&mut registry, &ctx);
    http.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_status(&ctx, ServiceId::Http, ServiceState::Online, None).await;
    assert_eq!(ctx.get_service_state(ServiceId::Db), ServiceState::Starting);

    shutdown(supervisor, &ctx).await;
}

/// `After` waits for the other node to settle, and a failure counts as settled.
#[tokio::test(start_paused = true)]
async fn after_waits_for_settled() {
    static HTTP_DEPS: &[Edge] = &[Edge::after(ServiceId::Db)];
    let ctx = init_test_ctx();
    let gate = Arc::new(Notify::new());
    let mut db = Counted::new(ServiceId::Db, &[]);
    db.gate = Some(Arc::clone(&gate));
    db.fail_at_gate = true;
    let http = Counted::new(ServiceId::Http, HTTP_DEPS);
    let mut registry = ServiceRegistry::new();
    db.register(&mut registry, &ctx);
    http.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");

    sleep(Duration::from_millis(50)).await;
    assert_eq!(http.runs(), 0, "http must wait until db settles");

    gate.notify_one();
    wait_status(&ctx, ServiceId::Http, ServiceState::Online, None).await;
    assert_eq!(http.runs(), 1);

    shutdown(supervisor, &ctx).await;
}

/// Dormancy propagates through a chain of `Requires` edges: C -> B -> A(dormant), and none of
/// them is ever started. When A wakes, so does the chain: B and C waited only for changes to
/// their own condition, so a dependency enabled later (its own config section, an admin start)
/// left them dormant until the daemon restarted.
#[tokio::test(start_paused = true)]
async fn dormancy_propagates_transitively() {
    static A_ENABLED: AtomicBool = AtomicBool::new(false);
    static A_CONDITION: Condition = Condition {
        sections: &[ConfigDomain::Tftp],
        eval: |_| {
            if A_ENABLED.load(Ordering::SeqCst) {
                Activation::Active
            } else {
                Activation::Dormant(DormantReason::disabled("test"))
            }
        },
    };
    static B_DEPS: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Continue)];
    static C_DEPS: &[Edge] = &[Edge::requires(ServiceId::Dns, LossPolicy::Continue)];
    let ctx = init_test_ctx();
    let mut a = Counted::new(ServiceId::Db, &[]);
    a.condition = A_CONDITION.clone();
    let b = Counted::new(ServiceId::Dns, B_DEPS);
    let c = Counted::new(ServiceId::Http, C_DEPS);
    let mut registry = ServiceRegistry::new();
    a.register(&mut registry, &ctx);
    b.register(&mut registry, &ctx);
    c.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_status(
        &ctx,
        ServiceId::Dns,
        ServiceState::Inactive,
        Some(StateDetail::DependencyDormant(ServiceId::Db)),
    )
    .await;
    wait_status(
        &ctx,
        ServiceId::Http,
        ServiceState::Inactive,
        Some(StateDetail::DependencyDormant(ServiceId::Dns)),
    )
    .await;
    assert_eq!(a.runs() + b.runs() + c.runs(), 0);

    // A's own section changes: only A's condition is re-evaluated.
    A_ENABLED.store(true, Ordering::SeqCst);
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::System(SystemEvent::ConfigChanged {
            sections: ConfigDomain::Tftp.into(),
        }));
    wait_status(&ctx, ServiceId::Http, ServiceState::Online, None).await;
    assert_eq!((a.runs(), b.runs(), c.runs()), (1, 1, 1));

    shutdown(supervisor, &ctx).await;
}

/// Shutdown stops dependents before their dependencies, each within its own shutdown timeout:
/// an even share of the graph's (here 30 ms each) moved on while http was still cleaning up.
/// The service winds down in `serve` first (it was dropped as soon as shutdown was signalled).
#[tokio::test(start_paused = true)]
async fn shutdown_runs_in_reverse_dependency_order() {
    static HTTP_DEPS: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Continue)];
    let ctx = init_test_ctx();
    let stops = Arc::new(Mutex::new(Vec::new()));
    let mut db = Counted::new(ServiceId::Db, &[]);
    db.stops = Some(Arc::clone(&stops));
    let mut http = Counted::new(ServiceId::Http, HTTP_DEPS);
    http.stops = Some(Arc::clone(&stops));
    http.wind_down = Duration::from_millis(10);
    http.cleanup = Duration::from_millis(30); // both within its 50 ms shutdown timeout
    let mut registry = ServiceRegistry::new();
    db.register(&mut registry, &ctx);
    http.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");
    wait_status(&ctx, ServiceId::Http, ServiceState::Online, None).await;

    timeout(
        Duration::from_secs(2),
        supervisor.shutdown(&ctx, Duration::from_millis(60)),
    )
    .await
    .expect("shutdown must complete");

    assert_eq!(
        *stops.lock().unwrap(),
        vec![
            ServiceId::Http,
            ServiceId::Http,
            ServiceId::Http,
            ServiceId::Db
        ],
        "http winds down, stops and finishes its clean-up before db stops"
    );
}

/// Boot without a usable database: a `Degraded` node still satisfies `Requires` and `After`, so
/// its dependents come up.
#[tokio::test(start_paused = true)]
async fn boot_without_db() {
    static HTTP_DEPS: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Continue)];
    static DNS_DEPS: &[Edge] = &[Edge::after(ServiceId::Db)];
    let ctx = init_test_ctx();
    let mut db = Counted::new(ServiceId::Db, &[]);
    db.degraded = true;
    let http = Counted::new(ServiceId::Http, HTTP_DEPS);
    let dns = Counted::new(ServiceId::Dns, DNS_DEPS);
    let mut registry = ServiceRegistry::new();
    db.register(&mut registry, &ctx);
    http.register(&mut registry, &ctx);
    dns.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_status(&ctx, ServiceId::Http, ServiceState::Online, None).await;
    wait_status(&ctx, ServiceId::Dns, ServiceState::Online, None).await;
    assert_eq!(ctx.get_service_state(ServiceId::Db), ServiceState::Degraded);

    shutdown(supervisor, &ctx).await;
}

// ---------------------------------------------------------------------------
// Loss policies
// ---------------------------------------------------------------------------

/// Required dependency that is ready, flaps (exits with an error) when `flap` fires, then comes
/// back when `back` fires. The test controls the loss window instead of a timer.
struct FlappingDb {
    runs: Arc<AtomicU32>,
    flap: Arc<Notify>,
    back: Arc<Notify>,
}
impl LanforgeService for FlappingDb {
    fn spec(&self) -> ServiceSpec {
        dummy_spec(ServiceId::Db, &[], Condition::ALWAYS)
    }
}
impl AsyncService for FlappingDb {
    async fn serve(&mut self, _ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        if self.runs.fetch_add(1, Ordering::SeqCst) == 0 {
            h.ready();
            self.flap.notified().await;
            return Err(CoreError::Generic("flapped".into()));
        }
        self.back.notified().await;
        h.ready();
        h.run_until_stopped(pending::<Result<(), CoreError>>())
            .await
            .map(|_| ())
    }
}

/// Dependent that counts its starts and records the lifecycle commands it receives.
struct Dependent {
    deps: &'static [Edge],
    runs: Arc<AtomicU32>,
    commands: Arc<Mutex<Vec<ServiceCommand>>>,
}
impl LanforgeService for Dependent {
    fn spec(&self) -> ServiceSpec {
        dummy_spec(ServiceId::Http, self.deps, Condition::ALWAYS)
    }
}
impl AsyncService for Dependent {
    async fn serve(&mut self, _ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        h.ready();
        loop {
            match h.next_command().await {
                ServiceCommand::Stop | ServiceCommand::Shutdown => return Ok(()),
                cmd => self.commands.lock().unwrap().push(cmd),
            }
        }
    }
}

struct LossRig {
    ctx: LanforgeContext,
    supervisor: GraphSupervisor,
    db_runs: Arc<AtomicU32>,
    dep_runs: Arc<AtomicU32>,
    flap: Arc<Notify>,
    back: Arc<Notify>,
    commands: Arc<Mutex<Vec<ServiceCommand>>>,
}

impl LossRig {
    fn start(deps: &'static [Edge]) -> Self {
        let ctx = init_test_ctx();
        let db_runs = Arc::new(AtomicU32::new(0));
        let dep_runs = Arc::new(AtomicU32::new(0));
        let flap = Arc::new(Notify::new());
        let back = Arc::new(Notify::new());
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut registry = ServiceRegistry::new();
        let (r, f, b) = (Arc::clone(&db_runs), Arc::clone(&flap), Arc::clone(&back));
        registry.register(&ctx, move || FlappingDb {
            runs: Arc::clone(&r),
            flap: Arc::clone(&f),
            back: Arc::clone(&b),
        });
        let (r, c) = (Arc::clone(&dep_runs), Arc::clone(&commands));
        registry.register(&ctx, move || Dependent {
            deps,
            runs: Arc::clone(&r),
            commands: Arc::clone(&c),
        });
        let supervisor = registry.start(&ctx).expect("start supervisor");
        Self {
            ctx,
            supervisor,
            db_runs,
            dep_runs,
            flap,
            back,
            commands,
        }
    }

    async fn wait_command(&self, pred: fn(&ServiceCommand) -> bool, what: &str) {
        timeout(Duration::from_secs(1), async {
            while !self.commands.lock().unwrap().iter().any(pred) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }
}

/// D-1: losing a required dependency never stops or restarts the dependent, whatever its
/// `LossPolicy`; the dependent is notified, its status reflects the policy while the dependency
/// is gone, it returns to `Online` on recovery, and shutdown still completes.
#[tokio::test(start_paused = true)]
async fn no_loss_policy_restarts_the_dependent() {
    static CONTINUE: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Continue)];
    static DEGRADE: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Degrade)];
    static PAUSE: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Pause)];
    let cases: [(&'static [Edge], Option<StateDetail>); 3] = [
        (CONTINUE, None),
        (
            DEGRADE,
            Some(StateDetail::Degraded(DegradedReason::Custom("db".into()))),
        ),
        (PAUSE, Some(StateDetail::Paused(ServiceId::Db))),
    ];

    for (deps, expected_detail) in cases {
        let rig = LossRig::start(deps);
        wait_status(&rig.ctx, ServiceId::Http, ServiceState::Online, None).await;

        rig.flap.notify_one();
        rig.wait_command(
            |c| {
                matches!(
                    c,
                    ServiceCommand::DependencyLost {
                        id: ServiceId::Db,
                        ..
                    }
                )
            },
            "dependent must be notified of the loss",
        )
        .await;

        // Inside the loss window: the dependency only returns when `back` fires.
        let state = rig.ctx.get_service_state(ServiceId::Http);
        match &expected_detail {
            Some(expected) => {
                assert_eq!(state, ServiceState::Degraded, "{deps:?}");
                assert_eq!(
                    rig.ctx.get_service_detail(ServiceId::Http).as_ref(),
                    Some(expected)
                );
            }
            None => assert_eq!(
                state,
                ServiceState::Online,
                "Continue must not change the status"
            ),
        }

        rig.back.notify_one();
        rig.wait_command(
            |c| matches!(c, ServiceCommand::DependencyRestored { id: ServiceId::Db }),
            "dependent must be notified of the recovery",
        )
        .await;

        assert_eq!(
            rig.ctx.get_service_state(ServiceId::Http),
            ServiceState::Online
        );
        assert_eq!(rig.ctx.get_service_detail(ServiceId::Http), None);
        assert_eq!(
            rig.dep_runs.load(Ordering::SeqCst),
            1,
            "dependency loss must never restart the dependent"
        );
        assert!(
            rig.db_runs.load(Ordering::SeqCst) >= 2,
            "the dependency itself must have flapped"
        );

        shutdown(rig.supervisor, &rig.ctx).await;
    }
}

/// Shutdown must not hang while a dependent is paused on a dependency that never returns.
#[tokio::test(start_paused = true)]
async fn shutdown_completes_while_paused() {
    static DEPS: &[Edge] = &[Edge::requires(ServiceId::Db, LossPolicy::Pause)];
    let rig = LossRig::start(DEPS);
    wait_status(&rig.ctx, ServiceId::Http, ServiceState::Online, None).await;

    rig.flap.notify_one(); // `back` never fires
    wait_status(
        &rig.ctx,
        ServiceId::Http,
        ServiceState::Degraded,
        Some(StateDetail::Paused(ServiceId::Db)),
    )
    .await;

    shutdown(rig.supervisor, &rig.ctx).await;
}

// ---------------------------------------------------------------------------
// Admin control (D-20), live conditions (D-3)
// ---------------------------------------------------------------------------

/// `lanforge service stop|start|restart` reaches the service through the supervisor.
#[tokio::test(start_paused = true)]
async fn admin_stop_start_restart_via_service_control() {
    let ctx = init_test_ctx();
    let dns = Counted::new(ServiceId::Dns, &[]);
    let mut registry = ServiceRegistry::new();
    dns.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");
    wait_status(&ctx, ServiceId::Dns, ServiceState::Online, None).await;

    control(&ctx, ServiceId::Dns, ServiceAction::Stop);
    wait_status(
        &ctx,
        ServiceId::Dns,
        ServiceState::Inactive,
        Some(StateDetail::AdminStopped),
    )
    .await;
    assert_eq!(dns.runs(), 1);

    // Stays stopped across config changes until an explicit start.
    supervisor.reevaluate_conditions();
    sleep(Duration::from_millis(30)).await;
    assert_eq!(
        ctx.get_service_detail(ServiceId::Dns),
        Some(StateDetail::AdminStopped)
    );

    control(&ctx, ServiceId::Dns, ServiceAction::Start);
    wait_status(&ctx, ServiceId::Dns, ServiceState::Online, None).await;
    assert_eq!(dns.runs(), 2);

    control(&ctx, ServiceId::Dns, ServiceAction::Restart);
    wait_runs(&dns.runs, 3, "restart must start the service again").await;
    wait_status(&ctx, ServiceId::Dns, ServiceState::Online, None).await;

    shutdown(supervisor, &ctx).await;
}

/// A service that ignores `Stop` is cancelled after its shutdown timeout instead of hanging.
#[tokio::test(start_paused = true)]
async fn unresponsive_service_is_cancelled_on_stop() {
    let ctx = init_test_ctx();
    let mut dns = Counted::new(ServiceId::Dns, &[]);
    dns.deaf = true;
    let mut registry = ServiceRegistry::new();
    dns.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");
    wait_status(&ctx, ServiceId::Dns, ServiceState::Online, None).await;

    control(&ctx, ServiceId::Dns, ServiceAction::Stop);
    wait_status(
        &ctx,
        ServiceId::Dns,
        ServiceState::Inactive,
        Some(StateDetail::AdminStopped),
    )
    .await;

    shutdown(supervisor, &ctx).await;
}

/// A service declaring a stop warning (like PPPoE: the internet goes down).
struct Warned;
impl LanforgeService for Warned {
    fn spec(&self) -> ServiceSpec {
        dummy_spec(ServiceId::Wan, &[], Condition::ALWAYS)
    }
    fn stop_warning(&self) -> Option<&'static str> {
        Some("warned")
    }
}
impl AsyncService for Warned {
    async fn serve(&mut self, _ctx: &LanforgeContext, h: &ServiceHandle) -> Result<(), CoreError> {
        h.ready();
        h.run_until_stopped(pending::<Result<(), CoreError>>())
            .await
            .map(|_| ())
    }
}

/// D-20 stop impact: what the dry-run predicts from the registered specs is what the supervisor
/// does on the real stop. The registry must hand each spec's edges to the context, or the API
/// answers "nothing affected" for every stop.
#[tokio::test(start_paused = true)]
async fn stop_impact_predicts_what_the_stop_does() {
    static REQUIRES_IFACES: &[Edge] = &[Edge::requires(ServiceId::Interfaces, LossPolicy::Degrade)];
    static WANTS_IFACES: &[Edge] = &[Edge::wants(ServiceId::Interfaces)];
    let ctx = init_test_ctx();
    let mut registry = ServiceRegistry::new();
    Counted::new(ServiceId::Interfaces, &[]).register(&mut registry, &ctx);
    Counted::new(ServiceId::Dhcp4, REQUIRES_IFACES).register(&mut registry, &ctx);
    Counted::new(ServiceId::Dns, WANTS_IFACES).register(&mut registry, &ctx);
    registry.register(&ctx, || Warned);
    let supervisor = registry.start(&ctx).expect("start supervisor");
    for id in [
        ServiceId::Interfaces,
        ServiceId::Dhcp4,
        ServiceId::Dns,
        ServiceId::Wan,
    ] {
        wait_node_state(&supervisor, id, ServiceState::Online).await;
    }

    assert_eq!(
        ctx.stop_dependents(ServiceId::Interfaces),
        vec![(
            ServiceId::Dhcp4,
            ServiceId::Dhcp4.as_str(),
            LossPolicy::Degrade
        )]
    );

    // A service's own stop warning reaches the context through the registry too.
    assert_eq!(ctx.stop_warning(ServiceId::Dhcp4), None);
    assert_eq!(
        ctx.stop_warning(ServiceId::Wan),
        Some("warned"),
        "the registry must pass LanforgeService::stop_warning"
    );

    control(&ctx, ServiceId::Interfaces, ServiceAction::Stop);
    wait_node_state(&supervisor, ServiceId::Dhcp4, ServiceState::Degraded).await;
    // Not listed, not touched.
    assert_eq!(
        supervisor.status_of(ServiceId::Dns).map(|s| s.state),
        Some(ServiceState::Online)
    );

    shutdown(supervisor, &ctx).await;
}

/// A config change toggling a `Condition` stops/starts only that node, with no manual reload (D-3).
#[tokio::test(start_paused = true)]
async fn condition_follows_config_changes() {
    static FW_CONDITION: Condition = Condition {
        sections: &[ConfigDomain::Firewall],
        eval: |ctx| {
            if ctx.get_firewall_config().is_none_or(|c| c.enabled) {
                Activation::Active
            } else {
                Activation::Dormant(DormantReason::disabled("firewall.enabled"))
            }
        },
    };
    let ctx = init_test_ctx();
    let mut nft = Counted::new(ServiceId::Nft, &[]);
    nft.condition = FW_CONDITION.clone();
    let dns = Counted::new(ServiceId::Dns, &[]);
    let mut registry = ServiceRegistry::new();
    nft.register(&mut registry, &ctx);
    dns.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");
    wait_status(&ctx, ServiceId::Nft, ServiceState::Online, None).await;

    let disabled = FirewallConfig {
        enabled: false,
        ..FirewallConfig::default()
    };
    ctx.apply_config(ConfigPatch::new().with_firewall(disabled.clone()));
    wait_status(
        &ctx,
        ServiceId::Nft,
        ServiceState::Inactive,
        Some(StateDetail::Dormant(DormantReason::disabled(
            "firewall.enabled",
        ))),
    )
    .await;

    ctx.apply_config(ConfigPatch::new().with_firewall(FirewallConfig {
        enabled: true,
        ..disabled
    }));
    wait_status(&ctx, ServiceId::Nft, ServiceState::Online, None).await;
    assert_eq!(nft.runs(), 2);
    assert_eq!(dns.runs(), 1, "unrelated services are never touched");

    shutdown(supervisor, &ctx).await;
}

// ---------------------------------------------------------------------------
// Backoff vs. config / link changes
// ---------------------------------------------------------------------------

/// A failing service waits out its backoff: config changes to sections its `Condition` does not
/// declare must not wake it. Every `ConfigChanged` bumped one global epoch, so editing an unrelated
/// setting (e.g. adblock in the `WebUI`) made every failing service retry immediately.
#[tokio::test(start_paused = true)]
async fn unrelated_config_changes_do_not_cut_a_backoff_short() {
    static FW_ONLY: Condition = Condition {
        sections: &[ConfigDomain::Firewall],
        eval: |_| Activation::Active,
    };
    let ctx = init_test_ctx();
    let mut registry = ServiceRegistry::new();
    let runs = register_exiting(
        &mut registry,
        &ctx,
        ServiceId::Tftp,
        FW_ONLY.clone(),
        Duration::from_secs(1),
        0,
        false,
    );
    let supervisor = registry.start(&ctx).expect("start supervisor");
    wait_runs(&runs, 1, "first start").await;

    // Well inside the 1 s backoff: a burst of unrelated config changes.
    for _ in 0..10 {
        let _ = ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::ConfigChanged {
                sections: ConfigDomain::DnsAdblock.into(),
            }));
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "unrelated config changes restarted a service in backoff"
    );

    // A change to a declared section still re-evaluates (and retries) right away.
    let _ = ctx
        .bus()
        .publish(LanforgeEvent::System(SystemEvent::ConfigChanged {
            sections: ConfigDomain::Firewall.into(),
        }));
    wait_runs(&runs, 2, "a relevant config change must wake the service").await;

    shutdown(supervisor, &ctx).await;
}

// ---------------------------------------------------------------------------
// Link conditions (wait-for-iface)
// ---------------------------------------------------------------------------

fn links(generation: u64, names: &[&str]) -> InterfaceSnapshot {
    InterfaceSnapshot {
        links: names
            .iter()
            .enumerate()
            .map(|(i, name)| LinkInfo {
                ifindex: u32::try_from(i).unwrap() + 1,
                name: (*name).to_string(),
                carrier: true,
                addrs: smallvec::SmallVec::new(),
            })
            .collect(),
        generation,
    }
}

const WAITS_FOR_WAN0: Condition = Condition {
    sections: &[ConfigDomain::Interfaces],
    eval: |ctx| {
        ctx.wan_link_wait("wan0")
            .map_or(Activation::Active, Activation::Dormant)
    },
};

/// A service whose link is missing waits dormant (no attempts burnt) and starts as soon as the
/// link shows up: what the unit's `Wants=…wan0.device` did, without systemd.
#[tokio::test(start_paused = true)]
async fn link_condition_waits_then_starts_when_the_link_appears() {
    let ctx = init_test_ctx();
    ctx.set_interfaces_snapshot(links(1, &["lo", "lan0"]));
    let mut pppoe = Counted::new(ServiceId::Pppoe, &[]);
    pppoe.condition = WAITS_FOR_WAN0;
    let mut registry = ServiceRegistry::new();
    pppoe.register(&mut registry, &ctx);
    let supervisor = registry.start(&ctx).expect("start supervisor");

    wait_status(
        &ctx,
        ServiceId::Pppoe,
        ServiceState::Inactive,
        Some(StateDetail::Dormant(DormantReason::WaitingForWan(
            "wan0".to_string(),
        ))),
    )
    .await;
    assert_eq!(pppoe.runs(), 0, "no attempt without the link");

    ctx.set_interfaces_snapshot(links(2, &["lo", "lan0", "wan0"]));
    wait_status(&ctx, ServiceId::Pppoe, ServiceState::Online, None).await;
    assert_eq!(pppoe.runs(), 1);

    shutdown(supervisor, &ctx).await;
}

/// Failing service in backoff (an ISP refusing the login): links coming and going that do not
/// change its condition (`ppp0` created and dropped by its own attempts) must not cut the
/// backoff, or it would hammer the ISP.
#[tokio::test(start_paused = true)]
async fn unrelated_link_changes_do_not_cut_a_backoff() {
    let ctx = init_test_ctx();
    ctx.set_interfaces_snapshot(links(1, &["lo", "wan0"]));
    let mut registry = ServiceRegistry::new();
    let attempts = register_exiting(
        &mut registry,
        &ctx,
        ServiceId::Pppoe,
        WAITS_FOR_WAN0,
        Duration::from_secs(5),
        0,
        false,
    );
    let supervisor = registry.start(&ctx).expect("start supervisor");
    wait_runs(&attempts, 1, "first attempt").await;

    for generation in 2..12 {
        let names: &[&str] = if generation % 2 == 0 {
            &["lo", "wan0", "ppp0"]
        } else {
            &["lo", "wan0"]
        };
        ctx.set_interfaces_snapshot(links(generation, names));
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "still waiting out the 5 s backoff"
    );

    shutdown(supervisor, &ctx).await;
}

// ---------------------------------------------------------------------------
// Synthetic WAN node
// ---------------------------------------------------------------------------

/// The WAN node reports a PPPoE session that came up before it started (spawn order, a
/// supervisor restart of the node, a session taken over within milliseconds of a daemon
/// restart). It used to assume `Down` and only react to later `SessionUp` events, so the WAN
/// stayed down for as long as the session lasted.
#[tokio::test(start_paused = true)]
async fn wan_node_sees_a_session_already_up() {
    let ctx = init_test_ctx();
    ctx.update_pppoe_config(PppoeConfig {
        enabled: true,
        wan_iface: "wan0".into(),
        ..Default::default()
    });
    ctx.set_pppoe_status(Some(PppoeStatusResponse {
        enabled: true,
        state: PppoeSessionState::Connected,
        interface: Some("ppp0".into()),
        local_ip: Some(Ipv4Addr::new(100, 76, 63, 229)),
        ..Default::default()
    }));

    let mut wan = WanService::new();
    let h = ServiceHandle::new(ServiceId::Wan, ctx.clone());
    let task = {
        let ctx = ctx.clone();
        tokio::spawn(async move { wan.serve(&ctx, &h).await })
    };

    timeout(Duration::from_secs(1), async {
        while !ctx.wan_snapshot().is_up() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the WAN must be up while the PPPoE session is");
    let snap = ctx.wan_snapshot();
    assert_eq!(snap.ifname.as_deref(), Some("ppp0"));
    assert_eq!(snap.v4, Some((Ipv4Addr::new(100, 76, 63, 229), 32)));

    task.abort();
}
