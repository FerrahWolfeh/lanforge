//! Per-service lifecycle runner task.

use crate::supervisor::RunnerLinks;
use crate::supervisor::backoff::{BackoffDecision, calculate_backoff, is_healthy};
use crate::supervisor::node::{NodeHandle, is_settled};
use futures::future::select_all;
use lanforge_core::context::LanforgeContext;
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, DegradedReason, Edge, EdgeKind, LanforgeService, LossPolicy,
    NodeStatus, ServiceCommand, ServiceHandle, ServiceSpec, StatusReport,
};
use lanforge_types::network::bind::BindErrorKind;
use lanforge_types::network::snapshot::TransportSnapshot;
use lanforge_types::system::{ServiceAction, ServiceId, ServiceState, StateDetail};
use std::borrow::Cow;
use std::collections::HashMap;
use std::future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, sleep_until};
use tracing::{debug, error, info, warn};

/// How often the supervisor samples a service's socket counters.
const HEALTH_WINDOW: Duration = Duration::from_secs(10);
/// Consecutive failing windows before the service shows `Degraded(TransportErrors)`; one
/// healthy window clears it.
const HEALTH_BAD_WINDOWS: u8 = 2;

/// Socket health of the running service, from its transport counters
/// ([`TransportSnapshot::failing_since`]).
#[derive(Default)]
struct SocketHealth {
    last: Option<TransportSnapshot>,
    bad_windows: u8,
    failing: bool,
}

impl SocketHealth {
    /// Takes one sample; returns whether `failing` changed.
    const fn sample(&mut self, now: Option<TransportSnapshot>) -> bool {
        let window_failing = match (&self.last, &now) {
            (Some(last), Some(now)) => now.failing_since(last),
            _ => false,
        };
        self.last = now;
        self.bad_windows = if window_failing {
            self.bad_windows.saturating_add(1)
        } else {
            0
        };
        let failing = self.bad_windows >= HEALTH_BAD_WINDOWS;
        let changed = failing != self.failing;
        self.failing = failing;
        changed
    }
}

/// Outcome of a wait that can be interrupted by shutdown or an admin request.
enum Wake {
    /// Re-run the lifecycle loop (condition, dependencies, start).
    Retry,
    /// The daemon is shutting down.
    Shutdown,
}

/// Why the supervisor asked a running service to stop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StopCause {
    Admin,
    Dormant,
}

/// Result of waiting for the dependencies of a node.
enum DepsOutcome {
    Ready,
    /// A required dependency is dormant: this node is dormant too, until the dependency's
    /// status (watched here, seen up to the dormant one) changes.
    Dormant(watch::Receiver<NodeStatus>),
    Interrupted(Wake),
}

/// Runner responsible for the complete lifecycle of one service.
pub struct ServiceRunner<S, F>
where
    S: AsyncService + LanforgeService + 'static,
    F: Fn() -> S + Send + Sync + 'static,
{
    pub spec: ServiceSpec,
    pub factory: F,
    pub ctx: LanforgeContext,
    pub node: Arc<NodeHandle>,
    pub dep_rxs: HashMap<ServiceId, watch::Receiver<NodeStatus>>,
    pub condition_rx: watch::Receiver<u64>,
    pub control_rx: mpsc::Receiver<ServiceAction>,
    pub shutdown_rx: watch::Receiver<bool>,
    /// Set by an admin `stop`; cleared by `start`/`restart`. Survives restarts of the loop.
    admin_stopped: bool,
}

impl<S, F> ServiceRunner<S, F>
where
    S: AsyncService + LanforgeService + 'static,
    F: Fn() -> S + Send + Sync + 'static,
{
    /// Creates a runner for `spec` wired to the graph through `links`.
    pub fn new(spec: ServiceSpec, factory: F, ctx: LanforgeContext, links: RunnerLinks) -> Self {
        let shutdown_rx = links.node.shutdown_rx.clone();
        Self {
            spec,
            factory,
            ctx,
            node: links.node,
            dep_rxs: links.dep_rxs,
            condition_rx: links.condition_rx,
            control_rx: links.control_rx,
            shutdown_rx,
            admin_stopped: false,
        }
    }

    fn is_shutting_down(&self) -> bool {
        *self.shutdown_rx.borrow() || !self.ctx.is_running()
    }

    /// Runs the supervised service loop until system shutdown.
    #[allow(clippy::too_many_lines)]
    pub async fn run(mut self) {
        let mut consecutive_failures: u32 = 0;

        loop {
            if self.is_shutting_down() {
                break;
            }

            // 0. Admin stop is sticky until an explicit start/restart (D-20).
            if self.admin_stopped {
                self.node.set_status(
                    &self.ctx,
                    ServiceState::Inactive,
                    Some(StateDetail::AdminStopped),
                );
                match self.wait_while_idle(false).await {
                    Wake::Retry => continue,
                    Wake::Shutdown => break,
                }
            }

            // 1. Condition evaluation. Mark the epoch seen *before* evaluating so a config
            //    change racing with the evaluation still wakes the wait below.
            self.condition_rx.borrow_and_update();
            if let Activation::Dormant(reason) = self.spec.condition.evaluate(&self.ctx) {
                debug!(service = %self.spec.id, reason = ?reason, "Service condition dormant");
                self.node.set_status(
                    &self.ctx,
                    ServiceState::Inactive,
                    Some(StateDetail::Dormant(reason)),
                );
                match self.wait_while_idle(true).await {
                    Wake::Retry => continue,
                    Wake::Shutdown => break,
                }
            }

            // 2. Dependency resolution
            match self.wait_for_dependencies().await {
                DepsOutcome::Ready => {}
                DepsOutcome::Dormant(mut dependency) => {
                    // The dependency waking (its own config section, an admin start) is no
                    // change to this node's condition: watched, or this node slept on.
                    let wake = tokio::select! {
                        wake = self.wait_while_idle(true) => wake,
                        Ok(()) = dependency.changed() => Wake::Retry,
                    };
                    match wake {
                        Wake::Retry => continue,
                        Wake::Shutdown => break,
                    }
                }
                DepsOutcome::Interrupted(Wake::Retry) => continue,
                DepsOutcome::Interrupted(Wake::Shutdown) => break,
            }

            // 3. Execution Phase
            self.node
                .set_status(&self.ctx, ServiceState::Starting, None);
            let start_time = Instant::now();

            let (cmd_tx, cmd_rx) = mpsc::channel(32);
            let (status_tx, mut status_rx) = watch::channel::<StatusReport>(None);
            let handle =
                ServiceHandle::with_command_channel(self.spec.id, self.ctx.clone(), cmd_rx)
                    .with_status_reporter(status_tx);

            let mut service = (self.factory)();

            debug!(service = %self.spec.id, "Initializing service");
            if let Err(init_err) = service.init(&self.ctx).await {
                error!(service = %self.spec.id, error = %init_err, "Service initialization failed");
                consecutive_failures += 1;
                match self.handle_failure(init_err, consecutive_failures).await {
                    Wake::Retry => continue,
                    Wake::Shutdown => break,
                }
            }

            debug!(service = %self.spec.id, "Serving service");
            let mut serve_fut = Box::pin(service.serve(&self.ctx, &handle));

            let mut lost_deps: Vec<(ServiceId, LossPolicy)> = Vec::new();
            // The status the supervisor imposes over the service's own report (a lost
            // dependency, failing sockets), if any.
            let mut overridden: Option<(ServiceState, Option<StateDetail>)> = None;
            let mut sockets = SocketHealth::default();
            let mut health_tick = interval(HEALTH_WINDOW);
            health_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // Last state the service reported; restored when a dependency loss clears.
            let mut reported: (ServiceState, Option<StateDetail>) = (ServiceState::Online, None);
            let mut stop_cause: Option<StopCause> = None;
            let mut stop_deadline: Option<Instant> = None;
            let mut shutdown_sent = false;
            let serve_res = loop {
                tokio::select! {
                    biased;

                    // Shutdown signal: the service winds down in `serve` (saving what it holds)
                    // within its shutdown timeout, as on an admin stop; dropping `serve` at once
                    // skipped that.
                    res = self.shutdown_rx.changed(), if !shutdown_sent => {
                        if res.is_err() || *self.shutdown_rx.borrow() {
                            shutdown_sent = true;
                            stop_deadline.get_or_insert_with(|| Instant::now() + self.spec.shutdown_timeout);
                            let _ = cmd_tx.send(ServiceCommand::Shutdown).await;
                        }
                    }

                    // A service that ignores Stop is cancelled after its shutdown timeout.
                    () = sleep_until(stop_deadline.unwrap_or_else(Instant::now)), if stop_deadline.is_some() => {
                        warn!(service = %self.spec.id, "Service did not stop within its shutdown timeout; cancelling");
                        break None;
                    }

                    Some(action) = self.control_rx.recv() => {
                        match action {
                            ServiceAction::Stop => {
                                info!(service = %self.spec.id, "Admin stop requested");
                                self.admin_stopped = true;
                                stop_cause = Some(StopCause::Admin);
                                stop_deadline.get_or_insert_with(|| Instant::now() + self.spec.shutdown_timeout);
                                let _ = cmd_tx.send(ServiceCommand::Stop).await;
                            }
                            ServiceAction::Restart => {
                                // The service decides: bounce in place (PPPoE, firewall) or return
                                // after `request_restart()` so the runner starts it again.
                                info!(service = %self.spec.id, "Admin restart requested");
                                let _ = cmd_tx.send(ServiceCommand::Restart).await;
                            }
                            ServiceAction::Start => {
                                debug!(service = %self.spec.id, "Admin start ignored: service already running");
                            }
                        }
                    }

                    // Live condition re-evaluation (D-3): a disabled service is stopped, others untouched.
                    Ok(()) = self.condition_rx.changed(), if stop_cause.is_none() => {
                        if let Activation::Dormant(reason) = self.spec.condition.evaluate(&self.ctx) {
                            info!(service = %self.spec.id, ?reason, "Condition became dormant; stopping service");
                            stop_cause = Some(StopCause::Dormant);
                            stop_deadline.get_or_insert_with(|| Instant::now() + self.spec.shutdown_timeout);
                            let _ = cmd_tx.send(ServiceCommand::Stop).await;
                        }
                    }

                    // Every state the service reports through its handle reaches the node, which
                    // dependents follow. A supervisor-imposed loss status stays in force until the
                    // loss clears, then this report is restored.
                    Ok(()) = status_rx.changed() => {
                        // Release the watch borrow before publishing: the service's next report
                        // must never wait on it.
                        let report = status_rx.borrow_and_update().clone();
                        if let Some(status) = report {
                            reported = status;
                            self.refresh_status(&lost_deps, sockets.failing, &mut overridden, &reported, true);
                        }
                    }

                    // Sockets the kernel keeps refusing degrade a service that says it is fine.
                    _ = health_tick.tick() => {
                        if sockets.sample(self.ctx.service_transport(self.spec.id)) {
                            if sockets.failing {
                                warn!(service = %self.spec.id, "Socket errors outnumber the traffic; marking the service degraded");
                            } else {
                                info!(service = %self.spec.id, "Socket errors stopped; service no longer degraded by its transport");
                            }
                            self.refresh_status(&lost_deps, sockets.failing, &mut overridden, &reported, false);
                        }
                    }

                    // Monitor Required dependencies for loss/recovery. Loss never stops or
                    // restarts the service (D-1); it only applies the edge's LossPolicy.
                    Some((target, policy, lost)) = Self::next_dependency_transition(
                        self.spec.deps,
                        &mut self.dep_rxs,
                        &lost_deps,
                    ) => {
                        // Publish the status before notifying the service, so observers never see
                        // a command the status does not reflect yet.
                        let cmd = if lost {
                            warn!(service = %self.spec.id, %target, ?policy, "Required dependency lost");
                            lost_deps.push((target, policy));
                            ServiceCommand::DependencyLost { id: target, policy }
                        } else {
                            info!(service = %self.spec.id, %target, "Required dependency restored");
                            lost_deps.retain(|&(id, _)| id != target);
                            ServiceCommand::DependencyRestored { id: target }
                        };
                        self.refresh_status(&lost_deps, sockets.failing, &mut overridden, &reported, false);
                        let _ = cmd_tx.send(cmd).await;
                    }

                    // Main service execution outcome
                    res = &mut serve_fut => {
                        break Some(res);
                    }
                }
            };

            drop(serve_fut);
            let uptime = start_time.elapsed();
            let _ = service.on_shutdown();
            let _ = service.cleanup(&self.ctx).await;

            if self.is_shutting_down() {
                break;
            }

            if is_healthy(uptime, &self.spec.restart) {
                consecutive_failures = 0;
            }

            // A supervisor-requested stop wins over whatever the service returned, including a
            // restart it requested earlier and handled in place.
            if stop_cause.is_some() {
                continue;
            }

            match serve_res {
                Some(Ok(())) if handle.is_restart_requested() => {
                    debug!(service = %self.spec.id, "Restart requested, recycling");
                }
                Some(Ok(())) => {
                    info!(service = %self.spec.id, "Service exited cleanly");
                    self.node.set_status(
                        &self.ctx,
                        ServiceState::Inactive,
                        Some(StateDetail::Exited),
                    );
                    if matches!(self.wait_while_idle(true).await, Wake::Shutdown) {
                        break;
                    }
                }
                Some(Err(err)) => {
                    error!(service = %self.spec.id, error = %err, "Service terminated with error");
                    consecutive_failures += 1;
                    if matches!(
                        self.handle_failure(err, consecutive_failures).await,
                        Wake::Shutdown
                    ) {
                        break;
                    }
                }
                // Cancelled outside of shutdown (only via the stop deadline, handled above).
                None => {}
            }
        }

        self.node
            .set_status(&self.ctx, ServiceState::Inactive, None);
    }

    /// Waits while the node is not running: until shutdown, an admin request, or (when
    /// `on_condition`) a condition epoch bump.
    async fn wait_while_idle(&mut self, on_condition: bool) -> Wake {
        loop {
            tokio::select! {
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        return Wake::Shutdown;
                    }
                }
                Ok(()) = self.condition_rx.changed(), if on_condition => return Wake::Retry,
                Some(action) = self.control_rx.recv() => {
                    if let Some(wake) = self.apply_idle_action(action) {
                        return wake;
                    }
                }
            }
        }
    }

    /// Applies an admin request received while the service is not running.
    fn apply_idle_action(&mut self, action: ServiceAction) -> Option<Wake> {
        match action {
            ServiceAction::Stop if self.admin_stopped => None,
            ServiceAction::Stop => {
                info!(service = %self.spec.id, "Admin stop requested while idle");
                self.admin_stopped = true;
                Some(Wake::Retry)
            }
            ServiceAction::Start | ServiceAction::Restart => {
                info!(service = %self.spec.id, ?action, "Admin start requested");
                self.admin_stopped = false;
                Some(Wake::Retry)
            }
        }
    }

    async fn wait_for_dependencies(&mut self) -> DepsOutcome {
        for &edge in self.spec.deps {
            let target = edge.target;
            let Some(mut rx) = self.dep_rxs.get(&target).cloned() else {
                continue;
            };
            loop {
                let status = rx.borrow_and_update().clone();
                let satisfied = match edge.kind {
                    EdgeKind::Requires => {
                        if matches!(status.state, ServiceState::Online | ServiceState::Degraded) {
                            true
                        } else if status.state == ServiceState::Inactive
                            && matches!(
                                status.detail,
                                Some(
                                    StateDetail::Dormant(_)
                                        | StateDetail::DependencyDormant(_)
                                        | StateDetail::AdminStopped
                                )
                            )
                        {
                            // Dormancy propagates transitively through Requires edges.
                            self.node.set_status(
                                &self.ctx,
                                ServiceState::Inactive,
                                Some(StateDetail::DependencyDormant(target)),
                            );
                            return DepsOutcome::Dormant(rx);
                        } else {
                            false
                        }
                    }
                    EdgeKind::After => is_settled(status.state),
                    // Advisory: non-blocking
                    EdgeKind::Wants => true,
                };
                if satisfied {
                    break;
                }

                self.node.set_status(
                    &self.ctx,
                    ServiceState::Starting,
                    Some(StateDetail::WaitingFor(target)),
                );
                tokio::select! {
                    _ = self.shutdown_rx.changed() => {
                        if *self.shutdown_rx.borrow() {
                            return DepsOutcome::Interrupted(Wake::Shutdown);
                        }
                    }
                    res = rx.changed() => {
                        if res.is_err() {
                            return DepsOutcome::Interrupted(Wake::Shutdown);
                        }
                    }
                    Some(action) = self.control_rx.recv() => {
                        if let Some(wake) = self.apply_idle_action(action) {
                            return DepsOutcome::Interrupted(wake);
                        }
                    }
                }
            }
        }

        DepsOutcome::Ready
    }

    /// Waits for the next loss or recovery transition of a `Requires` dependency.
    ///
    /// Returns `(target, policy, lost)`. Never resolves while no required dependency changes
    /// (no polling), and never resolves at all if the service has no required dependencies.
    async fn next_dependency_transition(
        deps: &'static [Edge],
        rxs: &mut HashMap<ServiceId, watch::Receiver<NodeStatus>>,
        lost_deps: &[(ServiceId, LossPolicy)],
    ) -> Option<(ServiceId, LossPolicy, bool)> {
        loop {
            for edge in deps.iter().filter(|e| e.kind == EdgeKind::Requires) {
                let Some(rx) = rxs.get_mut(&edge.target) else {
                    continue;
                };
                let up = matches!(
                    rx.borrow_and_update().state,
                    ServiceState::Online | ServiceState::Degraded
                );
                let was_lost = lost_deps.iter().any(|&(id, _)| id == edge.target);
                if up == was_lost {
                    return Some((edge.target, edge.on_loss, !up));
                }
            }

            let waiters: Vec<_> = deps
                .iter()
                .filter(|e| e.kind == EdgeKind::Requires)
                .filter_map(|e| rxs.get(&e.target).cloned())
                .map(|mut rx| Box::pin(async move { rx.changed().await }))
                .collect();
            if waiters.is_empty() {
                return future::pending().await;
            }
            // A closed sender means the dependency's node is gone; nothing more to observe.
            if select_all(waiters).await.0.is_err() {
                return future::pending().await;
            }
        }
    }

    /// Publishes what the node shows: the status the supervisor imposes (a paused or degraded
    /// dependency, then failing sockets on a service that reports `Online`) or the service's own
    /// report. Publishes only on a change (`report_changed`: the service sent a new report), so
    /// dependents are not woken by every health sample.
    fn refresh_status(
        &self,
        lost_deps: &[(ServiceId, LossPolicy)],
        sockets_failing: bool,
        overridden: &mut Option<(ServiceState, Option<StateDetail>)>,
        reported: &(ServiceState, Option<StateDetail>),
        report_changed: bool,
    ) {
        let detail = lost_deps.iter().find_map(|&(target, policy)| match policy {
            LossPolicy::Pause => Some(StateDetail::Paused(target)),
            LossPolicy::Degrade | LossPolicy::Continue => None,
        });
        let detail = detail.or_else(|| {
            lost_deps.iter().find_map(|&(target, policy)| {
                (policy == LossPolicy::Degrade).then(|| {
                    StateDetail::Degraded(DegradedReason::Custom(Cow::Owned(target.to_string())))
                })
            })
        });
        let detail = detail.or_else(|| {
            (sockets_failing && reported.0 == ServiceState::Online)
                .then_some(StateDetail::Degraded(DegradedReason::TransportErrors))
        });
        match detail {
            Some(detail) => {
                let imposed = (ServiceState::Degraded, Some(detail));
                if overridden.as_ref() != Some(&imposed) {
                    self.node
                        .set_status(&self.ctx, imposed.0, imposed.1.clone());
                    *overridden = Some(imposed);
                }
            }
            None if overridden.is_some() || report_changed => {
                self.node
                    .set_status(&self.ctx, reported.0, reported.1.clone());
                *overridden = None;
            }
            None => {}
        }
    }

    /// Publishes the failure, then waits for the backoff delay (or, once retries are
    /// exhausted, for a config change or an admin start). An admin start/restart retries now.
    async fn handle_failure(&mut self, err: CoreError, failures: u32) -> Wake {
        // A socket on an interface that is not there yet: retry as soon as a link appears
        // instead of sleeping through the backoff.
        let waits_for_link = err
            .bind_error()
            .is_some_and(|e| e.kind == BindErrorKind::NoDevice);
        let mut links = self.ctx.watch_interfaces();
        let mut known = links.borrow_and_update().clone();
        let decision = calculate_backoff(&self.spec.restart, failures);
        let (last_error, delay) = match decision {
            BackoffDecision::RetryIn(delay) => {
                warn!(
                    service = %self.spec.id,
                    delay_secs = delay.as_secs(),
                    failures,
                    "Scheduling restart after backoff delay"
                );
                (err.to_string(), Some(delay))
            }
            BackoffDecision::Exhausted => {
                error!(
                    service = %self.spec.id,
                    failures,
                    "Service retry limit exhausted; entering terminal Error state"
                );
                (format!("Retries exhausted: {err}"), None)
            }
        };
        self.node.set_status(
            &self.ctx,
            ServiceState::Error,
            Some(StateDetail::Failed {
                attempts: failures,
                last_error,
            }),
        );

        let backoff = async {
            match delay {
                Some(delay) => sleep(delay).await,
                None => future::pending().await,
            }
        };
        tokio::pin!(backoff);
        loop {
            tokio::select! {
                () = &mut backoff => return Wake::Retry,
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        return Wake::Shutdown;
                    }
                }
                Ok(()) = self.condition_rx.changed() => return Wake::Retry,
                Ok(()) = links.changed(), if waits_for_link => {
                    let now = links.borrow_and_update().clone();
                    if now.gained_link_since(&known) {
                        info!(service = %self.spec.id, "An interface appeared; retrying now");
                        return Wake::Retry;
                    }
                    known = now;
                }
                Some(action) = self.control_rx.recv() => {
                    if let Some(wake) = self.apply_idle_action(action) {
                        return wake;
                    }
                }
            }
        }
    }
}
