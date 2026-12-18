//! Graph-based supervisor and DAG orchestration engine.

pub mod backoff;
pub mod graph;
pub mod node;
pub mod runner;

use graph::DependencyGraph;
use node::NodeHandle;
use runner::ServiceRunner;

use lanforge_core::bus::{LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::service::{
    Activation, AsyncService, Condition, LanforgeService, NodeStatus, RuntimeClass, ServiceSpec,
};
use lanforge_types::config::{ConfigDomain, DomainSet};
use lanforge_types::system::{ServiceAction, ServiceId, ServiceState};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Arc;
use std::thread::{self, JoinHandle as ThreadJoinHandle};
use std::time::Duration;
use tokio::runtime::Builder;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle as TaskJoinHandle, spawn_blocking};
use tokio::time::{Instant, timeout, timeout_at};
use tracing::{debug, info, warn};

/// Channels wiring one runner to the rest of the graph.
pub struct RunnerLinks {
    pub node: Arc<NodeHandle>,
    pub dep_rxs: HashMap<ServiceId, watch::Receiver<NodeStatus>>,
    /// Condition epoch of this node: bumped when a config section its `Condition` declares changes
    /// (or on a lagged bus / explicit re-evaluation), so it re-evaluates and leaves its backoff.
    /// A `watch` (not `Notify`) so a bump between evaluation and waiting is never lost.
    pub condition_rx: watch::Receiver<u64>,
    /// Admin `start|stop|restart` requests routed from `SystemEvent::ServiceControl`.
    pub control_rx: mpsc::Receiver<ServiceAction>,
}

/// Result of spawning a supervised service.
pub enum SpawnedService {
    Shared(TaskJoinHandle<()>),
    Dedicated(ThreadJoinHandle<()>),
}

/// Abstract runner factory decoupled from concrete service types.
pub trait SpawnableRunner: Send {
    fn id(&self) -> ServiceId;
    fn spec(&self) -> ServiceSpec;
    fn spawn(self: Box<Self>, ctx: LanforgeContext, links: RunnerLinks) -> SpawnedService;
}

/// Typed runner implementation for a concrete `(S, F)` pair.
pub struct TypedRunner<S, F>
where
    S: AsyncService + LanforgeService + 'static,
    F: Fn() -> S + Send + Sync + 'static,
{
    pub spec: ServiceSpec,
    pub factory: F,
    _marker: PhantomData<S>,
}

impl<S, F> TypedRunner<S, F>
where
    S: AsyncService + LanforgeService + 'static,
    F: Fn() -> S + Send + Sync + 'static,
{
    #[must_use]
    pub const fn new(spec: ServiceSpec, factory: F) -> Self {
        Self {
            spec,
            factory,
            _marker: PhantomData,
        }
    }
}

impl<S, F> SpawnableRunner for TypedRunner<S, F>
where
    S: AsyncService + LanforgeService + 'static,
    F: Fn() -> S + Send + Sync + 'static,
{
    fn id(&self) -> ServiceId {
        self.spec.id
    }

    fn spec(&self) -> ServiceSpec {
        self.spec.clone()
    }

    fn spawn(self: Box<Self>, ctx: LanforgeContext, links: RunnerLinks) -> SpawnedService {
        let spec = self.spec.clone();
        let registry = ctx.clone();
        let runner = ServiceRunner::new(self.spec, self.factory, ctx, links);

        match spec.runtime {
            RuntimeClass::Shared => {
                debug!(service = %spec.id, "Spawning shared service task");
                SpawnedService::Shared(tokio::spawn(runner.run()))
            }
            RuntimeClass::Dedicated {
                multi_thread,
                worker_threads,
            } => {
                let display_name = spec.display_name.to_string();
                let thread_name = format!("{display_name} worker");
                debug!(service = %spec.id, thread = %thread_name, "Spawning dedicated service runtime");

                let handle = thread::Builder::new()
                    .name(thread_name.clone())
                    .spawn(move || {
                        let mut builder = if multi_thread {
                            let mut b = Builder::new_multi_thread();
                            if let Some(workers) = worker_threads {
                                b.worker_threads(usize::from(workers));
                            }
                            b
                        } else {
                            Builder::new_current_thread()
                        };

                        let rt = builder
                            .enable_all()
                            .thread_name(thread_name)
                            .build()
                            .expect("Failed to build dedicated service runtime");
                        registry
                            .runtime()
                            .register_tokio_runtime(spec.display_name, rt.handle().clone());

                        rt.block_on(runner.run());
                    })
                    .unwrap_or_else(|e| {
                        panic!("Failed to spawn dedicated thread for {display_name}: {e}")
                    });

                SpawnedService::Dedicated(handle)
            }
        }
    }
}

/// Wakes one node's condition re-evaluation.
struct ConditionWake {
    /// Config sections the node's `Condition` declares.
    sections: DomainSet,
    tx: watch::Sender<u64>,
    condition: Condition,
    /// The condition's result at the last link change (see [`Self::bump_if_changed`]).
    last: Mutex<Activation>,
}

impl ConditionWake {
    fn bump(&self) {
        self.tx.send_modify(|epoch| *epoch += 1);
    }

    /// Bumps only when the condition's result changed. Links come and go on their own (a `PPPoE`
    /// attempt creates and drops `ppp0`), and a bump cuts a failing service's backoff short: a
    /// bump on every link change would make `PPPoE` hammer the ISP.
    fn bump_if_changed(&self, ctx: &LanforgeContext) {
        let now = self.condition.evaluate(ctx);
        let changed = {
            let mut last = self.last.lock();
            let changed = *last != now;
            *last = now;
            changed
        };
        if changed {
            self.bump();
        }
    }
}

/// Bumps the nodes whose `Condition` declares one of `changed`. Waking every node on any change
/// cut every failing service's backoff short whenever an unrelated setting was edited.
fn wake_conditions(wakes: &[ConditionWake], changed: DomainSet) {
    for wake in wakes.iter().filter(|w| w.sections.intersects(changed)) {
        wake.bump();
    }
}

/// Link changes re-evaluate the conditions that read links (`ConfigDomain::Interfaces`), waking
/// only the ones whose result changed (a link a service waits for appeared or left).
fn spawn_link_wakes(ctx: &LanforgeContext, wakes: Arc<Vec<ConditionWake>>) {
    let ctx = ctx.clone();
    let mut links = ctx.watch_interfaces();
    tokio::spawn(async move {
        let reads_links = DomainSet::from(ConfigDomain::Interfaces);
        while links.changed().await.is_ok() {
            for wake in wakes.iter().filter(|w| w.sections.intersects(reads_links)) {
                wake.bump_if_changed(&ctx);
            }
        }
    });
}

/// Central orchestrator supervising all Lanforge services in a DAG.
pub struct GraphSupervisor {
    graph: Arc<DependencyGraph>,
    nodes: HashMap<ServiceId, Arc<NodeHandle>>,
    condition_wakes: Arc<Vec<ConditionWake>>,
    shared_tasks: Vec<TaskJoinHandle<()>>,
    dedicated_threads: Vec<ThreadJoinHandle<()>>,
}

impl GraphSupervisor {
    /// Builds the dependency graph and launches all services.
    ///
    /// # Errors
    ///
    /// Returns `graph::GraphError` if DAG validation fails.
    pub fn start(
        ctx: &LanforgeContext,
        specs: Vec<ServiceSpec>,
        mut runners: HashMap<ServiceId, Box<dyn SpawnableRunner>>,
    ) -> Result<Self, graph::GraphError> {
        let graph = Arc::new(DependencyGraph::build(specs)?);
        let mut nodes = HashMap::new();
        let mut control_txs = HashMap::new();
        let mut pending_controls = HashMap::new();
        let mut condition_wakes = Vec::new();
        let mut condition_rxs = HashMap::new();

        for spec in graph.nodes() {
            let handle = Arc::new(NodeHandle::new(spec.id));
            nodes.insert(spec.id, handle);
            let (tx, rx) = watch::channel(0_u64);
            condition_rxs.insert(spec.id, rx);
            condition_wakes.push(ConditionWake {
                sections: spec
                    .condition
                    .sections
                    .iter()
                    .fold(DomainSet::empty(), |set, &d| set | DomainSet::from(d)),
                tx,
                last: Mutex::new(spec.condition.evaluate(ctx)),
                condition: spec.condition.clone(),
            });
            let (tx, rx) = mpsc::channel(8);
            control_txs.insert(spec.id, tx);
            pending_controls.insert(spec.id, rx);
        }

        let condition_wakes = Arc::new(condition_wakes);

        spawn_link_wakes(ctx, Arc::clone(&condition_wakes));

        // Routes config changes (D-3) and admin service control (D-20) into the graph.
        let mut sys_bus = ctx.bus_ref().subscribe_system();
        let wakes = Arc::clone(&condition_wakes);
        tokio::spawn(async move {
            loop {
                let event = match sys_bus.recv().await {
                    Ok(event) => event,
                    Err(RecvError::Lagged(n)) => {
                        // A missed ConfigChanged must not leave a node dormant: re-evaluate all.
                        warn!("Supervisor: system bus lagged by {n}; re-evaluating conditions");
                        wakes.iter().for_each(ConditionWake::bump);
                        continue;
                    }
                    Err(RecvError::Closed) => break,
                };
                match event.event {
                    LanforgeEvent::System(SystemEvent::ConfigChanged { sections }) => {
                        debug!(?sections, "Config changed; re-evaluating conditions");
                        wake_conditions(&wakes, sections);
                    }
                    LanforgeEvent::System(SystemEvent::ServiceControl { id, action }) => {
                        match control_txs.get(&id) {
                            Some(tx) => {
                                if tx.try_send(action).is_err() {
                                    warn!(service = %id, ?action, "Service control queue full; request dropped");
                                }
                            }
                            None => {
                                warn!(service = %id, ?action, "Service control for unknown node ignored");
                            }
                        }
                    }
                    LanforgeEvent::System(SystemEvent::Shutdown) => break,
                    _ => {}
                }
            }
        });

        let mut shared_tasks = Vec::new();
        let mut dedicated_threads = Vec::new();

        for &id in graph.topological_order() {
            let runner = runners
                .remove(&id)
                .expect("Runner missing for registered service");
            let spec = runner.spec();
            let node = Arc::clone(nodes.get(&id).expect("node created for every graph node"));

            // Build receiver map for all dependencies
            let mut dep_rxs = HashMap::new();
            for &edge in spec.deps {
                let target = edge.target;
                if let Some(target_node) = nodes.get(&target) {
                    dep_rxs.insert(target, target_node.rx.clone());
                }
            }

            let links = RunnerLinks {
                node,
                dep_rxs,
                condition_rx: condition_rxs
                    .remove(&id)
                    .expect("condition channel created for every graph node"),
                control_rx: pending_controls
                    .remove(&id)
                    .expect("control channel created for every graph node"),
            };
            match runner.spawn(ctx.clone(), links) {
                SpawnedService::Shared(task) => shared_tasks.push(task),
                SpawnedService::Dedicated(thread) => dedicated_threads.push(thread),
            }
        }

        Ok(Self {
            graph,
            nodes,
            condition_wakes,
            shared_tasks,
            dedicated_threads,
        })
    }

    /// Returns the underlying dependency graph.
    #[must_use]
    pub const fn graph(&self) -> &Arc<DependencyGraph> {
        &self.graph
    }

    /// Triggers re-evaluation of all service conditions (e.g. after config change).
    pub fn reevaluate_conditions(&self) {
        self.condition_wakes.iter().for_each(ConditionWake::bump);
    }

    /// Queries the live status of a service.
    #[must_use]
    pub fn status_of(&self, id: ServiceId) -> Option<NodeStatus> {
        self.nodes.get(&id).map(|node| node.current())
    }

    /// Returns true if all registered services have reached a settled state.
    #[must_use]
    pub fn all_settled(&self) -> bool {
        self.nodes
            .values()
            .all(|n| node::is_settled(n.current().state))
    }

    /// Performs graceful reverse-topological shutdown of all services.
    pub async fn shutdown(self, ctx: &LanforgeContext, timeout_dur: Duration) {
        info!("GraphSupervisor: Initiating graceful reverse-topological shutdown");

        // 1. Calling ctx.terminate() BEFORE broadcasting shutdown (Supervisor Rule)
        ctx.terminate();

        // Each node gets its own shutdown timeout, within `timeout_dur` for the whole graph. An
        // even share (`timeout_dur` / nodes, ~0.4 s) moved on while a dependent was still
        // cleaning up, and its dependencies shut down under it.
        let deadline = Instant::now() + timeout_dur;

        // 2. Shut down nodes in reverse topological order (dependents first)
        for id in self.graph.reverse_topological_order() {
            if let Some(node) = self.nodes.get(&id) {
                debug!(service = %id, "Signaling shutdown to service node");
                let _ = node.shutdown_tx.send(true);

                // Wait for node to reach Inactive state or timeout
                let mut status_rx = node.rx.clone();
                let wait_fut = async {
                    while status_rx.borrow().state != ServiceState::Inactive {
                        if status_rx.changed().await.is_err() {
                            break;
                        }
                    }
                };
                let budget = self
                    .graph
                    .spec_of(id)
                    .map_or(Duration::ZERO, |spec| spec.shutdown_timeout);
                let _ = timeout_at((Instant::now() + budget).min(deadline), wait_fut).await;
            }
        }

        // 3. Await all tasks and threads. A dedicated thread is joined off the runtime: a
        //    blocking join here would stall this task, and the timeout with it, for good.
        let join_fut = async {
            for task in self.shared_tasks {
                let _ = task.await;
            }
            for thread in self.dedicated_threads {
                let _ = spawn_blocking(move || thread.join()).await;
            }
        };

        if timeout(timeout_dur, join_fut).await.is_err() {
            warn!(
                "GraphSupervisor: Shutdown timed out after {}s; forcing exit",
                timeout_dur.as_secs()
            );
        } else {
            info!("GraphSupervisor: All services terminated cleanly");
        }
    }
}
