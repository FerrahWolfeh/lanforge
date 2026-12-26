//! First run: with no configuration file the daemon only waits to be set up.
//!
//! Nothing that touches the network is registered, not even as dormant: just the database and
//! the two interfaces setup can arrive by. Once the file is written this ends, and the normal
//! bootstrap reads it like on any other start.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use lanforge_core::bus::{EventBus, LanforgeEvent, SystemEvent};
use lanforge_core::context::LanforgeContext;
use lanforge_core::setup::PendingSetup;
#[cfg(feature = "dhcp")]
use lanforge_db::PrefixStore;
use lanforge_db::worker::DbWorker;
use lanforge_db::{LanforgeDb, LogDb};
#[cfg(feature = "dhcp")]
use lanforge_dhcp::KernelHost;
#[cfg(feature = "http")]
use lanforge_http::HttpService;
#[cfg(feature = "uds")]
use lanforge_uds::server::ControlService;
#[cfg(feature = "dhcp")]
use pnet::datalink::interfaces;
use sd_notify::{NotifyState, notify};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, interval, sleep};
use tracing::{error, info, warn};

use crate::bootstrap::Bootstrapper;
use crate::config::Config;
use crate::event_loop::ReadinessTracker;
use crate::registry::ServiceRegistry;

/// Time for the answer to the setup request to reach the client before the listeners close.
const ANSWER_GRACE: Duration = Duration::from_millis(500);

/// How the wait for setup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupOutcome {
    /// The configuration file is there: start normally.
    Configured,
    /// The daemon was told to stop.
    Stopped,
}

/// Whether the machine is not set up: the configuration file does not exist.
///
/// A file that is there but cannot be read or parsed is a configured machine with a problem.
#[must_use]
pub fn is_needed(cfg: &Config) -> bool {
    // Only the command line can ask for a start on defaults: without a file nothing else is set.
    !cfg.system.auto_provision
        && fs::symlink_metadata(&cfg.config_path).is_err_and(|e| e.kind() == ErrorKind::NotFound)
}

/// Takes our IPv6 address off the ports when the database it belonged to is gone too. Setup would
/// take it for the system's own, and leave IPv6 to a client that does not exist.
#[cfg(feature = "dhcp")]
async fn remove_leftover_prefix(db: &LanforgeDb) {
    if !db.load_delegation().is_ok_and(|r| r.lease.is_none()) {
        return;
    }
    for port in interfaces() {
        match KernelHost.ensure(port.index, None).await {
            Ok(0) => {}
            Ok(_) => info!(port = %port.name, "Removed the IPv6 prefix of an earlier installation"),
            Err(e) => warn!("Could not check {} for an old IPv6 prefix: {e}", port.name),
        }
    }
}

/// Waits until setup writes the configuration file or the daemon is stopped.
///
/// # Errors
/// The signal handlers or the services cannot be started.
pub async fn run(cfg: &Config, db: &Arc<LanforgeDb>, log_db: &Arc<LogDb>) -> Result<SetupOutcome> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    warn!(
        "Not set up yet: '{}' does not exist. No network service runs. \
         Run `sudo lanforge setup` on this machine.",
        cfg.config_path
    );

    // The devices of a machine that only lost its file: the database worker saves the whole
    // table when it stops, and an empty one would erase the observed ones.
    let table = Bootstrapper::load_device_table(db, log_db);
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), table, None);
    ctx.set_config_path(Path::new(&cfg.config_path));
    ctx.set_config_writable(cfg.config_writable);
    ctx.set_status(cfg.to_system_status());
    if Bootstrapper::is_recovery(cfg, db) {
        error!("The database could not be opened: fix it and restart, setup is refused until then");
        ctx.set_recovery_mode(true);
    }
    let pending = Arc::new(PendingSetup::default());
    ctx.provide_shared(Arc::clone(&pending));

    #[cfg(feature = "dhcp")]
    remove_leftover_prefix(db).await;

    let mut events = ctx.bus_ref().subscribe_system();
    let registry = services(cfg, &ctx, db, log_db);
    let expected = registry.registered_ids();
    let supervisor = registry.start(&ctx)?;
    let mut readiness = ReadinessTracker::new(&ctx, expected, Instant::now());
    let mut tick = interval(Duration::from_secs(1));

    let outcome = loop {
        tokio::select! {
            () = pending.finished() => break SetupOutcome::Configured,
            _ = sigterm.recv() => break SetupOutcome::Stopped,
            _ = sigint.recv() => break SetupOutcome::Stopped,
            _ = tick.tick(), if !readiness.system_ready_sent() => readiness.check_pending(),
            event = events.recv() => match event {
                Ok(event) => match event.event {
                    LanforgeEvent::System(SystemEvent::ServiceReady { id }) => {
                        readiness.on_service_ready(id);
                    }
                    LanforgeEvent::System(SystemEvent::SystemReady) => {
                        let _ = notify(&[NotifyState::Status(
                            "Waiting for setup: run `sudo lanforge setup`",
                        )]);
                    }
                    _ => {}
                },
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break SetupOutcome::Stopped,
            },
        }
    };
    if outcome == SetupOutcome::Configured {
        info!("Setup finished; starting the configured services");
        sleep(ANSWER_GRACE).await;
    }
    supervisor.shutdown(&ctx, Duration::from_secs(10)).await;
    Ok(outcome)
}

fn services(
    cfg: &Config,
    phase: &LanforgeContext,
    db: &Arc<LanforgeDb>,
    log_db: &Arc<LogDb>,
) -> ServiceRegistry {
    let mut registry = ServiceRegistry::new();
    let (ctx, db, log_db) = (phase.clone(), Arc::clone(db), Arc::clone(log_db));
    let database = cfg.database.clone();
    #[cfg(feature = "uds")]
    let api = Arc::new(cfg.to_api_config());
    #[cfg(feature = "http")]
    let http = Arc::new(cfg.to_http_config());
    crate::spawn_services!(registry, phase, {
        async [ctx, database, db, log_db] => DbWorker::new(database, ctx, db, log_db),
        #[cfg(feature = "uds")]
        async [ctx, api] => ControlService::new(api, ctx),
        #[cfg(feature = "http")]
        async [ctx, http, db, log_db] => HttpService::new(http, ctx, Arc::new(db.redb().clone()), log_db),
    });
    registry
}
