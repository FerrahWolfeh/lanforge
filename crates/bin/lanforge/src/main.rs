//! `lanforge` — Central network identity manager (IPv6/IPv4).
#![allow(
    unused_crate_dependencies,
    reason = "binary target uses dependencies via library target"
)]
#![warn(clippy::all, clippy::pedantic, clippy::nursery)]
#![allow(
    clippy::missing_docs_in_private_items,
    clippy::module_name_repetitions,
    clippy::similar_names
)]

use anyhow::Result;
use clap::Parser;
use lanforge::app::Daemon;
use lanforge::bootstrap::Bootstrapper;
use lanforge::config::{CliArgs, Config};
use lanforge::logging;
use lanforge::restore;
use lanforge::setup_phase::{self, SetupOutcome};
#[cfg(feature = "pppoe")]
use lanforge_pppoe::kernel::store;
#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
use lanforge_transport::sys::{malloc_trim, pin_malloc_mmap_threshold};
#[cfg(feature = "ring")]
use rustls::crypto::ring;
use sd_notify::{NotifyState, notify};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, process};
use tokio::runtime::{Builder, Handle};
#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
use tokio::task::spawn_blocking;
#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
use tokio::time::MissedTickBehavior;
use tokio::time::interval;
use tracing::{info, warn};
use tracing_subscriber::util::SubscriberInitExt;

#[cfg(all(feature = "jemalloc", not(feature = "hotpath-alloc")))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Programmatic hotpath initialization does not install an allocator.
#[cfg(feature = "hotpath-alloc")]
#[global_allocator]
static ALLOC: hotpath::CountingAllocator = hotpath::CountingAllocator::new();

/// glibc's initial mmap threshold; blocks above it (an Argon2id hash, analytics buffers) go to
/// mmap and return to the kernel when freed.
#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
const MALLOC_MMAP_THRESHOLD: i32 = 128 * 1024;

/// How often freed heap pages go back to the kernel. A `WebUI` session of logins and analytics
/// left ~13 MB freed but held in the arenas of the threads that did the work.
#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
const MALLOC_TRIM_EVERY: Duration = Duration::from_secs(60);

fn main() -> Result<()> {
    #[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
    if !pin_malloc_mmap_threshold(MALLOC_MMAP_THRESHOLD) {
        eprintln!(
            "⚠️ Could not pin the malloc mmap threshold; large freed blocks may stay resident"
        );
    }
    let cli = CliArgs::parse();
    if let Some(file) = cli.restore.as_deref() {
        // Offline restore: no runtime, no services, no database left open.
        return match restore::run(&cli, file) {
            Ok(done) => {
                println!("{done}");
                Ok(())
            }
            Err(e) => {
                eprintln!("❌ Restore failed: {e:#}");
                process::exit(1);
            }
        };
    }
    // systemd's start timeout runs from exec: the readiness deadline counts from here too.
    let started = Instant::now();
    let rt = Builder::new_multi_thread()
        .enable_all()
        .thread_name("Async Worker")
        .build()?;

    let res = rt.block_on(async_main(started));

    if let Err(e) = res {
        eprintln!("❌ Fatal error: {e:#}");
        process::exit(1);
    }
    process::exit(0);
}

async fn async_main(started: Instant) -> Result<()> {
    // 0. Initialize Crypto Provider (Rustls 0.23+ requirement)
    #[cfg(feature = "ring")]
    let _ = ring::default_provider().install_default();
    #[cfg(all(feature = "aws-lc", not(feature = "ring")))]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // 1. Setup Logging
    let (subscriber, log_levels, rust_log_error) =
        logging::subscriber(env::var("RUST_LOG").ok().as_deref());
    subscriber.init();
    if let Some(e) = rust_log_error {
        warn!("{e}");
    }

    // 1.0.1 The PPPoE session a restart left in the fd store (before any child process could
    // inherit its descriptors).
    #[cfg(feature = "pppoe")]
    store::adopt_inherited();

    // 1.1 Setup Profiling
    #[cfg(feature = "hotpath")]
    let _hotpath = {
        let guard = hotpath::HotpathGuardBuilder::new("lanforged").build();
        hotpath::tokio_runtime!();
        guard
    };

    // 1.1.1 Return freed heap pages to the kernel now and then.
    #[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
    tokio::spawn(async {
        let mut every = interval(MALLOC_TRIM_EVERY);
        every.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            // It locks every arena in turn; keep it off the async workers.
            let _ = spawn_blocking(malloc_trim).await;
        }
    });

    // 1.2 Setup Systemd Watchdog ping
    if let Ok(usec_str) = env::var("WATCHDOG_USEC")
        && let Ok(usec) = usec_str.parse::<u64>()
    {
        let interval_ms = (usec / 1000) / 2;
        if interval_ms > 0 {
            tokio::spawn(async move {
                let mut interval = interval(Duration::from_millis(interval_ms));
                loop {
                    interval.tick().await;
                    let _ = notify(&[NotifyState::Watchdog]);
                }
            });
            info!("Systemd watchdog enabled with interval {interval_ms}ms");
        }
    }

    // 2. Run Bootstrap
    let mut cfg = Config::load();
    Bootstrapper::check_privileges(&cfg)?;
    let (db, log_db) = Bootstrapper::open_databases(&cfg)?;
    let (db, log_db) = (Arc::new(db), Arc::new(log_db));
    let mut started = started;
    if setup_phase::is_needed(&cfg) {
        match setup_phase::run(&cfg, &db, &log_db).await? {
            SetupOutcome::Configured => {
                cfg = Config::load();
                started = Instant::now();
            }
            SetupOutcome::Stopped => return Ok(()),
        }
    }
    let (bootstrap, ctx) = Bootstrapper::run(cfg, db, log_db, log_levels).await?;
    ctx.runtime()
        .register_tokio_runtime("Main", Handle::current());

    // 3. Initialize and run Daemon
    let daemon = Daemon::new(bootstrap, ctx, started.into());
    daemon.run().await
}

#[cfg(all(test, feature = "hotpath-alloc"))]
mod profiling_tests;
