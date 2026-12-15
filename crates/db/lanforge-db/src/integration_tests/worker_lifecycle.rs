use lanforge_core::context::ConfigPatch;
use lanforge_types::network::dhcp::DhcpOptionsConfig;
use lanforge_types::network::dns::adblock::RewriteRule;
use std::fs;
use std::iter;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use crate::config::DatabaseConfig;
use crate::{DbWorker, DeviceStore, LanforgeDb, LogDb, Stores};
use lanforge_core::bus::{EventBus, LanforgeEvent, SharedEvent, StorageEvent, SystemEvent};
use lanforge_core::context::state::State;
use lanforge_core::context::{LanforgeContext, StorageHandle};
use lanforge_core::error::CoreError;
use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
use lanforge_types::device::{Device, DeviceClass, DeviceStatus, IPv4State, IPv6State, Origin};
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::network::dhcp::Dhcpv4Pool;
use lanforge_types::network::dns::DnsRecordType;
use lanforge_types::network::dns::adblock::RewriteAnswer;
use lanforge_types::network::firewall::FirewallConfig;
use lanforge_types::system::ServiceId;
use lanforge_types::update::{CliHostUpdate, DeviceUpdate, FieldUpdate, V6LeaseUpdate};
use tempfile::tempdir;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

fn create_test_context() -> (LanforgeContext, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    let state = State::new();
    let ctx = LanforgeContext::new(Arc::clone(&bus), state, None);
    (ctx, bus)
}

async fn spawn_worker(
    cfg: DatabaseConfig,
    ctx: &LanforgeContext,
    db: Arc<LanforgeDb>,
    log_db: Arc<LogDb>,
) -> (JoinHandle<Result<(), CoreError>>, StorageHandle) {
    let mut worker = DbWorker::new(cfg, ctx.clone(), db, log_db);
    worker.init(ctx).await.expect("init failed");

    let ctx_clone = ctx.clone();
    let h = ServiceHandle::new(ServiceId::Db, ctx_clone.clone());
    let handle = tokio::spawn(async move { worker.serve(&ctx_clone, &h).await });
    timeout(Duration::from_secs(1), ctx.wait_for_service(ServiceId::Db))
        .await
        .expect("db worker must become Online")
        .expect("wait aborted");

    let storage = ctx.storage_handle().expect("storage handle present");
    let _ = storage
        .call(|s: &Stores| s.db.is_provisioned())
        .await
        .expect("worker ready");
    (handle, storage)
}

async fn shutdown_worker(bus: &EventBus, handle: JoinHandle<Result<(), CoreError>>) {
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::Shutdown));
    let res = timeout(Duration::from_secs(1), handle)
        .await
        .expect("worker shutdown timed out")
        .expect("worker task panicked");
    assert!(res.is_ok(), "worker failed: {res:?}");
}

async fn wait_for_db_write(storage_rx: &mut broadcast::Receiver<SharedEvent>, min_devices: usize) {
    timeout(Duration::from_secs(1), async {
        loop {
            match storage_rx.recv().await {
                Ok(timed) => {
                    if let LanforgeEvent::Storage(StorageEvent::DbWrite { devices }) = timed.event
                        && devices >= min_devices
                    {
                        break;
                    }
                }
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => panic!("storage event bus closed before DbWrite"),
            }
        }
    })
    .await
    .expect("timed out waiting for DbWrite");
}

#[tokio::test(start_paused = true)]
async fn test_db_worker_batches_and_flushes_devices() {
    let (ctx, bus) = create_test_context();

    let db = Arc::new(LanforgeDb::open_in_memory().unwrap());
    let log_db = Arc::new(LogDb::open_in_memory());

    let cfg = DatabaseConfig {
        flush_interval: 1,
        ..DatabaseConfig::default()
    };

    let (handle, _storage) = spawn_worker(cfg, &ctx, Arc::clone(&db), log_db).await;

    // Add 3 devices via real context state updates
    for i in 1..=3u8 {
        let mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, i]);
        let ip = Ipv4Addr::new(192, 168, 1, 10 + i);
        let _ = ctx.apply(DeviceUpdate::ArpSeen {
            mac,
            ip,
            is_active: true,
        });
        let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
            mac,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::Set(format!("host-{i}")),
                ..CliHostUpdate::default()
            }),
        });
    }

    assert_eq!(ctx.with_state(|s| s.devices.len()), 3);

    timeout(Duration::from_secs(3), async {
        while ctx.db_metrics().devices_written.load(Ordering::Relaxed) < 3 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("worker did not persist the device batch");

    shutdown_worker(&bus, handle).await;

    // Verify atomic metrics
    let metrics = ctx.db_metrics();
    assert!(metrics.devices_written.load(Ordering::Relaxed) >= 3);

    // Verify devices exist in redb
    let saved_devices = db.load_all_devices().expect("load devices");
    assert_eq!(saved_devices.len(), 3);
    for i in 1..=3u8 {
        let mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, i]);
        assert!(
            saved_devices
                .iter()
                .any(|d| d.mac == mac && d.display_hostname() == format!("host-{i}"))
        );
    }
}

#[tokio::test]
async fn test_db_worker_purges_device_immediately() {
    let (ctx, bus) = create_test_context();

    let db = Arc::new(LanforgeDb::open_in_memory().unwrap());
    let log_db = Arc::new(LogDb::open_in_memory());

    let cfg = DatabaseConfig {
        flush_interval: 60, // long interval to prove purge flushes immediately
        ..DatabaseConfig::default()
    };

    let (handle, _storage) = spawn_worker(cfg, &ctx, Arc::clone(&db), log_db).await;

    // 1. Add device
    let mac = MacAddr([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    let ip = Ipv4Addr::new(192, 168, 1, 99);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac,
        ip,
        is_active: true,
    });
    let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
        mac,
        hostname: "to-be-purged".into(),
    });

    // Send TableDirty to flush it and assert it is persisted before purging
    let mut storage_rx = bus.subscribe_storage();
    let _ = bus.publish(LanforgeEvent::Storage(StorageEvent::TableDirty));
    wait_for_db_write(&mut storage_rx, 1).await;
    assert!(
        db.load_all_devices()
            .expect("load devices")
            .iter()
            .any(|d| d.mac == mac),
        "device must be persisted before HostRemoved"
    );

    // Purge the device (DeviceEvent::Purged causes immediate flush)
    let _ = ctx.apply(DeviceUpdate::HostRemoved { mac });
    wait_for_db_write(&mut storage_rx, 1).await;

    // Verify it is purged from redb
    let remaining = db.load_all_devices().expect("load devices");
    assert!(!remaining.iter().any(|d| d.mac == mac));

    shutdown_worker(&bus, handle).await;
}

#[tokio::test]
async fn test_db_worker_full_persistence_and_bootstrap_roundtrip() {
    let dir = tempdir().expect("tempdir");
    let config_db_file = dir.path().join("config.redb");
    let runtime_db_file = dir.path().join("runtime.redb");

    let cfg = DatabaseConfig {
        config_path: config_db_file.to_string_lossy().to_string(),
        runtime_path: runtime_db_file.to_string_lossy().to_string(),
        flush_interval: 60,
        ..DatabaseConfig::default()
    };

    let mac1 = MacAddr([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    let mac2 = MacAddr([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

    // === RUN 1: System Online, state updates and configurations applied ===
    {
        let (ctx, bus) = create_test_context();
        let db = Arc::new(LanforgeDb::open(&cfg).expect("open redb"));
        let log_db = Arc::new(LogDb::open(&cfg.runtime_path).expect("open logdb"));

        let (handle, _storage) = spawn_worker(cfg.clone(), &ctx, Arc::clone(&db), log_db).await;

        // 1. Add 2 devices
        let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
            mac: mac1,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::from(Some("nas.lan".to_string())),
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::from(Some(Ipv4Addr::new(192, 168, 1, 50))),
                v6_suffix: FieldUpdate::NoChange,
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                dns_fallback: FieldUpdate::NoChange,
                class: FieldUpdate::NoChange,
            }),
        });

        let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
            mac: mac2,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::from(Some("printer.lan".to_string())),
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::NoChange,
                v6_suffix: FieldUpdate::NoChange,
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                dns_fallback: FieldUpdate::NoChange,
                class: FieldUpdate::NoChange,
            }),
        });

        // A static host is a MAC and a name: its leases, class and DUID are state and must
        // survive the restart (they were dropped: only the reservation was stored).
        let _ = ctx.apply(DeviceUpdate::V4LeaseGranted {
            mac: mac2,
            ip: Ipv4Addr::new(192, 168, 1, 60),
            expires: SystemTime::now() + Duration::from_hours(12),
        });
        let _ = ctx.apply(DeviceUpdate::V6LeaseGranted(Box::new(V6LeaseUpdate {
            mac: Some(mac1),
            duid: Duid::new(vec![0, 3, 0, 1, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60]),
            iaid: 1,
            ips: iter::once("fd00::50".parse().unwrap()).collect(),
            expires: SystemTime::now() + Duration::from_hours(12),
        })));
        let _ = ctx.apply(DeviceUpdate::CliHostUpdated {
            mac: mac1,
            update: Box::new(CliHostUpdate {
                hostname: FieldUpdate::NoChange,
                duid: FieldUpdate::NoChange,
                v4_static: FieldUpdate::NoChange,
                v6_suffix: FieldUpdate::NoChange,
                origin: Origin::Static,
                boot_file: FieldUpdate::NoChange,
                dns_fallback: FieldUpdate::NoChange,
                class: FieldUpdate::Set(DeviceClass::Printer),
            }),
        });

        // Signal table dirty to persist both devices and wait for DbWrite
        let mut storage_rx = bus.subscribe_storage();
        let _ = bus.publish(LanforgeEvent::Storage(StorageEvent::TableDirty));
        wait_for_db_write(&mut storage_rx, 2).await;

        shutdown_worker(&bus, handle).await;
    }

    // === RUN 2: Router Reboot Simulation, hydration from persistent redb ===
    {
        let db = LanforgeDb::open(&cfg).expect("re-open redb");

        // 1. Verify devices persisted and hydrated as Offline on boot
        let restored_state = db.load_table().expect("load_table");
        assert_eq!(restored_state.devices.len(), 2);

        let dev1 = restored_state.devices.get(&mac1).expect("mac1 restored");
        assert_eq!(dev1.display_hostname(), "nas.lan");
        assert_eq!(dev1.primary_v4(), Some(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(
            dev1.status,
            DeviceStatus::Offline,
            "Rebooted devices must initialize as Offline"
        );

        assert_eq!(dev1.class, DeviceClass::Printer);
        assert!(dev1.duid.is_some());
        assert!(
            dev1.v6
                .iter()
                .any(|s| matches!(s, IPv6State::Dynamic(l) if l.ip == "fd00::50".parse::<Ipv6Addr>().unwrap())),
            "the DHCPv6 lease of a static host survives: {:?}",
            dev1.v6
        );

        let dev2 = restored_state.devices.get(&mac2).expect("mac2 restored");
        assert_eq!(dev2.display_hostname(), "printer.lan");
        assert_eq!(dev2.origin, Origin::Static);
        assert!(
            matches!(&dev2.v4, IPv4State::Dynamic(l) if l.ip == Ipv4Addr::new(192, 168, 1, 60)),
            "the lease of a static host without a fixed address survives: {:?}",
            dev2.v4
        );
        assert_eq!(dev2.status, DeviceStatus::Offline);
    }
}

#[tokio::test]
async fn test_db_worker_service_control_and_restart_resilience() {
    let (ctx, bus) = create_test_context();

    let db = Arc::new(LanforgeDb::open_in_memory().unwrap());
    let log_db = Arc::new(LogDb::open_in_memory());

    let cfg = DatabaseConfig {
        flush_interval: 10,
        ..DatabaseConfig::default()
    };

    let mut worker = DbWorker::new(cfg, ctx.clone(), Arc::clone(&db), log_db);
    worker.init(&ctx).await.unwrap();

    let ctx_clone = ctx.clone();
    // Run 1 receives commands from the supervisor, as an admin `lanforge service restart db` does.
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (run1_done_tx, run1_done_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let h1 = ServiceHandle::with_command_channel(ServiceId::Db, ctx_clone.clone(), cmd_rx);
        // Run 1
        worker.serve(&ctx_clone, &h1).await.unwrap();
        assert!(
            h1.is_restart_requested(),
            "restart must be requested before serve returns"
        );
        let _ = run1_done_tx.send(());
        let h2 = ServiceHandle::new(ServiceId::Db, ctx_clone.clone());
        // Run 2 (Supervisor re-invokes serve on same worker instance)
        worker.serve(&ctx_clone, &h2).await
    });

    // Barrier 1: ensure Run 1 is active and subscribed
    let storage = ctx.storage_handle().expect("storage handle present");
    let _ = storage
        .call(|s: &Stores| s.db.is_provisioned())
        .await
        .unwrap();

    // 1. Issue a restart command and wait for Run 1 to exit
    cmd_tx
        .send(ServiceCommand::Restart)
        .await
        .expect("worker alive");
    timeout(Duration::from_secs(1), run1_done_rx)
        .await
        .expect("run 1 did not exit")
        .expect("run 1 channel dropped");

    // Barrier 2: wait for Run 2 to install its fresh storage handle and answer queries
    let res = timeout(Duration::from_secs(1), async {
        loop {
            if let Some(storage2) = ctx.storage_handle()
                && let Ok(provisioned) = storage2.call(|s: &Stores| s.db.is_provisioned()).await
            {
                return provisioned;
            }
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("Run 2 storage handle did not become ready");
    assert!(!res);

    shutdown_worker(&bus, handle).await;
}

/// Configuration lives in the config files, written by the API before a change applies: the
/// worker never writes the file (it used to render sections back from memory on every flush)
/// nor keeps configuration in redb.
#[tokio::test]
async fn the_worker_never_writes_configuration() {
    let (ctx, bus) = create_test_context();
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("lanforge.toml");
    let original =
        "# Keep this operator comment\n[system]\niface = \"test0\"\n\n[http]\nenabled = false\n";
    fs::write(&config_path, original).unwrap();
    ctx.set_config_path(&config_path);
    ctx.set_config_writable(true);

    let db = Arc::new(LanforgeDb::open_in_memory().unwrap());
    let log_db = Arc::new(LogDb::open_in_memory());
    let cfg = DatabaseConfig {
        flush_interval: 60,
        ..DatabaseConfig::default()
    };
    let (handle, storage) = spawn_worker(cfg, &ctx, Arc::clone(&db), log_db).await;

    ctx.update_dhcp_v4_pools(vec![Dhcpv4Pool {
        range_start: Ipv4Addr::new(192, 168, 1, 100),
        range_end: Ipv4Addr::new(192, 168, 1, 200),
        ..Default::default()
    }]);
    ctx.apply_config(ConfigPatch::new().with_dhcp_options(DhcpOptionsConfig::default()));
    ctx.update_firewall_config(FirewallConfig::default());
    ctx.update_dns_adblock_rules("@@||bank.example^\n".to_string());
    ctx.apply_config(ConfigPatch::new().with_dns_rewrites(vec![RewriteRule {
        id: None,
        domain: "router.lan".into(),
        rtype: DnsRecordType::A,
        answer: RewriteAnswer::A(Ipv4Addr::new(192, 0, 2, 1)),
    }]));

    let flushes_before = ctx.db_metrics().flush_count.load(Ordering::Relaxed);
    let _ = bus.publish(LanforgeEvent::Storage(StorageEvent::TableDirty));
    timeout(Duration::from_secs(1), async {
        while ctx.db_metrics().flush_count.load(Ordering::Relaxed) <= flushes_before {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("TableDirty flush did not complete");
    storage.flush_now().await.expect("flush_now");

    shutdown_worker(&bus, handle).await;

    let written = fs::read_to_string(&config_path).unwrap();
    assert_eq!(written, original, "the worker wrote the config file");
    assert_eq!(db.legacy_config_keys().unwrap(), Vec::<String>::new());
}

/// A filter saved through the API reaches redb, where the next boot reads it; saving `None`
/// removes it.
#[tokio::test]
async fn the_worker_persists_the_saved_log_filter() {
    use crate::LogFilterStore;
    use lanforge_types::logging::LogFilter;

    let (ctx, bus) = create_test_context();
    let db = Arc::new(LanforgeDb::open_in_memory().unwrap());
    let log_db = Arc::new(LogDb::open_in_memory());
    let cfg = DatabaseConfig {
        flush_interval: 60,
        ..DatabaseConfig::default()
    };
    let (handle, _storage) = spawn_worker(cfg, &ctx, Arc::clone(&db), log_db).await;

    let debug: LogFilter = "debug,lanforge_dns=trace".parse().unwrap();
    let _ = bus.publish(LanforgeEvent::System(SystemEvent::LogFilterSaved {
        filter: Some(debug.clone()),
    }));
    timeout(Duration::from_secs(1), async {
        while db.load_log_filter().unwrap().is_none() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("filter saved");
    assert_eq!(db.load_log_filter().unwrap(), Some(debug));

    let _ = bus.publish(LanforgeEvent::System(SystemEvent::LogFilterSaved {
        filter: None,
    }));
    timeout(Duration::from_secs(1), async {
        while db.load_log_filter().unwrap().is_some() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("filter removed");

    shutdown_worker(&bus, handle).await;
}

/// A device's last observation reaches the database on shutdown even if only activity (never
/// saved on its own) moved it: the next boot prunes and shows "last seen" from it.
#[tokio::test]
async fn shutdown_saves_the_last_observation_of_every_device() {
    let secs = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let saved = SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_000_000);
    let later = saved + Duration::from_secs(3600);
    let mac = MacAddr([0x02, 0, 0, 0, 0, 0x21]);
    let mut dev = Device::new(mac);
    dev.identity_mut().hostname = "tv".to_string().into();

    // Saved at the last persistent change; traffic since moved it in memory only.
    let db = Arc::new(LanforgeDb::open_in_memory().unwrap());
    dev.last_observed = saved;
    db.upsert_device(&dev).unwrap();
    let mut state = State::new();
    dev.last_observed = later;
    state.insert_device(mac, dev);
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), state, None);

    let log_db = Arc::new(LogDb::open_in_memory());
    let mut worker = DbWorker::new(
        DatabaseConfig::default(),
        ctx.clone(),
        Arc::clone(&db),
        log_db,
    );
    worker.init(&ctx).await.unwrap();
    // As the supervisor runs it: `serve` until a Stop command, then `cleanup`.
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let ctx_clone = ctx.clone();
    let h = ServiceHandle::with_command_channel(ServiceId::Db, ctx_clone.clone(), cmd_rx);
    let handle = tokio::spawn(async move {
        let served = worker.serve(&ctx_clone, &h).await;
        worker.cleanup(&ctx_clone).await.expect("cleanup");
        served
    });
    let storage = ctx.storage_handle().expect("storage handle present");
    let _ = storage
        .call(|s: &Stores| s.db.is_provisioned())
        .await
        .expect("worker ready");

    cmd_tx.send(ServiceCommand::Stop).await.expect("command");
    timeout(Duration::from_secs(2), handle)
        .await
        .expect("join timeout")
        .expect("join")
        .expect("serve");

    let stored = db.load_all_devices().unwrap();
    assert_eq!(secs(stored[0].last_observed), secs(later));
}
