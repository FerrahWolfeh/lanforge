//! First run through the real entry point: the daemon with no configuration file, set up over
//! the control socket.

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lanforge_api::api::{SetupPayload, SetupWanConfig};
use lanforge_api::config_file::{ConfigFile, SecretsFile, SecretsState};
use lanforge_api::rpc::LanforgeRpcClient;
use lanforge_db::UserStore;
use lanforge_types::auth::UserRole;
use lanforge_types::device::Device;
use lanforge_types::identifiers::MacAddr;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout};

use crate::bootstrap::Bootstrapper;
use crate::config::Config;
use crate::setup_phase::{self, SetupOutcome};

fn config_in(dir: &Path) -> Config {
    let mut cfg = Config {
        config_path: dir.join("lanforge.toml").display().to_string(),
        config_writable: true,
        ..Default::default()
    };
    cfg.system.auto_provision = false;
    cfg.database.state_path = dir.join("state.redb").display().to_string();
    cfg.database.runtime_path = dir.join("runtime.redb").display().to_string();
    cfg.api_toml.socket_path = dir.join("control.sock").display().to_string();
    #[cfg(feature = "http")]
    {
        cfg.http_toml.listen = "127.0.0.1:0".parse().unwrap();
    }
    cfg
}

async fn connect(socket: &Path) -> LanforgeRpcClient<UnixStream> {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(stream) = UnixStream::connect(socket).await {
                return LanforgeRpcClient::new(stream);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the control socket opens while the machine is not set up")
}

fn payload() -> Box<SetupPayload> {
    Box::new(SetupPayload {
        admin_username: "admin".to_string(),
        admin_password: "correct-horse-battery".to_string(),
        lan_iface: "lan7".to_string(),
        lan_ip: Ipv4Addr::new(192, 168, 7, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        domain_name: "lan".to_string(),
        dhcp_enabled: true,
        dhcp_pool_start: Ipv4Addr::new(192, 168, 7, 100),
        dhcp_pool_end: Ipv4Addr::new(192, 168, 7, 200),
        dhcp_router: None,
        dhcp_v6_enabled: false,
        dhcp_v6_pool_range: None,
        ra: None,
        upstream_dns: vec![],
        adblock_enabled: false,
        adblock_sources: vec![],
        wan: Some(SetupWanConfig::Pppoe {
            interface: "wan7".to_string(),
            username: "line@isp".to_string(),
            password: "line-secret".to_string(),
            vlan_id: Some(10),
            mtu: None,
            nftables: None,
        }),
        firewall_mode: None,
    })
}

/// A machine that lost its configuration file waits for setup and keeps its devices and users.
/// Setup that cannot write the file fails and leaves the machine waiting; one that can ends the
/// wait. Nothing else may create the file: it would pass for a finished setup.
#[tokio::test]
async fn a_machine_without_a_configuration_file_waits_until_setup_writes_it() {
    let dir = TempDir::new().unwrap();
    let cfg = Arc::new(config_in(dir.path()));
    let file = dir.path().join("lanforge.toml");
    let mac = MacAddr([2, 0, 0, 0, 0, 7]);

    let (db, log_db) = Bootstrapper::open_databases(&cfg).unwrap();
    let (db, log_db) = (Arc::new(db), Arc::new(log_db));
    log_db.replace_runtime_devices(&[Device::new(mac)]).unwrap();
    let saved = || Bootstrapper::load_device_table(&db, &log_db).devices;
    assert!(saved().contains_key(&mac));
    db.redb()
        .create_user("admin", "old", UserRole::Viewer, 1)
        .unwrap();

    assert!(setup_phase::is_needed(&cfg));
    let phase = tokio::spawn({
        let (cfg, db, log_db) = (Arc::clone(&cfg), Arc::clone(&db), Arc::clone(&log_db));
        async move { setup_phase::run(&cfg, &db, &log_db).await }
    });
    let mut client = connect(&dir.path().join("control.sock")).await;

    // An invalid path component makes the write fail, whoever runs the test.
    fs::create_dir(&file).unwrap();
    assert!(client.system_setup(payload()).await.is_err());
    fs::remove_dir(&file).unwrap();
    assert!(!phase.is_finished() && setup_phase::is_needed(&cfg));

    client.system_setup(payload()).await.expect("setup");
    let outcome = timeout(Duration::from_secs(15), phase)
        .await
        .expect("setup ends the wait")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, SetupOutcome::Configured);

    assert!(!setup_phase::is_needed(&cfg));
    let written: ConfigFile = toml::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(written.system.iface, "lan7");
    assert_eq!(written.pppoe.wan_iface, "wan7.10");
    let SecretsState::Loaded(secrets) = SecretsFile::load(&file) else {
        panic!("the PPPoE password is saved");
    };
    assert_eq!(secrets.pppoe.password.as_deref(), Some("line-secret"));
    let admin = db.redb().get_user_by_username("admin").unwrap().unwrap();
    assert_eq!(admin.role, UserRole::Admin);
    assert_ne!(admin.password_hash, "old");
    assert!(saved().contains_key(&mac));
}

/// Only an absent file is a first run: a broken one belongs to a configured machine, and taking
/// it for a new one would stop its network.
#[test]
fn a_broken_configuration_file_is_not_a_first_run() {
    let dir = TempDir::new().unwrap();
    let mut cfg = config_in(dir.path());
    let file = dir.path().join("lanforge.toml");
    assert!(setup_phase::is_needed(&cfg));

    fs::write(&file, "not = [toml").unwrap();
    assert!(!setup_phase::is_needed(&cfg));
    fs::remove_file(&file).unwrap();
    symlink(dir.path().join("unmounted/lanforge.toml"), &file).unwrap();
    assert!(!setup_phase::is_needed(&cfg));

    fs::remove_file(&file).unwrap();
    cfg.system.auto_provision = true;
    assert!(!setup_phase::is_needed(&cfg), "--auto-provision, --dev");
}
