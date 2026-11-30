use crate::bus::EventBus;
use crate::context::LanforgeContext;
use crate::context::state::State;
use lanforge_types::device::Device;
use lanforge_types::device::Origin;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::update::DeviceUpdate;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn setup() -> LanforgeContext {
    let bus = Arc::new(EventBus::new());
    LanforgeContext::new(bus, State::new(), None)
}

#[test]
fn jit_indexing_promotion_staleness_and_case_insensitivity() {
    let ctx = setup();
    ctx.set_indexing_enabled(false);

    // 1. Lazy indexing and JIT promotion
    let mac = MacAddr::parse("aa:bb:cc:dd:ee:ff").unwrap();
    let hostname = "test-device";
    let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
        mac,
        hostname: hostname.to_string(),
    });
    assert!(ctx.read().devices.contains_key(&mac));
    assert!(!ctx.read().indices.name_index.contains_key(hostname));
    assert_eq!(ctx.find_mac_by_hostname_jit(hostname, None), Some(mac));
    assert_eq!(ctx.read().indices.name_index.get(hostname), Some(&mac));

    // 2. Last-seen threshold heuristic
    let old_mac = MacAddr::parse("11:22:33:44:55:66").unwrap();
    let old_host = "old-device";
    let mut old_dev = Device::new(old_mac);
    old_dev.identity_mut().hostname.name = old_host.to_string();
    old_dev.last_seen = SystemTime::now() - Duration::from_hours(240);
    ctx.insert_device(old_mac, old_dev);
    assert_eq!(
        ctx.find_mac_by_hostname_jit(old_host, Some(Duration::from_hours(168))),
        None
    );
    assert_eq!(
        ctx.find_mac_by_hostname_jit(old_host, Some(Duration::from_hours(360))),
        Some(old_mac)
    );

    // 3. Static devices always indexed immediately even when indexing is disabled
    let static_mac = MacAddr::parse("cc:cc:cc:cc:cc:cc").unwrap();
    let static_host = "static-device";
    let mut static_dev = Device::new(static_mac);
    static_dev.identity_mut().hostname.name = static_host.to_string();
    static_dev.identity_mut().origin = Origin::Static;
    ctx.insert_device(static_mac, static_dev);
    assert_eq!(
        ctx.read().indices.name_index.get(static_host),
        Some(&static_mac)
    );

    // 4. Case-insensitive JIT lookup
    let mixed_mac = MacAddr::parse("dd:dd:dd:dd:dd:dd").unwrap();
    let mut mixed_dev = Device::new(mixed_mac);
    mixed_dev.identity_mut().hostname.name = "Mixed-Case-Host".to_string();
    ctx.insert_device(mixed_mac, mixed_dev);
    assert_eq!(
        ctx.find_mac_by_hostname_jit("mixed-case-host", None),
        Some(mixed_mac)
    );
    assert_eq!(
        ctx.find_mac_by_hostname_jit("MIXED-CASE-HOST", None),
        Some(mixed_mac)
    );
}
