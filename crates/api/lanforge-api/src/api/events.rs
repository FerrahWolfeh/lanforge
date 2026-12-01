use std::time::SystemTime;

use lanforge_types::events::{LanforgeEvent, TimedEvent};
use serde::Serialize;
use ts_rs::TS;

/// One event as the HTTP event log (`GET /events`) and its SSE stream send it: the bus event, what
/// it is about, and live details of the device, interface or service it names.
#[derive(Debug, Serialize, TS)]
pub struct HttpEvent<'a> {
    /// The bus event, externally tagged (`{"Device": {"Discovered": {...}}}`). DNS events have a
    /// stream of their own and never appear here.
    pub event: &'a LanforgeEvent,
    /// Kept for clients that read the body as a [`TimedEvent`] (`lanforge watch` in remote mode);
    /// the `WebUI` reads `timestamp_ms`.
    #[ts(skip)]
    pub timestamp: SystemTime,
    /// The event's group (`device`, `network`, `system`, ...): its outer tag, in lowercase.
    pub topic: &'static str,
    /// The variant name (`Discovered`, `SessionUp`, ...): its inner tag.
    pub kind: &'static str,
    /// When it happened, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    pub device_info: Option<EventDeviceInfo>,
    pub interface_info: Option<EventInterfaceInfo>,
    pub service_info: Option<EventServiceInfo>,
}

impl<'a> HttpEvent<'a> {
    /// The event with no details yet; `kind` and `topic` are the caller's (the bus types do not
    /// name their variants).
    #[must_use]
    pub fn new(timed: &'a TimedEvent, topic: &'static str, kind: &'static str) -> Self {
        let timestamp_ms = timed
            .timestamp
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Self {
            event: &timed.event,
            timestamp: timed.timestamp,
            topic,
            kind,
            timestamp_ms,
            device_info: None,
            interface_info: None,
            service_info: None,
        }
    }
}

/// The device an event names, as the daemon knows it now. Only `mac` is set for a device it does
/// not know (any more).
#[derive(Debug, Default, Serialize, TS)]
pub struct EventDeviceInfo {
    pub mac: String,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub class: Option<String>,
    pub status: Option<String>,
    pub is_static: bool,
    pub iface: Option<String>,
}

/// The interface an event names, as the kernel and the daemon know it now.
#[derive(Debug, Serialize, TS)]
pub struct EventInterfaceInfo {
    pub ifindex: u32,
    pub name: Option<String>,
    /// `address/prefix_len`.
    pub ipv4: Option<String>,
    pub gua: Option<String>,
    pub ula: Option<String>,
}

/// The service an event names and its state now.
#[derive(Debug, Serialize, TS)]
pub struct EventServiceInfo {
    pub id: String,
    pub state: String,
    pub uptime_secs: u64,
}
