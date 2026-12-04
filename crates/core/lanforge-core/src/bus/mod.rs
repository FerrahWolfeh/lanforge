//! `EventBus` — The internal event communication system for Lanforge.
//!
//! This module uses `tokio::sync::broadcast` to provide a thread-safe,
//! multi-producer multi-consumer event bus. An event is allocated once and shared: every
//! receiver (and the global stream) gets the same `Arc`, and a ring slot holds a pointer.

#[cfg(test)]
pub mod tests;

pub use lanforge_types::events::{LanforgeEvent, TimedEvent};
use std::sync::Arc;

use tokio::sync::broadcast::{self, Receiver};

pub use lanforge_types::events::{
    AdminChange, DeviceEvent, DhcpV4MessageType, DhcpV6MessageType, DnsEvent, EventVec,
    FirewallEvent, NetworkChange, NetworkEvent, PppoeEvent, PrefixChangeDetails, StorageEvent,
    SystemEvent, TrafficEvent,
};

/// Domain-specific event topics for isolated subscriber channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum EventTopic {
    System = 0,
    Network = 1,
    Device = 2,
    Dns = 3,
    Storage = 4,
    Pppoe = 5,
    Firewall = 6,
    Traffic = 7,
}

impl EventTopic {
    pub const COUNT: usize = 8;
    pub const ALL: [Self; Self::COUNT] = [
        Self::System,
        Self::Network,
        Self::Device,
        Self::Dns,
        Self::Storage,
        Self::Pppoe,
        Self::Firewall,
        Self::Traffic,
    ];

    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// An event as receivers get it: one allocation shared by every receiver.
pub type SharedEvent = Arc<TimedEvent>;

pub struct EventBus {
    global: broadcast::Sender<SharedEvent>,
    topics: [broadcast::Sender<SharedEvent>; EventTopic::COUNT],
}

impl EventBus {
    #[must_use]
    pub fn new() -> Self {
        let (global, _) = broadcast::channel(1024);
        let topics = [
            broadcast::channel(256).0, // System
            broadcast::channel(256).0, // Network
            broadcast::channel(512).0, // Device
            broadcast::channel(512).0, // Dns
            broadcast::channel(128).0, // Storage
            broadcast::channel(128).0, // Pppoe
            broadcast::channel(128).0, // Firewall
            broadcast::channel(128).0, // Traffic
        ];
        Self { global, topics }
    }

    /// Subscribes to the global event stream (receives all system events).
    #[must_use]
    pub fn subscribe(&self) -> Receiver<SharedEvent> {
        self.global.subscribe()
    }

    /// Subscribes to an explicit domain topic.
    #[must_use]
    pub fn subscribe_topic(&self, topic: EventTopic) -> Receiver<SharedEvent> {
        self.topics[topic.index()].subscribe()
    }

    /// Subscribes exclusively to system lifecycle and ready events.
    #[must_use]
    pub fn subscribe_system(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::System)
    }

    /// Subscribes exclusively to network interface, prefix, and discovery trigger events.
    #[must_use]
    pub fn subscribe_network(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Network)
    }

    /// Subscribes exclusively to host device mutations and DHCP transactions.
    #[must_use]
    pub fn subscribe_device(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Device)
    }

    /// Subscribes exclusively to DNS resolution, cache, and adblock events.
    #[must_use]
    pub fn subscribe_dns(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Dns)
    }

    /// Subscribes exclusively to storage and database lifecycle events.
    #[must_use]
    pub fn subscribe_storage(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Storage)
    }

    /// Subscribes exclusively to `PPPoE` connection and keepalive events.
    #[must_use]
    pub fn subscribe_pppoe(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Pppoe)
    }

    /// Subscribes exclusively to firewall ruleset and dynamic port events.
    #[must_use]
    pub fn subscribe_firewall(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Firewall)
    }

    /// Subscribes exclusively to traffic, NIC tuning, and SQM events.
    #[must_use]
    pub fn subscribe_traffic(&self) -> Receiver<SharedEvent> {
        self.subscribe_topic(EventTopic::Traffic)
    }

    #[must_use]
    pub fn publish(&self, event: LanforgeEvent) -> usize {
        #[cfg(feature = "hotpath")]
        {
            #[allow(clippy::cast_precision_loss)]
            hotpath::gauge!("event_bus_receivers").set(self.global.receiver_count() as f64);
        }
        self.publish_timed(TimedEvent::new(event))
    }

    /// The topics `event` goes to (besides the global stream).
    const fn topics_of(event: &LanforgeEvent) -> &'static [EventTopic] {
        match event {
            LanforgeEvent::System(SystemEvent::Shutdown) => &EventTopic::ALL,
            LanforgeEvent::System(_) => &[EventTopic::System],
            LanforgeEvent::Network(_) => &[EventTopic::Network],
            LanforgeEvent::Device(_) => &[EventTopic::Device],
            LanforgeEvent::Dns(_) => &[EventTopic::Dns],
            LanforgeEvent::Storage(_) => &[EventTopic::Storage],
            LanforgeEvent::Pppoe(_) => &[EventTopic::Pppoe, EventTopic::Dns],
            LanforgeEvent::Firewall(_) => &[EventTopic::Firewall],
            LanforgeEvent::Traffic(_) => &[EventTopic::Traffic],
        }
    }

    /// Sends `event` to its topics and the global stream; returns how many global receivers
    /// got it. Nothing is allocated when nobody listens.
    #[must_use]
    pub fn publish_timed(&self, event: TimedEvent) -> usize {
        let topics = Self::topics_of(&event.event);
        let global = self.global.receiver_count() > 0;
        if !global
            && !topics
                .iter()
                .any(|topic| self.topics[topic.index()].receiver_count() > 0)
        {
            return 0;
        }
        let event = Arc::new(event);
        for topic in topics {
            let tx = &self.topics[topic.index()];
            if tx.receiver_count() > 0 {
                let _ = tx.send(Arc::clone(&event));
            }
        }
        if global {
            self.global.send(event).unwrap_or(0)
        } else {
            0
        }
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}
