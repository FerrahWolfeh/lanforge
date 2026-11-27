pub use lanforge_types::network::snapshot::{TransportMetrics, TransportSnapshot};

/// Trait for transport types exposing point-in-time metrics snapshots.
pub trait TransportStats: Send + Sync {
    /// Captures a point-in-time snapshot of low-level transport metrics.
    fn snapshot(&self) -> TransportSnapshot;
}

impl TransportStats for TransportMetrics {
    fn snapshot(&self) -> TransportSnapshot {
        self.snapshot()
    }
}
