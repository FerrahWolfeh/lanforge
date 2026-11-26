use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::str;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::cake_stats::cake_stats;
use futures::TryStreamExt;
use lanforge_transport::sys::if_index_to_name;
use lanforge_types::network::traffic::{
    CakeQdiscStats, ConntrackStats, InterfaceThroughputPoint, InterfaceTrafficStats,
    SqmTelemetryStats, TrafficHistorySample, TrafficTelemetryResponse,
};
use tokio::runtime::Handle;
use tokio::sync::Mutex;
use tracing::debug;

static COLLECTOR: OnceLock<Mutex<TrafficCollector>> = OnceLock::new();

/// Maximum number of historical samples preserved in memory (240 samples @ 2.5s = 10 minutes).
const MAX_HISTORY_SAMPLES: usize = 240;

pub struct TrafficCollector {
    prev_iface_snapshots: HashMap<String, (Instant, u64, u64)>,
    history: VecDeque<TrafficHistorySample>,
    proc_net_dev_buf: String,
}

impl TrafficCollector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            prev_iface_snapshots: HashMap::new(),
            history: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
            proc_net_dev_buf: String::with_capacity(1024),
        }
    }

    /// Collects complete network telemetry payload (interfaces, conntrack, and SQM).
    pub async fn collect(
        &mut self,
        rt: &rtnetlink::Handle,
        wan_iface: Option<&str>,
        ifb_iface: Option<&str>,
    ) -> TrafficTelemetryResponse {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let interfaces = self.collect_interfaces();
        let conntrack = read_conntrack_stats();
        let sqm = Self::collect_sqm(rt, wan_iface, ifb_iface).await;

        // Record historical slice if interfaces are populated
        if !interfaces.is_empty() {
            let point = TrafficHistorySample {
                timestamp: now,
                interfaces: interfaces
                    .iter()
                    .map(|i| InterfaceThroughputPoint {
                        interface: i.interface.clone(),
                        rx_rate_bps: i.rx_rate_bps,
                        tx_rate_bps: i.tx_rate_bps,
                    })
                    .collect(),
            };

            if self.history.len() >= MAX_HISTORY_SAMPLES {
                self.history.pop_front();
            }
            self.history.push_back(point);
        }

        let resolved_wan = wan_iface.map(String::from).or_else(|| {
            interfaces.iter().find_map(|i| {
                if i.interface == "ppp0" || i.interface == "wan0" || i.interface == "wan" {
                    Some(i.interface.clone())
                } else {
                    None
                }
            })
        });

        let resolved_ifb = ifb_iface.map(String::from).or_else(|| {
            sqm.as_ref()
                .and_then(|s| s.ingress.as_ref().map(|i| i.dev.clone()))
                .or_else(|| {
                    interfaces.iter().find_map(|i| {
                        if i.interface.starts_with("ifb") {
                            Some(i.interface.clone())
                        } else {
                            None
                        }
                    })
                })
        });

        TrafficTelemetryResponse {
            timestamp: now,
            interfaces,
            sqm,
            conntrack,
            history: self.history.iter().cloned().collect(),
            wan_interface: resolved_wan,
            ingress_device: resolved_ifb,
        }
    }

    /// Reads `/proc/net/dev` and calculates throughput rates based on elapsed time.
    fn collect_interfaces(&mut self) -> Vec<InterfaceTrafficStats> {
        self.proc_net_dev_buf.clear();
        if let Ok(mut file) = File::open("/proc/net/dev") {
            use std::io::Read;
            if file.read_to_string(&mut self.proc_net_dev_buf).is_ok() {
                return parse_proc_net_dev(&self.proc_net_dev_buf, &mut self.prev_iface_snapshots);
            }
        }
        Vec::new()
    }

    /// The CAKE queues on the shaped interfaces, read from a netlink qdisc dump.
    async fn collect_sqm(
        rt: &rtnetlink::Handle,
        wan_iface: Option<&str>,
        ifb_iface: Option<&str>,
    ) -> Option<SqmTelemetryStats> {
        if wan_iface.is_none() && ifb_iface.is_none() {
            return None;
        }

        let qdiscs = fetch_cake_qdiscs(rt).await;
        if qdiscs.is_empty() {
            return None;
        }

        let mut egress = None;
        let mut ingress = None;

        for q in qdiscs {
            if wan_iface.is_some_and(|wan| q.dev == wan) {
                egress = Some(q.clone());
            }
            if ifb_iface.is_some_and(|ifb| q.dev == ifb) {
                ingress = Some(q.clone());
            }
            // Heuristic fallbacks if exact wan/ifb wasn't configured:
            if egress.is_none() && (q.dev == "ppp0" || q.dev == "wan0") {
                egress = Some(q.clone());
            }
            if ingress.is_none() && q.dev.starts_with("ifb") {
                ingress = Some(q);
            }
        }

        let active = egress.is_some() || ingress.is_some();
        let stats = SqmTelemetryStats {
            active,
            egress,
            ingress,
        };

        Some(stats)
    }
}

impl Default for TrafficCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Global entry point to query telemetry.
pub async fn collect_traffic_telemetry(
    rt: &rtnetlink::Handle,
    wan_iface: Option<&str>,
    ifb_iface: Option<&str>,
) -> TrafficTelemetryResponse {
    let collector = COLLECTOR.get_or_init(|| Mutex::new(TrafficCollector::new()));
    let mut guard = collector.lock().await;
    guard.collect(rt, wan_iface, ifb_iface).await
}

/// Returns an isolated snapshot of historical telemetry samples.
pub async fn get_traffic_history_snapshot() -> Vec<TrafficHistorySample> {
    let collector = COLLECTOR.get_or_init(|| Mutex::new(TrafficCollector::new()));
    collector.lock().await.history.iter().cloned().collect()
}

/// Restores historical traffic samples on daemon boot, discarding any samples
/// that have already expired past the 10-minute window (600 seconds).
pub fn restore_traffic_history(samples: Vec<TrafficHistorySample>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let cutoff = now.saturating_sub(600);
    let valid: VecDeque<TrafficHistorySample> = samples
        .into_iter()
        .filter(|s| s.timestamp >= cutoff)
        .take(MAX_HISTORY_SAMPLES)
        .collect();

    if valid.is_empty() {
        return;
    }

    let collector = COLLECTOR.get_or_init(|| Mutex::new(TrafficCollector::new()));
    match collector.try_lock() {
        Ok(mut guard) => guard.history = valid,
        Err(_) => {
            if let Ok(handle) = Handle::try_current() {
                handle.spawn(async move {
                    let collector = COLLECTOR.get_or_init(|| Mutex::new(TrafficCollector::new()));
                    collector.lock().await.history = valid;
                });
            }
        }
    }
}

/// Parses raw `/proc/net/dev` content and computes instantaneous rate.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
pub fn parse_proc_net_dev<S: BuildHasher>(
    content: &str,
    prev_snapshots: &mut HashMap<String, (Instant, u64, u64), S>,
) -> Vec<InterfaceTrafficStats> {
    let now = Instant::now();
    let mut results = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.contains(':') {
            continue;
        }

        let mut parts = trimmed.splitn(2, ':');
        let Some(iface_raw) = parts.next() else {
            continue;
        };
        let iface = iface_raw.trim();

        // Skip loopback interface from telemetry
        if iface == "lo" {
            continue;
        }

        let Some(data) = parts.next() else {
            continue;
        };

        let mut fields = data.split_whitespace();
        let Some(rx_bytes_str) = fields.next() else {
            continue;
        };
        let Some(rx_packets_str) = fields.next() else {
            continue;
        };
        let Some(rx_errors_str) = fields.next() else {
            continue;
        };
        let Some(rx_dropped_str) = fields.next() else {
            continue;
        };
        // Skip 4 fields (fifo, frame, compressed, multicast)
        if fields.nth(3).is_none() {
            continue;
        }
        let Some(tx_bytes_str) = fields.next() else {
            continue;
        };
        let Some(tx_packets_str) = fields.next() else {
            continue;
        };
        let Some(tx_errors_str) = fields.next() else {
            continue;
        };
        let Some(tx_dropped_str) = fields.next() else {
            continue;
        };

        let rx_bytes = rx_bytes_str.parse::<u64>().unwrap_or(0);
        let rx_packets = rx_packets_str.parse::<u64>().unwrap_or(0);
        let rx_errors = rx_errors_str.parse::<u64>().unwrap_or(0);
        let rx_dropped = rx_dropped_str.parse::<u64>().unwrap_or(0);

        let tx_bytes = tx_bytes_str.parse::<u64>().unwrap_or(0);
        let tx_packets = tx_packets_str.parse::<u64>().unwrap_or(0);
        let tx_errors = tx_errors_str.parse::<u64>().unwrap_or(0);
        let tx_dropped = tx_dropped_str.parse::<u64>().unwrap_or(0);

        let mut rx_rate_bps = 0;
        let mut tx_rate_bps = 0;

        if let Some((prev_time, prev_rx, prev_tx)) = prev_snapshots.get(iface) {
            let elapsed_secs = now.duration_since(*prev_time).as_secs_f64();
            if elapsed_secs > 0.05 {
                let delta_rx = rx_bytes.saturating_sub(*prev_rx);
                let delta_tx = tx_bytes.saturating_sub(*prev_tx);

                rx_rate_bps = ((delta_rx as f64 * 8.0) / elapsed_secs) as u64;
                tx_rate_bps = ((delta_tx as f64 * 8.0) / elapsed_secs) as u64;
            }
        }

        if let Some(entry) = prev_snapshots.get_mut(iface) {
            *entry = (now, rx_bytes, tx_bytes);
        } else {
            prev_snapshots.insert(iface.to_string(), (now, rx_bytes, tx_bytes));
        }

        results.push(InterfaceTrafficStats {
            interface: iface.to_string(),
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
            rx_errors,
            tx_errors,
            rx_dropped,
            tx_dropped,
            rx_rate_bps,
            tx_rate_bps,
        });
    }

    results.sort_by(|a, b| a.interface.cmp(&b.interface));
    results
}

fn read_sysctl_u32(path: &str) -> Option<u32> {
    use std::io::Read;
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 32];
    let n = file.read(&mut buf).ok()?;
    let s = str::from_utf8(&buf[..n]).ok()?.trim();
    s.parse::<u32>().ok()
}

/// Reads conntrack statistics from procfs.
#[must_use]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
pub fn read_conntrack_stats() -> Option<ConntrackStats> {
    let active_connections = read_sysctl_u32("/proc/sys/net/netfilter/nf_conntrack_count")?;
    let max_connections =
        read_sysctl_u32("/proc/sys/net/netfilter/nf_conntrack_max").unwrap_or(65536);

    let utilization_percent = if max_connections > 0 {
        ((f64::from(active_connections) / f64::from(max_connections)) * 100.0) as f32
    } else {
        0.0
    };

    let mut stats = ConntrackStats {
        active_connections,
        max_connections,
        utilization_percent,
        search: 0,
        new: 0,
        drop: 0,
        invalid: 0,
    };

    // Optionally parse /proc/net/stat/nf_conntrack if readable
    if let Ok(stat_content) = fs::read_to_string("/proc/net/stat/nf_conntrack") {
        for line in stat_content.lines().skip(1) {
            let mut parts = [""; 12];
            let mut count = 0;
            for (slot, part) in parts.iter_mut().zip(line.split_whitespace()) {
                *slot = part;
                count += 1;
            }
            // entries: cpu, found, invalid, ignore, insert, insert_failed, drop, early_drop, error, search, new...
            if count >= 10 {
                let parse_hex = |s: &str| u64::from_str_radix(s, 16).unwrap_or(0);
                stats.invalid = stats.invalid.saturating_add(parse_hex(parts[1]));
                stats.drop = stats.drop.saturating_add(parse_hex(parts[5]));
                stats.search = stats.search.saturating_add(parse_hex(parts[8]));
                if count >= 11 {
                    stats.new = stats.new.saturating_add(parse_hex(parts[9]));
                }
            }
        }
    }

    Some(stats)
}

/// Every CAKE qdisc on the machine, named after its interface (`tc -s qdisc show`, unforked).
async fn fetch_cake_qdiscs(rt: &rtnetlink::Handle) -> Vec<CakeQdiscStats> {
    let mut dump = rt.qdisc().get().execute();
    let mut qdiscs = Vec::new();
    loop {
        match dump.try_next().await {
            Ok(Some(msg)) => {
                let Some(mut stats) = cake_stats(&msg) else {
                    continue;
                };
                let name = u32::try_from(msg.header.index)
                    .ok()
                    .and_then(if_index_to_name);
                if let Some(dev) = name {
                    stats.dev = dev;
                    qdiscs.push(stats);
                }
            }
            Ok(None) => break,
            Err(e) => {
                debug!("qdisc dump for SQM telemetry failed: {e}");
                break;
            }
        }
    }
    qdiscs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_net_dev() {
        let content = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  lan0: 1000000   10000    0    0    0     0          0         0  2000000    15000    0    0    0     0       0          0\n  ppp0: 5000000   40000    0    0    0     0          0         0  1000000    20000    0    0    0     0       0          0\n    lo: 1234567   12345    0    0    0     0          0         0  1234567    12345    0    0    0     0       0          0\n";

        let mut prev = HashMap::new();
        let ifaces = parse_proc_net_dev(content, &mut prev);

        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].interface, "lan0");
        assert_eq!(ifaces[0].rx_bytes, 1_000_000);
        assert_eq!(ifaces[0].tx_bytes, 2_000_000);

        assert_eq!(ifaces[1].interface, "ppp0");
        assert_eq!(ifaces[1].rx_bytes, 5_000_000);
        assert_eq!(ifaces[1].tx_bytes, 1_000_000);
    }

    #[tokio::test]
    async fn test_restore_traffic_history_window() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let samples = vec![
            TrafficHistorySample {
                timestamp: now.saturating_sub(700),
                interfaces: vec![InterfaceThroughputPoint {
                    interface: "ppp0".to_string(),
                    rx_rate_bps: 1_000,
                    tx_rate_bps: 500,
                }],
            },
            TrafficHistorySample {
                timestamp: now.saturating_sub(100),
                interfaces: vec![InterfaceThroughputPoint {
                    interface: "ppp0".to_string(),
                    rx_rate_bps: 5_000,
                    tx_rate_bps: 2_500,
                }],
            },
        ];

        restore_traffic_history(samples);
        let restored = get_traffic_history_snapshot().await;
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].timestamp, now.saturating_sub(100));
        assert_eq!(restored[0].interfaces[0].rx_rate_bps, 5_000);
    }
}
