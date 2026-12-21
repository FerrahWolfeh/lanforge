//! CAKE statistics from an `RTM_NEWQDISC` dump: what `tc -s qdisc show` prints, without
//! forking `tc` on every telemetry tick.
//!
//! `netlink-packet-route` leaves CAKE's options and application stats undecoded (one raw
//! `TCA_OPTIONS` blob, raw `TCA_STATS_APP` bytes). The attribute numbers below are the kernel's
//! `TCA_CAKE_*` from `include/uapi/linux/pkt_sched.h`.

use crate::sqm::cake::{
    CAKE_DIFFSERV_BESTEFFORT, CAKE_DIFFSERV_DIFFSERV3, CAKE_DIFFSERV_DIFFSERV4,
    TCA_CAKE_BASE_RATE64, TCA_CAKE_DIFFSERV_MODE,
};
use lanforge_types::network::traffic::{CakeQdiscStats, CakeTinStats};
use rtnetlink::packet_core::{DefaultNla, Nla, NlaBuffer, NlasIterator};
use rtnetlink::packet_route::tc::{TcAttribute, TcMessage, TcOption, TcStats2, TcXstats};

const KIND: &str = "cake";

/// `TCA_STATS2` member carrying the 64-bit packet count once it overflows `u32`.
const TCA_STATS_PKT64: u16 = 8;

const TCA_CAKE_STATS_CAPACITY_ESTIMATE64: u16 = 2;
const TCA_CAKE_STATS_MEMORY_LIMIT: u16 = 3;
const TCA_CAKE_STATS_MEMORY_USED: u16 = 4;
/// One nested attribute per tin, typed `tin index + 1`.
const TCA_CAKE_STATS_TIN_STATS: u16 = 10;

const TCA_CAKE_TIN_STATS_SENT_PACKETS: u16 = 2;
const TCA_CAKE_TIN_STATS_SENT_BYTES64: u16 = 3;
const TCA_CAKE_TIN_STATS_DROPPED_PACKETS: u16 = 4;
const TCA_CAKE_TIN_STATS_ACKS_DROPPED_PACKETS: u16 = 6;
const TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS: u16 = 8;
const TCA_CAKE_TIN_STATS_BACKLOG_BYTES: u16 = 11;
const TCA_CAKE_TIN_STATS_THRESHOLD_RATE64: u16 = 12;
const TCA_CAKE_TIN_STATS_PEAK_DELAY_US: u16 = 18;
const TCA_CAKE_TIN_STATS_AVG_DELAY_US: u16 = 19;
const TCA_CAKE_TIN_STATS_BASE_DELAY_US: u16 = 20;
const TCA_CAKE_TIN_STATS_SPARSE_FLOWS: u16 = 21;
const TCA_CAKE_TIN_STATS_BULK_FLOWS: u16 = 22;
const TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS: u16 = 23;

/// The statistics of a CAKE qdisc message, `dev` left empty for the caller; `None` for any
/// other qdisc kind.
pub fn cake_stats(msg: &TcMessage) -> Option<CakeQdiscStats> {
    if !msg
        .attributes
        .iter()
        .any(|a| matches!(a, TcAttribute::Kind(k) if k == KIND))
    {
        return None;
    }

    let mut stats = CakeQdiscStats {
        kind: KIND.to_string(),
        ..CakeQdiscStats::default()
    };
    let mut diffserv = CAKE_DIFFSERV_DIFFSERV4;
    for attr in &msg.attributes {
        match attr {
            TcAttribute::Options(options) => {
                for option in options {
                    let TcOption::Other(blob) = option else {
                        continue;
                    };
                    for nla in nested(&nla_value(blob)) {
                        match nla.kind() {
                            // The kernel counts rates in bytes per second; the stats carry bits per second.
                            TCA_CAKE_BASE_RATE64 => {
                                stats.bandwidth = uint(nla.value()).saturating_mul(8);
                            }
                            TCA_CAKE_DIFFSERV_MODE => {
                                diffserv = u32::try_from(uint(nla.value())).unwrap_or(diffserv);
                            }
                            _ => {}
                        }
                    }
                }
            }
            TcAttribute::Stats2(members) => {
                for member in members {
                    match member {
                        TcStats2::Basic(basic) => {
                            stats.bytes = basic.bytes;
                            stats.packets = u64::from(basic.packets);
                        }
                        TcStats2::Queue(queue) => {
                            stats.qlen = queue.qlen;
                            stats.backlog = u64::from(queue.backlog);
                            stats.drops = u64::from(queue.drops);
                            stats.overlimits = u64::from(queue.overlimits);
                        }
                        TcStats2::App(TcXstats::Other(app)) => app_stats(app, &mut stats),
                        TcStats2::Other(nla) if nla.kind() == TCA_STATS_PKT64 => {
                            stats.packets = uint(&nla_value(nla));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    for tin in &mut stats.tins {
        tin.name = tin_name(diffserv, tin.tin_index);
    }
    Some(stats)
}

/// `TCA_STATS_APP`: the qdisc-wide counters and one nest per tin.
fn app_stats(app: &[u8], stats: &mut CakeQdiscStats) {
    for nla in nested(app) {
        match nla.kind() {
            TCA_CAKE_STATS_CAPACITY_ESTIMATE64 => {
                stats.capacity_estimate = uint(nla.value()).saturating_mul(8);
            }
            TCA_CAKE_STATS_MEMORY_LIMIT => stats.memory_limit = uint(nla.value()),
            TCA_CAKE_STATS_MEMORY_USED => stats.memory_used = uint(nla.value()),
            TCA_CAKE_STATS_TIN_STATS => {
                stats.tins = nested(nla.value()).map(|tin| tin_stats(&tin)).collect();
            }
            _ => {}
        }
    }
}

fn tin_stats(tin: &NlaBuffer<&[u8]>) -> CakeTinStats {
    let mut stats = CakeTinStats {
        tin_index: u8::try_from(tin.kind().saturating_sub(1)).unwrap_or(u8::MAX),
        ..CakeTinStats::default()
    };
    for nla in nested(tin.value()) {
        let value = uint(nla.value());
        let small = u32::try_from(value).unwrap_or(u32::MAX);
        match nla.kind() {
            TCA_CAKE_TIN_STATS_SENT_PACKETS => stats.sent_packets = value,
            TCA_CAKE_TIN_STATS_SENT_BYTES64 => stats.sent_bytes = value,
            TCA_CAKE_TIN_STATS_DROPPED_PACKETS => stats.drops = value,
            TCA_CAKE_TIN_STATS_ACKS_DROPPED_PACKETS => stats.ack_drops = value,
            TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS => stats.ecn_mark = value,
            TCA_CAKE_TIN_STATS_BACKLOG_BYTES => stats.backlog_bytes = value,
            TCA_CAKE_TIN_STATS_THRESHOLD_RATE64 => stats.threshold_rate = value.saturating_mul(8),
            TCA_CAKE_TIN_STATS_PEAK_DELAY_US => stats.peak_delay_us = small,
            TCA_CAKE_TIN_STATS_AVG_DELAY_US => stats.avg_delay_us = small,
            TCA_CAKE_TIN_STATS_BASE_DELAY_US => stats.base_delay_us = small,
            TCA_CAKE_TIN_STATS_SPARSE_FLOWS => stats.sparse_flows = small,
            TCA_CAKE_TIN_STATS_BULK_FLOWS => stats.bulk_flows = small,
            TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS => stats.unresponsive_flows = small,
            _ => {}
        }
    }
    stats
}

/// The tin's traffic class under `diffserv` (CAKE's own names), else `Tin N`.
fn tin_name(diffserv: u32, index: u8) -> String {
    let name = match (diffserv, index) {
        (CAKE_DIFFSERV_DIFFSERV4 | CAKE_DIFFSERV_DIFFSERV3, 0) => "Bulk",
        (CAKE_DIFFSERV_DIFFSERV4 | CAKE_DIFFSERV_DIFFSERV3, 1) | (CAKE_DIFFSERV_BESTEFFORT, 0) => {
            "Best Effort"
        }
        (CAKE_DIFFSERV_DIFFSERV4, 2) => "Video",
        (CAKE_DIFFSERV_DIFFSERV4, 3) | (CAKE_DIFFSERV_DIFFSERV3, 2) => "Voice",
        _ => return format!("Tin {index}"),
    };
    name.to_string()
}

/// The attributes nested in `buf`, stopping at the first malformed one.
fn nested(buf: &[u8]) -> impl Iterator<Item = NlaBuffer<&[u8]>> {
    NlasIterator::new(buf).map_while(Result::ok)
}

fn nla_value(nla: &DefaultNla) -> Vec<u8> {
    let mut value = vec![0; nla.value_len()];
    nla.emit_value(&mut value);
    value
}

/// A native-endian `u8`/`u16`/`u32`/`u64` attribute value; 0 for any other width.
fn uint(value: &[u8]) -> u64 {
    <[u8; 8]>::try_from(value)
        .map(u64::from_ne_bytes)
        .or_else(|_| <[u8; 4]>::try_from(value).map(|b| u32::from_ne_bytes(b).into()))
        .or_else(|_| <[u8; 2]>::try_from(value).map(|b| u16::from_ne_bytes(b).into()))
        .or_else(|_| <[u8; 1]>::try_from(value).map(|[b]| b.into()))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
    use rtnetlink::packet_route::RouteNetlinkMessage;

    /// A kernel `RTM_NEWQDISC` reply for `cake bandwidth 1kbit diffserv4 memlimit 32kb` on a
    /// dummy link, captured after a UDP burst (best-effort and voice tins) overflowed its memory
    /// limit. `tc -j -s qdisc show` printed the expected values below from the same snapshot.
    const DUMP: &[u8] = include_bytes!("cake_qdisc_dump.bin");

    fn decode() -> CakeQdiscStats {
        let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(DUMP).expect("netlink");
        let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewQueueDiscipline(tc)) = msg.payload
        else {
            panic!("not RTM_NEWQDISC: {:?}", msg.payload);
        };
        cake_stats(&tc).expect("a cake qdisc")
    }

    #[test]
    fn kernel_cake_dump_decodes_like_tc() {
        let tin = |tin_index, name: &str, threshold_rate| CakeTinStats {
            tin_index,
            name: name.to_string(),
            threshold_rate,
            ..CakeTinStats::default()
        };
        let busy = |tin: CakeTinStats, sent_packets, drops| CakeTinStats {
            sent_bytes: 1442 * sent_packets,
            sent_packets,
            backlog_bytes: 10_094,
            drops,
            sparse_flows: 1,
            unresponsive_flows: 1,
            ..tin
        };
        let expected = CakeQdiscStats {
            dev: String::new(),
            kind: "cake".to_string(),
            bandwidth: 1000, // 1kbit: the kernel's 125 bytes/s
            bytes: 1442,
            packets: 1,
            drops: 4385,
            overlimits: 4400,
            backlog: 20_188,
            qlen: 14,
            memory_used: 34_560,
            memory_limit: 32_768,
            capacity_estimate: 1000,
            tins: vec![
                tin(0, "Bulk", 56),
                busy(tin(1, "Best Effort", 1000), 4000, 3992),
                tin(2, "Video", 496),
                busy(tin(3, "Voice", 248), 400, 393),
            ],
        };
        assert_eq!(decode(), expected);
    }
}
