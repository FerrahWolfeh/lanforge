use crate::inert::{InertHandle, InertPort};
use crate::metrics::{TransportMetrics, TransportStats};
use crate::sys;
use lanforge_types::network::snapshot::TransportSnapshot;
use parking_lot::Mutex;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use tokio::time;

const ETH_P_ARP: u16 = 0x0806;
const ARP_HTYPE_ETHERNET: u16 = 1;
const ARP_PTYPE_IPV4: u16 = 0x0800;
const ARP_OPCODE_REQUEST: u16 = 1;
const ARP_OPCODE_REPLY: u16 = 2;

/// Result of a successful ARP probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpReply {
    pub mac: [u8; 6],
    pub rtt: Duration,
}

enum ArpBackend {
    Kernel {
        fd: AsyncFd<OwnedFd>,
        ifindex: u32,
    },
    #[cfg(any(test, feature = "inert"))]
    Inert(InertPort<()>),
}

type Waiter = (Ipv4Addr, oneshot::Sender<[u8; 6]>);

/// Asynchronous Layer 2 ARP prober for underlay hardware verification.
///
/// Sends RFC 5227 ARP probe requests and listens for unicast replies without
/// requiring an IP address on the physical interface or modifying the kernel routing table.
#[derive(Clone)]
pub struct ArpProber {
    local_mac: [u8; 6],
    backend: Arc<ArpBackend>,
    /// Probes in flight on this socket (clones included). Whichever probe reads a frame hands
    /// the reply to the probe waiting for its sender; reading meant consuming it, and a probe
    /// that read another's reply dropped it.
    waiters: Arc<Mutex<Vec<Waiter>>>,
    metrics: Arc<TransportMetrics>,
}

impl ArpProber {
    /// Binds an `AF_PACKET` raw socket to the interface specified by `ifindex`.
    ///
    /// # Errors
    /// Opening the `AF_PACKET` socket fails (`EPERM` without `CAP_NET_RAW`), `ifindex` does not exist,
    /// or reactor registration fails.
    pub fn bind(ifindex: u32, local_mac: [u8; 6]) -> io::Result<Self> {
        let owned_fd = sys::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from(ETH_P_ARP.to_be()),
        )?;
        sys::bind_packet(owned_fd.as_fd(), ifindex, ETH_P_ARP)?;
        let async_fd = sys::register_fd(owned_fd)?;

        Ok(Self {
            local_mac,
            backend: Arc::new(ArpBackend::Kernel {
                fd: async_fd,
                ifindex,
            }),
            metrics: Arc::new(TransportMetrics::new()),
            waiters: Arc::default(),
        })
    }

    /// Creates an inert `ArpProber` for rootless simulation and testing.
    #[must_use]
    #[cfg(any(test, feature = "inert"))]
    pub fn inert(local_mac: [u8; 6]) -> (InertHandle<()>, Self) {
        let (handle, port) = InertPort::pair(16);
        let prober = Self {
            local_mac,
            backend: Arc::new(ArpBackend::Inert(port)),
            metrics: Arc::new(TransportMetrics::new()),
            waiters: Arc::default(),
        };
        (handle, prober)
    }

    /// Counts into `metrics` instead of its own counters: probers a service opens on demand
    /// share one counter it registers once.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<TransportMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Accesses transparent traffic metrics.
    #[must_use]
    pub fn metrics(&self) -> &TransportMetrics {
        &self.metrics
    }

    /// Sends an ARP probe to `target` and awaits a matching reply within `timeout`.
    ///
    /// # Errors
    /// Sending the ARP probe or reading from the raw socket fails (`ENETDOWN`, `ENXIO`, or `ifindex`
    /// out of range).
    pub async fn probe(
        &self,
        target: Ipv4Addr,
        sender: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> io::Result<Option<ArpReply>> {
        let frame = build_arp_probe(self.local_mac, target, sender);
        // Waiting before the request leaves: a reply read at once by another probe finds it.
        let (tx, mut answer) = oneshot::channel();
        self.waiters.lock().push((target, tx));
        self.metrics.record_tx(frame.len());
        let start = Instant::now();
        let deadline = time::Instant::now() + timeout;
        let answered = |mac| {
            Ok(Some(ArpReply {
                mac,
                rtt: start.elapsed(),
            }))
        };

        match self.backend.as_ref() {
            ArpBackend::Kernel { fd, ifindex } => {
                sys::send_packet(fd.get_ref().as_fd(), &frame, *ifindex, ETH_P_ARP, [0xff; 6])?;
                let mut buf = [0u8; 256];
                loop {
                    tokio::select! {
                        biased;
                        Ok(mac) = &mut answer => return answered(mac),
                        () = time::sleep_until(deadline) => return Ok(None),
                        ready = fd.readable() => {
                            let mut guard = ready?;
                            match sys::read(fd.get_ref().as_fd(), &mut buf) {
                                // Readiness stays set until EAGAIN: frames queued behind this
                                // one are read now, not after another arrival.
                                Ok(len) => self.hand_out(&buf[..len]),
                                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                    guard.clear_ready();
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    }
                }
            }
            #[cfg(any(test, feature = "inert"))]
            ArpBackend::Inert(port) => {
                let _ = port.out_tx.send((frame.to_vec(), ())).await;
                loop {
                    tokio::select! {
                        biased;
                        Ok(mac) = &mut answer => return answered(mac),
                        () = time::sleep_until(deadline) => return Ok(None),
                        pkt = async { port.in_rx.lock().await.recv().await } => match pkt {
                            Some((bytes, ())) => self.hand_out(&bytes),
                            None => return Ok(None),
                        },
                    }
                }
            }
        }
    }

    /// Hands an ARP reply to every probe waiting for its sender; forgets probes that gave up.
    fn hand_out(&self, frame: &[u8]) {
        let mut waiters = self.waiters.lock();
        let mut i = 0;
        while i < waiters.len() {
            if waiters[i].1.is_closed() {
                waiters.swap_remove(i);
            } else if let Some(mac) = parse_arp_reply(frame, waiters[i].0) {
                self.metrics.record_rx(frame.len());
                let _ = waiters.swap_remove(i).1.send(mac);
            } else {
                i += 1;
            }
        }
    }
}

impl TransportStats for ArpProber {
    fn snapshot(&self) -> TransportSnapshot {
        self.metrics.snapshot()
    }
}

/// Builds an Ethernet ARP Request frame (42 bytes).
#[must_use]
pub fn build_arp_probe(src_mac: [u8; 6], target: Ipv4Addr, sender: Option<Ipv4Addr>) -> [u8; 42] {
    let mut pkt = [0u8; 42];
    // Ethernet Header
    pkt[0..6].copy_from_slice(&[0xff; 6]); // Broadcast destination
    pkt[6..12].copy_from_slice(&src_mac); // Source MAC
    pkt[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes()); // EtherType ARP

    // ARP Payload
    pkt[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
    pkt[16..18].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
    pkt[18] = 6; // Hardware address length (Ethernet)
    pkt[19] = 4; // Protocol address length (IPv4)
    pkt[20..22].copy_from_slice(&ARP_OPCODE_REQUEST.to_be_bytes());
    pkt[22..28].copy_from_slice(&src_mac);
    let spa = sender.map_or([0u8; 4], |ip| ip.octets());
    pkt[28..32].copy_from_slice(&spa);
    pkt[32..38].copy_from_slice(&[0u8; 6]); // Target MAC unknown in request
    pkt[38..42].copy_from_slice(&target.octets());

    pkt
}

/// Parses an ARP Reply frame and returns the sender's MAC address if it matches `target`.
#[must_use]
pub fn parse_arp_reply(frame: &[u8], target: Ipv4Addr) -> Option<[u8; 6]> {
    if frame.len() < 42 {
        return None;
    }

    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_P_ARP {
        return None;
    }

    let htype = u16::from_be_bytes([frame[14], frame[15]]);
    let ptype = u16::from_be_bytes([frame[16], frame[17]]);
    let hlen = frame[18];
    let plen = frame[19];
    let opcode = u16::from_be_bytes([frame[20], frame[21]]);

    if htype != ARP_HTYPE_ETHERNET
        || ptype != ARP_PTYPE_IPV4
        || hlen != 6
        || plen != 4
        || opcode != ARP_OPCODE_REPLY
    {
        return None;
    }

    let sender_ip = &frame[28..32];
    if sender_ip != target.octets() {
        return None;
    }

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[22..28]);
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_arp_probe_rfc5227_and_custom_sender() {
        let src_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let target = Ipv4Addr::new(192, 168, 1, 1);
        let pkt = build_arp_probe(src_mac, target, None);

        assert_eq!(&pkt[0..6], &[0xff; 6]);
        assert_eq!(&pkt[6..12], &src_mac);
        assert_eq!(&pkt[12..14], &ETH_P_ARP.to_be_bytes());
        assert_eq!(&pkt[20..22], &ARP_OPCODE_REQUEST.to_be_bytes());
        assert_eq!(&pkt[22..28], &src_mac);
        assert_eq!(&pkt[28..32], &[0, 0, 0, 0]); // Sender IP 0.0.0.0 per RFC 5227
        assert_eq!(&pkt[38..42], &[192, 168, 1, 1]);

        let sender = Ipv4Addr::new(192, 168, 1, 254);
        let pkt_custom = build_arp_probe(src_mac, target, Some(sender));
        assert_eq!(&pkt_custom[28..32], &[192, 168, 1, 254]);
        assert_eq!(&pkt_custom[38..42], &[192, 168, 1, 1]);
    }

    #[test]
    fn parse_arp_reply_valid_and_invalid() {
        let mut reply = [0u8; 60];
        let ont_mac = [0x3c, 0x84, 0x6a, 0xbc, 0x8c, 0xe5];
        let target = Ipv4Addr::new(192, 168, 1, 1);

        reply[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
        reply[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
        reply[16..18].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
        reply[18] = 6;
        reply[19] = 4;
        reply[20..22].copy_from_slice(&ARP_OPCODE_REPLY.to_be_bytes());
        reply[22..28].copy_from_slice(&ont_mac);
        reply[28..32].copy_from_slice(&target.octets());

        assert_eq!(parse_arp_reply(&reply, target), Some(ont_mac));

        assert_eq!(parse_arp_reply(&[], target), None);
        assert_eq!(parse_arp_reply(&[0u8; 40], target), None);

        let mut wrong_opcode = [0u8; 42];
        wrong_opcode[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
        wrong_opcode[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
        wrong_opcode[16..18].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
        wrong_opcode[18] = 6;
        wrong_opcode[19] = 4;
        wrong_opcode[20..22].copy_from_slice(&ARP_OPCODE_REQUEST.to_be_bytes()); // Request, not reply
        assert_eq!(parse_arp_reply(&wrong_opcode, target), None);
    }

    /// Regression: a successful read cleared the readiness, so frames queued behind it waited for
    /// another arrival. Any other ARP traffic arriving with the terminal's reply hid the reply until
    /// the timeout, and the `PPPoE` terminal probe reported a healthy ONT as unreachable.
    /// Concurrent probes must not take each other's replies either.
    /// Rootless run: `unshare -rn sh -c 'ip link set lo up && <test binary> --ignored queued'`.
    #[tokio::test]
    #[ignore = "needs CAP_NET_RAW (run inside `unshare -rn`)"]
    async fn should_find_the_reply_queued_behind_other_arp_frames() {
        let lo = sys::if_name_to_index("lo").expect("every network namespace has lo");
        let target = Ipv4Addr::new(192, 0, 2, 1);
        let prober = ArpProber::bind(lo, [0x02, 0, 0, 0, 0, 1]).unwrap();
        let injector = sys::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from(ETH_P_ARP.to_be()),
        )
        .unwrap();

        let reply_from = |ip: Ipv4Addr| {
            let mut frame = build_arp_probe([0x02, 0, 0, 0, 0, 2], Ipv4Addr::UNSPECIFIED, Some(ip));
            frame[20..22].copy_from_slice(&ARP_OPCODE_REPLY.to_be_bytes());
            frame
        };
        // Queued before the probe reads anything: unrelated replies, then the terminal's.
        for _ in 0..10 {
            let other = reply_from(Ipv4Addr::new(192, 0, 2, 99));
            sys::send_packet(injector.as_fd(), &other, lo, ETH_P_ARP, [0xff; 6]).unwrap();
        }
        sys::send_packet(
            injector.as_fd(),
            &reply_from(target),
            lo,
            ETH_P_ARP,
            [0xff; 6],
        )
        .unwrap();

        let reply = prober
            .probe(target, None, Duration::from_millis(500))
            .await
            .unwrap();
        assert_eq!(reply.map(|r| r.mac), Some([0x02, 0, 0, 0, 0, 2]));

        // Concurrent probes on one socket (discovery shares a prober per interface): the probe
        // reading first consumed the other's reply and dropped it, so a device that answered
        // was reported gone.
        let other = Ipv4Addr::new(192, 0, 2, 7);
        let inject = async {
            time::sleep(Duration::from_millis(50)).await;
            for ip in [other, target] {
                sys::send_packet(injector.as_fd(), &reply_from(ip), lo, ETH_P_ARP, [0xff; 6])
                    .unwrap();
            }
        };
        let theirs = prober.clone();
        let (first, second, ()) = tokio::join!(
            prober.probe(target, None, Duration::from_millis(500)),
            theirs.probe(other, None, Duration::from_millis(500)),
            inject,
        );
        assert!(first.unwrap().is_some(), "{target} answered");
        assert!(second.unwrap().is_some(), "{other} answered");
    }
}
