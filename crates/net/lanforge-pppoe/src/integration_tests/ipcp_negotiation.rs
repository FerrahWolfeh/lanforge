//! IPCP + IPv6CP against a scripted access concentrator (RFC 1332, RFC 5072, RFC 1661 §4.6).
//!
//! The concentrator answers every Configure-Request with the request's own Identifier, each
//! protocol after its own delay, as a busy BNG working through its RADIUS round-trips does.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::ipcp::{IpcpNegotiated, negotiate_ipcp};
use crate::session::PppoeSession;
use crate::{PppoeError, PppoeTransport};
use lanforge_transport::PppoeInertHandle;
use lanforge_types::identifiers::MacAddr;
use parking_lot::Mutex;
use tokio::time::sleep;

const IPCP: [u8; 2] = [0x80, 0x21];
const IPV6CP: [u8; 2] = [0x80, 0x57];
const MAC: MacAddr = MacAddr([2, 0, 0, 0xac, 0, 1]);
const ASSIGNED: Ipv4Addr = Ipv4Addr::new(100, 64, 7, 9);

/// How the scripted concentrator answers.
#[derive(Clone, Copy, Default)]
struct Bras {
    /// Delay before answering an IPCP Configure-Request.
    v4_delay: Duration,
    /// Delay before answering an `IPv6CP` Configure-Request.
    v6_delay: Duration,
    /// Configure-Nak the client's first Interface-Identifier with this one (RFC 5072 §4.1).
    v6_nak_ifid: Option<[u8; 8]>,
}

/// The concentrator's own Configure-Request: IPCP with its address, `IPv6CP` with its IFID.
fn bras_requests() -> [Vec<u8>; 2] {
    [
        vec![0x80, 0x21, 0x01, 0x01, 0x00, 0x0a, 0x03, 0x06, 10, 0, 0, 1],
        vec![
            0x80, 0x57, 0x01, 0x01, 0x00, 0x0e, 0x01, 0x0a, 0, 0, 0, 0, 0, 0, 0, 1,
        ],
    ]
}

/// IPCP Configure-Nak for `id`: our address and DNS, as a BNG hands them out.
fn ipcp_nak(id: u8) -> Vec<u8> {
    let mut f = vec![0x80, 0x21, 0x03, id, 0x00, 0x16];
    f.extend([0x03, 0x06]);
    f.extend(ASSIGNED.octets());
    f.extend([129, 0x06, 1, 1, 1, 1, 131, 0x06, 1, 0, 0, 1]);
    f
}

/// Whether an IPCP Configure-Request already carries the address the concentrator assigns.
fn asks_assigned(f: &[u8]) -> bool {
    f.windows(6)
        .any(|w| w[..2] == [0x03, 0x06] && w[2..] == ASSIGNED.octets())
}

/// Plays the concentrator; LCP Echo-Replies it receives go to `echoes`.
async fn run_bras(h: PppoeInertHandle, b: Bras, echoes: Arc<Mutex<Vec<Vec<u8>>>>) {
    for req in bras_requests() {
        h.inject_session(req).await;
    }
    // A keepalive probe in the middle of IPCP, carrying the concentrator's magic.
    h.inject_session(vec![
        0xc0, 0x21, 0x09, 0x07, 0x00, 0x08, 0x87, 0x65, 0x43, 0x21,
    ])
    .await;
    while let Some(f) = h.recv_session().await {
        if f.len() >= 6 && f[..3] == [0xc0, 0x21, 0x0a] {
            echoes.lock().push(f);
            continue;
        }
        if f.len() < 6 || f[2] != 0x01 {
            continue;
        }
        let (proto, id) = ([f[0], f[1]], f[3]);
        let reply = match proto {
            IPCP if asks_assigned(&f) => {
                let mut ack = f.clone();
                ack[2] = 0x02;
                (b.v4_delay, ack)
            }
            IPCP => (b.v4_delay, ipcp_nak(id)),
            IPV6CP => match b.v6_nak_ifid {
                Some(ifid) if f.get(8..16) != Some(&ifid[..]) => {
                    let mut nak = vec![0x80, 0x57, 0x03, id, 0x00, 0x0e, 0x01, 0x0a];
                    nak.extend(ifid);
                    (b.v6_delay, nak)
                }
                _ => {
                    let mut ack = f.clone();
                    ack[2] = 0x02;
                    (b.v6_delay, ack)
                }
            },
            _ => continue,
        };
        let h = h.clone();
        tokio::spawn(async move {
            sleep(reply.0).await;
            h.inject_session(reply.1).await;
        });
    }
}

const LOCAL_MAGIC: u32 = 0x1234_5678;

async fn negotiate(b: Bras) -> Result<IpcpNegotiated, PppoeError> {
    negotiate_seen(b, Arc::default()).await
}

async fn negotiate_seen(
    b: Bras,
    echoes: Arc<Mutex<Vec<Vec<u8>>>>,
) -> Result<IpcpNegotiated, PppoeError> {
    let (handle, transport) = PppoeTransport::inert();
    let session = PppoeSession::connect(transport, "wan0", MAC, 0x42)?;
    let bras = tokio::spawn(run_bras(handle, b, echoes));
    let res = negotiate_ipcp(&session, MAC, LOCAL_MAGIC, None).await;
    bras.abort();
    res
}

fn eui64_link_local() -> Ipv6Addr {
    "fe80::ff:feac:1".parse().unwrap()
}

/// RFC 1661 §4.6: a retransmission may keep its Identifier, and must, when answers take longer
/// than the retransmit interval: a new Identifier on every 1.5 s resend made each late Ack
/// answer a request already replaced, so a BNG answering in 2 s never completed IPCP.
#[tokio::test(start_paused = true)]
async fn ipcp_completes_with_a_bras_slower_than_the_retransmit_interval() {
    let done = negotiate(Bras {
        v4_delay: Duration::from_secs(2),
        v6_delay: Duration::from_secs(2),
        ..Bras::default()
    })
    .await
    .expect("a slow BNG must still complete IPCP");
    assert_eq!(done.local_ip, Some(ASSIGNED));
    assert_eq!(done.local_v6_ll, Some(eui64_link_local()));
}

/// RFC 5072: IPv6CP runs on its own. Its grace after IPv4 was counted from the start of the
/// phase, so an IPv4 finished after 4 s (Nak, then Ack, from a slow BNG) cut IPv6CP off at once:
/// the session came up without IPv6 until the next reconnect.
#[tokio::test(start_paused = true)]
async fn ipv6cp_keeps_its_grace_when_ipv4_finishes_late() {
    let done = negotiate(Bras {
        v4_delay: Duration::from_secs(5),
        v6_delay: Duration::from_millis(10_500),
        ..Bras::default()
    })
    .await
    .expect("negotiated");
    assert_eq!(done.local_ip, Some(ASSIGNED), "IPv4 done after Nak + Ack");
    assert_eq!(done.local_v6_ll, Some(eui64_link_local()));
}

/// RFC 5072 §4.1: the concentrator Naks our Interface-Identifier with the one to use. The next
/// request carried it, but the link-local put on the PPP link stayed the EUI-64 one, which the
/// peer never agreed to: its unicast ND to our negotiated address went nowhere.
#[tokio::test(start_paused = true)]
async fn ipv6cp_link_local_follows_a_nakd_interface_identifier() {
    let done = negotiate(Bras {
        v6_nak_ifid: Some([0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55]),
        ..Bras::default()
    })
    .await
    .expect("negotiated");
    assert_eq!(
        done.local_v6_ll,
        Some("fe80::211:22ff:fe33:4455".parse().unwrap())
    );
}

/// RFC 1661 §5.8: an Echo-Reply carries the sender's Magic-Number. During IPCP the reply copied
/// the request's payload, handing the concentrator its own magic back (a looped-back link to a
/// peer that checks).
#[tokio::test(start_paused = true)]
async fn echo_during_ipcp_is_answered_with_our_magic() {
    let echoes: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    negotiate_seen(Bras::default(), Arc::clone(&echoes))
        .await
        .expect("negotiated");
    let echoes = echoes.lock();
    assert_eq!(echoes.len(), 1, "the probe is answered");
    assert_eq!(echoes[0][3], 0x07, "same Identifier");
    assert_eq!(echoes[0][6..10], LOCAL_MAGIC.to_be_bytes());
}
