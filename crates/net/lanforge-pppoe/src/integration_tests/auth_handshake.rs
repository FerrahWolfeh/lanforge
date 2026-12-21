//! LCP → CHAP handshake against a scripted access concentrator (RFC 1661, RFC 1994).
//!
//! Owner logs (ISP BRAS, right after a lanforge restart): `CHAP Challenge timeout` and
//! `CHAP result timeout`, then a successful retry. Each test models one way a real, slow or lossy
//! concentrator behaves; the client must authenticate in all of them.

use std::time::Duration;

use crate::auth::authenticate;
use crate::lcp::negotiate_lcp;
use crate::session::PppoeSession;
use crate::{AuthMethod, PppoeCredentials, PppoeError, PppoeTransport};
use lanforge_transport::PppoeInertHandle;
use lanforge_types::identifiers::MacAddr;
use tokio::time::{Instant, sleep};

const LCP: [u8; 2] = [0xc0, 0x21];
const CHAP: [u8; 2] = [0xc2, 0x23];

/// How the scripted concentrator misbehaves.
#[derive(Clone, Copy, Default)]
struct Bras {
    /// Delay before answering each frame (busy BRAS after a reconnect storm).
    latency: Duration,
    /// One stall before the first answer; the BRAS then works through its queue promptly.
    initial_stall: Duration,
    /// Delay between the CHAP Response and Success (slow RADIUS).
    radius_delay: Duration,
    /// Ignore the first CHAP Response, then re-send a fresh Challenge (lost Response).
    drop_first_response: bool,
    /// Send an LCP Echo-Request once Opened and only challenge after it is answered.
    echo_before_challenge: bool,
    /// Negotiate PAP instead of CHAP and silently drop the first Authenticate-Request.
    pap_drop_first: bool,
    /// Open LCP but never challenge: a session the concentrator is still tearing down, handed
    /// out again under the same session ID right after a PADT (owner logs, MX204 BNG).
    never_challenge: bool,
    /// Configure-Reject the client's MRU option and ack only a request without it.
    reject_mru: bool,
    /// Once the client acks the opening request, propose PAP instead (the client Naks it), ack
    /// the client's request, and only then send an acceptable request again.
    withdraw_first: bool,
}

fn bras_conf_req(pap: bool) -> Vec<u8> {
    if pap {
        return vec![
            0xc0, 0x21, 0x01, 0x01, 0x00, 0x12, // Conf-Req id 1, len 18
            0x01, 0x04, 0x05, 0xd4, // MRU 1492
            0x03, 0x04, 0xc0, 0x23, // Auth: PAP
            0x05, 0x06, 0x87, 0x65, 0x43, 0x21, // Magic
        ];
    }
    vec![
        0xc0, 0x21, 0x01, 0x01, 0x00, 0x13, // Conf-Req id 1, len 19
        0x01, 0x04, 0x05, 0xc8, // MRU 1480
        0x03, 0x05, 0xc2, 0x23, 0x05, // Auth: CHAP-MD5
        0x05, 0x06, 0x87, 0x65, 0x43, 0x21, // Magic
    ]
}

fn challenge(id: u8) -> Vec<u8> {
    let mut c = vec![0xc2, 0x23, 0x01, id, 0x00, 0x1b, 0x10];
    c.extend((1..=16).map(|b| b ^ id));
    c.extend_from_slice(b"bras00");
    c
}

/// Plays the concentrator side. A Configure-Request received once Opened renegotiates LCP
/// (RFC 1661: Ack + own Configure-Request again), but the authenticator keeps waiting for the
/// Response to the Challenge it already sent and does not challenge again. A client that drops
/// that Challenge completes LCP and then waits for nothing.
async fn run_bras(h: PppoeInertHandle, b: Bras) {
    let mut acked_client = false;
    let mut got_ack = false;
    // Concentrators usually open with their own Configure-Request.
    h.inject_session(bras_conf_req(b.pap_drop_first)).await;
    let mut sent_req = true;
    let mut stalled = false;
    let mut opened = false;
    let mut challenge_id = 1u8;
    let mut responses = 0u32;
    let mut pap_requests = 0u32;
    let mut held_request: Option<Vec<u8>> = None;

    while let Some(f) = h.recv_session().await {
        if f.len() < 6 {
            continue;
        }
        if !stalled {
            stalled = true;
            sleep(b.initial_stall).await;
        }
        sleep(b.latency).await;
        let (proto, code, id) = ([f[0], f[1]], f[2], f[3]);
        match (proto, code) {
            (LCP, 0x01) if b.withdraw_first && !acked_client => held_request = Some(f),
            (LCP, 0x02) if b.withdraw_first && id == 0x01 => {
                h.inject_session(vec![
                    0xc0, 0x21, 0x01, 0x02, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23, // PAP
                ])
                .await;
            }
            (LCP, 0x03) if b.withdraw_first && id == 0x02 => {
                // The client's request is acked before the BRAS asks again: a client still
                // counting its Ack of request 1 opens LCP while the BRAS is in Req-Sent.
                if let Some(mut ack) = held_request.take() {
                    ack[2] = 0x02;
                    h.inject_session(ack).await;
                    acked_client = true;
                }
                sleep(Duration::from_millis(100)).await;
                let mut again = bras_conf_req(false);
                again[3] = 0x03;
                h.inject_session(again).await;
            }
            (LCP, 0x02) if b.withdraw_first && id == 0x03 => got_ack = true,
            (LCP, 0x01) if b.reject_mru && f.get(6) == Some(&0x01) => {
                let mut rej = vec![0xc0, 0x21, 0x04, id, 0x00, 0x08];
                rej.extend_from_slice(&f[6..10]);
                h.inject_session(rej).await;
            }
            (LCP, 0x01) => {
                let mut ack = f.clone();
                ack[2] = 0x02;
                h.inject_session(ack).await;
                acked_client = true;
                if !sent_req || opened {
                    sent_req = true;
                    h.inject_session(bras_conf_req(b.pap_drop_first)).await;
                }
            }
            (LCP, 0x02) if id == 0x01 => got_ack = true,
            (LCP, 0x0a) if opened && b.echo_before_challenge => {
                h.inject_session(challenge(challenge_id)).await;
            }
            ([0xc0, 0x23], 0x01) => {
                pap_requests += 1;
                if pap_requests > 1 {
                    h.inject_session(vec![0xc0, 0x23, 0x02, id, 0x00, 0x05, 0x00])
                        .await;
                }
            }
            (CHAP, 0x02) => {
                responses += 1;
                if b.drop_first_response && responses == 1 {
                    sleep(Duration::from_secs(3)).await;
                    challenge_id += 1;
                    h.inject_session(challenge(challenge_id)).await;
                    continue;
                }
                if id == challenge_id {
                    sleep(b.radius_delay).await;
                    h.inject_session(vec![0xc2, 0x23, 0x03, id, 0x00, 0x04])
                        .await;
                }
            }
            _ => {}
        }

        if !opened && acked_client && got_ack {
            opened = true;
            if b.pap_drop_first || b.never_challenge {
                continue;
            }
            if b.echo_before_challenge {
                h.inject_session(vec![
                    0xc0, 0x21, 0x09, 0x07, 0x00, 0x08, 0x87, 0x65, 0x43, 0x21,
                ])
                .await;
            } else {
                h.inject_session(challenge(challenge_id)).await;
            }
        }
    }
}

async fn handshake(b: Bras) -> Result<(), PppoeError> {
    let auth = if b.pap_drop_first {
        AuthMethod::Pap
    } else {
        AuthMethod::ChapMd5
    };
    let (handle, transport) = PppoeTransport::inert();
    let session = PppoeSession::connect(transport, "wan0", MacAddr([2, 0, 0, 0xac, 0, 1]), 0x42)?;
    let bras = tokio::spawn(run_bras(handle, b));

    let creds = PppoeCredentials {
        username: "user".into(),
        password: "secret".into(),
        auth,
    };
    let lcp = negotiate_lcp(&session, 1492, auth, None).await?;
    assert_eq!(lcp.auth_method, auth);
    // RFC 1661 §6.1: the BRAS receives at most its MRU option, so the link sends no more. The
    // interface took this end's own MRU (1492) as its MTU, and 1481–1492-byte packets were lost.
    if !b.pap_drop_first {
        assert_eq!((lcp.mru, lcp.link_mtu()), (1492, 1480));
    }
    let res = authenticate(&session, &creds, &lcp).await;
    bras.abort();
    res
}

/// `CHAP Challenge timeout` (owner, 09:34 / 09:51): the BRAS stalls ~1.2 s before its first
/// answer. A 1 s LCP retransmit bumps the request id, so the late Ack for the old id is ignored;
/// the BRAS is already Opened and challenges, the Challenge is discarded as "not LCP", LCP then
/// completes on the retransmit, and the client waits for a Challenge that never comes again.
#[tokio::test(start_paused = true)]
async fn chap_keeps_a_challenge_sent_before_lcp_completes() {
    handshake(Bras {
        initial_stall: Duration::from_millis(1200),
        ..Bras::default()
    })
    .await
    .expect("stalled BRAS must still authenticate");
}

/// RFC 1661 §4.6: the restart timer defaults to 3 s. With a 1 s timer, a BRAS that takes 1.5 s per
/// answer always acks a request id the client has already replaced, and LCP times out.
#[tokio::test(start_paused = true)]
async fn lcp_survives_a_bras_slower_than_one_second() {
    handshake(Bras {
        latency: Duration::from_millis(1500),
        ..Bras::default()
    })
    .await
    .expect("slow BRAS must still complete LCP");
}

/// `CHAP result timeout` (owner, 14:01): RADIUS answers after 7 s.
#[tokio::test(start_paused = true)]
async fn chap_waits_for_a_slow_radius() {
    handshake(Bras {
        radius_delay: Duration::from_secs(7),
        ..Bras::default()
    })
    .await
    .expect("slow RADIUS must still authenticate");
}

/// RFC 1994 §2.2: the authenticator retransmits a Challenge when the Response is lost; the peer
/// must answer every Challenge.
#[tokio::test(start_paused = true)]
async fn chap_answers_a_retransmitted_challenge() {
    handshake(Bras {
        drop_first_response: true,
        ..Bras::default()
    })
    .await
    .expect("re-sent Challenge must be answered");
}

/// RFC 1661 §5.8: Echo-Request in the Opened state must be answered, authentication phase included.
#[tokio::test(start_paused = true)]
async fn lcp_echo_is_answered_during_authentication() {
    handshake(Bras {
        echo_before_challenge: true,
        ..Bras::default()
    })
    .await
    .expect("Echo-Request during auth must be answered");
}

/// RFC 1334 §2.2.1: the PAP peer retransmits Authenticate-Request until Ack/Nak; one dropped
/// request must not fail the session.
#[tokio::test(start_paused = true)]
async fn pap_retransmits_a_dropped_request() {
    handshake(Bras {
        pap_drop_first: true,
        ..Bras::default()
    })
    .await
    .expect("PAP must retransmit");
}

/// Owner logs: right after a restart the BNG answered PADR with the session ID it was still
/// tearing down, opened LCP and never sent a Challenge; the client sat out the whole 20 s
/// authentication deadline before retrying (with a fresh ID it then worked). The authenticator
/// challenges as soon as the link is up (RFC 1994 §3), so missing Challenge must end the phase
/// within a few seconds.
#[tokio::test(start_paused = true)]
async fn a_missing_chap_challenge_ends_the_phase_within_seconds() {
    let started = Instant::now();
    let res = handshake(Bras {
        never_challenge: true,
        ..Bras::default()
    })
    .await;
    let waited = started.elapsed();
    assert!(matches!(res, Err(PppoeError::NoChallenge)), "{res:?}");
    assert!(
        waited <= Duration::from_secs(6),
        "waited {waited:?} for a Challenge"
    );
}

/// RFC 1661 §5.4: options the peer Configure-Rejects must be left out of the next request. Only
/// a rejected Authentication-Protocol was honoured, so a BNG that rejects the MRU option got the
/// same request until the LCP deadline, and the session never came up.
#[tokio::test(start_paused = true)]
async fn lcp_drops_an_option_the_bras_rejects() {
    handshake(Bras {
        reject_mru: true,
        ..Bras::default()
    })
    .await
    .expect("LCP must open without the rejected MRU");
}

/// RFC 1661 §4.1: a Configure-Request Nak'd after an earlier one was acked takes the peer back to
/// Req-Sent. The client still counted its first Ack, opened LCP as soon as its own request was
/// acked, and waited for a Challenge from a BRAS that was not Opened.
#[tokio::test(start_paused = true)]
async fn lcp_waits_for_a_new_request_after_naking_one() {
    handshake(Bras {
        withdraw_first: true,
        ..Bras::default()
    })
    .await
    .expect("LCP must open on the request the client acked last");
}
