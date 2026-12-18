use crate::config::PppoeConfig;
use crate::discovery::frame::{CODE_PADT, PppoeDiscoveryFrame};
use crate::error::PppoeError;
use crate::ipcp::{PPP_IPCP, PPP_IPV6CP};
use crate::lcp::{LCP_CONF_REQ, LCP_ECHO_REP, LCP_ECHO_REQ, LCP_TERM_ACK, LCP_TERM_REQ, PPP_LCP};
use crate::service::SystemInterrupt;
use crate::session::PppoeSession;
use lanforge_core::bus::{LanforgeEvent, PppoeEvent, SystemEvent};
use lanforge_core::context::{ConfigSubscription, LanforgeContext};
use lanforge_transport::{ArpProber, PppoeTransport};
use lanforge_types::config::ChangeImpact;
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::snapshot::InterfaceSnapshot;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, Interval, interval_at, timeout_at};
use tracing::{debug, info, warn};

pub const PPP_IP: u16 = 0x0021;
pub const PPP_IPV6: u16 = 0x0057;

/// The discovery-stage identity of the live session, to recognise the concentrator's PADT.
#[derive(Clone, Copy)]
pub(crate) struct PadtWatch<'a> {
    pub transport: &'a PppoeTransport,
    pub ac_mac: MacAddr,
    pub session_id: u16,
}

impl PadtWatch<'_> {
    fn matches(&self, frame: &[u8]) -> bool {
        PppoeDiscoveryFrame::parse(frame).is_some_and(|f| {
            f.code == CODE_PADT && f.session_id == self.session_id && f.src_mac == self.ac_mac
        })
    }
}

/// The LCP echo timer: first tick one period from now (an immediate tick would count a missed
/// echo before the peer could answer). With `0` (echo off) the loop never polls it.
fn echo_timer(interval_secs: u64) -> Interval {
    let period = Duration::from_secs(interval_secs.max(1));
    interval_at(Instant::now() + period, period)
}

/// Echo-Requests sent, one per second, to confirm the session once the WAN carrier returns.
const CARRIER_RETURN_ECHOES: u32 = 5;

/// The WAN link's carrier in the interfaces snapshot; `None` while the link is unknown.
fn wan_carrier(links: &InterfaceSnapshot, iface: &str) -> Option<bool> {
    links.find_by_name(iface).map(|l| l.carrier)
}

/// Why the watch of an opened link ended without an error.
#[derive(Debug)]
pub(crate) enum Watched {
    Interrupted(SystemInterrupt),
    /// The peer sent a Configure-Request on an opened layer: the link renegotiates from that
    /// layer up, on the same session.
    Renegotiate(Renegotiation),
}

/// The layer a peer renegotiates, and the Configure-Request it opened with (protocol first).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Renegotiation {
    pub layer: Layer,
    pub request: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layer {
    /// LCP: authentication and the NCPs follow (RFC 1661 §3.2).
    Lcp,
    /// IPCP or `IPv6CP`: LCP and authentication stay up.
    Ncp,
}

/// Watches the live session. `config_sub` is the service's own subscription: a change seen here
/// counts as applied for the service too, and a change that arrived while the session was being
/// negotiated is still pending here (a fresh subscription would have missed it).
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_keepalive(
    session: &PppoeSession,
    ctx: &LanforgeContext,
    local_magic: u32,
    peer_magic: u32,
    config_sub: &mut ConfigSubscription<PppoeConfig>,
    prober: Option<(&ArpProber, Ipv4Addr, Option<Ipv4Addr>, Duration)>,
    padt: PadtWatch<'_>,
) -> Result<Watched, PppoeError> {
    let mut echo_id: u8 = 0;
    let mut disc_buf = [0u8; 1500];
    let mut watch_padt = true;
    let mut failed_echoes: u32 = 0;

    let applied = config_sub.current();
    let mut interval_secs = applied.lcp_echo_interval_secs;
    let mut max_failures = applied.lcp_echo_max_failures;
    let mut interval_timer = echo_timer(interval_secs);

    // A carrier loss alone never ends the session: a short flap must not cost a reconnect and a
    // new delegated prefix. When the carrier returns, the session is confirmed with fast echoes
    // instead of waiting out the regular schedule: a concentrator that dropped it during the
    // outage never answers again, and every second spent on it is a second offline.
    // A `wan_iface` change ends this watch (Rebind), so the name is fixed here.
    let wan_iface = applied.wan_iface.clone();
    let mut links = ctx.watch_interfaces();
    let mut carrier = wan_carrier(&links.borrow_and_update(), &wan_iface);
    let mut confirming = false;

    let mut bus_rx = ctx.bus_ref().subscribe_system();
    let mut read_buf = [0u8; 1500];

    loop {
        if !ctx.is_running() {
            debug!("Lanforge context stopped, exiting keepalive loop");
            return Ok(Watched::Interrupted(SystemInterrupt::Shutdown));
        }

        tokio::select! {
            delta_opt = config_sub.next() => {
                // The subscription only closes with the context: the daemon is going away.
                let Some(delta) = delta_opt else { return Ok(Watched::Interrupted(SystemInterrupt::Shutdown)); };
                if !delta.new.enabled {
                    info!("PPPoE disabled during keepalive; terminating session");
                    return Ok(Watched::Interrupted(SystemInterrupt::ConfigDisabled));
                }
                match delta.impact {
                    ChangeImpact::None => {}
                    ChangeImpact::Hot => {
                        if delta.new.lcp_echo_interval_secs != interval_secs
                            || delta.new.lcp_echo_max_failures != max_failures
                        {
                            interval_secs = delta.new.lcp_echo_interval_secs;
                            max_failures = delta.new.lcp_echo_max_failures;
                            interval_timer = echo_timer(interval_secs);
                            confirming = false;
                            info!(interval_secs, max_failures, "PPPoE LCP echo timers updated in place");
                        }
                    }
                    ChangeImpact::Reconnect | ChangeImpact::Rebind => {
                        info!("PPPoE keepalive received config change requiring reconnect; terminating session to reconnect");
                        return Ok(Watched::Interrupted(SystemInterrupt::ConfigUpdated));
                    }
                }
            }
            Ok(()) = links.changed() => {
                let now = wan_carrier(&links.borrow_and_update(), &wan_iface);
                match (carrier, now) {
                    (Some(true), Some(false)) => {
                        warn!(wan_iface = %wan_iface, "WAN carrier lost; keeping the session until it is back");
                    }
                    (Some(false), Some(true)) if interval_secs > 0 && max_failures > 0 => {
                        info!(wan_iface = %wan_iface, "WAN carrier back; confirming the session");
                        confirming = true;
                        failed_echoes = 0;
                        // The path carries traffic a moment after the carrier: an echo sent
                        // right away is lost and reads as a missed reply on a healthy session.
                        let period = Duration::from_secs(1);
                        interval_timer = interval_at(Instant::now() + period, period);
                    }
                    _ => {}
                }
                carrier = now;
            }
            // Echo off (`0`): the arm is disabled rather than ticking every second for nothing.
            _ = interval_timer.tick(), if interval_secs > 0 => {
                let limit = if confirming { CARRIER_RETURN_ECHOES } else { max_failures };
                echo_id = echo_id.wrapping_add(1);
                if let Err(e) = send_echo_request(
                    session,
                    echo_id,
                    local_magic,
                ).await {
                    warn!(error = %e, "Failed to send LCP Echo-Request");
                }

                failed_echoes += 1;
                // The request just sent is outstanding, not missed yet.
                let missed = failed_echoes - 1;
                if missed > 0 {
                    warn!(
                        missed,
                        max = limit,
                        "Missing LCP Echo-Reply from ISP Access Concentrator"
                    );
                    let _ = ctx.bus_ref().publish(LanforgeEvent::Pppoe(PppoeEvent::KeepaliveWarning {
                        consecutive_failures: missed,
                        max_failures: limit,
                    }));
                }
                if limit > 0 && failed_echoes > limit {
                    warn!(
                        missed,
                        max = limit,
                        "LCP keepalive failure threshold exceeded, disconnecting PPPoE session"
                    );
                    if let Some((arp, target_ip, sender_ip, timeout)) = prober {
                        if let Ok(Some(reply)) = arp.probe(target_ip, sender_ip, timeout).await {
                            info!(
                                target_ip = %target_ip,
                                rtt_ms = reply.rtt.as_secs_f64() * 1000.0,
                                "Terminal responded to probe: local hardware underlay is intact, failure is upstream with ISP/optical link"
                            );
                            return Err(PppoeError::KeepAliveTimeout);
                        }
                        warn!(
                            target_ip = %target_ip,
                            "Terminal failed to respond to probe: local hardware/terminal crash or cable disconnected"
                        );
                        return Err(PppoeError::TerminalUnreachable(target_ip, "wan".into()));
                    }
                    return Err(PppoeError::KeepAliveTimeout);
                }
            }

            read_res = session.recv_ppp_frame(&mut read_buf) => {
                match read_res {
                    Ok(n) if n > 0 => {
                        let missed_before = failed_echoes.saturating_sub(1);
                        let action = handle_incoming_frame(
                            session,
                            &read_buf[..n],
                            local_magic,
                            peer_magic,
                            &mut failed_echoes,
                        ).await;
                        match action {
                            KeepaliveAction::PeerTerminated => {
                                return Err(PppoeError::LcpFailed(
                                    "Peer terminated session (LCP Terminate-Request)".into(),
                                ));
                            }
                            KeepaliveAction::Renegotiate(renegotiation) => {
                                return Ok(Watched::Renegotiate(renegotiation));
                            }
                            KeepaliveAction::Continue => {}
                        }
                        // Pairs every KeepaliveWarning run with its end.
                        if missed_before > 0 && failed_echoes == 0 {
                            let _ = ctx.bus_ref().publish(LanforgeEvent::Pppoe(PppoeEvent::KeepaliveRestored));
                        }
                        if confirming && failed_echoes == 0 {
                            info!("Session confirmed after the WAN carrier returned");
                            confirming = false;
                            interval_timer = echo_timer(interval_secs);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!(error = %e, "PPPoE channel read error during keepalive");
                        return Err(e);
                    }
                }
            }

            // RFC 2516 §5.5: the concentrator may end the session at any time with a PADT.
            disc_res = padt.transport.recv_discovery(&mut disc_buf), if watch_padt => match disc_res {
                Ok(n) if padt.matches(&disc_buf[..n]) => {
                    warn!(session_id = padt.session_id, "Access concentrator terminated the session (PADT)");
                    return Err(PppoeError::PadtReceived);
                }
                Ok(_) => {}
                Err(e) => {
                    // LCP echo still detects a dead session; do not spin on a broken socket.
                    warn!(error = %e, "Discovery socket error; no longer watching for PADT");
                    watch_padt = false;
                }
            },
            event_res = bus_rx.recv() => match event_res {
                Ok(timed) if matches!(timed.event, LanforgeEvent::System(SystemEvent::Shutdown)) => {
                    info!("PPPoE keepalive received system shutdown");
                    return Ok(Watched::Interrupted(SystemInterrupt::Shutdown));
                }
                Err(RecvError::Closed) => return Ok(Watched::Interrupted(SystemInterrupt::Shutdown)),
                // A lagged receiver only missed notifications; the session is fine.
                Ok(_) | Err(RecvError::Lagged(_)) => {}
            },
        }
    }
}

/// Echo-Requests sent to confirm a session taken over from a previous process, one per second.
const TAKEOVER_ECHOES: u8 = 3;

/// Whether the concentrator still answers on a session taken over from a previous process: an
/// Echo-Reply within [`TAKEOVER_ECHOES`] seconds. Frames queued while no process served the
/// session (the concentrator's own Echo-Requests) are answered on the way.
pub(crate) async fn confirm_alive(
    session: &PppoeSession,
    local_magic: u32,
    peer_magic: u32,
) -> bool {
    let mut buf = [0u8; 1500];
    for id in 1..=TAKEOVER_ECHOES {
        if let Err(e) = send_echo_request(session, id, local_magic).await {
            warn!(error = %e, "Cannot send LCP Echo-Request on the kept session");
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let n = match timeout_at(deadline, session.recv_ppp_frame(&mut buf)).await {
                Err(_) => break,
                Ok(Err(e)) => {
                    warn!(error = %e, "PPPoE channel read error on the kept session");
                    return false;
                }
                Ok(Ok(n)) => n,
            };
            // Set to 0 by an Echo-Reply.
            let mut unanswered = 1;
            let action =
                handle_incoming_frame(session, &buf[..n], local_magic, peer_magic, &mut unanswered)
                    .await;
            // A peer that renegotiates is not confirmed: the session is dialled again.
            if action != KeepaliveAction::Continue {
                return false;
            }
            if unanswered == 0 {
                return true;
            }
        }
    }
    false
}

async fn send_echo_request(session: &PppoeSession, id: u8, magic: u32) -> Result<(), PppoeError> {
    let mut pkt = [0u8; 10];
    pkt[0..2].copy_from_slice(&PPP_LCP.to_be_bytes());
    pkt[2] = LCP_ECHO_REQ;
    pkt[3] = id;
    pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
    pkt[6..10].copy_from_slice(&magic.to_be_bytes());

    session.send_ppp_frame(&pkt).await
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeepaliveAction {
    Continue,
    PeerTerminated,
    Renegotiate(Renegotiation),
}

async fn handle_incoming_frame(
    session: &PppoeSession,
    frame: &[u8],
    local_magic: u32,
    _peer_magic: u32,
    failed_echoes: &mut u32,
) -> KeepaliveAction {
    let data = if frame.len() >= 2 && frame[0] == 0xff && frame[1] == 0x03 {
        &frame[2..]
    } else {
        frame
    };

    if data.len() < 2 {
        return KeepaliveAction::Continue;
    }

    let proto = u16::from_be_bytes([data[0], data[1]]);
    if proto == PPP_LCP {
        handle_lcp_frame(session, &data[2..], local_magic, failed_echoes).await
    } else if proto == PPP_IPCP || proto == PPP_IPV6CP {
        handle_ncp_frame(session, proto, &data[2..]).await
    } else if proto == PPP_IP || proto == PPP_IPV6 {
        debug!(
            proto = format_args!("{proto:#06x}"),
            len = data.len(),
            "Data plane packet received on control channel"
        );
        KeepaliveAction::Continue
    } else {
        debug!(
            proto = format_args!("{proto:#06x}"),
            "Unknown PPP protocol received, sending Protocol-Reject"
        );
        send_protocol_reject(session, proto, data).await;
        KeepaliveAction::Continue
    }
}

async fn handle_lcp_frame(
    session: &PppoeSession,
    lcp_data: &[u8],
    local_magic: u32,
    failed_echoes: &mut u32,
) -> KeepaliveAction {
    if lcp_data.len() < 4 {
        return KeepaliveAction::Continue;
    }

    let code = lcp_data[0];
    let id = lcp_data[1];
    let len = u16::from_be_bytes([lcp_data[2], lcp_data[3]]) as usize;

    if lcp_data.len() < len || len < 4 {
        return KeepaliveAction::Continue;
    }

    let payload = &lcp_data[4..len];

    match code {
        LCP_ECHO_REP => {
            if *failed_echoes > 1 {
                info!(
                    id,
                    missed = *failed_echoes - 1,
                    "LCP keepalive recovered, received Echo-Reply from ISP Access Concentrator"
                );
            }
            *failed_echoes = 0;
            debug!(id, "Received LCP Echo-Reply from BRAS");
            KeepaliveAction::Continue
        }
        LCP_ECHO_REQ => {
            let mut rep = [0u8; 512];
            let rep_len = 6 + payload.len().min(500);
            rep[0..2].copy_from_slice(&PPP_LCP.to_be_bytes());
            rep[2] = LCP_ECHO_REP;
            rep[3] = id;
            #[allow(clippy::cast_possible_truncation)]
            let l = (4 + payload.len().min(500)) as u16;
            rep[4..6].copy_from_slice(&l.to_be_bytes());

            if payload.len() >= 4 {
                rep[6..10].copy_from_slice(&local_magic.to_be_bytes());
                if payload.len() > 4 {
                    let extra = (payload.len() - 4).min(496);
                    rep[10..10 + extra].copy_from_slice(&payload[4..4 + extra]);
                }
            }
            let _ = session.send_ppp_frame(&rep[..rep_len]).await;
            KeepaliveAction::Continue
        }
        LCP_TERM_REQ => {
            info!(id, "Peer sent LCP Terminate-Request, sending Terminate-Ack");
            let mut ack = [0u8; 6];
            ack[0..2].copy_from_slice(&PPP_LCP.to_be_bytes());
            ack[2] = LCP_TERM_ACK;
            ack[3] = id;
            ack[4..6].copy_from_slice(&4u16.to_be_bytes());
            let _ = session.send_ppp_frame(&ack).await;
            KeepaliveAction::PeerTerminated
        }
        LCP_TERM_ACK => {
            debug!(id, "Peer acknowledged LCP termination");
            KeepaliveAction::Continue
        }
        // RFC 1661 §4.3, Opened + RCR: This-Layer-Down, then the link negotiates again.
        LCP_CONF_REQ => {
            info!(id, "Peer renegotiating LCP on the opened link");
            let mut request = PPP_LCP.to_be_bytes().to_vec();
            request.extend_from_slice(&lcp_data[..len]);
            KeepaliveAction::Renegotiate(Renegotiation {
                layer: Layer::Lcp,
                request,
            })
        }
        _ => {
            debug!(code, id, "Unhandled LCP packet in keepalive phase");
            KeepaliveAction::Continue
        }
    }
}

/// An NCP frame on the opened link (the kernel queues them on the PPP unit). A
/// Configure-Request renegotiates the NCPs; a Terminate-Request is acknowledged (RFC 1661 §5.2);
/// the rest answers no request of ours. Never Protocol-Rejected: that would tell the peer this
/// end does not speak IP.
async fn handle_ncp_frame(session: &PppoeSession, proto: u16, ncp_data: &[u8]) -> KeepaliveAction {
    let [code, id, ..] = *ncp_data else {
        return KeepaliveAction::Continue;
    };
    match code {
        LCP_CONF_REQ => {
            info!(
                proto = format_args!("{proto:#06x}"),
                id, "Peer renegotiating an NCP on the opened link"
            );
            let mut request = proto.to_be_bytes().to_vec();
            request.extend_from_slice(ncp_data);
            KeepaliveAction::Renegotiate(Renegotiation {
                layer: Layer::Ncp,
                request,
            })
        }
        LCP_TERM_REQ => {
            warn!(
                proto = format_args!("{proto:#06x}"),
                id, "Peer closed an NCP; acknowledging"
            );
            let [hi, lo] = proto.to_be_bytes();
            let _ = session
                .send_ppp_frame(&[hi, lo, LCP_TERM_ACK, id, 0x00, 0x04])
                .await;
            KeepaliveAction::Continue
        }
        _ => {
            debug!(
                proto = format_args!("{proto:#06x}"),
                code, "NCP frame on the opened link ignored"
            );
            KeepaliveAction::Continue
        }
    }
}

async fn send_protocol_reject(session: &PppoeSession, rejected_proto: u16, original_data: &[u8]) {
    let mut rej = [0u8; 512];
    let extra_len = original_data.len().min(500);
    let total_len = 6 + 2 + extra_len;

    rej[0..2].copy_from_slice(&PPP_LCP.to_be_bytes());
    rej[2] = 0x08; // Protocol-Reject
    rej[3] = 1; // ID
    #[allow(clippy::cast_possible_truncation)]
    let len = (4 + 2 + extra_len) as u16;
    rej[4..6].copy_from_slice(&len.to_be_bytes());
    rej[6..8].copy_from_slice(&rejected_proto.to_be_bytes());
    rej[8..8 + extra_len].copy_from_slice(&original_data[..extra_len]);

    let _ = session.send_ppp_frame(&rej[..total_len]).await;
}
