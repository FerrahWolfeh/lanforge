//! `DHCPv6` prefix delegation client (RFC 8415, requesting router): asks the ISP for an `IA_PD`
//! and keeps it.
//!
//! [`PdClient`] is the protocol alone. It opens no socket and reads no clock: the caller sends
//! what [`PdClient::poll`] returns, sleeps until [`PdClient::deadline`] and hands received
//! datagrams to [`PdClient::receive`]. [`PdClient::lease`] is the delegation held.
//!
//! A lease outlives its link: it stays usable while the WAN is down and until a new session
//! confirms or replaces it, so a short outage changes nothing on the LAN.

pub mod host;
pub mod service;

use dhcproto::v6::{
    DhcpOption, DhcpOptions, IAPD, IAPrefix, Message, MessageType, ORO, OptionCode, Status,
};
use dhcproto::{Decodable, Decoder, Encodable};
use rand::RngExt;
use std::cmp::Reverse;
use std::net::Ipv6Addr;
use std::ops::RangeInclusive;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{debug, info, warn};

const SOL_MAX_RT_CODE: u16 = 82;
/// Values a server may set `SOL_MAX_RT` to (RFC 8415 §21.24).
const SOL_MAX_RT_RANGE: RangeInclusive<u32> = 60..=86_400;
const REQ_MAX_RC: u32 = 10;
/// How long a new session waits for the server to confirm the old prefix before asking for any.
/// RFC 8415 §18.2.12 allows 10 s (`CNF_MAX_RD`). Many ISPs just drop the question, and the LAN
/// has no working GUA meanwhile; the Solicit that follows still names the old prefix.
const VERIFY_MAX: Duration = Duration::from_secs(4);
/// Pause before starting over when a server offers a prefix and then refuses it.
const REFUSED_DELAY: Duration = Duration::from_secs(10);
/// Least time between a Reply and the next Renew, whatever T1 says.
const MIN_T1: u32 = 10;

/// A delegated prefix. `None` in a deadline means it never comes (infinite lifetime).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdLease {
    pub server_duid: Vec<u8>,
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub renew_at: Option<Instant>,
    pub rebind_at: Option<Instant>,
    pub preferred_until: Option<Instant>,
    pub valid_until: Option<Instant>,
}

/// Why there is no usable delegation although a server answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdProblem {
    /// The server has no prefix for this client.
    NoPrefixAvailable,
    /// The delegated prefix is longer than the /64 a LAN needs.
    PrefixTooLong(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// No link.
    Idle,
    Solicit,
    Request,
    Bound,
    Renew,
    Rebind,
    /// A Rebind on a new link, asking whether the old prefix still holds.
    Verify,
}

impl Phase {
    const fn message(self) -> Option<MessageType> {
        match self {
            Self::Idle | Self::Bound => None,
            Self::Solicit => Some(MessageType::Solicit),
            Self::Request => Some(MessageType::Request),
            Self::Renew => Some(MessageType::Renew),
            Self::Rebind | Self::Verify => Some(MessageType::Rebind),
        }
    }
}

/// One message exchange and its retransmissions (RFC 8415 §15).
#[derive(Debug, Clone)]
struct Exchange {
    xid: [u8; 3],
    started: Instant,
    first_sent: Option<Instant>,
    sent: u32,
    timeout: Duration,
    next: Instant,
}

impl Exchange {
    fn new(next: Instant) -> Self {
        Self {
            xid: rand::random(),
            started: next,
            first_sent: None,
            sent: 0,
            timeout: Duration::ZERO,
            next,
        }
    }
}

#[derive(Debug, Clone)]
struct Offer {
    server_duid: Vec<u8>,
    preference: u8,
    prefix: Ipv6Addr,
    prefix_len: u8,
}

/// What an `IA_PD` in a server's message amounts to.
enum Answer {
    Granted(PdLease),
    /// The prefix held is no longer ours, and none replaces it.
    Withdrawn,
    NoBinding,
    Unusable(PdProblem),
    /// Nothing to act on: keep retransmitting.
    Nothing,
}

/// The client's side of one `IA_PD`.
#[derive(Debug, Clone)]
pub struct PdClient {
    duid: Vec<u8>,
    iaid: u32,
    /// Prefix length to ask for.
    hint: Option<u8>,
    /// Cleared when a server has no prefix for the hint: any length is better than none.
    use_hint: bool,
    sol_max_rt: Duration,
    phase: Phase,
    exchange: Exchange,
    /// Best Advertise so far; the one a Request goes to.
    offer: Option<Offer>,
    lease: Option<PdLease>,
    problem: Option<PdProblem>,
}

impl PdClient {
    /// A client without a link. `lease` is the delegation a previous run left.
    #[must_use]
    pub fn new(
        duid: Vec<u8>,
        iaid: u32,
        hint: Option<u8>,
        lease: Option<PdLease>,
        now: Instant,
    ) -> Self {
        Self {
            duid,
            iaid,
            hint,
            use_hint: true,
            sol_max_rt: Duration::from_secs(3600),
            phase: Phase::Idle,
            exchange: Exchange::new(now),
            offer: None,
            lease,
            problem: None,
        }
    }

    /// The length to ask for from the next Solicit on.
    pub const fn set_hint(&mut self, len: u8) {
        self.hint = Some(len);
    }

    /// The delegation held, if any; expired ones are dropped by [`Self::poll`].
    #[must_use]
    pub const fn lease(&self) -> Option<&PdLease> {
        self.lease.as_ref()
    }

    #[must_use]
    pub const fn problem(&self) -> Option<PdProblem> {
        self.problem
    }

    /// The link is the one the lease was granted on (the daemon restarted, the session did not):
    /// carry on with it.
    pub fn link_kept(&mut self, now: Instant) {
        if self.lease.is_some() {
            self.phase = Phase::Bound;
        } else {
            self.link_up(now);
        }
    }

    /// A new link: confirm the lease held (RFC 8415 §18.2.12) or ask for one.
    pub fn link_up(&mut self, now: Instant) {
        self.use_hint = true;
        if self.lease.is_some() {
            self.start(Phase::Verify, now);
        } else {
            // RFC 8415 §18.2.1: the first Solicit is delayed by up to SOL_MAX_DELAY.
            let delay = Duration::from_secs(1).mul_f64(rand::random());
            self.start(Phase::Solicit, now + delay);
        }
    }

    /// The link is gone. The lease is kept for the next one.
    pub const fn link_down(&mut self) {
        self.phase = Phase::Idle;
    }

    /// Gives the delegation back: the Release to send, once, if there was a lease and a link.
    /// Only for an admin turning the client off, never for a shutdown (RFC 9096 §3.1).
    pub fn release(&mut self, now: Instant) -> Option<Vec<u8>> {
        let linked = self.phase != Phase::Idle;
        self.phase = Phase::Idle;
        let lease = self.lease.take()?;
        self.exchange = Exchange::new(now);
        linked
            .then(|| {
                self.encode(
                    MessageType::Release,
                    Some(lease.server_duid),
                    Some((lease.prefix, lease.prefix_len)),
                    now,
                )
            })
            .flatten()
    }

    /// When [`Self::poll`] has something to do next.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let lease = self.lease.as_ref();
        let expiry = lease.and_then(|l| l.valid_until);
        let step = match self.phase {
            Phase::Idle => None,
            Phase::Bound => earliest(
                lease.and_then(|l| l.renew_at),
                lease.and_then(|l| l.rebind_at),
            ),
            Phase::Renew => earliest(Some(self.exchange.next), lease.and_then(|l| l.rebind_at)),
            Phase::Verify => earliest(
                Some(self.exchange.next),
                Some(self.exchange.started + VERIFY_MAX),
            ),
            Phase::Solicit | Phase::Request | Phase::Rebind => Some(self.exchange.next),
        };
        earliest(step, expiry)
    }

    /// Runs the timers due at `now`. Returns the datagram to send to
    /// `All_DHCP_Relay_Agents_and_Servers`, if any.
    pub fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);

        if let Some(lease) = self.lease.take_if(|l| due(l.valid_until)) {
            warn!(prefix = %lease.prefix, len = lease.prefix_len, "Delegated prefix expired");
            if matches!(
                self.phase,
                Phase::Bound | Phase::Renew | Phase::Rebind | Phase::Verify
            ) {
                self.start(Phase::Solicit, now);
            }
        }

        let renew_due = due(self.lease.as_ref().and_then(|l| l.renew_at));
        let rebind_due = due(self.lease.as_ref().and_then(|l| l.rebind_at));
        let timer_due = self.exchange.next <= now;
        match self.phase {
            Phase::Bound | Phase::Renew if rebind_due => self.start(Phase::Rebind, now),
            Phase::Bound if renew_due => self.start(Phase::Renew, now),
            Phase::Verify if self.exchange.started + VERIFY_MAX <= now => {
                debug!("No answer about the previous prefix, soliciting");
                self.start(Phase::Solicit, now);
            }
            // The first timeout closes the collection of Advertises (RFC 8415 §18.2.1).
            Phase::Solicit if timer_due && self.offer.is_some() => self.start(Phase::Request, now),
            Phase::Request if timer_due && self.exchange.sent >= REQ_MAX_RC => {
                self.start(Phase::Solicit, now);
            }
            _ => {}
        }

        let message = self.phase.message()?;
        if self.exchange.next > now {
            return None;
        }
        self.schedule_retransmission(now);
        let held = self.lease.as_ref().map(|l| (l.prefix, l.prefix_len));
        let (server, prefix) = match self.phase {
            Phase::Request => {
                let offer = self.offer.as_ref()?;
                (
                    Some(offer.server_duid.clone()),
                    Some((offer.prefix, offer.prefix_len)),
                )
            }
            Phase::Renew => (self.lease.as_ref().map(|l| l.server_duid.clone()), held),
            // The old prefix is the best hint there is.
            Phase::Solicit if self.use_hint => (
                None,
                held.or_else(|| self.hint.map(|len| (Ipv6Addr::UNSPECIFIED, len))),
            ),
            Phase::Solicit => (None, None),
            _ => (None, held),
        };
        self.encode(message, server, prefix, now)
    }

    /// Takes a datagram received on the client port. Anything that is not a server's answer to
    /// the exchange in progress is ignored.
    pub fn receive(&mut self, datagram: &[u8], now: Instant) {
        let Ok(msg) = Message::decode(&mut Decoder::new(datagram)) else {
            return;
        };
        let expected = match self.phase {
            Phase::Idle | Phase::Bound => return,
            Phase::Solicit => MessageType::Advertise,
            _ => MessageType::Reply,
        };
        let for_us = matches!(msg.opts().get(OptionCode::ClientId), Some(DhcpOption::ClientId(id)) if *id == self.duid);
        let Some(DhcpOption::ServerId(server)) = msg.opts().get(OptionCode::ServerId) else {
            return;
        };
        if msg.msg_type() != expected
            || msg.xid() != self.exchange.xid
            || self.exchange.sent == 0
            || !for_us
        {
            return;
        }
        // Honoured even when the server has nothing to offer (RFC 8415 §18.2.9).
        if let Some(secs) = sol_max_rt(msg.opts()) {
            self.sol_max_rt = Duration::from_secs(u64::from(secs));
        }

        let answer = self.read_answer(msg.opts(), server, now);
        if self.phase == Phase::Solicit {
            self.on_advertise(answer, msg.opts(), now);
        } else {
            self.on_reply(answer, server, now);
        }
    }

    fn on_advertise(&mut self, answer: Answer, opts: &DhcpOptions, now: Instant) {
        let lease = match answer {
            Answer::Granted(lease) => lease,
            Answer::Unusable(problem) => return self.set_problem(problem),
            _ => return,
        };
        let preference = match opts.get(OptionCode::Preference) {
            Some(DhcpOption::Preference(p)) => *p,
            _ => 0,
        };
        if self
            .offer
            .as_ref()
            .is_none_or(|o| preference > o.preference)
        {
            self.offer = Some(Offer {
                server_duid: lease.server_duid,
                preference,
                prefix: lease.prefix,
                prefix_len: lease.prefix_len,
            });
        }
        // Wait for better offers only during the first timeout.
        if preference == u8::MAX || self.exchange.sent > 1 {
            self.start(Phase::Request, now);
        }
    }

    fn on_reply(&mut self, answer: Answer, server: &[u8], now: Instant) {
        match answer {
            Answer::Granted(lease) => {
                if self
                    .lease
                    .as_ref()
                    .is_none_or(|l| (l.prefix, l.prefix_len) != (lease.prefix, lease.prefix_len))
                {
                    info!(prefix = %lease.prefix, len = lease.prefix_len, "Prefix delegated");
                }
                self.lease = Some(lease);
                self.problem = None;
                self.offer = None;
                self.phase = Phase::Bound;
            }
            Answer::Withdrawn => {
                info!("The server withdrew the delegated prefix");
                self.lease = None;
                self.start(Phase::Solicit, now);
            }
            // The server lost the binding: ask it to make it again (RFC 8415 §18.2.10.1).
            Answer::NoBinding if self.phase != Phase::Request => {
                if let Some(lease) = &self.lease {
                    let offer = Offer {
                        server_duid: server.to_vec(),
                        preference: 0,
                        prefix: lease.prefix,
                        prefix_len: lease.prefix_len,
                    };
                    self.start(Phase::Request, now);
                    self.offer = Some(offer);
                }
            }
            Answer::Unusable(problem) => {
                self.set_problem(problem);
                if self.phase == Phase::Request {
                    self.start(Phase::Solicit, now + REFUSED_DELAY);
                }
            }
            Answer::NoBinding => self.start(Phase::Solicit, now + REFUSED_DELAY),
            Answer::Nothing => {}
        }
    }

    fn set_problem(&mut self, problem: PdProblem) {
        if problem == PdProblem::NoPrefixAvailable {
            self.use_hint = false;
        }
        if self.problem != Some(problem) {
            warn!(?problem, "The server delegates no usable prefix");
            self.problem = Some(problem);
        }
    }

    /// Reads our `IA_PD` out of an Advertise or a Reply.
    fn read_answer(&self, opts: &DhcpOptions, server: &[u8], now: Instant) -> Answer {
        let ia = opts
            .get_all(OptionCode::IAPD)
            .into_iter()
            .flatten()
            .find_map(|opt| match opt {
                DhcpOption::IAPD(ia) if ia.id == self.iaid => Some(ia),
                _ => None,
            });
        for status in [Some(opts), ia.map(|ia| &ia.opts)]
            .into_iter()
            .flatten()
            .filter_map(status_of)
        {
            match status {
                Status::Success => {}
                Status::NoPrefixAvail => return Answer::Unusable(PdProblem::NoPrefixAvailable),
                Status::NoBinding => return Answer::NoBinding,
                _ => return Answer::Nothing,
            }
        }
        // RFC 8415 §21.21: an IA_PD with T1 > T2 (T2 set) is invalid.
        let Some(ia) = ia.filter(|ia| ia.t2 == 0 || ia.t1 <= ia.t2) else {
            return Answer::Nothing;
        };

        let held = self.lease.as_ref().map(|l| (l.prefix, l.prefix_len));
        let mut withdrawn = false;
        let best = ia
            .opts
            .get_all(OptionCode::IAPrefix)
            .into_iter()
            .flatten()
            .filter_map(|opt| match opt {
                DhcpOption::IAPrefix(p) if p.preferred_lifetime <= p.valid_lifetime => Some(p),
                _ => None,
            })
            .filter(|p| {
                let live = p.valid_lifetime > 0;
                withdrawn |= !live && held == Some((p.prefix_ip, p.prefix_len));
                live
            })
            // A renumbering names both: the old one deprecated, the new one preferred. Otherwise
            // stay on the prefix held.
            .max_by_key(|p| {
                (
                    p.preferred_lifetime > 0,
                    held == Some((p.prefix_ip, p.prefix_len)),
                    Reverse(p.prefix_len),
                )
            });
        match best {
            None if withdrawn => Answer::Withdrawn,
            None => Answer::Nothing,
            Some(p) if p.prefix_len > 64 => {
                Answer::Unusable(PdProblem::PrefixTooLong(p.prefix_len))
            }
            Some(p) => Answer::Granted(lease_from(ia, p, server, now)),
        }
    }

    fn start(&mut self, phase: Phase, at: Instant) {
        self.phase = phase;
        self.exchange = Exchange::new(at);
        if phase != Phase::Request {
            self.offer = None;
        }
    }

    /// RFC 8415 §15, with the parameters of §7.6.
    fn schedule_retransmission(&mut self, now: Instant) {
        let (initial, max) = match self.phase {
            Phase::Solicit => (1, self.sol_max_rt),
            Phase::Request => (1, Duration::from_secs(30)),
            Phase::Verify => (1, Duration::from_secs(4)),
            _ => (10, Duration::from_secs(600)),
        };
        let ex = &mut self.exchange;
        // The first Solicit timeout is never shorter than IRT: it is the time to collect offers.
        let low = if self.phase == Phase::Solicit && ex.sent == 0 {
            0.0
        } else {
            -0.1
        };
        let jitter: f64 = rand::rng().random_range(low..0.1);
        ex.timeout = if ex.sent == 0 {
            Duration::from_secs(initial).mul_f64(1.0 + jitter)
        } else {
            ex.timeout.mul_f64(2.0 + jitter)
        };
        if ex.timeout > max {
            ex.timeout = max.mul_f64(1.0 + jitter);
        }
        ex.first_sent.get_or_insert(now);
        ex.sent += 1;
        ex.next = now + ex.timeout;
    }

    fn encode(
        &self,
        kind: MessageType,
        server: Option<Vec<u8>>,
        prefix: Option<(Ipv6Addr, u8)>,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let elapsed = self
            .exchange
            .first_sent
            .map_or(0, |at| now.saturating_duration_since(at).as_millis() / 10);
        let mut msg = Message::new_with_id(kind, self.exchange.xid);
        let opts = msg.opts_mut();
        opts.insert(DhcpOption::ClientId(self.duid.clone()));
        if let Some(server) = server {
            opts.insert(DhcpOption::ServerId(server));
        }
        opts.insert(DhcpOption::ElapsedTime(
            u16::try_from(elapsed).unwrap_or(u16::MAX),
        ));
        if kind != MessageType::Release {
            opts.insert(DhcpOption::ORO(ORO {
                opts: vec![OptionCode::SolMaxRt],
            }));
        }
        opts.insert(DhcpOption::IAPD(IAPD {
            id: self.iaid,
            t1: 0,
            t2: 0,
            opts: prefix
                .map(|(prefix_ip, prefix_len)| {
                    DhcpOption::IAPrefix(IAPrefix {
                        preferred_lifetime: 0,
                        valid_lifetime: 0,
                        prefix_len,
                        prefix_ip,
                        opts: DhcpOptions::new(),
                    })
                })
                .into_iter()
                .collect(),
        }));
        msg.to_vec()
            .inspect_err(|e| warn!(error = %e, "Cannot encode a DHCPv6 message"))
            .ok()
    }
}

fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    a.into_iter().chain(b).min()
}

fn status_of(opts: &DhcpOptions) -> Option<Status> {
    match opts.get(OptionCode::StatusCode) {
        Some(DhcpOption::StatusCode(s)) => Some(s.status),
        _ => None,
    }
}

fn sol_max_rt(opts: &DhcpOptions) -> Option<u32> {
    opts.iter()
        .find_map(|opt| match opt {
            DhcpOption::Unknown(o) if u16::from(o.code()) == SOL_MAX_RT_CODE => {
                <[u8; 4]>::try_from(o.data()).ok().map(u32::from_be_bytes)
            }
            _ => None,
        })
        .filter(|secs| SOL_MAX_RT_RANGE.contains(secs))
}

fn lease_from(ia: &IAPD, p: &IAPrefix, server: &[u8], now: Instant) -> PdLease {
    // `u32::MAX` is infinity (RFC 8415 §7.7).
    let at = |secs: u32| (secs != u32::MAX).then(|| now + Duration::from_secs(u64::from(secs)));
    // T1/T2 of 0 leave the choice to the client: the recommended 0.5 and 0.8 of the preferred
    // lifetime (RFC 8415 §21.21).
    let base = if p.preferred_lifetime > 0 {
        p.preferred_lifetime
    } else {
        p.valid_lifetime
    };
    let chosen = |given: u32, tenths: u32| match (given, base) {
        (0, u32::MAX) => u32::MAX,
        (0, base) => base / 10 * tenths,
        (given, _) => given,
    };
    let t1 = chosen(ia.t1, 5).max(MIN_T1);
    let t2 = chosen(ia.t2, 8).max(t1);
    PdLease {
        server_duid: server.to_vec(),
        prefix: p.prefix_ip,
        prefix_len: p.prefix_len,
        renew_at: at(t1),
        rebind_at: at(t2),
        preferred_until: at(p.preferred_lifetime),
        valid_until: at(p.valid_lifetime),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use dhcproto::v6::{StatusCode, UnknownOption};

    const DUID: [u8; 4] = [0, 3, 0, 1];
    const IAID: u32 = 7;
    pub const OLD: &str = "2001:db8:100::";
    pub const NEW: &str = "2001:db8:200::";

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// (prefix, length, preferred, valid)
    pub type Delegated = (&'static str, u8, u32, u32);

    /// The client against a scripted server, on a clock moved by hand.
    struct Bench {
        client: PdClient,
        now: Instant,
    }

    impl Bench {
        fn new(hint: Option<u8>) -> Self {
            let now = Instant::now();
            let mut client = PdClient::new(DUID.to_vec(), IAID, hint, None, now);
            client.link_up(now);
            Self { client, now }
        }

        /// A client bound to `OLD`/56: T1 1000, T2 1600, preferred 2000, valid 3000.
        fn bound() -> Self {
            let mut b = Self::new(Some(56));
            let solicit = b.next_sent();
            b.answer(&solicit, MessageType::Advertise, &[(OLD, 56, 2000, 3000)]);
            let request = b.next_sent();
            assert_eq!(request.msg_type(), MessageType::Request);
            b.answer(&request, MessageType::Reply, &[(OLD, 56, 2000, 3000)]);
            assert_eq!(b.prefix(), Some((OLD.parse().unwrap(), 56)));
            b
        }

        /// Sleeps until the client's deadlines make it send something.
        fn next_sent(&mut self) -> Message {
            for _ in 0..10 {
                self.now = self.now.max(self.client.deadline().expect("a deadline"));
                if let Some(bytes) = self.client.poll(self.now) {
                    return Message::decode(&mut Decoder::new(&bytes)).unwrap();
                }
            }
            panic!("deadlines pass and nothing is sent: {:?}", self.client);
        }

        fn deliver(&mut self, reply: &Message) {
            self.client.receive(&reply.to_vec().unwrap(), self.now);
        }

        fn answer(&mut self, to: &Message, kind: MessageType, prefixes: &[Delegated]) {
            self.deliver(&reply(to, kind, prefixes, None));
        }

        fn refuse(&mut self, to: &Message, kind: MessageType, status: Status) {
            self.deliver(&reply(to, kind, &[], Some(status)));
        }

        fn prefix(&self) -> Option<(Ipv6Addr, u8)> {
            self.client.lease().map(|l| (l.prefix, l.prefix_len))
        }
    }

    /// A server's answer to `to`, for the client and `IA_PD` it names.
    pub fn reply(
        to: &Message,
        kind: MessageType,
        prefixes: &[Delegated],
        status: Option<Status>,
    ) -> Message {
        let mut msg = Message::new_with_id(kind, to.xid());
        let prefixes = prefixes.iter().map(|&(prefix, prefix_len, p, v)| {
            DhcpOption::IAPrefix(IAPrefix {
                preferred_lifetime: p,
                valid_lifetime: v,
                prefix_len,
                prefix_ip: prefix.parse().unwrap(),
                opts: DhcpOptions::new(),
            })
        });
        let status = status.map(|status| {
            DhcpOption::StatusCode(StatusCode {
                status,
                msg: String::new(),
            })
        });
        let Some(DhcpOption::IAPD(ia)) = to.opts().get(OptionCode::IAPD) else {
            panic!("no IA_PD in {to:?}");
        };
        let client = to.opts().get(OptionCode::ClientId).unwrap().clone();
        let opts = msg.opts_mut();
        opts.insert(client);
        opts.insert(DhcpOption::ServerId(vec![9, 9]));
        opts.insert(DhcpOption::IAPD(IAPD {
            id: ia.id,
            t1: 0,
            t2: 0,
            opts: prefixes.chain(status).collect(),
        }));
        msg
    }

    /// The prefix a client message names in its `IA_PD`.
    pub fn named(msg: &Message) -> Option<(Ipv6Addr, u8)> {
        let Some(DhcpOption::IAPD(ia)) = msg.opts().get(OptionCode::IAPD) else {
            panic!("no IA_PD in {msg:?}");
        };
        match ia.opts.get(OptionCode::IAPrefix) {
            Some(DhcpOption::IAPrefix(p)) => Some((p.prefix_ip, p.prefix_len)),
            _ => None,
        }
    }

    /// The whole life of a lease on one link (RFC 8415 §18.2): hinted Solicit, Request, Renew to
    /// its server at T1, Rebind to any at T2, dropped only when it expires, then Solicit again.
    #[test]
    fn a_lease_is_renewed_rebound_and_dropped_on_expiry() {
        let old = (OLD.parse().unwrap(), 56);
        let mut b = Bench::new(Some(56));
        assert_eq!(named(&b.next_sent()), Some((Ipv6Addr::UNSPECIFIED, 56)));

        let mut b = Bench::bound();
        let granted = b.now;
        let renew = b.next_sent();
        assert_eq!(renew.msg_type(), MessageType::Renew);
        assert_eq!(b.now, granted + secs(1000));
        assert_eq!(named(&renew), Some(old));
        assert!(renew.opts().get(OptionCode::ServerId).is_some());

        // Renewed: the same prefix, new deadlines.
        b.answer(&renew, MessageType::Reply, &[(OLD, 56, 2000, 3000)]);
        let renewed = b.now;
        assert_eq!(
            b.client.lease().unwrap().valid_until,
            Some(renewed + secs(3000))
        );

        // The server falls silent.
        let mut msg = b.next_sent();
        while msg.msg_type() == MessageType::Renew {
            msg = b.next_sent();
        }
        assert_eq!(msg.msg_type(), MessageType::Rebind);
        assert_eq!(b.now, renewed + secs(1600));
        assert!(msg.opts().get(OptionCode::ServerId).is_none());
        while msg.msg_type() == MessageType::Rebind {
            assert_eq!(b.prefix(), Some(old), "kept while valid");
            msg = b.next_sent();
        }
        assert_eq!(msg.msg_type(), MessageType::Solicit);
        assert_eq!(b.now, renewed + secs(3000));
        assert_eq!(b.prefix(), None);
    }

    /// A new session with a live lease: the old prefix is asked about first and stays in use
    /// until the server answers. This ISP renumbers on every reconnect, so silence must lead to a
    /// Solicit within seconds; a server that lost the binding is asked to make it again.
    #[test]
    fn a_new_link_verifies_the_lease_then_replaces_it() {
        let old = (OLD.parse().unwrap(), 56);
        let reconnected = || {
            let mut b = Bench::bound();
            b.client.link_down();
            assert_eq!(b.client.poll(b.now + secs(5)), None, "no link, no traffic");
            b.now += secs(60);
            b.client.link_up(b.now);
            let rebind = b.next_sent();
            assert_eq!(rebind.msg_type(), MessageType::Rebind);
            assert_eq!(named(&rebind), Some(old));
            (b, rebind)
        };

        // Silence.
        let (mut b, mut msg) = reconnected();
        let up = b.now;
        while msg.msg_type() == MessageType::Rebind {
            msg = b.next_sent();
        }
        assert_eq!(msg.msg_type(), MessageType::Solicit);
        assert_eq!(b.now, up + VERIFY_MAX);
        assert_eq!(named(&msg), Some(old), "the old prefix is the hint");
        assert_eq!(b.prefix(), Some(old), "in use until replaced");
        b.answer(&msg, MessageType::Advertise, &[(NEW, 56, 2000, 3000)]);
        let request = b.next_sent();
        b.answer(&request, MessageType::Reply, &[(NEW, 56, 2000, 3000)]);
        assert_eq!(b.prefix(), Some((NEW.parse().unwrap(), 56)));

        // The binding is unknown.
        let (mut b, rebind) = reconnected();
        b.refuse(&rebind, MessageType::Reply, Status::NoBinding);
        let request = b.next_sent();
        assert_eq!(request.msg_type(), MessageType::Request);
        assert_eq!(named(&request), Some(old));

        // The old prefix is withdrawn, or deprecated next to the one that replaces it.
        let (mut b, rebind) = reconnected();
        b.answer(&rebind, MessageType::Reply, &[(OLD, 56, 0, 0)]);
        assert_eq!(b.prefix(), None);
        assert_eq!(b.next_sent().msg_type(), MessageType::Solicit);
        let (mut b, rebind) = reconnected();
        let both = [(OLD, 56, 0, 600), (NEW, 60, 2000, 3000)];
        b.answer(&rebind, MessageType::Reply, &both);
        assert_eq!(b.prefix(), Some((NEW.parse().unwrap(), 60)));
    }

    /// A server without a usable prefix never causes a fast loop or a bogus lease: the hint is
    /// dropped, a prefix longer than /64 is refused, and Solicits back off to the server's
    /// `SOL_MAX_RT`.
    #[test]
    fn an_unusable_answer_keeps_soliciting_with_backoff() {
        let mut b = Bench::new(Some(56));
        let solicit = b.next_sent();
        let mut refusal = reply(
            &solicit,
            MessageType::Advertise,
            &[],
            Some(Status::NoPrefixAvail),
        );
        refusal
            .opts_mut()
            .insert(DhcpOption::Unknown(UnknownOption::new(
                OptionCode::SolMaxRt,
                60_u32.to_be_bytes().to_vec(),
            )));
        b.deliver(&refusal);
        assert_eq!(b.client.problem(), Some(PdProblem::NoPrefixAvailable));

        let solicit = b.next_sent();
        assert_eq!(solicit.msg_type(), MessageType::Solicit);
        assert_eq!(named(&solicit), None, "any length will do");
        b.answer(&solicit, MessageType::Advertise, &[(NEW, 65, 2000, 3000)]);
        assert_eq!(b.client.problem(), Some(PdProblem::PrefixTooLong(65)));

        for _ in 0..10 {
            assert_eq!(b.next_sent().msg_type(), MessageType::Solicit);
        }
        let before = b.now;
        let solicit = b.next_sent();
        let gap = b.now - before;
        assert!(gap >= secs(54) && gap <= secs(66), "SOL_MAX_RT: {gap:?}");

        // It recovers as soon as a prefix is available.
        b.answer(&solicit, MessageType::Advertise, &[(NEW, 64, 2000, 3000)]);
        let request = b.next_sent();
        assert_eq!(request.msg_type(), MessageType::Request);
        b.answer(&request, MessageType::Reply, &[(NEW, 64, 2000, 3000)]);
        assert_eq!(b.prefix(), Some((NEW.parse().unwrap(), 64)));
        assert_eq!(b.client.problem(), None);
    }

    /// Only the answer to the exchange in progress counts: the client port is open to anyone on
    /// the link.
    #[test]
    fn answers_that_are_not_ours_are_ignored() {
        let mut b = Bench::bound();
        let renew = b.next_sent();
        let good = reply(&renew, MessageType::Reply, &[(NEW, 56, 2000, 3000)], None);
        let old = b.prefix();

        let mut other_xid = good.clone();
        other_xid.set_xid([renew.xid()[0] ^ 1, 0, 0]);
        let mut other_client = good.clone();
        other_client.opts_mut().remove(OptionCode::ClientId);
        other_client
            .opts_mut()
            .insert(DhcpOption::ClientId(vec![1, 2, 3]));
        let mut no_server = good.clone();
        no_server.opts_mut().remove(OptionCode::ServerId);
        let mut other_kind = good.clone();
        other_kind.set_msg_type(MessageType::Advertise);
        for forged in [other_xid, other_client, no_server, other_kind] {
            b.deliver(&forged);
            assert_eq!(b.prefix(), old, "accepted {forged:?}");
        }
        b.deliver(&good);
        assert_eq!(b.prefix(), Some((NEW.parse().unwrap(), 56)));
    }

    /// Only an explicit release tells the server; it names the lease and ends the client's hold.
    #[test]
    fn release_returns_the_lease_once() {
        let mut b = Bench::bound();
        let bytes = b.client.release(b.now).expect("a Release");
        let msg = Message::decode(&mut Decoder::new(&bytes)).unwrap();
        assert_eq!(msg.msg_type(), MessageType::Release);
        assert_eq!(named(&msg), Some((OLD.parse().unwrap(), 56)));
        assert!(msg.opts().get(OptionCode::ServerId).is_some());
        assert_eq!(b.prefix(), None);
        assert_eq!(b.client.release(b.now), None);
        assert_eq!(b.client.deadline(), None);
    }
}
