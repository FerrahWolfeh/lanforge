use nix::errno::Errno;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;

use thiserror::Error;
use tokio::io::unix::AsyncFdRegisterError;

#[derive(Debug, Error)]
pub enum PppoeError {
    #[error("ppp_generic interface device /dev/ppp is not available")]
    DevPppUnavailable,

    #[error("PPPoE discovery timed out or failed")]
    DiscoveryTimeout,

    /// No concentrator answered any PADI: the WAN beyond the terminal is dark.
    #[error("No PPPoE concentrator answered (no PADO)")]
    NoConcentrator,

    #[error("PPPoE negotiation failed: {0}")]
    NegotiationFailed(String),

    #[error("PPP LCP negotiation failed: {0}")]
    LcpFailed(String),

    /// The peer explicitly rejected the credentials (PAP Auth-Nak, CHAP Failure).
    #[error("PPP Authentication failed: {0}")]
    AuthFailed(String),

    /// The peer did not answer in time: a busy or rate-limiting concentrator, not bad credentials.
    #[error("PPP Authentication timed out: {0}")]
    AuthTimeout(String),

    /// LCP opened but no CHAP Challenge came: the concentrator handed out a session it was still
    /// tearing down (same session ID right after a PADT).
    #[error("PPP Authentication timed out: no CHAP Challenge")]
    NoChallenge,

    /// Discovery handed out again the session that just went silent: the concentrator still
    /// holds it, so it is terminated (PADT) and retried shortly instead of negotiated.
    #[error("Access concentrator still holds session {0} from the previous attempt")]
    StaleSession(u16),

    #[error("PPP IPCP negotiation failed: {0}")]
    IpcpFailed(String),

    #[error("PPP IPv6CP negotiation failed: {0}")]
    Ipv6cpFailed(String),

    #[error("Kernel PPP handoff failed: {0}")]
    KernelHandoffFailed(String),

    #[error("LCP Echo keepalive timeout")]
    KeepAliveTimeout,

    #[error("PPPoE session terminated remotely: {0}")]
    Terminated(String),

    /// The access concentrator ended the session with a PADT: the session no longer exists on
    /// its side, so no PADT is sent back (RFC 2516 §5.5).
    #[error("PPPoE session terminated by the access concentrator (PADT)")]
    PadtReceived,

    /// A configuration change interrupted a wait before dialling: re-dial with it now, no failure.
    #[error("Configuration changed")]
    ConfigChanged,

    /// `PPPoE` was disabled while waiting to dial.
    #[error("Configuration disabled")]
    ConfigDisabled,

    #[error("No carrier on {0}")]
    CarrierDown(String),

    #[error("Terminal {0} unreachable on {1}")]
    TerminalUnreachable(Ipv4Addr, String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Nix error: {0}")]
    Nix(#[from] Errno),

    #[error("AsyncFd registration error: {0}")]
    Fd(#[from] AsyncFdRegisterError<OwnedFd>),
}
