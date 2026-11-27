//! Classifies the OS errors of opening a socket into [`BindError`]s.

use std::io;

use lanforge_types::network::bind::{BindError, BindErrorKind};

/// The class of `e`, as the supervisor acts on it.
pub(crate) fn classify(e: &io::Error) -> BindErrorKind {
    match e.kind() {
        io::ErrorKind::AddrInUse => BindErrorKind::AddrInUse,
        io::ErrorKind::PermissionDenied => BindErrorKind::PermissionDenied,
        io::ErrorKind::AddrNotAvailable => BindErrorKind::AddrNotAvailable,
        _ if e.raw_os_error() == Some(libc::ENODEV) => BindErrorKind::NoDevice,
        _ => BindErrorKind::Other,
    }
}

/// `e`, raised while opening `target` (an address or an interface): for sockets a library opens
/// itself (quinn's endpoint).
pub fn bind_error(target: String, e: io::Error) -> BindError {
    BindError::new(classify(&e), target, e)
}

/// Both families of a dual-stack bind failed: classified by the IPv4 error, both kept in the
/// message.
pub(crate) fn dual_bind_error(target: String, e4: &io::Error, e6: &io::Error) -> BindError {
    BindError::new(
        classify(e4),
        target,
        io::Error::new(e4.kind(), format!("IPv4: {e4}; IPv6: {e6}")),
    )
}
