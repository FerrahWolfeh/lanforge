#![forbid(unsafe_code)]
//! # Lanforge DHCP
//!
//! `DHCPv4` and `DHCPv6` server implementations for Lanforge.
#![warn(clippy::all, clippy::pedantic, clippy::nursery)]
#![allow(clippy::missing_panics_doc, clippy::missing_errors_doc)]

pub mod error;
pub mod identity;
pub mod options;
pub mod pd;
pub mod traits;
pub mod v4;
pub mod v6;

pub use pd::{host::KernelHost, service::PdService};
pub use v4::{Dhcpv4Config, Dhcpv4InertHandle, Dhcpv4InertReply, Dhcpv4Service, Dhcpv4Transport};
pub use v6::{Dhcpv6Config, Dhcpv6Service, Dhcpv6Transport};

#[cfg(test)]
#[allow(
    clippy::pedantic,
    clippy::nursery,
    reason = "integration tests keep the workspace lint level they had as a test crate"
)]
mod integration_tests;
