//! Integration tests: they drive the crate through its public entry points like an outside
//! user would, but live in the lib's test build so `cargo test` links one binary per crate.
//! Add new test files as modules here, never as new `tests/*.rs` files.

pub(crate) mod common;

mod adblock;
mod adblock_groups;
#[cfg(any(feature = "dot", feature = "doq"))]
mod encrypted_listeners;
mod junk_names;
mod reload;
mod reverse;
mod rewrites;
mod service_lifecycle;
mod site_zone;
mod upstream_discovery;
mod upstream_security;
mod upstream_strategy;
