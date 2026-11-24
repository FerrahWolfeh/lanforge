//! Integration tests: they drive the crate through its public entry points like an outside
//! user would, but live in the lib's test build so `cargo test` links one binary per crate.
//! Add new test files as modules here, never as new `tests/*.rs` files.

mod config_patch_acceptance;
#[cfg(feature = "dhcp")]
mod dhcp_core_consistency;
mod interfaces_carrier;
mod readiness_race;
mod restore;
#[cfg(feature = "nft")]
mod service_state_model;
mod supervisor;
mod transport_health;
