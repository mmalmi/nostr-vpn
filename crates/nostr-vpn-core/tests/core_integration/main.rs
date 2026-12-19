// Consolidated integration tests for nostr-vpn-core to avoid redundant
// per-file link steps during cargo test and clippy.

#[cfg(unix)]
mod file_transfer_service;
mod file_transfer_storage;
mod identity_bridge_tests;
mod join_approval_tests;
mod magic_dns_tests;
mod paid_exit_isolation;
#[cfg(feature = "paid-exit")]
mod paid_exit_reputation;
#[cfg(feature = "paid-exit")]
mod paid_provider_names;
#[cfg(feature = "paid-exit")]
mod paid_provider_purchase;
#[cfg(feature = "paid-exit")]
mod paid_route_collection_deadlines;
mod path_tests;
mod persistent_join_request;
mod recent_peer_tests;
mod signed_rosters_tests;
mod state_tests;
