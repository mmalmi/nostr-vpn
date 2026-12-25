pub mod actions;
pub mod c_abi;
#[cfg(all(
    feature = "updater",
    not(any(target_os = "android", target_os = "ios"))
))]
pub mod desktop_update;
#[cfg(feature = "paid-exit")]
mod exchange_rate;
#[cfg(not(feature = "paid-exit"))]
#[path = "exchange_rate_disabled.rs"]
mod exchange_rate;
mod ffi;
pub mod join_approval;
pub mod join_request_link;
#[cfg(any(target_os = "android", target_os = "ios", test))]
mod mobile_tunnel;
pub mod native_state;
pub mod platform;
pub mod state;
#[cfg(any(target_os = "android", target_os = "ios", test))]
mod wg_upstream_nat;

pub use actions::NativeAppAction;
pub use ffi::FfiApp;
pub use native_state::{
    NativeAppState, NativeNetworkState, NativeParticipantState, NativeSplitDnsRuleState,
};
pub use native_state::{NativeFileTransferState, NativeTransferFileState};
#[cfg(feature = "updater")]
pub use nostr_vpn_core::updater::UpdateAutoCheckPolicy;
pub use platform::{
    NativeRuntimeCapabilities, RuntimePlatform, current_runtime_capabilities,
    current_runtime_platform, runtime_capabilities_for,
};
pub use state::{
    DaemonPeerState, DaemonRuntimeState, InboundJoinRequestView, NetworkView,
    OutboundJoinRequestView, ParticipantView, SettingsPatch, TrayExitNodeEntry, TrayMenuItemSpec,
    TrayNetworkGroup, TrayRuntimeState, UiState,
};

uniffi::setup_scaffolding!();
