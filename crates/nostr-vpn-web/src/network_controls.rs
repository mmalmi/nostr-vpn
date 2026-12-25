use axum::Json;
use axum::extract::State;
use nostr_vpn_app_core::NativeAppAction;

use crate::ui_types::{
    NetworkApprovedRouteRequest, NetworkDnsRequest, NetworkPolicyTomlRequest,
    NetworkSplitDnsRequest, ParticipantTunnelAddressRequest,
};
use crate::{ApiResult, ServerState, UiStateResponse, dispatch};

pub(crate) async fn set_participant_tunnel_address(
    State(state): State<ServerState>,
    Json(request): Json<ParticipantTunnelAddressRequest>,
) -> ApiResult<UiStateResponse> {
    dispatch(
        &state,
        NativeAppAction::SetParticipantTunnelAddress {
            network_id: request.network_id,
            npub: request.npub,
            address: request.address,
        },
    )
}

pub(crate) async fn set_network_dns(
    State(state): State<ServerState>,
    Json(request): Json<NetworkDnsRequest>,
) -> ApiResult<UiStateResponse> {
    dispatch(
        &state,
        NativeAppAction::SetNetworkDns {
            network_id: request.network_id,
            dns_node_npubs: request.dns_node_npubs,
            dns_override: request.dns_override,
        },
    )
}

pub(crate) async fn set_network_split_dns(
    State(state): State<ServerState>,
    Json(request): Json<NetworkSplitDnsRequest>,
) -> ApiResult<UiStateResponse> {
    dispatch(
        &state,
        NativeAppAction::SetNetworkSplitDns {
            network_id: request.network_id,
            domain: request.domain,
            targets: request.targets,
        },
    )
}

pub(crate) async fn set_network_approved_route(
    State(state): State<ServerState>,
    Json(request): Json<NetworkApprovedRouteRequest>,
) -> ApiResult<UiStateResponse> {
    dispatch(
        &state,
        NativeAppAction::SetNetworkApprovedRoute {
            network_id: request.network_id,
            npub: request.npub,
            cidr: request.cidr,
            approved: request.approved,
        },
    )
}

pub(crate) async fn set_network_policy_toml(
    State(state): State<ServerState>,
    Json(request): Json<NetworkPolicyTomlRequest>,
) -> ApiResult<UiStateResponse> {
    dispatch(
        &state,
        NativeAppAction::SetNetworkPolicyToml {
            network_id: request.network_id,
            policy_toml: request.policy_toml,
        },
    )
}
