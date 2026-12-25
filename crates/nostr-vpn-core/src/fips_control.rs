mod roster_tags;

use crate::fips_control_tcp::FIPS_STATE_CONTROL_MAX_RECORD_BYTES;
use crate::join_requests::MeshJoinRequest;
use crate::network_policy::NetworkPolicy;
#[cfg(feature = "paid-exit")]
use crate::paid_routes::PaidRouteSessionOpen;
use anyhow::{Context, Result, anyhow};
#[cfg(feature = "paid-exit")]
use cashu_service::StreamingRoutePaymentEnvelope;
use nostr_sdk::prelude::{Event, EventBuilder, Keys, Kind, PublicKey, Tag, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn default_roster_version() -> u16 {
    1
}

fn is_roster_version_default(version: &u16) -> bool {
    *version <= 1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRoster {
    #[serde(default)]
    pub network_name: String,
    #[serde(default, alias = "participants")]
    pub devices: Vec<String>,
    #[serde(default)]
    pub admins: Vec<String>,
    #[serde(default)]
    pub aliases: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnel_addresses: BTreeMap<String, Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns_override: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub split_dns: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub approved_routes: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<NetworkPolicy>,
    #[serde(
        default = "default_roster_version",
        skip_serializing_if = "is_roster_version_default"
    )]
    pub version: u16,
    #[serde(default)]
    pub signed_at: u64,
}

impl Default for NetworkRoster {
    fn default() -> Self {
        Self {
            network_name: String::new(),
            devices: Vec::new(),
            admins: Vec::new(),
            aliases: HashMap::new(),
            tunnel_addresses: BTreeMap::new(),
            dns_nodes: Vec::new(),
            dns_override: false,
            split_dns: BTreeMap::new(),
            approved_routes: BTreeMap::new(),
            policy: None,
            version: 1,
            signed_at: 0,
        }
    }
}

impl NetworkRoster {
    pub fn effective_version(&self) -> u16 {
        if self.version >= 2
            || !self.tunnel_addresses.is_empty()
            || !self.dns_nodes.is_empty()
            || self.dns_override
            || !self.split_dns.is_empty()
            || !self.approved_routes.is_empty()
            || self.policy.is_some()
        {
            2
        } else {
            1
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRoster {
    pub event: Event,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRosterControl {
    pub signed_roster: SignedRoster,
    pub request_secret: String,
}

impl std::fmt::Debug for JoinRosterControl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JoinRosterControl")
            .field("signed_roster", &self.signed_roster)
            .field("request_secret", &"<redacted>")
            .finish()
    }
}
const SIGNED_ROSTER_KIND: u16 = 30_388;
const SIGNED_ROSTER_VERSION_V1: &str = "1";
const SIGNED_ROSTER_VERSION_V2: &str = "2";
const SIGNED_ROSTER_APP: &str = "nostr-vpn/shared-roster";
pub const SUPPORTED_ROSTER_VERSIONS: &[u16] = &[1, 2];

pub fn local_supported_roster_versions() -> Vec<u16> {
    SUPPORTED_ROSTER_VERSIONS.to_vec()
}
impl JoinRosterControl {
    pub fn new(signed_roster: SignedRoster, request_secret: &str) -> Result<Self> {
        signed_roster.verify()?;
        if request_secret.is_empty() {
            return Err(anyhow!("join request secret must not be empty"));
        }
        Ok(Self {
            signed_roster,
            request_secret: request_secret.to_string(),
        })
    }

    pub fn verify_for_request(&self, request_secret: &str) -> Result<()> {
        self.signed_roster.verify()?;
        if request_secret.is_empty() || self.request_secret.is_empty() {
            return Err(anyhow!("join request secret must not be empty"));
        }
        if self.request_secret != request_secret {
            return Err(anyhow!("join roster targets a different join request"));
        }
        Ok(())
    }
}

impl SignedRoster {
    pub fn sign(network_id: impl Into<String>, roster: NetworkRoster, keys: &Keys) -> Result<Self> {
        let network_id = network_id.into();
        let event = EventBuilder::new(Kind::Custom(SIGNED_ROSTER_KIND), "")
            .tags(roster_tags::signed_roster_tags(&network_id, &roster)?)
            .custom_created_at(Timestamp::from(roster.signed_at))
            .sign_with_keys(keys)
            .map_err(|error| anyhow!("failed to sign roster event: {error}"))?;
        let signed = Self { event };
        signed.verify()?;
        let frame_bytes = encode_fips_control_frame(&signed_roster_control_frame(signed.clone()))?;
        if frame_bytes.len() > FIPS_STATE_CONTROL_MAX_RECORD_BYTES {
            return Err(anyhow!(
                "signed roster exceeds FIPS state-control record limit ({} > {} bytes)",
                frame_bytes.len(),
                FIPS_STATE_CONTROL_MAX_RECORD_BYTES
            ));
        }
        Ok(signed)
    }

    pub fn from_event(event: Event) -> Result<Self> {
        let signed = Self { event };
        signed.verify()?;
        Ok(signed)
    }

    pub fn verify(&self) -> Result<()> {
        if u16::from(self.event.kind) != SIGNED_ROSTER_KIND {
            return Err(anyhow!(
                "unexpected roster event kind {}",
                u16::from(self.event.kind)
            ));
        }
        if !self.event.content.is_empty() {
            return Err(anyhow!("signed roster event content must be empty"));
        }
        self.event
            .verify()
            .map_err(|error| anyhow!("invalid roster event signature: {error}"))?;
        let _ = self.to_network_roster()?;
        Ok(())
    }

    pub fn signer_pubkey_hex(&self) -> Result<String> {
        Ok(self.event.pubkey.to_hex())
    }

    pub fn network_id(&self) -> Result<String> {
        Ok(self.to_network_roster()?.0)
    }

    pub fn roster(&self) -> Result<NetworkRoster> {
        Ok(self.to_network_roster()?.1)
    }

    pub fn version(&self) -> Result<u16> {
        Ok(self.to_network_roster()?.1.effective_version())
    }

    pub fn signed_at(&self) -> u64 {
        self.event.created_at.as_secs()
    }

    pub fn content_hash(&self) -> String {
        self.event.id.to_hex()
    }

    pub fn artifact_hash(&self) -> String {
        self.event.id.to_hex()
    }

    fn to_network_roster(&self) -> Result<(String, NetworkRoster)> {
        roster_tags::signed_roster_from_tags(
            self.event.tags.as_slice(),
            self.event.created_at.as_secs(),
        )
    }
}

fn roster_tag(parts: &[&str]) -> Result<Tag> {
    Tag::parse(parts.iter().copied()).map_err(|error| anyhow!("invalid roster event tag: {error}"))
}
fn normalize_roster_pubkeys(values: &[String], role: &str) -> Result<Vec<String>> {
    values
        .iter()
        .map(|value| normalize_roster_pubkey(value, role))
        .collect()
}

fn normalize_roster_pubkey(value: &str, role: &str) -> Result<String> {
    PublicKey::parse(value.trim())
        .map(|pubkey| pubkey.to_hex())
        .map_err(|error| anyhow!("invalid roster {role} pubkey: {error}"))
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilities {
    #[serde(default)]
    pub advertised_routes: Vec<String>,
    #[serde(default)]
    pub endpoint_hints: Vec<PeerEndpointHint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dataplane_features: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roster_versions: Vec<u16>,
    #[serde(default)]
    pub signed_at: u64,
}

pub fn local_fips_dataplane_features() -> Vec<String> {
    Vec::new()
}
impl PeerCapabilities {
    /// Peers share the mesh ID. Each device assigns its own local roster entry ID.
    pub fn into_network_frame(self, network: &crate::config::NetworkConfig) -> FipsControlFrame {
        peer_capabilities_control_frame(&network.network_id, self)
    }

    pub fn supports_dataplane_feature(&self, feature: &str) -> bool {
        self.dataplane_features
            .iter()
            .any(|value| value.eq_ignore_ascii_case(feature))
    }

    pub fn supports_roster_version(&self, version: u16) -> bool {
        if version == 1 {
            return self.roster_versions.is_empty() || self.roster_versions.contains(&1);
        }
        self.roster_versions.contains(&version)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpointHint {
    #[serde(default = "default_peer_endpoint_hint_transport")]
    pub transport: String,
    pub addr: String,
}

impl PeerEndpointHint {
    pub fn udp(addr: impl Into<String>) -> Self {
        Self {
            transport: default_peer_endpoint_hint_transport(),
            addr: addr.into(),
        }
    }
}

fn default_peer_endpoint_hint_transport() -> String {
    "udp".to_string()
}

const FIPS_CONTROL_MAGIC: &[u8] = b"NVPN-FIPS-CTRL\0";
const FIPS_CONTROL_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
/// nVPN's application-level control envelope, carried as opaque payload data
/// by a FIPS endpoint. This is not a FIPS protocol message or wire extension.
pub enum FipsControlFrame {
    Ping {
        network_id: String,
        sent_at: u64,
    },
    Pong {
        network_id: String,
        sent_at: u64,
        replied_at: u64,
    },
    JoinRequest {
        requested_at: u64,
        request: MeshJoinRequest,
    },
    JoinRoster {
        control: Box<JoinRosterControl>,
    },
    JoinRosterAck {
        roster_event_id: String,
    },
    Roster {
        network_id: String,
        roster: NetworkRoster,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signed_roster: Option<Box<SignedRoster>>,
    },
    Capabilities {
        network_id: String,
        capabilities: PeerCapabilities,
    },
    #[cfg(feature = "paid-exit")]
    PaidRouteSessionOpen {
        open: PaidRouteSessionOpen,
    },
    #[cfg(feature = "paid-exit")]
    PaidRouteSessionOpenAck {
        lease_id: String,
    },
    #[cfg(feature = "paid-exit")]
    PaidRoutePayment {
        id: String,
        envelope: StreamingRoutePaymentEnvelope,
    },
    #[cfg(feature = "paid-exit")]
    PaidRoutePaymentAck {
        id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FipsControlEnvelope {
    v: u8,
    frame: FipsControlFrame,
}

pub fn encode_fips_control_frame(frame: &FipsControlFrame) -> Result<Vec<u8>> {
    let envelope = FipsControlEnvelope {
        v: FIPS_CONTROL_VERSION,
        frame: frame.clone(),
    };
    let mut out = Vec::from(FIPS_CONTROL_MAGIC);
    out.extend_from_slice(
        &serde_json::to_vec(&envelope).context("failed to encode FIPS control frame")?,
    );
    Ok(out)
}

#[inline]
pub fn is_fips_control_frame(data: &[u8]) -> bool {
    data.starts_with(FIPS_CONTROL_MAGIC)
}

#[inline]
pub fn decode_fips_control_frame(data: &[u8]) -> Result<Option<FipsControlFrame>> {
    let Some(payload) = data.strip_prefix(FIPS_CONTROL_MAGIC) else {
        return Ok(None);
    };
    let envelope: FipsControlEnvelope = match serde_json::from_slice(payload) {
        Ok(envelope) => envelope,
        Err(_) => return Ok(None),
    };
    if envelope.v != FIPS_CONTROL_VERSION {
        return Ok(None);
    }
    Ok(Some(envelope.frame))
}

pub fn peer_endpoint_hint_addr(hint: &PeerEndpointHint) -> Option<String> {
    if !hint.transport.trim().eq_ignore_ascii_case("udp") {
        return None;
    }
    let trimmed = hint.addr.trim();
    if let Ok(parsed) = trimmed.parse::<SocketAddr>() {
        if parsed.port() == 0 || endpoint_hint_ip_is_unusable(parsed.ip()) {
            return None;
        }
        return Some(parsed.to_string());
    }

    let (host, port) = trimmed.rsplit_once(':')?;
    let host = host.trim();
    let port = port.trim().parse::<u16>().ok()?;
    if host.is_empty() || port == 0 || host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if host_looks_like_nostr_pubkey(host) {
        return None;
    }
    if host.contains(':') {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && endpoint_hint_ip_is_unusable(ip)
    {
        return None;
    }
    if host.parse::<IpAddr>().is_err() && !endpoint_hint_host_is_valid(host) {
        return None;
    }
    Some(format!("{host}:{port}"))
}

fn endpoint_hint_host_is_valid(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn endpoint_hint_ip_is_unusable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ipv4_is_cgnat(ip)
                || ipv4_is_documentation(ip)
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}

fn ipv4_is_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn ipv4_is_documentation(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
    )
}

fn host_looks_like_nostr_pubkey(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    host.len() >= 60 && host.starts_with("npub1")
}

pub fn roster_control_frame(
    network_id: impl Into<String>,
    roster: NetworkRoster,
) -> FipsControlFrame {
    FipsControlFrame::Roster {
        network_id: network_id.into(),
        roster,
        signed_roster: None,
    }
}

pub fn signed_roster_control_frame(signed_roster: SignedRoster) -> FipsControlFrame {
    let network_id = signed_roster.network_id().unwrap_or_default();
    let roster = signed_roster.roster().unwrap_or_else(|_| NetworkRoster {
        signed_at: signed_roster.signed_at(),
        ..NetworkRoster::default()
    });
    FipsControlFrame::Roster {
        network_id,
        roster,
        signed_roster: Some(Box::new(signed_roster)),
    }
}

pub fn join_roster_control_frame(control: JoinRosterControl) -> FipsControlFrame {
    FipsControlFrame::JoinRoster {
        control: Box::new(control),
    }
}

pub fn join_roster_ack_control_frame(roster_event_id: impl Into<String>) -> FipsControlFrame {
    FipsControlFrame::JoinRosterAck {
        roster_event_id: roster_event_id.into(),
    }
}

pub fn peer_capabilities_control_frame(
    network_id: impl Into<String>,
    capabilities: PeerCapabilities,
) -> FipsControlFrame {
    FipsControlFrame::Capabilities {
        network_id: network_id.into(),
        capabilities,
    }
}

pub fn network_roster_from_shared(
    network_name: String,
    devices: Vec<String>,
    admins: Vec<String>,
    aliases: HashMap<String, String>,
    signed_at: u64,
) -> NetworkRoster {
    NetworkRoster {
        network_name,
        devices,
        admins,
        aliases,
        signed_at,
        ..NetworkRoster::default()
    }
}

pub fn network_roster_from_shared_roster(
    shared: &crate::config::SharedNetworkRoster,
    fallback_signed_at: u64,
) -> NetworkRoster {
    let mut roster = NetworkRoster {
        network_name: shared.name.clone(),
        devices: shared.devices.clone(),
        admins: shared.admins.clone(),
        aliases: shared.aliases.clone(),
        tunnel_addresses: shared.tunnel_addresses.clone(),
        dns_nodes: shared.dns_nodes.clone(),
        dns_override: shared.dns_override,
        split_dns: shared.split_dns.clone(),
        approved_routes: shared.approved_routes.clone(),
        policy: shared.policy.clone(),
        version: shared.min_roster_version.max(1),
        signed_at: if shared.updated_at > 0 {
            shared.updated_at
        } else {
            fallback_signed_at
        },
    };
    roster.version = roster.effective_version();
    roster
}

include!("fips_control_tests.rs");
