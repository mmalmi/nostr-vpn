pub mod runtime;
pub use runtime::{CompiledMeshPolicy, InboundPolicyTarget, MeshPolicyFlowTable};

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::config::{normalize_nostr_pubkey, npub_for_pubkey_hex};
use crate::network_routes::{
    ipv4_cidr_contains, normalize_approved_subnet_route_ipv4, parse_ipv4_cidr,
};

/// Default-deny access control policy carried by a v2 signed network roster.
///
/// When a network has `policy: None`, all roster members can reach all other
/// roster members (and exits) on any protocol/port, matching v1 behavior.
/// When `policy: Some(...)` is set, inbound mesh traffic, subnet forwarding,
/// and private exit egress are denied unless matched by a grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<NetworkPolicyGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NetworkPolicyGrant {
    pub src: String,
    pub dst: String,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }

    pub fn format(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceSpec {
    All,
    Icmp,
    Tcp(Vec<PortRange>),
    Udp(Vec<PortRange>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyQueryTarget {
    Member(String),
    Internet,
    SubnetIp(Ipv4Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyQueryService {
    All,
    Icmp,
    Tcp(u16),
    Udp(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyExplainOutcome {
    pub allowed: bool,
    pub matched_grant_index: Option<usize>,
    pub reason: String,
}

pub fn validate_policy_group_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        bail!("policy group name '{trimmed}' must be 1..=32 ASCII lowercase chars/digits/hyphens");
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("policy group name '{trimmed}' must match [a-z0-9-]{{1,32}}");
    }
    Ok(trimmed.to_string())
}

pub fn parse_service_token(token: &str) -> Result<ServiceSpec> {
    let trimmed = token.trim().to_ascii_lowercase();
    if trimmed == "*" {
        return Ok(ServiceSpec::All);
    }
    if trimmed == "icmp" {
        return Ok(ServiceSpec::Icmp);
    }
    let Some((proto, ports)) = trimmed.split_once(':') else {
        bail!("invalid policy service '{token}': expected *, icmp, tcp:<ports>, or udp:<ports>");
    };
    let ranges = parse_port_ranges(ports)?;
    match proto {
        "tcp" => Ok(ServiceSpec::Tcp(ranges)),
        "udp" => Ok(ServiceSpec::Udp(ranges)),
        _ => bail!("unsupported policy service protocol '{proto}' in '{token}'"),
    }
}

pub fn format_service_spec(spec: &ServiceSpec) -> String {
    match spec {
        ServiceSpec::All => "*".to_string(),
        ServiceSpec::Icmp => "icmp".to_string(),
        ServiceSpec::Tcp(ranges) => format!(
            "tcp:{}",
            ranges
                .iter()
                .map(|range| range.format())
                .collect::<Vec<_>>()
                .join(",")
        ),
        ServiceSpec::Udp(ranges) => format!(
            "udp:{}",
            ranges
                .iter()
                .map(|range| range.format())
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn parse_port_ranges(input: &str) -> Result<Vec<PortRange>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("policy port list cannot be empty");
    }
    if trimmed == "*" {
        return Ok(vec![PortRange {
            start: 1,
            end: 65535,
        }]);
    }
    let mut ranges = Vec::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            bail!("empty port range entry in '{input}'");
        }
        let range = if let Some((start_raw, end_raw)) = part.split_once('-') {
            let start = start_raw
                .trim()
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port '{start_raw}' in '{input}'"))?;
            let end = end_raw
                .trim()
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port '{end_raw}' in '{input}'"))?;
            if start == 0 || end == 0 || start > end {
                bail!("invalid port range '{part}' in '{input}'");
            }
            PortRange { start, end }
        } else {
            let port = part
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port '{part}' in '{input}'"))?;
            if port == 0 {
                bail!("port 0 is invalid in '{input}'");
            }
            PortRange {
                start: port,
                end: port,
            }
        };
        ranges.push(range);
    }
    Ok(merge_port_ranges(ranges))
}

pub fn merge_port_ranges(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort();
    let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && range.start <= last.end.saturating_add(1)
        {
            last.end = last.end.max(range.end);
            continue;
        }
        merged.push(range);
    }
    merged
}

pub fn port_ranges_contain(ranges: &[PortRange], port: u16) -> bool {
    ranges
        .binary_search_by(|range| {
            if port < range.start {
                std::cmp::Ordering::Greater
            } else if port > range.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Split a compact roster grant service string such as `"tcp:22,443;udp:53"` or
/// `"tcp:3000-3388,3390-65535"` into normalized service tokens.
pub fn parse_grant_services_field(value: &str) -> Result<Vec<String>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("grant services cannot be empty");
    }
    let mut tokens = Vec::new();
    for segment in trimmed.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            bail!("empty service segment in '{value}'");
        }
        let parsed = parse_service_token(segment)?;
        tokens.push(format_service_spec(&parsed));
    }
    normalize_service_tokens(&tokens)
}

pub fn format_grant_services_field(services: &[String]) -> Result<String> {
    let normalized = normalize_service_tokens(services)?;
    Ok(normalized.join(";"))
}

fn normalize_service_tokens(services: &[String]) -> Result<Vec<String>> {
    if services.is_empty() {
        bail!("grant must specify at least one service");
    }
    let mut has_all = false;
    let mut has_icmp = false;
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for raw in services {
        match parse_service_token(raw)? {
            ServiceSpec::All => has_all = true,
            ServiceSpec::Icmp => has_icmp = true,
            ServiceSpec::Tcp(mut ranges) => tcp.append(&mut ranges),
            ServiceSpec::Udp(mut ranges) => udp.append(&mut ranges),
        }
    }
    if has_all {
        return Ok(vec!["*".to_string()]);
    }
    let mut out = Vec::new();
    if has_icmp {
        out.push("icmp".to_string());
    }
    let tcp = merge_port_ranges(tcp);
    if !tcp.is_empty() {
        out.push(format_service_spec(&ServiceSpec::Tcp(tcp)));
    }
    let udp = merge_port_ranges(udp);
    if !udp.is_empty() {
        out.push(format_service_spec(&ServiceSpec::Udp(udp)));
    }
    if out.is_empty() {
        bail!("grant must specify at least one service");
    }
    Ok(out)
}

impl NetworkPolicy {
    pub fn allow_all() -> Self {
        Self {
            groups: BTreeMap::new(),
            grants: vec![NetworkPolicyGrant {
                src: "*".to_string(),
                dst: "*".to_string(),
                services: vec!["*".to_string()],
            }],
        }
    }

    pub fn canonicalize_pubkeys_to_npub(&self) -> Self {
        let groups = self
            .groups
            .iter()
            .map(|(name, members)| {
                let mut mapped = members
                    .iter()
                    .map(|member| {
                        normalize_nostr_pubkey(member)
                            .map(|hex| npub_for_pubkey_hex(&hex))
                            .unwrap_or_else(|_| member.clone())
                    })
                    .collect::<Vec<_>>();
                mapped.sort();
                mapped.dedup();
                (name.clone(), mapped)
            })
            .collect();
        let grants = self
            .grants
            .iter()
            .map(|grant| NetworkPolicyGrant {
                src: canonicalize_selector_to_npub(&grant.src),
                dst: canonicalize_selector_to_npub(&grant.dst),
                services: grant.services.clone(),
            })
            .collect();
        Self { groups, grants }
    }

    pub fn normalize_and_validate(&self, members: &[String]) -> Result<Self> {
        let member_set = members
            .iter()
            .map(|member| normalize_nostr_pubkey(member))
            .collect::<Result<BTreeSet<_>>>()?;

        let mut groups = BTreeMap::<String, Vec<String>>::new();
        for (raw_name, raw_members) in &self.groups {
            let name = validate_policy_group_name(raw_name)?;
            let mut normalized_members = Vec::with_capacity(raw_members.len());
            for member in raw_members {
                let hex = normalize_nostr_pubkey(member)?;
                if !member_set.contains(&hex) {
                    bail!("policy group '{name}' references non-member '{hex}'");
                }
                normalized_members.push(hex);
            }
            normalized_members.sort();
            normalized_members.dedup();
            if normalized_members.is_empty() {
                bail!("policy group '{name}' must contain at least one member");
            }
            groups.insert(name, normalized_members);
        }

        let mut grants = Vec::with_capacity(self.grants.len());
        for grant in &self.grants {
            let src = normalize_src_selector(&grant.src, &member_set, &groups)?;
            let dst = normalize_dst_selector(&grant.dst, &member_set, &groups)?;
            let services = normalize_service_tokens(&grant.services)?;
            if dst == "internet" && services.as_slice() != ["*"] {
                bail!("policy grant to 'internet' only supports '*' service");
            }
            grants.push(NetworkPolicyGrant { src, dst, services });
        }
        grants.sort();
        grants.dedup();

        Ok(Self { groups, grants })
    }

    /// Evaluate a policy query against this normalized policy for CLI `policy explain`.
    pub fn explain(
        &self,
        src_member_hex: &str,
        target: &PolicyQueryTarget,
        service: &PolicyQueryService,
    ) -> PolicyExplainOutcome {
        for (index, grant) in self.grants.iter().enumerate() {
            if !selector_matches_member(&grant.src, src_member_hex, &self.groups) {
                continue;
            }
            let dst_matches = match target {
                PolicyQueryTarget::Member(dst_hex) => {
                    selector_matches_member(&grant.dst, dst_hex, &self.groups)
                }
                PolicyQueryTarget::Internet => grant.dst == "internet" || grant.dst == "*",
                PolicyQueryTarget::SubnetIp(ip) => {
                    grant.dst == "*"
                        || parse_ipv4_cidr(&grant.dst)
                            .is_some_and(|(net, bits)| ipv4_cidr_contains(net, bits, *ip))
                }
            };
            if !dst_matches {
                continue;
            }
            if grant_services_match(&grant.services, service) {
                return PolicyExplainOutcome {
                    allowed: true,
                    matched_grant_index: Some(index),
                    reason: format!(
                        "allowed by grant #{index} ({} -> {} [{}])",
                        grant.src,
                        grant.dst,
                        grant.services.join(";")
                    ),
                };
            }
        }
        PolicyExplainOutcome {
            allowed: false,
            matched_grant_index: None,
            reason: "denied by default-deny policy (no matching grant)".to_string(),
        }
    }
}

fn canonicalize_selector_to_npub(selector: &str) -> String {
    let trimmed = selector.trim();
    if trimmed == "*"
        || trimmed == "internet"
        || trimmed.starts_with("group:")
        || trimmed.contains('/')
    {
        return trimmed.to_string();
    }
    normalize_nostr_pubkey(trimmed)
        .map(|hex| npub_for_pubkey_hex(&hex))
        .unwrap_or_else(|_| trimmed.to_string())
}

fn normalize_src_selector(
    raw: &str,
    members: &BTreeSet<String>,
    groups: &BTreeMap<String, Vec<String>>,
) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    if let Some(group_name) = trimmed.strip_prefix("group:") {
        let name = validate_policy_group_name(group_name)?;
        if !groups.contains_key(&name) {
            bail!("policy grant references undefined group '{name}'");
        }
        return Ok(format!("group:{name}"));
    }
    let hex = normalize_nostr_pubkey(trimmed)
        .map_err(|_| anyhow!("invalid policy src selector '{trimmed}'"))?;
    if !members.contains(&hex) {
        bail!("policy grant src references non-member '{hex}'");
    }
    Ok(hex)
}

fn normalize_dst_selector(
    raw: &str,
    members: &BTreeSet<String>,
    groups: &BTreeMap<String, Vec<String>>,
) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    if trimmed.eq_ignore_ascii_case("internet") {
        return Ok("internet".to_string());
    }
    if let Some(group_name) = trimmed.strip_prefix("group:") {
        let name = validate_policy_group_name(group_name)?;
        if !groups.contains_key(&name) {
            bail!("policy grant references undefined group '{name}'");
        }
        return Ok(format!("group:{name}"));
    }
    if trimmed.contains('/') {
        return normalize_approved_subnet_route_ipv4(trimmed);
    }
    let hex = normalize_nostr_pubkey(trimmed)
        .map_err(|_| anyhow!("invalid policy dst selector '{trimmed}'"))?;
    if !members.contains(&hex) {
        bail!("policy grant dst references non-member '{hex}'");
    }
    Ok(hex)
}

pub(crate) fn selector_matches_member(
    selector: &str,
    member_hex: &str,
    groups: &BTreeMap<String, Vec<String>>,
) -> bool {
    if selector == "*" {
        return true;
    }
    if let Some(group_name) = selector.strip_prefix("group:") {
        return groups
            .get(group_name)
            .is_some_and(|members| members.iter().any(|entry| entry == member_hex));
    }
    selector == member_hex
}

fn grant_services_match(services: &[String], query: &PolicyQueryService) -> bool {
    for raw in services {
        let Ok(spec) = parse_service_token(raw) else {
            continue;
        };
        let matched = match (&spec, query) {
            (ServiceSpec::All, _) => true,
            (ServiceSpec::Icmp, PolicyQueryService::Icmp) => true,
            (ServiceSpec::Tcp(ranges), PolicyQueryService::Tcp(port)) => {
                port_ranges_contain(ranges, *port)
            }
            (ServiceSpec::Udp(ranges), PolicyQueryService::Udp(port)) => {
                port_ranges_contain(ranges, *port)
            }
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

/// Parse a user-supplied policy file in either TOML or JSON format.
///
/// Accepts direct `NetworkPolicy` (`groups` + `grants`), or a wrapped
/// `[policy]` table, and also expands aliases passed in `alias_to_pubkey`
/// when resolving member selectors.
pub fn parse_policy_document(
    raw: &str,
    alias_to_pubkey: &BTreeMap<String, String>,
) -> Result<NetworkPolicy> {
    #[derive(Deserialize)]
    struct WrappedPolicyDoc {
        policy: Option<RawPolicyDoc>,
        #[serde(default)]
        groups: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        grants: Vec<RawGrantDoc>,
    }

    #[derive(Deserialize)]
    struct RawPolicyDoc {
        #[serde(default)]
        groups: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        grants: Vec<RawGrantDoc>,
    }

    #[derive(Deserialize)]
    struct RawGrantDoc {
        src: VecOrString,
        dst: VecOrString,
        #[serde(alias = "ip", alias = "service")]
        services: VecOrString,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum VecOrString {
        One(String),
        Many(Vec<String>),
    }

    impl VecOrString {
        fn into_vec(self) -> Vec<String> {
            match self {
                Self::One(value) => vec![value],
                Self::Many(values) => values,
            }
        }
    }

    let trimmed = raw.trim();
    let parsed: WrappedPolicyDoc = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).map_err(|error| anyhow!("invalid JSON policy: {error}"))?
    } else {
        toml::from_str(trimmed).map_err(|error| anyhow!("invalid TOML policy: {error}"))?
    };

    let (raw_groups, raw_grants) = if let Some(inner) = parsed.policy {
        (inner.groups, inner.grants)
    } else {
        (parsed.groups, parsed.grants)
    };

    let resolve_member = |token: &str| -> String {
        let trimmed = token.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pubkey) = alias_to_pubkey.get(&lower) {
            return pubkey.clone();
        }
        trimmed.to_string()
    };

    let mut groups = BTreeMap::new();
    for (name, members) in raw_groups {
        groups.insert(
            name,
            members
                .into_iter()
                .map(|member| resolve_member(&member))
                .collect(),
        );
    }

    let mut grants = Vec::new();
    for grant in raw_grants {
        let srcs = grant.src.into_vec();
        let dsts = grant.dst.into_vec();
        let services = grant.services.into_vec();
        for src in &srcs {
            let resolved_src = if src.trim() == "*" || src.trim().starts_with("group:") {
                src.trim().to_string()
            } else {
                resolve_member(src)
            };
            for dst in &dsts {
                let trimmed_dst = dst.trim();
                let resolved_dst = if trimmed_dst == "*"
                    || trimmed_dst.eq_ignore_ascii_case("internet")
                    || trimmed_dst.starts_with("group:")
                    || trimmed_dst.contains('/')
                {
                    trimmed_dst.to_string()
                } else {
                    resolve_member(trimmed_dst)
                };
                grants.push(NetworkPolicyGrant {
                    src: resolved_src.clone(),
                    dst: resolved_dst,
                    services: services.clone(),
                });
            }
        }
    }

    Ok(NetworkPolicy { groups, grants })
}

#[cfg(test)]
mod tests {
    use nostr_sdk::prelude::Keys;

    use super::*;

    #[test]
    fn validates_and_normalizes_groups_grants_and_port_ranges() {
        let laptop = Keys::generate().public_key().to_hex();
        let phone = Keys::generate().public_key().to_hex();
        let nas = Keys::generate().public_key().to_hex();
        let members = vec![laptop.clone(), phone.clone(), nas.clone()];

        let raw = NetworkPolicy {
            groups: BTreeMap::from([("admins".to_string(), vec![laptop.clone()])]),
            grants: vec![
                NetworkPolicyGrant {
                    src: "group:admins".to_string(),
                    dst: "*".to_string(),
                    services: vec!["tcp:3000-3388,3390-65535".to_string(), "tcp:22".to_string()],
                },
                NetworkPolicyGrant {
                    src: phone.clone(),
                    dst: nas.clone(),
                    services: vec!["tcp:443".to_string(), "udp:53".to_string()],
                },
                NetworkPolicyGrant {
                    src: "group:admins".to_string(),
                    dst: "internet".to_string(),
                    services: vec!["*".to_string()],
                },
                NetworkPolicyGrant {
                    src: "group:admins".to_string(),
                    dst: "172.31.99.0/24".to_string(),
                    services: vec!["tcp:443".to_string()],
                },
            ],
        };

        let normalized = raw.normalize_and_validate(&members).expect("valid policy");
        assert!(
            normalized
                .explain(
                    &phone,
                    &PolicyQueryTarget::Member(nas.clone()),
                    &PolicyQueryService::Tcp(443)
                )
                .allowed
        );
        assert!(
            !normalized
                .explain(
                    &phone,
                    &PolicyQueryTarget::Member(nas.clone()),
                    &PolicyQueryService::Tcp(22)
                )
                .allowed
        );
        assert!(
            normalized
                .explain(
                    &laptop,
                    &PolicyQueryTarget::Internet,
                    &PolicyQueryService::All
                )
                .allowed
        );
        assert!(
            !normalized
                .explain(
                    &phone,
                    &PolicyQueryTarget::Internet,
                    &PolicyQueryService::All
                )
                .allowed
        );
        assert!(
            normalized
                .explain(
                    &laptop,
                    &PolicyQueryTarget::SubnetIp(Ipv4Addr::new(172, 31, 99, 5)),
                    &PolicyQueryService::Tcp(443)
                )
                .allowed
        );
    }

    #[test]
    fn rejects_invalid_groups_non_members_and_bad_ports() {
        let member = Keys::generate().public_key().to_hex();
        let outsider = Keys::generate().public_key().to_hex();
        let members = vec![member.clone()];

        let bad_group = NetworkPolicy {
            groups: BTreeMap::from([("Bad_Name".to_string(), vec![member.clone()])]),
            grants: Vec::new(),
        };
        assert!(bad_group.normalize_and_validate(&members).is_err());

        let unknown_group = NetworkPolicy {
            groups: BTreeMap::new(),
            grants: vec![NetworkPolicyGrant {
                src: "group:missing".to_string(),
                dst: "*".to_string(),
                services: vec!["*".to_string()],
            }],
        };
        assert!(unknown_group.normalize_and_validate(&members).is_err());

        let outsider_grant = NetworkPolicy {
            groups: BTreeMap::new(),
            grants: vec![NetworkPolicyGrant {
                src: outsider,
                dst: member.clone(),
                services: vec!["*".to_string()],
            }],
        };
        assert!(outsider_grant.normalize_and_validate(&members).is_err());

        let bad_internet_port = NetworkPolicy {
            groups: BTreeMap::new(),
            grants: vec![NetworkPolicyGrant {
                src: member.clone(),
                dst: "internet".to_string(),
                services: vec!["tcp:443".to_string()],
            }],
        };
        assert!(bad_internet_port.normalize_and_validate(&members).is_err());

        let bad_port = NetworkPolicy {
            groups: BTreeMap::new(),
            grants: vec![NetworkPolicyGrant {
                src: member,
                dst: "*".to_string(),
                services: vec!["tcp:443-80".to_string()],
            }],
        };
        assert!(bad_port.normalize_and_validate(&members).is_err());
    }

    #[test]
    fn parses_toml_policy_with_aliases_and_multi_selectors() {
        let laptop = Keys::generate().public_key().to_hex();
        let nas = Keys::generate().public_key().to_hex();
        let aliases = BTreeMap::from([
            ("laptop".to_string(), laptop.clone()),
            ("nas".to_string(), nas.clone()),
        ]);
        let doc = r#"
[policy.groups]
admins = ["laptop"]

[[policy.grants]]
src = ["group:admins"]
dst = ["nas", "172.31.99.0/24"]
services = ["tcp:22", "tcp:443"]
"#;
        let parsed = parse_policy_document(doc, &aliases).expect("parse toml");
        let validated = parsed
            .normalize_and_validate(&[laptop, nas.clone()])
            .expect("validate");
        assert_eq!(validated.grants.len(), 2);
        assert!(validated.grants.iter().any(|grant| {
            grant.src == "group:admins"
                && grant.dst == nas
                && grant.services == vec!["tcp:22,443".to_string()]
        }));
    }
}
