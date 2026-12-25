use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;

use anyhow::{Result, anyhow, bail};
use nostr_sdk::prelude::Tag;

use super::{
    NetworkRoster, SIGNED_ROSTER_APP, SIGNED_ROSTER_VERSION_V1, SIGNED_ROSTER_VERSION_V2,
    normalize_roster_pubkey, normalize_roster_pubkeys, roster_tag,
};
use crate::network_policy::{
    NetworkPolicy, NetworkPolicyGrant, format_grant_services_field, parse_grant_services_field,
    validate_policy_group_name,
};
use crate::network_routes::{
    effective_mesh_tunnel_ipv4s, ipv4_cidr_contains, normalize_approved_subnet_route_ipv4,
    normalize_split_dns_domain, parse_ipv4_cidr,
};

pub(super) fn signed_roster_tags(network_id: &str, roster: &NetworkRoster) -> Result<Vec<Tag>> {
    let network_id = network_id.trim();
    if network_id.is_empty() {
        bail!("signed roster network identifier cannot be empty");
    }
    let version = roster.effective_version();
    let version_str = match version {
        1 => SIGNED_ROSTER_VERSION_V1,
        2 => SIGNED_ROSTER_VERSION_V2,
        other => bail!("unsupported signed roster version {other}"),
    };

    let mut tags = vec![
        Tag::identifier(network_id.to_string()),
        roster_tag(&["app", SIGNED_ROSTER_APP])?,
        roster_tag(&["v", version_str])?,
    ];

    if !roster.network_name.trim().is_empty() {
        tags.push(roster_tag(&["name", roster.network_name.trim()])?);
    }

    let mut devices = normalize_roster_pubkeys(&roster.devices, "device")?;
    devices.sort();
    devices.dedup();
    for device in &devices {
        tags.push(roster_tag(&["member", device])?);
    }

    let mut admins = normalize_roster_pubkeys(&roster.admins, "admin")?;
    admins.sort();
    admins.dedup();
    for admin in &admins {
        tags.push(roster_tag(&["admin", admin])?);
    }

    let mut aliases = roster
        .aliases
        .iter()
        .map(|(pubkey, alias)| {
            Ok((
                normalize_roster_pubkey(pubkey, "alias")?,
                alias.trim().to_string(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    aliases.sort_by(|left, right| left.0.cmp(&right.0));
    aliases.dedup_by(|left, right| left.0 == right.0);
    for (pubkey, alias) in aliases {
        if !alias.is_empty() {
            tags.push(roster_tag(&["alias", &pubkey, &alias])?);
        }
    }

    if version < 2 {
        return Ok(tags);
    }

    let normalized_v2 = validate_v2_roster_fields(
        network_id,
        &devices,
        &roster.tunnel_addresses,
        &roster.dns_nodes,
        &roster.split_dns,
        &roster.approved_routes,
        roster.policy.as_ref(),
    )?;

    for (member, address) in &normalized_v2.tunnel_addresses {
        tags.push(roster_tag(&["address", member, &format!("{address}/32")])?);
    }

    for node in &normalized_v2.dns_nodes {
        tags.push(roster_tag(&["dns-node", node])?);
    }
    if roster.dns_override {
        tags.push(roster_tag(&["dns-override", "true"])?);
    }
    for (domain, targets) in &normalized_v2.split_dns {
        for target in targets {
            tags.push(roster_tag(&["split-dns", domain, target])?);
        }
    }

    for (member, routes) in &normalized_v2.approved_routes {
        for route in routes {
            tags.push(roster_tag(&["route", member, route])?);
        }
    }

    if let Some(policy) = &normalized_v2.policy {
        tags.push(roster_tag(&["policy", "deny"])?);
        for (group, group_members) in &policy.groups {
            for member in group_members {
                tags.push(roster_tag(&["group", group, member])?);
            }
        }
        for grant in &policy.grants {
            let services = format_grant_services_field(&grant.services)?;
            tags.push(roster_tag(&["grant", &grant.src, &grant.dst, &services])?);
        }
    }

    Ok(tags)
}

pub(super) fn signed_roster_from_tags(
    tags: &[Tag],
    signed_at: u64,
) -> Result<(String, NetworkRoster)> {
    let mut app_ok = false;
    let mut versions = Vec::new();
    let mut network_id = None;
    let mut network_name = String::new();
    let mut devices = Vec::new();
    let mut admins = Vec::new();
    let mut aliases = HashMap::new();

    let mut tunnel_addresses = BTreeMap::new();
    let mut dns_nodes = Vec::new();
    let mut dns_override: Option<bool> = None;
    let mut split_dns: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut approved_routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut policy_tags = Vec::new();
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut grants = Vec::new();
    let mut saw_v2_tag = false;

    for tag in tags {
        let parts = tag.as_slice();
        let Some(kind) = parts.first().map(String::as_str) else {
            continue;
        };
        match kind {
            "d" => network_id = parts.get(1).map(|value| value.trim().to_string()),
            "app" => app_ok |= parts.get(1).is_some_and(|value| value == SIGNED_ROSTER_APP),
            "v" => versions.push(&parts[1..]),
            "name" => {
                if let Some(value) = parts.get(1) {
                    network_name = value.trim().to_string();
                }
            }
            "member" => {
                if let Some(value) = parts.get(1) {
                    devices.push(normalize_roster_pubkey(value, "device")?);
                }
            }
            "admin" => {
                if let Some(value) = parts.get(1) {
                    admins.push(normalize_roster_pubkey(value, "admin")?);
                }
            }
            "alias" => {
                if let (Some(pubkey), Some(alias)) = (parts.get(1), parts.get(2)) {
                    let pubkey = normalize_roster_pubkey(pubkey, "alias")?;
                    let alias = alias.trim();
                    if !alias.is_empty() {
                        aliases.insert(pubkey, alias.to_string());
                    }
                }
            }
            "address" => {
                saw_v2_tag = true;
                let [_, pubkey, value] = parts else {
                    bail!("roster address tag needs a member and an address");
                };
                let member = normalize_roster_pubkey(pubkey, "address")?;
                let address = value
                    .strip_suffix("/32")
                    .and_then(|raw| raw.parse::<Ipv4Addr>().ok())
                    .ok_or_else(|| {
                        anyhow!("roster address {value} for {member} is not an IPv4 /32")
                    })?;
                if tunnel_addresses.insert(member.clone(), address).is_some() {
                    bail!("roster assigns more than one address to {member}");
                }
            }
            "dns-node" => {
                saw_v2_tag = true;
                let [_, pubkey] = parts else {
                    bail!("roster dns-node tag needs one member pubkey");
                };
                let member = normalize_roster_pubkey(pubkey, "dns-node")?;
                if !dns_nodes.contains(&member) {
                    dns_nodes.push(member);
                }
            }
            "dns-override" => {
                saw_v2_tag = true;
                let [_, raw] = parts else {
                    bail!("roster dns-override tag needs a boolean value");
                };
                let parsed = match raw.trim() {
                    "true" => true,
                    "false" => false,
                    other => bail!("roster dns-override has invalid value '{other}'"),
                };
                if dns_override.replace(parsed).is_some() {
                    bail!("roster has more than one dns-override tag");
                }
            }
            "split-dns" => {
                saw_v2_tag = true;
                let [_, domain, target] = parts else {
                    bail!("roster split-dns tag needs a domain and a target");
                };
                let normalized_domain = normalize_split_dns_domain(domain)
                    .ok_or_else(|| anyhow!("invalid roster split-dns domain '{domain}'"))?;
                let entry = split_dns.entry(normalized_domain).or_default();
                let target = target.trim().to_string();
                if !entry.contains(&target) {
                    entry.push(target);
                }
            }
            "route" => {
                saw_v2_tag = true;
                let [_, pubkey, cidr] = parts else {
                    bail!("roster route tag needs a member and a CIDR");
                };
                let member = normalize_roster_pubkey(pubkey, "route")?;
                let normalized = normalize_approved_subnet_route_ipv4(cidr)?;
                approved_routes.entry(member).or_default().push(normalized);
            }
            "policy" => {
                saw_v2_tag = true;
                let [_, mode] = parts else {
                    bail!("roster policy tag needs a mode");
                };
                policy_tags.push(mode.trim().to_string());
            }
            "group" => {
                saw_v2_tag = true;
                let [_, name, pubkey] = parts else {
                    bail!("roster group tag needs a group name and a member pubkey");
                };
                let group = validate_policy_group_name(name)?;
                let member = normalize_roster_pubkey(pubkey, "group")?;
                groups.entry(group).or_default().push(member);
            }
            "grant" => {
                saw_v2_tag = true;
                let [_, src, dst, services] = parts else {
                    bail!("roster grant tag needs src, dst, and services");
                };
                let parsed_services = parse_grant_services_field(services)?;
                grants.push(NetworkPolicyGrant {
                    src: src.trim().to_string(),
                    dst: dst.trim().to_string(),
                    services: parsed_services,
                });
            }
            _ => {}
        }
    }

    if !app_ok {
        bail!("signed roster event is missing app tag");
    }
    let version: u16 = match versions.as_slice() {
        [] => bail!("signed roster event is missing version tag"),
        [version] if version == &[SIGNED_ROSTER_VERSION_V1] => 1,
        [version] if version == &[SIGNED_ROSTER_VERSION_V2] => 2,
        [_] => bail!("signed roster event has unsupported version"),
        _ => bail!("signed roster event has more than one version tag"),
    };
    if version == 1 && saw_v2_tag {
        bail!("v1 signed roster cannot carry v2 network policy/address/dns/route tags");
    }

    devices.sort();
    devices.dedup();
    admins.sort();
    admins.dedup();

    let network_id = network_id
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("signed roster event is missing network identifier"))?;

    let policy = match policy_tags.as_slice() {
        [] => {
            if !groups.is_empty() || !grants.is_empty() {
                bail!("roster group/grant tags require a policy tag");
            }
            None
        }
        [mode] if mode == "deny" => Some(NetworkPolicy { groups, grants }),
        [mode] => bail!("unsupported roster policy mode '{mode}'"),
        _ => bail!("roster has more than one policy tag"),
    };

    if version == 1 {
        return Ok((
            network_id,
            NetworkRoster {
                network_name,
                devices,
                admins,
                aliases,
                tunnel_addresses: BTreeMap::new(),
                dns_nodes: Vec::new(),
                dns_override: false,
                split_dns: BTreeMap::new(),
                approved_routes: BTreeMap::new(),
                policy: None,
                version: 1,
                signed_at,
            },
        ));
    }

    let validated = validate_v2_roster_fields(
        &network_id,
        &devices,
        &tunnel_addresses,
        &dns_nodes,
        &split_dns,
        &approved_routes,
        policy.as_ref(),
    )?;

    Ok((
        network_id,
        NetworkRoster {
            network_name,
            devices,
            admins,
            aliases,
            tunnel_addresses: validated.tunnel_addresses,
            dns_nodes: validated.dns_nodes,
            dns_override: dns_override.unwrap_or(false),
            split_dns: validated.split_dns,
            approved_routes: validated.approved_routes,
            policy: validated.policy,
            version: 2,
            signed_at,
        },
    ))
}

struct ValidatedV2RosterFields {
    tunnel_addresses: BTreeMap<String, Ipv4Addr>,
    dns_nodes: Vec<String>,
    split_dns: BTreeMap<String, Vec<String>>,
    approved_routes: BTreeMap<String, Vec<String>>,
    policy: Option<NetworkPolicy>,
}

fn validate_v2_roster_fields(
    network_id: &str,
    members: &[String],
    raw_addresses: &BTreeMap<String, Ipv4Addr>,
    raw_dns_nodes: &[String],
    raw_split_dns: &BTreeMap<String, Vec<String>>,
    raw_approved_routes: &BTreeMap<String, Vec<String>>,
    raw_policy: Option<&NetworkPolicy>,
) -> Result<ValidatedV2RosterFields> {
    let member_set = members.iter().cloned().collect::<BTreeSet<_>>();

    let mut tunnel_addresses = BTreeMap::new();
    for (member, &address) in raw_addresses {
        let hex = normalize_roster_pubkey(member, "address")?;
        if tunnel_addresses.insert(hex.clone(), address).is_some() {
            bail!("roster assigns more than one address to {hex}");
        }
    }
    let effective_ips = effective_mesh_tunnel_ipv4s(network_id, members, &tunnel_addresses)?;

    let mut dns_nodes = Vec::new();
    for node in raw_dns_nodes {
        let hex = normalize_roster_pubkey(node, "dns-node")?;
        if !member_set.contains(&hex) {
            bail!("roster dns-node '{hex}' is not a network member");
        }
        if !dns_nodes.contains(&hex) {
            dns_nodes.push(hex);
        }
    }

    let magic_dns_ip: Ipv4Addr = crate::MESH_MAGIC_DNS_SERVER
        .parse()
        .expect("MESH_MAGIC_DNS_SERVER is valid IPv4");
    let mut split_dns = BTreeMap::new();
    for (raw_domain, raw_targets) in raw_split_dns {
        let domain = normalize_split_dns_domain(raw_domain)
            .ok_or_else(|| anyhow!("invalid split-dns domain '{raw_domain}'"))?;
        if raw_targets.is_empty() {
            bail!("split-dns domain '{domain}' must have at least one target");
        }
        let mut normalized_targets = Vec::new();
        for target in raw_targets {
            let normalized = normalize_split_dns_target(target, &member_set, magic_dns_ip)?;
            if !normalized_targets.contains(&normalized) {
                normalized_targets.push(normalized);
            }
        }
        split_dns.insert(domain, normalized_targets);
    }

    let mut approved_routes = BTreeMap::<String, Vec<String>>::new();
    let mut route_owners = BTreeMap::<String, String>::new();
    for (member, raw_routes) in raw_approved_routes {
        let hex = normalize_roster_pubkey(member, "route")?;
        if !member_set.contains(&hex) {
            bail!("roster route member '{hex}' is not a network member");
        }
        let mut routes = Vec::new();
        for raw_cidr in raw_routes {
            let cidr = normalize_approved_subnet_route_ipv4(raw_cidr)?;
            let (net, bits) = parse_ipv4_cidr(&cidr).expect("validated IPv4 CIDR");
            if let Some(other_owner) = route_owners.insert(cidr.clone(), hex.clone())
                && other_owner != hex
            {
                bail!("roster subnet route {cidr} is approved for both {other_owner} and {hex}");
            }
            for (other_member, &other_ip) in &effective_ips {
                if other_member != &hex && ipv4_cidr_contains(net, bits, other_ip) {
                    bail!(
                        "roster subnet route {cidr} for {hex} overlaps member {other_member}'s tunnel IP {other_ip}"
                    );
                }
            }
            routes.push(cidr);
        }
        routes.sort();
        routes.dedup();
        if !routes.is_empty() {
            approved_routes.insert(hex, routes);
        }
    }

    let policy = match raw_policy {
        Some(policy) => Some(policy.normalize_and_validate(members)?),
        None => None,
    };

    Ok(ValidatedV2RosterFields {
        tunnel_addresses,
        dns_nodes,
        split_dns,
        approved_routes,
        policy,
    })
}

pub fn normalize_split_dns_target(
    raw: &str,
    members: &BTreeSet<String>,
    magic_dns_ip: Ipv4Addr,
) -> Result<String> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip == magic_dns_ip
        {
            bail!("split-dns target IP {ip} is not usable");
        }
        return Ok(ip.to_string());
    }
    let hex = normalize_roster_pubkey(trimmed, "split-dns")?;
    if !members.contains(&hex) {
        bail!("split-dns target member '{hex}' is not a network member");
    }
    Ok(hex)
}
