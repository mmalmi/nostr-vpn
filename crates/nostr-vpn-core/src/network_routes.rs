use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::config::normalize_runtime_network_id;

pub const MESH_TUNNEL_IPV4_CIDR: &str = "10.44.0.0/16";

pub fn derive_mesh_tunnel_ip(network_id: &str, own_pubkey_hex: &str) -> Option<String> {
    let network_id = normalize_runtime_network_id(network_id);
    let network_id = network_id.trim();
    let own_pubkey_hex = own_pubkey_hex.trim();
    if network_id.is_empty() || own_pubkey_hex.is_empty() {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(network_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(own_pubkey_hex.as_bytes());
    let digest = hasher.finalize();

    let third_octet = (digest[0] % 254) + 1;
    let fourth_octet = (digest[1] % 254) + 1;
    Some(format!("10.44.{third_octet}.{fourth_octet}/32"))
}

/// Address space a network admin may assign as a member's tunnel address:
/// RFC 1918 private ranges and RFC 6598 shared space (`100.64.0.0/10`),
/// excluding the MagicDNS service address (`10.44.0.53`).
pub fn is_assignable_tunnel_ipv4(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    let private_or_shared = first == 10
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || (first == 100 && (64..=127).contains(&second));
    private_or_shared && address.to_string() != crate::MESH_MAGIC_DNS_SERVER
}

/// One canonical effective tunnel IPv4 address per roster member: its assigned
/// address when the roster assigns one, otherwise its derived address.
/// Assignments must name members and use assignable space. Once a roster
/// assigns any address, every member's final address must be unique.
pub fn effective_mesh_tunnel_ipv4s(
    network_id: &str,
    members: &[String],
    assignments: &BTreeMap<String, Ipv4Addr>,
) -> Result<BTreeMap<String, Ipv4Addr>> {
    for (member, &address) in assignments {
        if !members.contains(member) {
            bail!("tunnel address {address} is assigned to a non-member {member}");
        }
        if address.to_string() == crate::MESH_MAGIC_DNS_SERVER {
            bail!("tunnel address {address} for {member} is reserved for MagicDNS");
        }
        if !is_assignable_tunnel_ipv4(address) {
            bail!("tunnel address {address} for {member} is outside assignable space");
        }
    }

    let mut effective = BTreeMap::new();
    let mut owners = BTreeMap::new();
    for member in members {
        let address = match assignments.get(member) {
            Some(&address) => address,
            None => derive_mesh_tunnel_ip(network_id, member)
                .and_then(|address| strip_ipv4_host_prefix(&address))
                .ok_or_else(|| anyhow!("no derived tunnel address for {member}"))?,
        };
        if !assignments.is_empty()
            && let Some(owner) = owners.insert(address, member)
            && owner != member
        {
            bail!("tunnel address {address} is used by both {owner} and {member}");
        }
        effective.insert(member.clone(), address);
    }
    Ok(effective)
}

fn strip_ipv4_host_prefix(address: &str) -> Option<Ipv4Addr> {
    address.strip_suffix("/32")?.parse().ok()
}

pub fn parse_ipv4_cidr(value: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, bits) = value.trim().split_once('/')?;
    let ip: Ipv4Addr = addr.trim().parse().ok()?;
    let bits: u8 = bits.trim().parse().ok()?;
    if bits > 32 {
        return None;
    }
    Some((mask_ipv4(ip, bits), bits))
}

pub fn ipv4_cidr_contains(network: Ipv4Addr, prefix_len: u8, address: Ipv4Addr) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 32 {
        return false;
    }
    mask_ipv4(address, prefix_len) == mask_ipv4(network, prefix_len)
}

pub fn ipv4_cidrs_overlap(a_net: Ipv4Addr, a_bits: u8, b_net: Ipv4Addr, b_bits: u8) -> bool {
    let min_bits = a_bits.min(b_bits);
    mask_ipv4(a_net, min_bits) == mask_ipv4(b_net, min_bits)
}

/// Validate a non-default IPv4 CIDR that an admin may approve as a mesh subnet
/// route. Rejects default routes, reserved host/link-local/multicast ranges,
/// and prefixes containing the local MagicDNS service address.
pub fn normalize_approved_subnet_route_ipv4(value: &str) -> Result<String> {
    let (network, bits) = parse_ipv4_cidr(value)
        .ok_or_else(|| anyhow!("approved subnet route '{value}' is not a valid IPv4 CIDR"))?;
    if bits == 0 {
        bail!("approved subnet route '{value}' cannot be a default route (use exit node instead)");
    }
    let disallowed_ranges: [(Ipv4Addr, u8, &str); 5] = [
        (Ipv4Addr::new(0, 0, 0, 0), 8, "unspecified"),
        (Ipv4Addr::new(127, 0, 0, 0), 8, "loopback"),
        (Ipv4Addr::new(169, 254, 0, 0), 16, "link-local"),
        (Ipv4Addr::new(224, 0, 0, 0), 4, "multicast"),
        (Ipv4Addr::new(240, 0, 0, 0), 4, "reserved"),
    ];
    for (range_net, range_bits, label) in disallowed_ranges {
        if ipv4_cidrs_overlap(network, bits, range_net, range_bits) {
            bail!("approved subnet route '{network}/{bits}' overlaps {label} space");
        }
    }
    let magic_dns_ip: Ipv4Addr = crate::MESH_MAGIC_DNS_SERVER
        .parse()
        .expect("MESH_MAGIC_DNS_SERVER is valid IPv4");
    if ipv4_cidr_contains(network, bits, magic_dns_ip) {
        bail!("approved subnet route '{network}/{bits}' overlaps MagicDNS ({magic_dns_ip})");
    }
    Ok(format!("{network}/{bits}"))
}

/// Normalize a per-domain Split DNS suffix (e.g., `"Corp.Internal."` ->
/// `"corp.internal"`). Rejects empty strings, wildcards, `.fips`, and invalid
/// DNS labels.
pub fn normalize_split_dns_domain(value: &str) -> Option<String> {
    let domain = value.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || domain == "fips" || domain.ends_with(".fips") {
        return None;
    }
    if !domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        return None;
    }
    Some(domain)
}

pub fn normalize_advertised_route(value: &str) -> Option<String> {
    let value = value.trim();
    let (addr, bits) = value.split_once('/')?;
    let addr: IpAddr = addr.trim().parse().ok()?;
    let bits: u8 = bits.trim().parse().ok()?;

    let max_bits = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if bits > max_bits {
        return None;
    }

    let network = match addr {
        IpAddr::V4(ip) => IpAddr::V4(mask_ipv4(ip, bits)),
        IpAddr::V6(ip) => IpAddr::V6(mask_ipv6(ip, bits)),
    };

    Some(format!("{network}/{bits}"))
}

pub fn route_is_ipv6(route: &str) -> bool {
    route
        .split_once('/')
        .map_or(route, |(address, _)| address)
        .trim()
        .parse::<Ipv6Addr>()
        .is_ok()
}

pub fn normalize_advertised_routes(routes: &[String]) -> Vec<String> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();

    for route in routes {
        let Some(route) = normalize_advertised_route(route) else {
            continue;
        };
        if seen.insert(route.clone()) {
            normalized.push(route);
        }
    }

    normalized
}

pub fn effective_advertised_routes(routes: &[String], advertise_exit_node: bool) -> Vec<String> {
    let mut effective = normalize_advertised_routes(routes);
    let mut seen = effective.iter().cloned().collect::<HashSet<_>>();

    if advertise_exit_node {
        for route in exit_node_default_routes() {
            if seen.insert(route.clone()) {
                effective.push(route);
            }
        }
    }

    effective
}

pub fn exit_node_default_routes() -> Vec<String> {
    vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
}

pub(crate) fn is_exit_node_route(route: &str) -> bool {
    matches!(route, "0.0.0.0/0" | "::/0")
}

fn mask_ipv4(ip: Ipv4Addr, bits: u8) -> Ipv4Addr {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_ipv6(ip: Ipv6Addr, bits: u8) -> Ipv6Addr {
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    Ipv6Addr::from(u128::from_be_bytes(ip.octets()) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members() -> Vec<String> {
        vec!["a".repeat(64), "b".repeat(64)]
    }

    fn derived(member: &str) -> Ipv4Addr {
        strip_ipv4_host_prefix(&derive_mesh_tunnel_ip("mesh", member).unwrap()).unwrap()
    }

    #[test]
    fn assignable_space_is_private_and_shared_ipv4_only() {
        for address in [
            "10.0.0.1",
            "10.44.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            assert!(
                is_assignable_tunnel_ipv4(address.parse().unwrap()),
                "{address}"
            );
        }
        for address in [
            "0.0.0.0",
            "8.8.8.8",
            "10.44.0.53",
            "100.63.255.255",
            "100.128.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(
                !is_assignable_tunnel_ipv4(address.parse().unwrap()),
                "{address}"
            );
        }
    }

    #[test]
    fn effective_addresses_handle_assignments_and_collisions() {
        let colliding = [format!("{:064x}", 0x0b), format!("{:064x}", 0xdd)];
        assert_eq!(derived(&colliding[0]), derived(&colliding[1]));
        let unrelated = "a".repeat(64);
        let members = vec![
            colliding[0].clone(),
            colliding[1].clone(),
            unrelated.clone(),
        ];

        // v1 roster: no assignments, behavior unchanged.
        let effective = effective_mesh_tunnel_ipv4s("mesh", &members, &BTreeMap::new()).unwrap();
        assert_eq!(effective[&colliding[0]], effective[&colliding[1]]);

        // Assigning an unrelated member exposes the derived collision.
        let assignments = BTreeMap::from([(unrelated, Ipv4Addr::new(100, 64, 0, 13))]);
        assert!(
            effective_mesh_tunnel_ipv4s("mesh", &members, &assignments)
                .unwrap_err()
                .to_string()
                .contains("used by both")
        );

        // Assigning one of the colliding members resolves it.
        let assignments = BTreeMap::from([(colliding[1].clone(), Ipv4Addr::new(100, 64, 0, 14))]);
        let effective = effective_mesh_tunnel_ipv4s("mesh", &members, &assignments).unwrap();
        assert_eq!(effective[&colliding[0]], derived(&colliding[0]));
        assert_eq!(effective[&colliding[1]], Ipv4Addr::new(100, 64, 0, 14));
    }

    #[test]
    fn invalid_assignments_are_rejected() {
        let members = members();
        let outsider = "c".repeat(64);
        let cases = [
            (
                BTreeMap::from([(outsider, Ipv4Addr::new(100, 64, 0, 1))]),
                "non-member",
            ),
            (
                BTreeMap::from([(members[0].clone(), Ipv4Addr::new(8, 8, 8, 8))]),
                "outside assignable space",
            ),
            (
                BTreeMap::from([(members[0].clone(), Ipv4Addr::new(10, 44, 0, 53))]),
                "reserved for MagicDNS",
            ),
            (
                BTreeMap::from([
                    (members[0].clone(), Ipv4Addr::new(100, 64, 0, 1)),
                    (members[1].clone(), Ipv4Addr::new(100, 64, 0, 1)),
                ]),
                "used by both",
            ),
            (
                BTreeMap::from([(members[0].clone(), derived(&members[1]))]),
                "used by both",
            ),
        ];
        for (assignments, expected) in cases {
            let error = effective_mesh_tunnel_ipv4s("mesh", &members, &assignments)
                .expect_err("invalid assignment");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn approved_subnet_route_validation_rejects_reserved_and_magic_dns() {
        assert_eq!(
            normalize_approved_subnet_route_ipv4("172.31.99.5/24").unwrap(),
            "172.31.99.0/24"
        );
        assert_eq!(
            normalize_approved_subnet_route_ipv4("192.168.10.0/24").unwrap(),
            "192.168.10.0/24"
        );
        for bad in [
            "0.0.0.0/0",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "10.44.0.0/16",
            "10.44.0.53/32",
            "10.0.0.0/8",
            "fd00::/8",
        ] {
            assert!(
                normalize_approved_subnet_route_ipv4(bad).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn split_dns_domain_normalization() {
        assert_eq!(
            normalize_split_dns_domain("  Corp.Internal. "),
            Some("corp.internal".to_string())
        );
        assert_eq!(normalize_split_dns_domain("fips"), None);
        assert_eq!(normalize_split_dns_domain("foo.fips"), None);
        assert_eq!(normalize_split_dns_domain("*.corp.internal"), None);
        assert_eq!(normalize_split_dns_domain(""), None);
    }
}
