use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use nostr_sdk::prelude::PublicKey;

use super::{
    NetworkPolicy, PortRange, ServiceSpec, merge_port_ranges, parse_service_token,
    port_ranges_contain, selector_matches_member,
};
use crate::network_routes::{ipv4_cidr_contains, parse_ipv4_cidr};

pub const MAX_TRACKED_POLICY_FLOWS: usize = 16_384;
const POLICY_TCP_IDLE: Duration = Duration::from_secs(24 * 60 * 60);
const POLICY_UDP_IDLE: Duration = Duration::from_secs(3 * 60);
const POLICY_ICMP_IDLE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default)]
pub struct CompiledServiceSet {
    pub allow_all: bool,
    pub allow_icmp: bool,
    pub tcp_ports: Vec<PortRange>,
    pub udp_ports: Vec<PortRange>,
}

impl CompiledServiceSet {
    fn add_tokens(&mut self, tokens: &[String]) {
        for raw in tokens {
            let Ok(spec) = parse_service_token(raw) else {
                continue;
            };
            match spec {
                ServiceSpec::All => self.allow_all = true,
                ServiceSpec::Icmp => self.allow_icmp = true,
                ServiceSpec::Tcp(mut ranges) => {
                    self.tcp_ports.append(&mut ranges);
                    self.tcp_ports = merge_port_ranges(std::mem::take(&mut self.tcp_ports));
                }
                ServiceSpec::Udp(mut ranges) => {
                    self.udp_ports.append(&mut ranges);
                    self.udp_ports = merge_port_ranges(std::mem::take(&mut self.udp_ports));
                }
            }
        }
    }

    pub fn allows_tcp(&self, port: u16) -> bool {
        self.allow_all || port_ranges_contain(&self.tcp_ports, port)
    }

    pub fn allows_udp(&self, port: u16) -> bool {
        self.allow_all || port_ranges_contain(&self.udp_ports, port)
    }

    pub fn allows_icmp(&self) -> bool {
        self.allow_all || self.allow_icmp
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompiledPeerGrants {
    pub to_local: CompiledServiceSet,
    pub to_internet: bool,
    pub to_subnets: Vec<(Ipv4Addr, u8, CompiledServiceSet)>,
}

impl CompiledPeerGrants {
    fn services_for_subnet(&self, dst: IpAddr) -> Option<&CompiledServiceSet> {
        let IpAddr::V4(ip) = dst else {
            return None;
        };
        if self.to_local.allow_all {
            return Some(&self.to_local);
        }
        self.to_subnets
            .iter()
            .filter(|(net, bits, _)| ipv4_cidr_contains(*net, *bits, ip))
            .max_by_key(|(_, bits, _)| *bits)
            .map(|(_, _, services)| services)
    }
}

/// Per-peer compiled default-deny access control table built once per runtime
/// snapshot from a verified roster policy.
#[derive(Debug, Clone)]
pub struct CompiledMeshPolicy {
    peer_grants: HashMap<[u8; 32], CompiledPeerGrants>,
    wildcard_grants: CompiledPeerGrants,
}

impl CompiledMeshPolicy {
    pub fn compile(
        policy: &NetworkPolicy,
        local_member_hex: &str,
        roster_members: &[String],
    ) -> Self {
        let mut wildcard_grants = CompiledPeerGrants::default();
        let mut peer_grants = HashMap::<[u8; 32], CompiledPeerGrants>::new();

        for grant in &policy.grants {
            if grant.src == "*" {
                apply_grant_to_target(&mut wildcard_grants, grant, local_member_hex);
                continue;
            }
            for member in roster_members {
                if !selector_matches_member(&grant.src, member, &policy.groups) {
                    continue;
                }
                let Some(key_bytes) = parse_pubkey_bytes(member) else {
                    continue;
                };
                let entry = peer_grants.entry(key_bytes).or_default();
                apply_grant_to_target(entry, grant, local_member_hex);
            }
        }

        // Fold wildcard grants into every peer entry so hot-path lookup checks
        // a single `CompiledPeerGrants` without merging on every packet.
        for entry in peer_grants.values_mut() {
            merge_peer_grants(entry, &wildcard_grants);
        }

        Self {
            peer_grants,
            wildcard_grants,
        }
    }

    pub fn grants_for_peer(&self, peer_pubkey: &[u8; 32]) -> &CompiledPeerGrants {
        self.peer_grants
            .get(peer_pubkey)
            .unwrap_or(&self.wildcard_grants)
    }
}

fn apply_grant_to_target(
    target: &mut CompiledPeerGrants,
    grant: &super::NetworkPolicyGrant,
    local_member_hex: &str,
) {
    if grant.dst == "*" {
        target.to_local.add_tokens(&grant.services);
        if grant.services.iter().any(|token| token.trim() == "*") {
            target.to_internet = true;
            target.to_subnets.push((
                Ipv4Addr::UNSPECIFIED,
                0,
                CompiledServiceSet {
                    allow_all: true,
                    ..CompiledServiceSet::default()
                },
            ));
        }
        return;
    }
    if grant.dst == "internet" {
        if grant.services.iter().any(|token| token.trim() == "*") {
            target.to_internet = true;
        }
        return;
    }
    if let Some((net, bits)) = parse_ipv4_cidr(&grant.dst) {
        if let Some((_, _, existing)) = target
            .to_subnets
            .iter_mut()
            .find(|(existing_net, existing_bits, _)| *existing_net == net && *existing_bits == bits)
        {
            existing.add_tokens(&grant.services);
        } else {
            let mut set = CompiledServiceSet::default();
            set.add_tokens(&grant.services);
            target.to_subnets.push((net, bits, set));
        }
        return;
    }
    if !local_member_hex.is_empty()
        && selector_matches_member(
            &grant.dst,
            local_member_hex,
            &std::collections::BTreeMap::new(),
        )
    {
        target.to_local.add_tokens(&grant.services);
    }
}

fn merge_peer_grants(dst: &mut CompiledPeerGrants, src: &CompiledPeerGrants) {
    dst.to_local.allow_all |= src.to_local.allow_all;
    dst.to_local.allow_icmp |= src.to_local.allow_icmp;
    if !src.to_local.tcp_ports.is_empty() {
        dst.to_local
            .tcp_ports
            .extend_from_slice(&src.to_local.tcp_ports);
        dst.to_local.tcp_ports = merge_port_ranges(std::mem::take(&mut dst.to_local.tcp_ports));
    }
    if !src.to_local.udp_ports.is_empty() {
        dst.to_local
            .udp_ports
            .extend_from_slice(&src.to_local.udp_ports);
        dst.to_local.udp_ports = merge_port_ranges(std::mem::take(&mut dst.to_local.udp_ports));
    }
    dst.to_internet |= src.to_internet;
    for (net, bits, set) in &src.to_subnets {
        if let Some((_, _, existing)) = dst
            .to_subnets
            .iter_mut()
            .find(|(existing_net, existing_bits, _)| existing_net == net && existing_bits == bits)
        {
            existing.allow_all |= set.allow_all;
            existing.allow_icmp |= set.allow_icmp;
            if !set.tcp_ports.is_empty() {
                existing.tcp_ports.extend_from_slice(&set.tcp_ports);
                existing.tcp_ports = merge_port_ranges(std::mem::take(&mut existing.tcp_ports));
            }
            if !set.udp_ports.is_empty() {
                existing.udp_ports.extend_from_slice(&set.udp_ports);
                existing.udp_ports = merge_port_ranges(std::mem::take(&mut existing.udp_ports));
            }
        } else {
            dst.to_subnets.push((*net, *bits, set.clone()));
        }
    }
}

/// Also compile group-targeted `dst` rules by checking group membership for `local_member_hex`.
impl CompiledMeshPolicy {
    pub fn compile_for_local_member(
        policy: &NetworkPolicy,
        local_member_hex: &str,
        roster_members: &[String],
    ) -> Self {
        let mut wildcard_grants = CompiledPeerGrants::default();
        let mut peer_grants = HashMap::<[u8; 32], CompiledPeerGrants>::new();

        for grant in &policy.grants {
            if grant.src == "*" {
                apply_grant_with_groups(
                    &mut wildcard_grants,
                    grant,
                    local_member_hex,
                    &policy.groups,
                );
                continue;
            }
            for member in roster_members {
                if !selector_matches_member(&grant.src, member, &policy.groups) {
                    continue;
                }
                let Some(key_bytes) = parse_pubkey_bytes(member) else {
                    continue;
                };
                let entry = peer_grants.entry(key_bytes).or_default();
                apply_grant_with_groups(entry, grant, local_member_hex, &policy.groups);
            }
        }

        for entry in peer_grants.values_mut() {
            merge_peer_grants(entry, &wildcard_grants);
        }

        Self {
            peer_grants,
            wildcard_grants,
        }
    }
}

fn apply_grant_with_groups(
    target: &mut CompiledPeerGrants,
    grant: &super::NetworkPolicyGrant,
    local_member_hex: &str,
    groups: &std::collections::BTreeMap<String, Vec<String>>,
) {
    if grant.dst.starts_with("group:") {
        if !local_member_hex.is_empty()
            && selector_matches_member(&grant.dst, local_member_hex, groups)
        {
            target.to_local.add_tokens(&grant.services);
        }
        return;
    }
    apply_grant_to_target(target, grant, local_member_hex);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundPolicyTarget {
    LocalHost,
    LocalSubnet,
    InternetExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PolicyFlowKey {
    peer: [u8; 32],
    proto: u8,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct PolicyFlowEntry {
    seen: Instant,
    generation: u64,
}

/// Bounded LRU flow map; evicts expired entries first and oldest idle entry
/// when full (fail-closed: an evicted flow is dropped rather than admitted).
#[derive(Debug)]
struct BoundedFlowMap {
    capacity: usize,
    entries: HashMap<PolicyFlowKey, PolicyFlowEntry>,
    order: VecDeque<(PolicyFlowKey, u64)>,
    next_generation: u64,
}

impl Default for BoundedFlowMap {
    fn default() -> Self {
        Self::with_capacity(MAX_TRACKED_POLICY_FLOWS)
    }
}

impl BoundedFlowMap {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_generation: 0,
        }
    }

    fn flow_ttl(proto: u8) -> Duration {
        match proto {
            6 => POLICY_TCP_IDLE,
            17 => POLICY_UDP_IDLE,
            _ => POLICY_ICMP_IDLE,
        }
    }

    fn insert(&mut self, key: PolicyFlowKey, now: Instant) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.seen = now;
            return;
        }
        if self.entries.len() >= self.capacity {
            self.prune_expired(now);
        }
        while self.entries.len() >= self.capacity {
            let Some((oldest, generation)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&oldest)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.entries.remove(&oldest);
            }
        }
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.entries.insert(
            key,
            PolicyFlowEntry {
                seen: now,
                generation,
            },
        );
        self.order.push_back((key, generation));
    }

    fn contains_and_refresh(&mut self, key: PolicyFlowKey, now: Instant) -> bool {
        let ttl = Self::flow_ttl(key.proto);
        let Some(entry) = self.entries.get_mut(&key) else {
            return false;
        };
        if now.saturating_duration_since(entry.seen) > ttl {
            self.entries.remove(&key);
            return false;
        }
        entry.seen = now;
        true
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|key, entry| {
            now.saturating_duration_since(entry.seen) <= Self::flow_ttl(key.proto)
        });
        self.order.retain(|(key, generation)| {
            self.entries
                .get(key)
                .is_some_and(|entry| entry.generation == *generation)
        });
    }
}

/// Separate stateful tables for outbound-initiated flows (so replies pass even
/// without inbound grants) and inbound-granted TCP flows (so non-SYN TCP
/// packets cannot bypass ACLs after a restart or grant revocation).
#[derive(Debug, Default)]
pub struct MeshPolicyFlowTable {
    outbound: BoundedFlowMap,
    inbound_tcp: BoundedFlowMap,
}

impl MeshPolicyFlowTable {
    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            outbound: BoundedFlowMap::with_capacity(capacity),
            inbound_tcp: BoundedFlowMap::with_capacity(capacity),
        }
    }

    pub fn note_outbound(&mut self, peer: [u8; 32], packet: &[u8], now: Instant) {
        let Some(meta) = parse_packet_meta(packet) else {
            return;
        };
        if meta.is_fragment {
            return;
        }
        let key = match meta.transport {
            PacketTransport::Tcp {
                src_port, dst_port, ..
            } => PolicyFlowKey {
                peer,
                proto: 6,
                local_ip: meta.src_ip,
                local_port: src_port,
                remote_ip: meta.dst_ip,
                remote_port: dst_port,
            },
            PacketTransport::Udp { src_port, dst_port } => PolicyFlowKey {
                peer,
                proto: 17,
                local_ip: meta.src_ip,
                local_port: src_port,
                remote_ip: meta.dst_ip,
                remote_port: dst_port,
            },
            PacketTransport::Icmp { icmp_type: 8, id } => PolicyFlowKey {
                peer,
                proto: 1,
                local_ip: meta.src_ip,
                local_port: id,
                remote_ip: meta.dst_ip,
                remote_port: id,
            },
            _ => return,
        };
        self.outbound.insert(key, now);
    }

    pub fn admits_inbound(
        &mut self,
        policy: &CompiledMeshPolicy,
        peer: [u8; 32],
        target: InboundPolicyTarget,
        packet: &[u8],
        now: Instant,
    ) -> bool {
        let grants = policy.grants_for_peer(&peer);
        if target == InboundPolicyTarget::InternetExit {
            return grants.to_internet;
        }
        let Some(meta) = parse_packet_meta(packet) else {
            return false;
        };
        let service_set = match target {
            InboundPolicyTarget::LocalHost => &grants.to_local,
            InboundPolicyTarget::LocalSubnet => {
                let Some(set) = grants.services_for_subnet(meta.dst_ip) else {
                    return false;
                };
                set
            }
            InboundPolicyTarget::InternetExit => unreachable!(),
        };

        if meta.is_fragment {
            return service_set.allow_all;
        }

        match meta.transport {
            PacketTransport::Tcp {
                src_port,
                dst_port,
                is_syn_only,
            } => {
                // Replies to outbound TCP flows we initiated always pass.
                let outbound_reply_key = PolicyFlowKey {
                    peer,
                    proto: 6,
                    local_ip: meta.dst_ip,
                    local_port: dst_port,
                    remote_ip: meta.src_ip,
                    remote_port: src_port,
                };
                if !is_syn_only && self.outbound.contains_and_refresh(outbound_reply_key, now) {
                    return true;
                }
                // Inbound TCP requires the current grant to allow `dst_port`.
                // Checking the grant on BOTH SYN and non-SYN terminates active
                // inbound flows immediately when a grant is removed.
                if !service_set.allows_tcp(dst_port) {
                    return false;
                }
                let inbound_key = PolicyFlowKey {
                    peer,
                    proto: 6,
                    local_ip: meta.dst_ip,
                    local_port: dst_port,
                    remote_ip: meta.src_ip,
                    remote_port: src_port,
                };
                if is_syn_only {
                    self.inbound_tcp.insert(inbound_key, now);
                    true
                } else {
                    // Fail-closed after restart or table eviction: non-SYN
                    // segments must belong to a tracked admitted inbound flow.
                    self.inbound_tcp.contains_and_refresh(inbound_key, now)
                }
            }
            PacketTransport::Udp { src_port, dst_port } => {
                if service_set.allows_udp(dst_port) {
                    return true;
                }
                let outbound_reply_key = PolicyFlowKey {
                    peer,
                    proto: 17,
                    local_ip: meta.dst_ip,
                    local_port: dst_port,
                    remote_ip: meta.src_ip,
                    remote_port: src_port,
                };
                self.outbound.contains_and_refresh(outbound_reply_key, now)
            }
            PacketTransport::Icmp { icmp_type, id } => match icmp_type {
                // Echo Reply (0) to our outbound Echo Request (8).
                0 => {
                    let outbound_reply_key = PolicyFlowKey {
                        peer,
                        proto: 1,
                        local_ip: meta.dst_ip,
                        local_port: id,
                        remote_ip: meta.src_ip,
                        remote_port: id,
                    };
                    service_set.allows_icmp()
                        || self.outbound.contains_and_refresh(outbound_reply_key, now)
                }
                // Destination Unreachable (3), Time Exceeded (11), Parameter Problem (12).
                3 | 11 | 12 => true,
                // Echo Request (8) requires `*` or `icmp` grant.
                8 => service_set.allows_icmp(),
                _ => service_set.allow_all,
            },
            PacketTransport::Other => service_set.allow_all,
        }
    }
}

struct PacketMeta {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    is_fragment: bool,
    transport: PacketTransport,
}

enum PacketTransport {
    Tcp {
        src_port: u16,
        dst_port: u16,
        is_syn_only: bool,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    Icmp {
        icmp_type: u8,
        id: u16,
    },
    Other,
}

fn parse_packet_meta(packet: &[u8]) -> Option<PacketMeta> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        if version == 6 && packet.len() >= 40 {
            let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).ok()?,
            ));
            let dst_ip = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).ok()?,
            ));
            let next_header = packet[6];
            if next_header == 44 {
                return Some(PacketMeta {
                    src_ip,
                    dst_ip,
                    is_fragment: true,
                    transport: PacketTransport::Other,
                });
            }
            let transport = parse_transport(next_header, &packet[40..]);
            return Some(PacketMeta {
                src_ip,
                dst_ip,
                is_fragment: false,
                transport,
            });
        }
        return None;
    }

    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || packet.len() < total_len {
        return None;
    }
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    // MF bit (0x2000) or non-zero fragment offset (0x1fff).
    let is_fragment = (flags_frag & 0x3fff) != 0;
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    let proto = packet[9];
    let transport = if is_fragment {
        PacketTransport::Other
    } else {
        parse_transport(proto, &packet[ihl..total_len])
    };
    Some(PacketMeta {
        src_ip,
        dst_ip,
        is_fragment,
        transport,
    })
}

fn parse_transport(proto: u8, payload: &[u8]) -> PacketTransport {
    match proto {
        6 if payload.len() >= 20 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            let flags = payload[13];
            let is_syn_only = (flags & 0x02) != 0 && (flags & 0x10) == 0;
            PacketTransport::Tcp {
                src_port,
                dst_port,
                is_syn_only,
            }
        }
        17 if payload.len() >= 8 => PacketTransport::Udp {
            src_port: u16::from_be_bytes([payload[0], payload[1]]),
            dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        },
        1 if payload.len() >= 8 => PacketTransport::Icmp {
            icmp_type: payload[0],
            id: u16::from_be_bytes([payload[4], payload[5]]),
        },
        _ => PacketTransport::Other,
    }
}

fn parse_pubkey_bytes(hex: &str) -> Option<[u8; 32]> {
    PublicKey::parse(hex.trim()).ok().map(|key| key.to_bytes())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use nostr_sdk::prelude::Keys;

    use super::*;
    use crate::network_policy::NetworkPolicyGrant;

    fn ipv4_tcp_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        fragment_bits: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&fragment_bits.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt
    }

    fn ipv4_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
        pkt
    }

    #[test]
    fn stateful_tcp_enforces_syn_revocation_restart_and_eviction_fail_closed() {
        let server = Keys::generate().public_key();
        let client = Keys::generate().public_key();
        let server_hex = server.to_hex();
        let client_hex = client.to_hex();
        let client_bytes = client.to_bytes();
        let members = vec![server_hex.clone(), client_hex.clone()];

        let policy_with_ssh = NetworkPolicy {
            groups: BTreeMap::new(),
            grants: vec![NetworkPolicyGrant {
                src: client_hex.clone(),
                dst: server_hex.clone(),
                services: vec!["tcp:22".to_string()],
            }],
        };
        let compiled =
            CompiledMeshPolicy::compile_for_local_member(&policy_with_ssh, &server_hex, &members);
        let src_ip = Ipv4Addr::new(10, 44, 1, 2);
        let dst_ip = Ipv4Addr::new(10, 44, 1, 1);
        let syn_22 = ipv4_tcp_packet(src_ip, dst_ip, 50000, 22, 0x02, 0);
        let ack_22 = ipv4_tcp_packet(src_ip, dst_ip, 50000, 22, 0x10, 0);
        let syn_80 = ipv4_tcp_packet(src_ip, dst_ip, 50001, 80, 0x02, 0);
        let frag_22 = ipv4_tcp_packet(src_ip, dst_ip, 50000, 22, 0x02, 0x2000);
        let now = Instant::now();

        let mut flows = MeshPolicyFlowTable::with_capacity(2);
        // Before SYN (or after restart), non-SYN ACK is dropped fail-closed.
        assert!(!flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &ack_22,
            now
        ));
        // Granted SYN is admitted and tracks flow; subsequent ACK passes.
        assert!(flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &syn_22,
            now
        ));
        assert!(flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &ack_22,
            now
        ));
        // Unpermitted port and IP fragments are denied.
        assert!(!flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &syn_80,
            now
        ));
        assert!(!flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &frag_22,
            now
        ));

        // Grant removal kills existing inbound TCP flow immediately!
        let revoked_policy = NetworkPolicy {
            groups: BTreeMap::new(),
            grants: Vec::new(),
        };
        let compiled_revoked =
            CompiledMeshPolicy::compile_for_local_member(&revoked_policy, &server_hex, &members);
        assert!(!flows.admits_inbound(
            &compiled_revoked,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &ack_22,
            now
        ));

        // Table-full eviction drops the evicted oldest flow fail-closed.
        let syn_22_b = ipv4_tcp_packet(src_ip, dst_ip, 50002, 22, 0x02, 0);
        let syn_22_c = ipv4_tcp_packet(src_ip, dst_ip, 50003, 22, 0x02, 0);
        assert!(flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &syn_22_b,
            now + Duration::from_secs(1)
        ));
        assert!(flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &syn_22_c,
            now + Duration::from_secs(2)
        ));
        // Original flow (port 50000) was evicted when capacity=2 filled -> fail-closed.
        assert!(!flows.admits_inbound(
            &compiled,
            client_bytes,
            InboundPolicyTarget::LocalHost,
            &ack_22,
            now + Duration::from_secs(3)
        ));
    }

    #[test]
    fn outbound_udp_reply_admitted_without_inbound_grant_and_expires_fail_closed() {
        let local = Keys::generate().public_key();
        let peer = Keys::generate().public_key();
        let local_hex = local.to_hex();
        let peer_hex = peer.to_hex();
        let peer_bytes = peer.to_bytes();
        let deny_all = CompiledMeshPolicy::compile_for_local_member(
            &NetworkPolicy::default(),
            &local_hex,
            &[local_hex.clone(), peer_hex],
        );
        let local_ip = Ipv4Addr::new(10, 44, 1, 1);
        let peer_ip = Ipv4Addr::new(10, 44, 1, 2);
        let out_query = ipv4_udp_packet(local_ip, peer_ip, 41234, 53);
        let in_reply = ipv4_udp_packet(peer_ip, local_ip, 53, 41234);
        let in_unsolicited = ipv4_udp_packet(peer_ip, local_ip, 53, 41235);
        let now = Instant::now();

        let mut flows = MeshPolicyFlowTable::default();
        assert!(!flows.admits_inbound(
            &deny_all,
            peer_bytes,
            InboundPolicyTarget::LocalHost,
            &in_reply,
            now
        ));
        flows.note_outbound(peer_bytes, &out_query, now);
        assert!(flows.admits_inbound(
            &deny_all,
            peer_bytes,
            InboundPolicyTarget::LocalHost,
            &in_reply,
            now + Duration::from_secs(1)
        ));
        assert!(!flows.admits_inbound(
            &deny_all,
            peer_bytes,
            InboundPolicyTarget::LocalHost,
            &in_unsolicited,
            now + Duration::from_secs(1)
        ));
        assert!(!flows.admits_inbound(
            &deny_all,
            peer_bytes,
            InboundPolicyTarget::LocalHost,
            &in_reply,
            now + Duration::from_secs(200)
        ));
    }
}
