use crate::paid_routes::PaidRouteUsage;
use std::collections::{HashMap, VecDeque};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const IPV6_EXTENSION_HOP_BY_HOP: u8 = 0;
const IPV6_EXTENSION_ROUTING: u8 = 43;
const IPV6_EXTENSION_FRAGMENT: u8 = 44;
const IPV6_EXTENSION_AUTH: u8 = 51;
const IPV6_EXTENSION_DESTINATION: u8 = 60;
const IPV6_EXTENSION_MOBILITY: u8 = 135;
const IPV6_EXTENSION_HIP: u8 = 139;
const IPV6_EXTENSION_SHIM6: u8 = 140;
const MAX_TRACKED_TCP_FLOWS: usize = 4096;
const MAX_PENDING_TCP_PACKET_ENDS: usize = 8192;
const MAX_TRACKED_UDP_FLOWS: usize = 4096;
const UDP_FLOW_IDLE_OBSERVATIONS: u64 = 262_144;
include!("exit_flow_filter.rs");

#[derive(Debug, Default)]
pub struct PaidRouteTrafficAccountant {
    tcp_flows: HashMap<TcpFlowKey, TcpAckState>,
    flow_order: VecDeque<TcpFlowKey>,
    udp_flows: HashMap<UdpFlowKey, UdpFlowState>,
    udp_flow_order: VecDeque<UdpFlowKey>,
    observation_clock: u64,
}

#[derive(Debug, Clone, Copy)]
struct UdpFlowState {
    last_seen: u64,
    has_inbound: bool,
}

impl PaidRouteTrafficAccountant {
    pub fn record_outbound_packet(&mut self, packet: &[u8]) -> PaidRouteUsage {
        let now = self.next_observation();
        let len = packet.len() as u64;
        let mut delta = PaidRouteUsage {
            tx_bytes: len,
            tx_packets: 1,
            billable_bytes: len,
            ..PaidRouteUsage::default()
        };

        let Some(transport) = parse_ip_transport(packet) else {
            return delta;
        };
        match transport.protocol {
            IPPROTO_UDP => {
                if let Some(udp) = parse_udp_at(packet, transport) {
                    self.note_outbound_udp_flow(UdpFlowKey::from_outbound_udp(&udp), now);
                }
            }
            IPPROTO_TCP => {
                if let Some(tcp) = parse_tcp_at(packet, transport) {
                    let key = TcpFlowKey::from_outbound_tcp(&tcp);
                    if tcp.flags & 0x02 != 0 && !tcp.ack {
                        self.tcp_flow(key, now)
                            .note_buyer_syn(tcp.sequence_number, now);
                    }
                    if tcp.ack
                        && let Some(flow) = self.tcp_flows.get_mut(&key)
                    {
                        flow.last_seen = now;
                        let acked = flow.apply_buyer_ack(tcp.ack_number);
                        delta.billable_bytes = delta.billable_bytes.saturating_add(acked.bytes);
                    }
                }
            }
            _ => {}
        }
        delta
    }

    pub fn record_inbound_packet(&mut self, packet: &[u8]) -> PaidRouteUsage {
        let now = self.next_observation();
        let len = packet.len() as u64;
        let mut delta = PaidRouteUsage {
            rx_bytes: len,
            rx_packets: 1,
            ..PaidRouteUsage::default()
        };

        let Some(transport) = parse_ip_transport(packet) else {
            return delta;
        };
        match transport.protocol {
            IPPROTO_UDP => {
                if let Some(udp) = parse_udp_at(packet, transport)
                    && self
                        .inbound_udp_matches_recent_flow(&UdpFlowKey::from_inbound_udp(&udp), now)
                {
                    delta.billable_bytes = udp.packet_len as u64;
                }
            }
            IPPROTO_TCP => {
                if let Some(tcp) = parse_tcp_at(packet, transport) {
                    let key = TcpFlowKey::from_inbound_tcp(&tcp);
                    let syn = tcp.flags & 0x02 != 0;
                    if syn {
                        self.tcp_flow(key, now)
                            .note_peer_syn(tcp.sequence_number, now);
                    }
                    if tcp.payload_len > 0 {
                        self.tcp_flow(key, now).note_inbound_payload(
                            tcp.sequence_number.wrapping_add(u32::from(syn)),
                            tcp.payload_len,
                            now,
                        );
                    }
                }
            }
            _ => {}
        }
        delta
    }

    fn next_observation(&mut self) -> u64 {
        self.observation_clock = self.observation_clock.wrapping_add(1);
        self.observation_clock
    }

    fn tcp_flow(&mut self, key: TcpFlowKey, now: u64) -> &mut TcpAckState {
        if !self.tcp_flows.contains_key(&key) {
            while self.tcp_flows.len() >= MAX_TRACKED_TCP_FLOWS {
                if !self.evict_one_tcp_flow() {
                    break;
                }
            }
            self.flow_order.push_back(key);
        }
        let state = self.tcp_flows.entry(key).or_default();
        state.last_seen = now;
        state
    }

    fn evict_one_tcp_flow(&mut self) -> bool {
        // Evict idle / fully-billed flows before displacing any flow that still
        // holds unbilled inbound TCP data (prevents dummy-SYN eviction bypass).
        let max_scan = self.flow_order.len();
        for _ in 0..max_scan {
            let Some(candidate) = self.flow_order.pop_front() else {
                return false;
            };
            match self.tcp_flows.get(&candidate) {
                None => return true,
                Some(state) if !state.has_unbilled_inbound() => {
                    self.tcp_flows.remove(&candidate);
                    return true;
                }
                Some(_) => {
                    self.flow_order.push_back(candidate);
                }
            }
        }
        if let Some(oldest) = self
            .tcp_flows
            .iter()
            .min_by_key(|(_, state)| state.last_seen)
            .map(|(key, _)| *key)
        {
            self.tcp_flows.remove(&oldest);
            return true;
        }
        false
    }

    fn note_outbound_udp_flow(&mut self, key: UdpFlowKey, now: u64) {
        if let Some(state) = self.udp_flows.get_mut(&key) {
            state.last_seen = now;
            return;
        }
        while self.udp_flows.len() >= MAX_TRACKED_UDP_FLOWS {
            if !self.evict_one_udp_flow(now) {
                break;
            }
        }
        self.udp_flow_order.push_back(key);
        self.udp_flows.insert(
            key,
            UdpFlowState {
                last_seen: now,
                has_inbound: false,
            },
        );
    }

    fn evict_one_udp_flow(&mut self, now: u64) -> bool {
        // Evict expired or outbound-only dummy UDP flows before displacing
        // active bidirectional UDP/QUIC flows.
        let max_scan = self.udp_flow_order.len();
        for _ in 0..max_scan {
            let Some(candidate) = self.udp_flow_order.pop_front() else {
                return false;
            };
            match self.udp_flows.get(&candidate) {
                None => return true,
                Some(state)
                    if !state.has_inbound
                        || now.wrapping_sub(state.last_seen) > UDP_FLOW_IDLE_OBSERVATIONS =>
                {
                    self.udp_flows.remove(&candidate);
                    return true;
                }
                Some(_) => {
                    self.udp_flow_order.push_back(candidate);
                }
            }
        }
        if let Some(oldest) = self
            .udp_flows
            .iter()
            .min_by_key(|(_, state)| state.last_seen)
            .map(|(key, _)| *key)
        {
            self.udp_flows.remove(&oldest);
            return true;
        }
        false
    }

    fn inbound_udp_matches_recent_flow(&mut self, key: &UdpFlowKey, now: u64) -> bool {
        let Some(state) = self.udp_flows.get_mut(key) else {
            return false;
        };
        if now.wrapping_sub(state.last_seen) > UDP_FLOW_IDLE_OBSERVATIONS {
            self.udp_flows.remove(key);
            return false;
        }
        state.last_seen = now;
        state.has_inbound = true;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AckedTcpUsage {
    bytes: u64,
    packets: u64,
}

#[derive(Debug, Default)]
struct TcpAckState {
    buyer_syn_seq: Option<u32>,
    peer_syn_seq: Option<u32>,
    first_observed_seq: Option<u32>,
    observed_end_seq: Option<u32>,
    billed_ack_seq: Option<u32>,
    pending_packet_ends: VecDeque<u32>,
    last_seen: u64,
}

impl TcpAckState {
    fn has_unbilled_inbound(&self) -> bool {
        let Some(observed_end) = self.observed_end_seq else {
            return false;
        };
        let base = self
            .billed_ack_seq
            .or(self.first_observed_seq)
            .unwrap_or(observed_end);
        seq_after(observed_end, base)
    }

    fn note_buyer_syn(&mut self, sequence_number: u32, now: u64) {
        self.last_seen = now;
        if self.buyer_syn_seq != Some(sequence_number) {
            // Never let a mid-flow forged bare SYN erase unbilled inbound bytes.
            if self.has_unbilled_inbound() {
                return;
            }
            // A reused address/port tuple has a new sequence space. Carrying
            // its old watermark forward can bill a random ISN gap as gigabytes.
            *self = Self {
                buyer_syn_seq: Some(sequence_number),
                last_seen: now,
                ..Self::default()
            };
        }
    }

    fn note_peer_syn(&mut self, sequence_number: u32, now: u64) {
        self.last_seen = now;
        if self.peer_syn_seq != Some(sequence_number) {
            if self.has_unbilled_inbound() {
                return;
            }
            *self = Self {
                buyer_syn_seq: self.buyer_syn_seq,
                peer_syn_seq: Some(sequence_number),
                last_seen: now,
                ..Self::default()
            };
        }
    }

    fn note_inbound_payload(&mut self, sequence_number: u32, payload_len: usize, now: u64) {
        self.last_seen = now;
        let payload_len = payload_len.min(u32::MAX as usize) as u32;
        if payload_len == 0 {
            return;
        }
        let end_seq = sequence_number.wrapping_add(payload_len);
        match self.observed_end_seq {
            None => {
                self.first_observed_seq = Some(sequence_number);
                self.observed_end_seq = Some(end_seq);
                self.push_pending_packet_end(end_seq);
            }
            Some(observed_end) if seq_after(end_seq, observed_end) => {
                self.observed_end_seq = Some(end_seq);
                self.push_pending_packet_end(end_seq);
            }
            _ => {}
        }
    }

    fn apply_buyer_ack(&mut self, ack_seq: u32) -> AckedTcpUsage {
        let Some(observed_end) = self.observed_end_seq else {
            return AckedTcpUsage {
                bytes: 0,
                packets: 0,
            };
        };
        let base = self
            .billed_ack_seq
            .or(self.first_observed_seq)
            .unwrap_or(observed_end);
        let bill_until = if seq_after(ack_seq, observed_end) {
            observed_end
        } else {
            ack_seq
        };
        if !seq_after(bill_until, base) {
            return AckedTcpUsage {
                bytes: 0,
                packets: 0,
            };
        }

        let bytes = bill_until.wrapping_sub(base) as u64;
        let mut packets = 0u64;
        self.pending_packet_ends.retain(|end_seq| {
            if seq_leq(*end_seq, bill_until) {
                if seq_after(*end_seq, base) {
                    packets = packets.saturating_add(1);
                }
                false
            } else {
                true
            }
        });
        self.billed_ack_seq = Some(bill_until);
        AckedTcpUsage { bytes, packets }
    }

    fn push_pending_packet_end(&mut self, end_seq: u32) {
        self.pending_packet_ends.push_back(end_seq);
        while self.pending_packet_ends.len() > MAX_PENDING_TCP_PACKET_ENDS {
            self.pending_packet_ends.pop_front();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    local_addr: IpAddressKey,
    remote_addr: IpAddressKey,
    local_port: u16,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    local_addr: IpAddressKey,
    remote_addr: IpAddressKey,
    local_port: u16,
    remote_port: u16,
}

impl UdpFlowKey {
    fn from_outbound_udp(udp: &ParsedUdpPacket) -> Self {
        Self {
            local_addr: udp.source_addr,
            remote_addr: udp.destination_addr,
            local_port: udp.source_port,
            remote_port: udp.destination_port,
        }
    }

    fn from_inbound_udp(udp: &ParsedUdpPacket) -> Self {
        Self {
            local_addr: udp.destination_addr,
            remote_addr: udp.source_addr,
            local_port: udp.destination_port,
            remote_port: udp.source_port,
        }
    }
}

impl TcpFlowKey {
    fn from_outbound_tcp(tcp: &ParsedTcpPacket) -> Self {
        Self {
            local_addr: tcp.source_addr,
            remote_addr: tcp.destination_addr,
            local_port: tcp.source_port,
            remote_port: tcp.destination_port,
        }
    }

    fn from_inbound_tcp(tcp: &ParsedTcpPacket) -> Self {
        Self {
            local_addr: tcp.destination_addr,
            remote_addr: tcp.source_addr,
            local_port: tcp.destination_port,
            remote_port: tcp.source_port,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpAddressKey {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Debug, Clone, Copy)]
struct ParsedTcpPacket {
    source_addr: IpAddressKey,
    destination_addr: IpAddressKey,
    source_port: u16,
    destination_port: u16,
    sequence_number: u32,
    ack_number: u32,
    ack: bool,
    flags: u8,
    payload_len: usize,
}

#[derive(Debug, Clone, Copy)]
struct ParsedUdpPacket {
    source_addr: IpAddressKey,
    destination_addr: IpAddressKey,
    source_port: u16,
    destination_port: u16,
    packet_len: usize,
}

fn parse_ip_transport(packet: &[u8]) -> Option<ParsedTransport> {
    let version = packet.first().copied()? >> 4;
    match version {
        4 => parse_ipv4_transport(packet),
        6 => parse_ipv6_transport(packet),
        _ => None,
    }
}

fn parse_udp_at(packet: &[u8], parsed: ParsedTransport) -> Option<ParsedUdpPacket> {
    let udp = packet.get(parsed.header_offset..parsed.payload_end)?;
    if udp.len() < 8 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    let packet_len = parsed.header_offset.checked_add(udp_len)?;
    Some(ParsedUdpPacket {
        source_addr: parsed.source_addr,
        destination_addr: parsed.destination_addr,
        source_port: u16::from_be_bytes([udp[0], udp[1]]),
        destination_port: u16::from_be_bytes([udp[2], udp[3]]),
        packet_len,
    })
}

#[derive(Clone, Copy)]
struct ParsedTransport {
    source_addr: IpAddressKey,
    destination_addr: IpAddressKey,
    protocol: u8,
    header_offset: usize,
    payload_end: usize,
}

fn parse_ipv4_transport(packet: &[u8]) -> Option<ParsedTransport> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let payload_end = total_len.min(packet.len());
    if payload_end < header_len {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    Some(ParsedTransport {
        source_addr: IpAddressKey::V4(packet[12..16].try_into().ok()?),
        destination_addr: IpAddressKey::V4(packet[16..20].try_into().ok()?),
        protocol: packet[9],
        header_offset: header_len,
        payload_end,
    })
}

fn parse_ipv6_transport(packet: &[u8]) -> Option<ParsedTransport> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let payload_end = 40usize.saturating_add(payload_len).min(packet.len());
    if payload_end < 40 {
        return None;
    }
    let source_addr = IpAddressKey::V6(packet[8..24].try_into().ok()?);
    let destination_addr = IpAddressKey::V6(packet[24..40].try_into().ok()?);
    let mut protocol = packet[6];
    let mut offset = 40usize;

    for _ in 0..8 {
        match protocol {
            IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ICMPV6 => {
                return Some(ParsedTransport {
                    source_addr,
                    destination_addr,
                    protocol,
                    header_offset: offset,
                    payload_end,
                });
            }
            IPV6_EXTENSION_HOP_BY_HOP
            | IPV6_EXTENSION_ROUTING
            | IPV6_EXTENSION_DESTINATION
            | IPV6_EXTENSION_MOBILITY
            | IPV6_EXTENSION_HIP
            | IPV6_EXTENSION_SHIM6 => {
                if offset + 2 > payload_end {
                    return None;
                }
                let next = packet[offset];
                let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                offset = offset.checked_add(header_len)?;
                if offset > payload_end {
                    return None;
                }
                protocol = next;
            }
            IPV6_EXTENSION_AUTH => {
                if offset + 2 > payload_end {
                    return None;
                }
                let next = packet[offset];
                let header_len = (usize::from(packet[offset + 1]) + 2) * 4;
                offset = offset.checked_add(header_len)?;
                if offset > payload_end {
                    return None;
                }
                protocol = next;
            }
            IPV6_EXTENSION_FRAGMENT => return None,
            _ => return None,
        }
    }
    None
}

fn parse_tcp_at(packet: &[u8], transport: ParsedTransport) -> Option<ParsedTcpPacket> {
    let tcp = packet.get(transport.header_offset..transport.payload_end)?;
    if tcp.len() < 20 {
        return None;
    }
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || header_len > tcp.len() {
        return None;
    }
    Some(ParsedTcpPacket {
        source_addr: transport.source_addr,
        destination_addr: transport.destination_addr,
        source_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        destination_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        sequence_number: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack_number: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        ack: tcp[13] & 0x10 != 0,
        flags: tcp[13],
        payload_len: tcp.len().saturating_sub(header_len),
    })
}

fn seq_after(left: u32, right: u32) -> bool {
    left != right && left.wrapping_sub(right) < 0x8000_0000
}

fn seq_before(left: u32, right: u32) -> bool {
    left != right && right.wrapping_sub(left) < 0x8000_0000
}

fn seq_leq(left: u32, right: u32) -> bool {
    left == right || seq_before(left, right)
}

#[cfg(test)]
mod tests;
