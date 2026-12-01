use super::*;

#[test]
fn outbound_udp_is_billable_immediately() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let packet = ipv4_udp_packet(60);

    let delta = accountant.record_outbound_packet(&packet);

    assert_eq!(delta.tx_bytes, 60);
    assert_eq!(delta.tx_packets, 1);
    assert_eq!(delta.billable_bytes, 60);
}

#[test]
fn unmatched_inbound_udp_is_observed_but_not_billable() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let packet = ipv4_udp_packet_with([198, 51, 100, 1], [10, 8, 0, 2], 53, 12345, 60);

    let delta = accountant.record_inbound_packet(&packet);

    assert_eq!(delta.rx_bytes, 60);
    assert_eq!(delta.rx_packets, 1);
    assert_eq!(delta.billable_bytes, 0);
}

#[test]
fn inbound_udp_matching_buyer_flow_is_billable() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let outbound = ipv4_udp_packet_with([10, 8, 0, 2], [198, 51, 100, 1], 12345, 53, 60);
    let inbound = ipv4_udp_packet_with([198, 51, 100, 1], [10, 8, 0, 2], 53, 12345, 84);

    accountant.record_outbound_packet(&outbound);
    let delta = accountant.record_inbound_packet(&inbound);

    assert_eq!(delta.rx_bytes, 84);
    assert_eq!(delta.rx_packets, 1);
    assert_eq!(delta.billable_bytes, 84);
}

#[test]
fn inbound_udp_bills_ip_udp_length_not_trailing_buffer_junk() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let outbound = ipv4_udp_packet_with([10, 8, 0, 2], [198, 51, 100, 1], 12345, 53, 60);
    let mut inbound = ipv4_udp_packet_with([198, 51, 100, 1], [10, 8, 0, 2], 53, 12345, 84);
    inbound.extend_from_slice(&[0xaa; 32]);

    accountant.record_outbound_packet(&outbound);
    let delta = accountant.record_inbound_packet(&inbound);

    assert_eq!(delta.rx_bytes, 116);
    assert_eq!(delta.rx_packets, 1);
    assert_eq!(delta.billable_bytes, 84);
}

#[test]
fn inbound_udp_with_invalid_udp_length_is_not_billable() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let outbound = ipv4_udp_packet_with([10, 8, 0, 2], [198, 51, 100, 1], 12345, 53, 60);
    let mut inbound = ipv4_udp_packet_with([198, 51, 100, 1], [10, 8, 0, 2], 53, 12345, 60);
    inbound[24..26].copy_from_slice(&41u16.to_be_bytes());

    accountant.record_outbound_packet(&outbound);
    let delta = accountant.record_inbound_packet(&inbound);

    assert_eq!(delta.rx_bytes, 60);
    assert_eq!(delta.rx_packets, 1);
    assert_eq!(delta.billable_bytes, 0);
}

#[test]
fn inbound_tcp_data_is_billable_only_after_buyer_ack() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let inbound = ipv4_tcp_packet(TcpPacketSpec {
        src: [203, 0, 113, 10],
        dst: [10, 8, 0, 2],
        src_port: 443,
        dst_port: 55_000,
        seq: 10_000,
        ack: 1,
        flags: 0x18,
        payload_len: 1200,
    });
    let outbound_ack = ipv4_tcp_packet(TcpPacketSpec {
        src: [10, 8, 0, 2],
        dst: [203, 0, 113, 10],
        src_port: 55_000,
        dst_port: 443,
        seq: 1,
        ack: 11_200,
        flags: 0x10,
        payload_len: 0,
    });

    let inbound_delta = accountant.record_inbound_packet(&inbound);
    assert_eq!(inbound_delta.rx_bytes, inbound.len() as u64);
    assert_eq!(inbound_delta.billable_bytes, 0);

    let outbound_delta = accountant.record_outbound_packet(&outbound_ack);
    assert_eq!(
        outbound_delta.billable_bytes,
        outbound_ack.len() as u64 + 1200
    );
}

#[test]
fn retransmitted_inbound_tcp_data_is_not_double_billed() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let inbound = ipv4_tcp_packet(TcpPacketSpec {
        src: [203, 0, 113, 10],
        dst: [10, 8, 0, 2],
        src_port: 443,
        dst_port: 55_000,
        seq: 10_000,
        ack: 1,
        flags: 0x18,
        payload_len: 1000,
    });
    let outbound_ack = ipv4_tcp_packet(TcpPacketSpec {
        src: [10, 8, 0, 2],
        dst: [203, 0, 113, 10],
        src_port: 55_000,
        dst_port: 443,
        seq: 1,
        ack: 11_000,
        flags: 0x10,
        payload_len: 0,
    });

    accountant.record_inbound_packet(&inbound);
    accountant.record_inbound_packet(&inbound);
    let first_ack = accountant.record_outbound_packet(&outbound_ack);
    let duplicate_ack = accountant.record_outbound_packet(&outbound_ack);

    assert_eq!(first_ack.billable_bytes, outbound_ack.len() as u64 + 1000);
    assert_eq!(duplicate_ack.billable_bytes, outbound_ack.len() as u64);
}

#[test]
fn reused_tcp_ports_never_bill_sequence_number_gaps_as_traffic() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    for (index, server_seq) in [10_000u32, 1_000_000_000, 50, u32::MAX - 500, 9_000]
        .into_iter()
        .enumerate()
    {
        let syn = TcpPacketSpec {
            src: [10, 8, 0, 2],
            dst: [203, 0, 113, 10],
            src_port: 55_000,
            dst_port: 443,
            seq: 1 + index as u32,
            ack: 0,
            flags: 0x02,
            payload_len: 0,
        };
        // Also cover a missed client SYN: the server SYN/ACK alone must
        // distinguish a new connection from the previous use of this tuple.
        if index % 2 == 0 {
            accountant.record_outbound_packet(&ipv4_tcp_packet(syn));
        }
        let syn_ack = TcpPacketSpec {
            src: syn.dst,
            dst: syn.src,
            src_port: syn.dst_port,
            dst_port: syn.src_port,
            seq: server_seq,
            ack: syn.seq + 1,
            flags: 0x12,
            payload_len: 0,
        };
        accountant.record_inbound_packet(&ipv4_tcp_packet(syn_ack));
        let data = ipv4_tcp_packet(TcpPacketSpec {
            seq: server_seq.wrapping_add(1),
            flags: 0x18,
            payload_len: 1000,
            ..syn_ack
        });
        accountant.record_inbound_packet(&data);
        let ack = ipv4_tcp_packet(TcpPacketSpec {
            seq: syn.seq + 1,
            ack: server_seq.wrapping_add(1001),
            flags: 0x10,
            ..syn
        });
        assert_eq!(
            accountant.record_outbound_packet(&ack).billable_bytes,
            ack.len() as u64 + 1000,
            "only payload from this connection is billable"
        );
        // A retransmitted handshake must not erase the paid watermark.
        accountant.record_inbound_packet(&ipv4_tcp_packet(syn_ack));
        accountant.record_inbound_packet(&data);
        assert_eq!(
            accountant.record_outbound_packet(&ack).billable_bytes,
            ack.len() as u64
        );
    }
}

#[test]
fn ipv6_tcp_ack_progress_is_counted() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let inbound = ipv6_tcp_packet(TcpPacketSpecV6 {
        src: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        dst: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        src_port: 443,
        dst_port: 55_000,
        seq: 500,
        ack: 1,
        flags: 0x18,
        payload_len: 512,
    });
    let outbound_ack = ipv6_tcp_packet(TcpPacketSpecV6 {
        src: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        dst: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        src_port: 55_000,
        dst_port: 443,
        seq: 1,
        ack: 1012,
        flags: 0x10,
        payload_len: 0,
    });

    accountant.record_inbound_packet(&inbound);
    let delta = accountant.record_outbound_packet(&outbound_ack);

    assert_eq!(delta.billable_bytes, outbound_ack.len() as u64 + 512);
}

#[test]
fn mid_flow_forged_syn_and_dummy_flow_flood_cannot_bypass_tcp_or_udp_billing() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let inbound_tcp = ipv4_tcp_packet(TcpPacketSpec {
        src: [203, 0, 113, 10],
        dst: [10, 8, 0, 2],
        src_port: 443,
        dst_port: 55_000,
        seq: 10_000,
        ack: 1,
        flags: 0x18,
        payload_len: 1200,
    });
    accountant.record_inbound_packet(&inbound_tcp);

    // Forged bare SYN on the active tuple must not erase unbilled inbound bytes.
    let forged_syn = ipv4_tcp_packet(TcpPacketSpec {
        src: [10, 8, 0, 2],
        dst: [203, 0, 113, 10],
        src_port: 55_000,
        dst_port: 443,
        seq: 999_999,
        ack: 0,
        flags: 0x02,
        payload_len: 0,
    });
    accountant.record_outbound_packet(&forged_syn);

    // Flooding dummy outbound SYNs must not evict the unbilled TCP flow.
    for port in 10_000u16..15_000u16 {
        let dummy = ipv4_tcp_packet(TcpPacketSpec {
            src: [10, 8, 0, 2],
            dst: [198, 51, 100, 99],
            src_port: port,
            dst_port: 80,
            seq: 1,
            ack: 0,
            flags: 0x02,
            payload_len: 0,
        });
        accountant.record_outbound_packet(&dummy);
    }

    let outbound_ack = ipv4_tcp_packet(TcpPacketSpec {
        src: [10, 8, 0, 2],
        dst: [203, 0, 113, 10],
        src_port: 55_000,
        dst_port: 443,
        seq: 1,
        ack: 11_200,
        flags: 0x10,
        payload_len: 0,
    });
    assert_eq!(
        accountant
            .record_outbound_packet(&outbound_ack)
            .billable_bytes,
        outbound_ack.len() as u64 + 1200
    );

    // Establish an active bidirectional UDP/QUIC flow, then flood dummy outbound UDP.
    let udp_out = ipv4_udp_packet_with([10, 8, 0, 2], [198, 51, 100, 1], 44_444, 443, 60);
    let udp_in = ipv4_udp_packet_with([198, 51, 100, 1], [10, 8, 0, 2], 443, 44_444, 1200);
    accountant.record_outbound_packet(&udp_out);
    assert_eq!(
        accountant.record_inbound_packet(&udp_in).billable_bytes,
        1200
    );
    for port in 20_000u16..25_000u16 {
        let dummy = ipv4_udp_packet_with([10, 8, 0, 2], [198, 51, 100, 2], port, 9999, 40);
        accountant.record_outbound_packet(&dummy);
    }
    assert_eq!(
        accountant.record_inbound_packet(&udp_in).billable_bytes,
        1200
    );
}

#[test]
fn accounting_overhead_smoke() {
    let mut accountant = PaidRouteTrafficAccountant::default();
    let inbound = ipv4_tcp_packet(TcpPacketSpec {
        src: [203, 0, 113, 10],
        dst: [10, 8, 0, 2],
        src_port: 443,
        dst_port: 55_000,
        seq: 10_000,
        ack: 1,
        flags: 0x18,
        payload_len: 1200,
    });
    let outbound = ipv4_tcp_packet(TcpPacketSpec {
        src: [10, 8, 0, 2],
        dst: [203, 0, 113, 10],
        src_port: 55_000,
        dst_port: 443,
        seq: 1,
        ack: 11_200,
        flags: 0x10,
        payload_len: 0,
    });
    let start = std::time::Instant::now();
    let iterations = 200_000u32;
    for _ in 0..iterations {
        accountant.record_inbound_packet(&inbound);
        accountant.record_outbound_packet(&outbound);
    }
    let elapsed = start.elapsed();
    eprintln!(
        "paid-route accounting smoke: {} packet observations in {:?} ({:.1} ns/packet)",
        iterations * 2,
        elapsed,
        elapsed.as_nanos() as f64 / f64::from(iterations * 2)
    );
}

#[derive(Clone, Copy)]
struct TcpPacketSpec {
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
}

#[derive(Clone, Copy)]
struct TcpPacketSpecV6 {
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
}

fn ipv4_udp_packet(total_len: usize) -> Vec<u8> {
    ipv4_udp_packet_with([10, 8, 0, 2], [198, 51, 100, 1], 12345, 53, total_len)
}

fn ipv4_udp_packet_with(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    total_len: usize,
) -> Vec<u8> {
    let total_len = total_len.max(28);
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = IPPROTO_UDP;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    packet[20..22].copy_from_slice(&src_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
    packet[24..26].copy_from_slice(&((total_len - 20) as u16).to_be_bytes());
    packet
}

fn ipv4_tcp_packet(spec: TcpPacketSpec) -> Vec<u8> {
    let total_len = 40 + spec.payload_len;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = IPPROTO_TCP;
    packet[12..16].copy_from_slice(&spec.src);
    packet[16..20].copy_from_slice(&spec.dst);
    fill_tcp_header(
        &mut packet[20..],
        spec.src_port,
        spec.dst_port,
        spec.seq,
        spec.ack,
        spec.flags,
    );
    packet
}

fn ipv6_tcp_packet(spec: TcpPacketSpecV6) -> Vec<u8> {
    let payload_len = 20 + spec.payload_len;
    let total_len = 40 + payload_len;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    packet[6] = IPPROTO_TCP;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&spec.src);
    packet[24..40].copy_from_slice(&spec.dst);
    fill_tcp_header(
        &mut packet[40..],
        spec.src_port,
        spec.dst_port,
        spec.seq,
        spec.ack,
        spec.flags,
    );
    packet
}

fn fill_tcp_header(tcp: &mut [u8], src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8) {
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
}
