import Darwin
import Foundation
import NetworkExtension

private let packetFlowWriteCallback: NvpnPacketFlowWriteCallback = {
    context,
    packetPointers,
    packetLengths,
    packetCount in
    guard let context else {
        return false
    }
    return Unmanaged<PacketFlowBridge>
        .fromOpaque(context)
        .takeUnretainedValue()
        .writePackets(
            packetPointers: packetPointers,
            packetLengths: packetLengths,
            packetCount: packetCount
        )
}

private let packetFlowFailureCallback: NvpnPacketFlowFailureCallback = {
    context,
    message in
    guard let context else {
        return
    }
    let text = message.map(String.init(cString:)) ?? "iOS packet flow failed"
    Unmanaged<PacketFlowBridge>
        .fromOpaque(context)
        .takeUnretainedValue()
        .fail(text)
}

private let packetFlowReleaseCallback: NvpnPacketFlowReleaseCallback = { context in
    guard let context else {
        return
    }
    Unmanaged<PacketFlowBridge>.fromOpaque(context).release()
}

final class PacketFlowBridge {
    private static let maximumPacketBytes = 65_535
    private static let maximumBatchPackets = 1_024
    private static let ipv4Protocol = NSNumber(value: AF_INET)
    private static let ipv6Protocol = NSNumber(value: AF_INET6)

    private weak var provider: PacketTunnelProvider?
    private let packetFlow: NEPacketTunnelFlow
    private let lifecycle: PacketFlowBridgeLifecycle
    // `readNextBatch()` keeps strictly one `readPackets` callback in flight,
    // so these outbound scratch buffers can be reused without locking.
    private var outboundBytes = Data()
    private var outboundLengths = [Int]()

    init(
        packetFlow: NEPacketTunnelFlow,
        provider: PacketTunnelProvider,
        generation: UInt64
    ) {
        self.packetFlow = packetFlow
        self.provider = provider
        lifecycle = PacketFlowBridgeLifecycle(generation: generation)
    }

    var generation: UInt64 {
        lifecycle.generation
    }

    func attach(to handle: OpaquePointer) -> Bool {
        lifecycle.attach {
            // Rust owns this retain after the call starts and invokes the
            // release callback exactly once, including every failure path.
            let context = Unmanaged.passRetained(self).toOpaque()
            return nostr_vpn_mobile_tunnel_packet_flow_start(
                handle,
                context,
                packetFlowWriteCallback,
                packetFlowFailureCallback,
                packetFlowReleaseCallback
            )
        }
    }

    func startReading() -> Bool {
        guard lifecycle.startReading() else {
            return false
        }
        return readNextBatch()
    }

    func stop() {
        lifecycle.stop()
    }

    private func readNextBatch() -> Bool {
        lifecycle.registerRead {
            packetFlow.readPackets { [weak self] packets, protocols in
                guard let self, self.lifecycle.isReading else {
                    return
                }
                if packets.isEmpty, protocols.isEmpty {
                    _ = self.readNextBatch()
                    return
                }
                guard self.populateOutboundBatch(
                    packets: packets,
                    protocols: protocols
                ) else {
                    self.fail("NEPacketTunnelFlow returned an invalid outbound packet batch")
                    return
                }
                guard self.provider?.sendPacketFlowBatch(
                    self.outboundBytes,
                    lengths: self.outboundLengths,
                    generation: self.generation
                ) == true else {
                    if self.lifecycle.isReading {
                        self.fail("Rust rejected an outbound NEPacketTunnelFlow packet batch")
                    }
                    return
                }
                if self.lifecycle.isReading {
                    _ = self.readNextBatch()
                }
            }
        }
    }

    private func populateOutboundBatch(
        packets: [Data],
        protocols: [NSNumber]
    ) -> Bool {
        guard !packets.isEmpty,
              packets.count == protocols.count,
              packets.count <= Self.maximumBatchPackets
        else {
            return false
        }

        var byteCount = 0
        outboundLengths.removeAll(keepingCapacity: true)
        if outboundLengths.capacity < packets.count {
            outboundLengths.reserveCapacity(packets.count)
        }
        for (packet, packetProtocol) in zip(packets, protocols) {
            guard !packet.isEmpty,
                  packet.count <= Self.maximumPacketBytes,
                  let firstByte = packet.first
            else {
                return false
            }
            let expectedProtocol: Int32
            switch firstByte >> 4 {
            case 4:
                expectedProtocol = AF_INET
            case 6:
                expectedProtocol = AF_INET6
            default:
                return false
            }
            guard packetProtocol.int32Value == expectedProtocol else {
                return false
            }
            let (nextByteCount, overflow) = byteCount.addingReportingOverflow(packet.count)
            guard !overflow else {
                return false
            }
            byteCount = nextByteCount
            outboundLengths.append(packet.count)
        }

        outboundBytes.removeAll(keepingCapacity: true)
        if outboundBytes.count < byteCount {
            outboundBytes.reserveCapacity(byteCount)
        }
        for packet in packets {
            outboundBytes.append(packet)
        }
        return true
    }

    fileprivate func writePackets(
        packetPointers: UnsafePointer<UnsafePointer<UInt8>?>?,
        packetLengths: UnsafePointer<Int>?,
        packetCount: Int
    ) -> Bool {
        guard lifecycle.callbacksAllowed,
              let packetPointers,
              let packetLengths,
              packetCount > 0,
              packetCount <= Self.maximumBatchPackets
        else {
            return false
        }

        // Invoked from a Rust Tokio worker thread with no Cocoa runloop;
        // drain bridged Objective-C NSData/NSArray temporaries every batch
        // so PacketTunnel memory stays well under iOS's 50 MB jetsam limit.
        return autoreleasepool {
            var packets = [Data]()
            var protocols = [NSNumber]()
            packets.reserveCapacity(packetCount)
            protocols.reserveCapacity(packetCount)
            for index in 0..<packetCount {
                let length = packetLengths[index]
                guard let packet = packetPointers[index],
                      length > 0,
                      length <= Self.maximumPacketBytes
                else {
                    return false
                }
                let packetProtocol: NSNumber
                switch packet[0] >> 4 {
                case 4:
                    packetProtocol = Self.ipv4Protocol
                case 6:
                    packetProtocol = Self.ipv6Protocol
                default:
                    return false
                }
                packets.append(Data(bytes: packet, count: length))
                protocols.append(packetProtocol)
            }
            return packetFlow.writePackets(packets, withProtocols: protocols)
        }
    }

    fileprivate func fail(_ message: String) {
        guard lifecycle.stop() else {
            return
        }
        provider?.packetFlowDidFail(message, generation: generation)
    }
}
