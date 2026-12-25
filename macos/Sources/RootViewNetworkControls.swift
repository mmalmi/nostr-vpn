import AppKit
import SwiftUI

extension RootView {
    @ViewBuilder
    func networkDnsStatusLine(_ network: NativeNetworkState) -> some View {
        if !network.dnsStatusText.isEmpty {
            Label(
                network.dnsStatusText,
                systemImage: network.dnsBlocked
                    ? "exclamationmark.triangle.fill"
                    : network.dnsStatusText.hasPrefix("DNS via")
                        ? "server.rack"
                        : "globe"
            )
            .font(.caption)
            .foregroundStyle(network.dnsBlocked ? Color.red : Color.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier("devices-network-dns-status")
        }
    }

    func deviceNetworkAdminControls(
        _ participant: NativeParticipantState,
        network: NativeNetworkState
    ) -> some View {
        DeviceNetworkAdminControls(
            manager: manager,
            network: network,
            participant: participant
        )
    }

    @ViewBuilder
    var networkDnsAndPolicySettings: some View {
        if let network = shownNetwork {
            NetworkDnsSettingsCard(
                manager: manager,
                network: network,
                deviceName: { deviceName($0) }
            )
            NetworkPolicySettingsCard(
                manager: manager,
                network: network
            )
        }
    }
}

private struct DeviceNetworkAdminControls: View {
    @ObservedObject var manager: AppManager
    let network: NativeNetworkState
    let participant: NativeParticipantState

    @State private var routeCidrDraft = ""

    private var unapprovedAdvertisedSubnets: [String] {
        participant.advertisedRoutes.filter { route in
            route != "0.0.0.0/0"
                && route != "::/0"
                && !participant.approvedRoutes.contains(route)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SyncedTextFieldRow(
                title: "VPN IP",
                placeholder: "Automatic (e.g. 100.64.0.10)",
                identity: participant.pubkeyHex,
                value: participant.customTunnelIp,
                systemImage: "checkmark",
                disabled: manager.actionInFlight
            ) { draft in
                manager.setParticipantTunnelAddress(
                    networkId: network.id,
                    npub: participant.npub,
                    address: draft
                )
            }

            if !participant.customTunnelIp.isEmpty {
                HStack {
                    Spacer().frame(width: 94)
                    Button("Use automatic IP") {
                        manager.setParticipantTunnelAddress(
                            networkId: network.id,
                            npub: participant.npub,
                            address: ""
                        )
                    }
                    .controlSize(.small)
                    .disabled(manager.actionInFlight)
                }
            }

            HStack(spacing: 6) {
                Text("DNS")
                    .foregroundStyle(.secondary)
                    .frame(width: 86, alignment: .leading)
                if !participant.servesNetworkDns {
                    Button {
                        manager.setNetworkDnsRole(
                            network: network,
                            participantNpub: participant.npub,
                            role: .primary
                        )
                    } label: {
                        Label("Make DNS server", systemImage: "server.rack")
                    }
                    .disabled(manager.actionInFlight)
                    .accessibilityIdentifier("device-make-dns-server")
                }
                if !participant.servesNetworkDns && !participant.servesNetworkDnsBackup {
                    Button {
                        manager.setNetworkDnsRole(
                            network: network,
                            participantNpub: participant.npub,
                            role: .backup
                        )
                    } label: {
                        Label("Make backup DNS", systemImage: "server.rack")
                    }
                    .disabled(manager.actionInFlight || network.dnsNodeNpubs.isEmpty)
                    .help(
                        network.dnsNodeNpubs.isEmpty
                            ? "Choose a primary DNS server first."
                            : "Use this device as a backup DNS server."
                    )
                    .accessibilityIdentifier("device-make-backup-dns")
                }
                if participant.servesNetworkDns || participant.servesNetworkDnsBackup {
                    Button {
                        manager.setNetworkDnsRole(
                            network: network,
                            participantNpub: participant.npub,
                            role: .none
                        )
                    } label: {
                        Label("Remove DNS", systemImage: "xmark.circle")
                    }
                    .disabled(manager.actionInFlight)
                    .accessibilityIdentifier("device-remove-dns")
                }
            }
            .controlSize(.small)

            VStack(alignment: .leading, spacing: 6) {
                Text("Shared local networks")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                ForEach(participant.approvedRoutes, id: \.self) { cidr in
                    HStack(spacing: 8) {
                        Text(cidr)
                            .font(.subheadline.monospaced())
                        Text("Approved")
                            .font(.caption)
                            .foregroundStyle(.green)
                        Spacer()
                        Button(role: .destructive) {
                            manager.setNetworkApprovedRoute(
                                networkId: network.id,
                                npub: participant.npub,
                                cidr: cidr,
                                approved: false
                            )
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                        .disabled(manager.actionInFlight)
                    }
                }

                ForEach(unapprovedAdvertisedSubnets, id: \.self) { cidr in
                    HStack(spacing: 8) {
                        Text(cidr)
                            .font(.subheadline.monospaced())
                        Text("Requested")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Approve") {
                            manager.setNetworkApprovedRoute(
                                networkId: network.id,
                                npub: participant.npub,
                                cidr: cidr,
                                approved: true
                            )
                        }
                        .controlSize(.small)
                        .disabled(manager.actionInFlight)
                    }
                }

                HStack(spacing: 8) {
                    TextField("Add subnet (e.g. 192.168.10.0/24)", text: $routeCidrDraft)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { approveRouteDraft() }
                    Button("Approve") { approveRouteDraft() }
                        .controlSize(.small)
                        .disabled(
                            routeCidrDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                || manager.actionInFlight
                        )
                }
            }
            .padding(.top, 4)
        }
    }

    private func approveRouteDraft() {
        let trimmed = routeCidrDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        manager.setNetworkApprovedRoute(
            networkId: network.id,
            npub: participant.npub,
            cidr: trimmed,
            approved: true
        )
        routeCidrDraft = ""
    }
}

private struct NetworkDnsSettingsCard: View {
    @ObservedObject var manager: AppManager
    let network: NativeNetworkState
    let deviceName: (NativeParticipantState) -> String

    @State private var splitDomainDraft = ""
    @State private var splitTargetsDraft = ""

    private var primaryDnsNpub: String {
        network.dnsNodeNpubs.first ?? ""
    }

    private var backupDnsNames: [String] {
        network.dnsNodeNpubs.dropFirst().map { npub in
            if let match = network.participants.first(where: { $0.npub == npub }) {
                return deviceName(match)
            }
            return npub
        }
    }

    private var dnsHintText: String {
        if !network.dnsOverride {
            return "Selected, but not enforced. Devices keep using their local DNS."
        }
        if network.localIsDnsNode {
            return "This device serves the network's DNS, so it keeps its own resolver settings."
        }
        return "All DNS on this network resolves through the selected server. If it goes offline, lookups fail rather than falling back to the local network."
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Network DNS", systemImage: "server.rack")
                .font(.headline)

            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 10) {
                GridRow {
                    Text("DNS server")
                        .foregroundStyle(.secondary)
                        .frame(width: 86, alignment: .leading)
                    Picker("", selection: Binding(
                        get: { primaryDnsNpub },
                        set: { npub in
                            if npub.isEmpty {
                                manager.setNetworkDns(
                                    networkId: network.id,
                                    dnsNodeNpubs: [],
                                    dnsOverride: false
                                )
                            } else {
                                var next = [npub]
                                next.append(contentsOf: network.dnsNodeNpubs.filter { $0 != npub })
                                manager.setNetworkDns(
                                    networkId: network.id,
                                    dnsNodeNpubs: next,
                                    dnsOverride: network.dnsOverride
                                )
                            }
                        }
                    )) {
                        Text("Off").tag("")
                        ForEach(network.participants, id: \.npub) { participant in
                            Text(deviceName(participant)).tag(participant.npub)
                        }
                    }
                    .labelsHidden()
                    .disabled(!network.localIsAdmin || manager.actionInFlight)
                    .accessibilityIdentifier("network-dns-server-picker")
                }

                if !backupDnsNames.isEmpty {
                    GridRow {
                        Text("Backups")
                            .foregroundStyle(.secondary)
                            .frame(width: 86, alignment: .leading)
                        Text(backupDnsNames.joined(separator: ", "))
                            .font(.subheadline)
                    }
                }
            }

            if !primaryDnsNpub.isEmpty {
                Toggle("Override local DNS", isOn: Binding(
                    get: { network.dnsOverride },
                    set: { enabled in
                        manager.setNetworkDns(
                            networkId: network.id,
                            dnsNodeNpubs: network.dnsNodeNpubs,
                            dnsOverride: enabled
                        )
                    }
                ))
                .disabled(!network.localIsAdmin || manager.actionInFlight)
                .accessibilityIdentifier("network-dns-override-toggle")

                Text(dnsHintText)
                    .font(.caption)
                    .foregroundStyle(network.dnsBlocked ? Color.red : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                Text("Split DNS by domain")
                    .font(.subheadline.weight(.semibold))
                Text("Send lookups for specific domains to a network device or IP address.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                ForEach(network.splitDnsRules, id: \.domain) { rule in
                    HStack(spacing: 8) {
                        Text(rule.domain)
                            .font(.subheadline.monospaced())
                        Text("→ \(rule.displayTargets)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer()
                        if network.localIsAdmin {
                            Button(role: .destructive) {
                                manager.setNetworkSplitDns(
                                    networkId: network.id,
                                    domain: rule.domain,
                                    targets: []
                                )
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .disabled(manager.actionInFlight)
                        }
                    }
                }

                if network.localIsAdmin {
                    HStack(spacing: 8) {
                        TextField("corp.internal", text: $splitDomainDraft)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 150)
                        TextField("Device name or IP (comma separated)", text: $splitTargetsDraft)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit { addSplitDnsRule() }
                        Button("Add") { addSplitDnsRule() }
                            .disabled(
                                splitDomainDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    || splitTargetsDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    || manager.actionInFlight
                            )
                    }
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
    }

    private func addSplitDnsRule() {
        let domain = splitDomainDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let targets = splitTargetsDraft
            .components(separatedBy: CharacterSet(charactersIn: ", \n\r\t"))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !domain.isEmpty, !targets.isEmpty else { return }
        manager.setNetworkSplitDns(
            networkId: network.id,
            domain: domain,
            targets: targets
        )
        splitDomainDraft = ""
        splitTargetsDraft = ""
    }
}

private struct NetworkPolicySettingsCard: View {
    @ObservedObject var manager: AppManager
    let network: NativeNetworkState

    @State private var expanded = false
    @State private var policyDraft = ""
    @State private var syncedNetworkId = ""
    @State private var syncedPolicy = ""

    private static let placeholderExample = """
    [groups]
    admins = ["laptop"]

    [[grants]]
    src = "group:admins"
    dst = "*"
    services = ["*"]
    """

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Access Rules", systemImage: "lock.shield")
                    .font(.headline)
                Spacer()
                Text(network.policySummaryText.isEmpty ? "Allow all" : network.policySummaryText)
                    .font(.caption)
                    .foregroundStyle(network.policyEnabled ? Color.accentColor : Color.secondary)
            }

            Text("When access rules are enabled, connections between devices are blocked unless allowed by a rule.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if network.localIsAdmin {
                DisclosureGroup("Edit access rules", isExpanded: $expanded) {
                    VStack(alignment: .leading, spacing: 8) {
                        TextEditor(text: $policyDraft)
                            .font(.system(.body, design: .monospaced))
                            .frame(minHeight: 140)
                            .padding(6)
                            .background(Color(nsColor: .textBackgroundColor))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                            .overlay(
                                RoundedRectangle(cornerRadius: 6)
                                    .stroke(Color(nsColor: .separatorColor))
                            )

                        HStack(spacing: 8) {
                            Button {
                                manager.setNetworkPolicyToml(
                                    networkId: network.id,
                                    policyToml: policyDraft
                                )
                            } label: {
                                Label("Save Rules", systemImage: "checkmark")
                            }
                            .disabled(manager.actionInFlight)

                            if policyDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Button("Insert example") {
                                    policyDraft = Self.placeholderExample
                                }
                                .disabled(manager.actionInFlight)
                            }

                            if network.policyEnabled {
                                Button(role: .destructive) {
                                    policyDraft = ""
                                    manager.setNetworkPolicyToml(
                                        networkId: network.id,
                                        policyToml: ""
                                    )
                                } label: {
                                    Label("Allow All", systemImage: "lock.open")
                                }
                                .disabled(manager.actionInFlight)
                            }
                        }
                    }
                    .padding(.top, 8)
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .onAppear { syncDraft(force: true) }
        .onChange(of: network.id) { _, _ in syncDraft(force: true) }
        .onChange(of: network.policyToml) { _, _ in syncDraft(force: false) }
    }

    private func syncDraft(force: Bool) {
        if force || syncedNetworkId != network.id || policyDraft == syncedPolicy {
            policyDraft = network.policyToml
        }
        syncedNetworkId = network.id
        syncedPolicy = network.policyToml
    }
}
