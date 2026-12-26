import AppKit
import SwiftUI

/// Network-wide DNS, access rules and shared networks. Most people never need
/// these, so they live one level below Devices and collapsed on a device.
extension RootView {
    /// The Devices page mentions network DNS only while lookups are failing.
    @ViewBuilder
    func networkDnsWarning(_ network: NativeNetworkState) -> some View {
        if network.enabled && network.dnsBlocked {
            Label(network.dnsStatusText, systemImage: "exclamationmark.triangle.fill")
                .font(.caption)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("devices-network-dns-status")
        }
    }

    @ViewBuilder
    func deviceNetworkAdminControls(
        _ participant: NativeParticipantState,
        network: NativeNetworkState
    ) -> some View {
        ForEach(requestedNetworks(participant), id: \.self) { cidr in
            HStack(spacing: 8) {
                Text("Wants to share \(cidr)")
                Spacer()
                Button("Allow") {
                    manager.setNetworkApprovedRoute(
                        networkId: network.id, npub: participant.npub, cidr: cidr, approved: true)
                }
                .controlSize(.small)
                .disabled(manager.actionInFlight)
            }
        }
        disclosureSection(
            title: "IP and shared networks",
            systemImage: "",
            isExpanded: $deviceNetworkOptionsExpanded,
            font: .subheadline.weight(.medium)
        ) {
            DeviceNetworkOptions(manager: manager, network: network, participant: participant)
                .padding(.top, 10)
        }
        .accessibilityIdentifier("device-network-options")
    }

    /// Subnets the device offers that no admin has allowed yet.
    private func requestedNetworks(_ participant: NativeParticipantState) -> [String] {
        participant.advertisedRoutes.filter { route in
            route != "0.0.0.0/0" && route != "::/0" && !participant.approvedRoutes.contains(route)
        }
    }

    var networkOptionsButton: some View {
        Button {
            networkOptionsShown = true
        } label: {
            Label("Network options", systemImage: "slider.horizontal.3")
                .labelStyle(.iconOnly)
        }
        .controlSize(.small)
        .help("Network options")
        .accessibilityIdentifier("network-options-open")
    }

    func networkOptionsPane(_ network: NativeNetworkState) -> some View {
        pageScroll {
            VStack(alignment: .leading, spacing: 10) {
                Button {
                    networkOptionsShown = false
                } label: {
                    Label("Devices", systemImage: "chevron.left")
                }
                .buttonStyle(.link)
                .accessibilityIdentifier("network-options-back")
                pageTitle("Network options", "slider.horizontal.3")
                Text(network.localIsAdmin
                    ? displayName(network)
                    : "\(displayName(network)) · Only admins can change DNS and access rules")
                    .foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 14) {
                networkIdentitySettings(network)
                surface {
                    sectionHeader("Shared networks", systemImage: "point.3.filled.connected.trianglepath.dotted")
                    settingsToggleRow("Use networks shared by other devices", isOn: Binding(
                        get: { state.acceptRoutes },
                        set: { manager.setAcceptRoutes($0) }
                    ), disabled: manager.actionInFlight)
                    Text("Reach local networks, such as 192.168.10.0/24, through devices that share them.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if network.localIsAdmin || !network.dnsNodeNpubs.isEmpty
                    || network.dnsOverride || !network.splitDnsRules.isEmpty {
                    surface {
                        NetworkDnsSettings(
                            manager: manager, network: network, deviceName: { deviceName($0) })
                    }
                }
                if network.localIsAdmin || network.policyEnabled {
                    surface {
                        AccessRulesSettings(manager: manager, network: network)
                    }
                }
                savedNetworksSettings(shown: network)
                Button(role: .destructive) {
                    pendingNetworkRemoval = network
                } label: {
                    Label("Delete this network", systemImage: "trash")
                }
                .buttonStyle(.borderless)
                .disabled(manager.actionInFlight)
                .padding(.leading, 14)
                .accessibilityIdentifier("network-options-delete")
            }
        }
        .id("network-options")
        .confirmationDialog(
            "Remove \(pendingNetworkRemoval.map(displayName) ?? "network")?",
            isPresented: Binding(
                get: { pendingNetworkRemoval != nil },
                set: { if !$0 { pendingNetworkRemoval = nil } }
            ),
            titleVisibility: .visible,
            presenting: pendingNetworkRemoval
        ) { target in
            Button("Remove", role: .destructive) {
                manager.removeNetwork(target.id)
                // The page would otherwise carry on with another network.
                if target.id == network.id { networkOptionsShown = false }
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("This deletes the network from this device.")
        }
    }

    private func networkIdentitySettings(_ network: NativeNetworkState) -> some View {
        surface {
            sectionHeader("Network", systemImage: "rectangle.stack.fill")
            if network.localIsAdmin {
                SyncedTextFieldRow(
                    title: "Name",
                    placeholder: "Network name",
                    identity: network.id,
                    value: network.name,
                    systemImage: "checkmark",
                    disabled: manager.actionInFlight
                ) { draft in
                    manager.renameNetwork(networkId: network.id, name: draft)
                }
            }
            HStack(spacing: 8) {
                label("Network ID")
                Text(displayNetworkId(network.networkId))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                copyButton(value: network.networkId, copied: .meshId, systemImage: "doc.on.doc")
            }
        }
    }

    @ViewBuilder
    private func savedNetworksSettings(shown: NativeNetworkState) -> some View {
        let saved = manager.inactiveNetworks.filter { $0.id != shown.id }
        if !saved.isEmpty {
            surface {
                disclosureSection(
                    title: "Saved networks (\(saved.count))",
                    systemImage: "rectangle.stack",
                    isExpanded: $savedNetworksExpanded,
                    font: .headline
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(saved, id: \.id) { network in
                            savedNetworkRow(network)
                        }
                    }
                    .padding(.top, 8)
                }
            }
        }
    }

    private func savedNetworkRow(_ network: NativeNetworkState) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(displayName(network))
                Text(deviceAvailabilityText(network))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Activate") {
                activateNetwork(network)
            }
            .disabled(manager.actionInFlight)
            Button(role: .destructive) {
                pendingNetworkRemoval = network
            } label: {
                Image(systemName: "trash")
            }
            .disabled(manager.actionInFlight)
            .help("Delete \(displayName(network))")
            .accessibilityLabel("Delete \(displayName(network))")
        }
    }
}

private struct DeviceNetworkOptions: View {
    @ObservedObject var manager: AppManager
    let network: NativeNetworkState
    let participant: NativeParticipantState

    @State private var sharedNetworkDraft = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SyncedTextFieldRow(
                title: "VPN IP",
                placeholder: "Automatic",
                identity: participant.pubkeyHex,
                value: participant.customTunnelIp,
                systemImage: "checkmark",
                disabled: manager.actionInFlight
            ) { draft in
                manager.setParticipantTunnelAddress(
                    networkId: network.id, npub: participant.npub, address: draft)
            }
            Text("Leave empty for an automatic address.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.leading, 94)

            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Shares")
                    .foregroundStyle(.secondary)
                    .frame(width: 86, alignment: .leading)
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(participant.approvedRoutes, id: \.self) { cidr in
                        HStack(spacing: 8) {
                            Text(cidr)
                                .font(.subheadline.monospaced())
                            Spacer()
                            RemoveButton(label: "Stop sharing \(cidr)", disabled: manager.actionInFlight) {
                                setSharedNetwork(cidr, allowed: false)
                            }
                        }
                    }
                    HStack(spacing: 8) {
                        TextField("192.168.10.0/24", text: $sharedNetworkDraft)
                            .onSubmit(allowDraft)
                        Button("Allow", action: allowDraft)
                            .disabled(trimmedDraft.isEmpty || manager.actionInFlight)
                    }
                }
            }
        }
    }

    private var trimmedDraft: String {
        sharedNetworkDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func allowDraft() {
        guard !trimmedDraft.isEmpty else { return }
        setSharedNetwork(trimmedDraft, allowed: true)
        sharedNetworkDraft = ""
    }

    private func setSharedNetwork(_ cidr: String, allowed: Bool) {
        manager.setNetworkApprovedRoute(
            networkId: network.id, npub: participant.npub, cidr: cidr, approved: allowed)
    }
}

private struct NetworkDnsSettings: View {
    @ObservedObject var manager: AppManager
    let network: NativeNetworkState
    let deviceName: (NativeParticipantState) -> String

    @State private var domainsExpanded = false
    @State private var domainDraft = ""
    @State private var targetsDraft = ""

    private var candidates: [NativeParticipantState] {
        network.participants.filter { !network.dnsNodeNpubs.contains($0.npub) }
    }

    private var hint: String {
        if network.dnsBlocked {
            return network.dnsStatusText
        }
        if network.dnsNodeNpubs.isEmpty {
            return "Let your own devices answer DNS lookups for this network."
        }
        if !network.dnsOverride {
            return "Not in use yet. Devices keep their own DNS settings."
        }
        if network.localIsDnsNode {
            return "This device is a DNS server, so it keeps its own DNS settings."
        }
        return "Every device looks up names here. If no server is online, lookups stop."
    }

    var body: some View {
        HStack {
            Label("Network DNS", systemImage: "server.rack")
                .font(.headline)
            Spacer()
            if network.localIsAdmin && !candidates.isEmpty {
                Menu("Add server") {
                    ForEach(candidates, id: \.npub) { participant in
                        Button(deviceName(participant)) {
                            setServers(network.dnsNodeNpubs + [participant.npub])
                        }
                    }
                }
                .fixedSize()
                .disabled(manager.actionInFlight)
                .accessibilityIdentifier("network-dns-add-server")
            }
        }
        Text(hint)
            .font(.caption)
            .foregroundStyle(network.dnsBlocked ? Color.red : Color.secondary)
            .fixedSize(horizontal: false, vertical: true)

        ForEach(Array(network.dnsNodeNpubs.enumerated()), id: \.element) { index, npub in
            HStack(spacing: 8) {
                Text(serverName(npub))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(index == 0 ? "Primary" : "Backup")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if network.localIsAdmin {
                    RemoveButton(label: "Remove \(serverName(npub))", disabled: manager.actionInFlight) {
                        setServers(network.dnsNodeNpubs.filter { $0 != npub })
                    }
                }
            }
        }

        // Still shown without servers, so lookups that are stuck can be freed.
        if !network.dnsNodeNpubs.isEmpty || network.dnsOverride {
            HStack(spacing: 12) {
                Text("Use for all DNS lookups")
                Spacer(minLength: 16)
                Toggle("Use for all DNS lookups", isOn: Binding(
                    get: { network.dnsOverride },
                    set: { enabled in
                        manager.setNetworkDns(
                            networkId: network.id, dnsNodeNpubs: network.dnsNodeNpubs, dnsOverride: enabled)
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .accessibilityIdentifier("network-dns-override-toggle")
            }
            .disabled(!network.localIsAdmin || manager.actionInFlight)
        }

        if network.localIsAdmin || !network.splitDnsRules.isEmpty {
            DisclosureSection(
                title: network.splitDnsRules.isEmpty
                    ? "DNS by domain" : "DNS by domain (\(network.splitDnsRules.count))",
                isExpanded: $domainsExpanded,
                font: .subheadline.weight(.medium)
            ) {
                domainRules
                    .padding(.top, 8)
            }
        }
    }

    private var domainRules: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Send lookups for one domain to a device or an IP address.")
                .font(.caption)
                .foregroundStyle(.secondary)
            ForEach(network.splitDnsRules, id: \.domain) { rule in
                HStack(spacing: 8) {
                    Text(rule.domain)
                        .font(.subheadline.monospaced())
                    Text("→ \(rule.displayTargets)")
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer()
                    if network.localIsAdmin {
                        RemoveButton(label: "Remove \(rule.domain)", disabled: manager.actionInFlight) {
                            manager.setNetworkSplitDns(networkId: network.id, domain: rule.domain, targets: [])
                        }
                    }
                }
            }
            if network.localIsAdmin {
                HStack(spacing: 8) {
                    TextField("corp.internal", text: $domainDraft)
                        .frame(width: 150)
                    TextField("Device names or IPs", text: $targetsDraft)
                        .onSubmit(addDomainRule)
                    Button("Add", action: addDomainRule)
                        .disabled(trimmedDomain.isEmpty || targets.isEmpty || manager.actionInFlight)
                }
            }
        }
    }

    private var trimmedDomain: String {
        domainDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var targets: [String] {
        targetsDraft
            .components(separatedBy: CharacterSet(charactersIn: ", \n\r\t"))
            .filter { !$0.isEmpty }
    }

    private func addDomainRule() {
        guard !trimmedDomain.isEmpty, !targets.isEmpty else { return }
        manager.setNetworkSplitDns(networkId: network.id, domain: trimmedDomain, targets: targets)
        domainDraft = ""
        targetsDraft = ""
    }

    private func setServers(_ npubs: [String]) {
        manager.setNetworkDns(
            networkId: network.id, dnsNodeNpubs: npubs, dnsOverride: !npubs.isEmpty && network.dnsOverride)
    }

    private func serverName(_ npub: String) -> String {
        network.participants.first { $0.npub == npub }.map(deviceName) ?? npub
    }
}

private struct AccessRulesSettings: View {
    @ObservedObject var manager: AppManager
    let network: NativeNetworkState

    @State private var expanded = false
    @State private var confirmingRemoval = false
    @State private var draft = ""
    @State private var syncedNetworkId = ""
    @State private var syncedRules = ""

    var body: some View {
        HStack {
            Label("Access rules", systemImage: "lock.shield.fill")
                .font(.headline)
            Spacer()
            Text(network.policyEnabled ? network.policySummaryText : "Off")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        Text(network.policyEnabled
            ? "Devices can only make the connections these rules allow."
            : "Every device can connect to every other. Add rules to limit that.")
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .onAppear { syncDraft(force: true) }
            .onChange(of: network.id) { _, _ in syncDraft(force: true) }
            .onChange(of: network.policyToml) { _, _ in syncDraft(force: false) }

        if network.localIsAdmin {
            DisclosureSection(
                title: "Edit rules", isExpanded: $expanded, font: .subheadline.weight(.medium)
            ) {
                editor
                    .padding(.top, 8)
            }
        }
    }

    private var editor: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextEditor(text: $draft)
                .font(.system(.body, design: .monospaced))
                .frame(minHeight: 180)
                .padding(6)
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(Color(nsColor: .separatorColor))
                )
            HStack(spacing: 8) {
                Button {
                    manager.setNetworkPolicyToml(networkId: network.id, policyToml: draft)
                } label: {
                    Label("Save", systemImage: "checkmark")
                }
                .disabled(draft == network.policyToml || manager.actionInFlight)
                if draft.isEmpty && !network.policyExampleToml.isEmpty {
                    Button("Start from an example") {
                        draft = network.policyExampleToml
                    }
                }
                Spacer()
                if network.policyEnabled {
                    Button("Remove all rules", role: .destructive) {
                        confirmingRemoval = true
                    }
                    .disabled(manager.actionInFlight)
                }
            }
        }
        .confirmationDialog(
            "Remove all access rules?", isPresented: $confirmingRemoval, titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                draft = ""
                manager.setNetworkPolicyToml(networkId: network.id, policyToml: "")
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every device will be able to connect to every other.")
        }
    }

    private func syncDraft(force: Bool) {
        if force || syncedNetworkId != network.id || draft == syncedRules {
            draft = network.policyToml
        }
        syncedNetworkId = network.id
        syncedRules = network.policyToml
    }
}

private struct RemoveButton: View {
    let label: String
    let disabled: Bool
    let action: () -> Void

    var body: some View {
        Button(role: .destructive, action: action) {
            Image(systemName: "trash.fill")
        }
        .buttonStyle(.borderless)
        .disabled(disabled)
        .help(label)
        .accessibilityLabel(label)
    }
}
