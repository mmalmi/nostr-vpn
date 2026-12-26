import Foundation
import SwiftUI

// Network-wide DNS, access rules and shared networks. Most people never need
// these, so they live one level below Devices and collapsed on a device.

/// The Devices page mentions network DNS only while lookups are failing.
struct NetworkDnsWarning: View {
    let network: NetworkState

    var body: some View {
        if network.enabled && network.dnsBlocked {
            AppCard {
                Label(network.dnsStatusText, systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct DeviceNetworkOptions: View {
    @ObservedObject var model: AppModel
    let network: NetworkState
    let participant: ParticipantState

    @State private var expanded = false
    @State private var customIpDraft = ""
    @State private var sharedNetworkDraft = ""

    /// Subnets the device offers that no admin has allowed yet.
    private var requestedNetworks: [String] {
        participant.advertisedRoutes.filter { route in
            route != "0.0.0.0/0" && route != "::/0" && !participant.approvedRoutes.contains(route)
        }
    }

    var body: some View {
        ForEach(requestedNetworks, id: \.self) { cidr in
            HStack {
                Text("Wants to share \(cidr)")
                    .font(.callout)
                Spacer()
                Button("Allow") { setSharedNetwork(cidr, allowed: true) }
                    .buttonStyle(.bordered)
                    .disabled(model.actionInFlight)
            }
        }
        DisclosureGroup("IP and shared networks", isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 10) {
                Text("VPN IP")
                    .font(.subheadline.weight(.semibold))
                HStack(spacing: 8) {
                    TextField("Automatic", text: $customIpDraft)
                        .plainInput()
                        .keyboardType(.numbersAndPunctuation)
                    Button("Save") {
                        model.dispatch(
                            NativeActions.setParticipantTunnelAddress(
                                networkId: network.id, npub: participant.npub, address: trimmed(customIpDraft)),
                            status: "Saving VPN IP"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(trimmed(customIpDraft) == participant.customTunnelIp || model.actionInFlight)
                }
                Text("Leave empty for an automatic address.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Text("Shared networks")
                    .font(.subheadline.weight(.semibold))
                    .padding(.top, 6)
                ForEach(participant.approvedRoutes, id: \.self) { cidr in
                    HStack {
                        Text(cidr)
                            .font(.callout.monospaced())
                        Spacer()
                        RemoveButton(label: "Stop sharing \(cidr)", disabled: model.actionInFlight) {
                            setSharedNetwork(cidr, allowed: false)
                        }
                    }
                }
                HStack(spacing: 8) {
                    TextField("192.168.10.0/24", text: $sharedNetworkDraft)
                        .plainInput()
                        .keyboardType(.numbersAndPunctuation)
                    Button("Allow") {
                        if setSharedNetwork(trimmed(sharedNetworkDraft), allowed: true) {
                            sharedNetworkDraft = ""
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(trimmed(sharedNetworkDraft).isEmpty || model.actionInFlight)
                }
            }
            .padding(.top, 10)
        }
        .accessibilityIdentifier("device-network-options")
        .onChange(of: participant.customTunnelIp, initial: true) { _, next in customIpDraft = next }
    }

    @discardableResult
    private func setSharedNetwork(_ cidr: String, allowed: Bool) -> Bool {
        model.dispatch(
            NativeActions.setNetworkApprovedRoute(
                networkId: network.id, npub: participant.npub, cidr: cidr, approved: allowed),
            status: allowed ? "Allowing shared network" : "Removing shared network"
        )
    }
}

struct NetworkOptionsLink: View {
    @ObservedObject var model: AppModel
    let network: NetworkState

    var body: some View {
        NavigationLink {
            NetworkOptionsPage(model: model, networkId: network.id)
        } label: {
            AppCard {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Network options")
                            .font(.headline)
                        Text("DNS, access rules and shared networks")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("network-options-open")
    }
}

/// One settings page about a single network. It looks the network up on every
/// update, so a pushed page never shows an old copy.
private struct NetworkSubpage<Content: View>: View {
    @ObservedObject var model: AppModel
    let networkId: String
    let title: String
    @ViewBuilder let content: (NetworkState) -> Content

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                if !model.state.error.isEmpty {
                    NoticeCard(text: model.state.error)
                }
                if let network = model.state.networks.first(where: { $0.id == networkId }) {
                    content(network)
                }
            }
            .padding()
        }
        .scrollDismissesKeyboard(.interactively)
        .background(AppColors.background)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct NetworkOptionsPage: View {
    @ObservedObject var model: AppModel
    let networkId: String

    var body: some View {
        NetworkSubpage(model: model, networkId: networkId, title: "Network options") { network in
            Text(network.localIsAdmin
                ? network.displayName
                : "\(network.displayName) · Only admins can change DNS and access rules")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)

            AppCard {
                Text("Shared networks")
                    .font(.headline)
                Toggle("Use networks shared by other devices", isOn: Binding(
                    get: { model.state.acceptRoutes },
                    set: { value in
                        model.dispatch(NativeActions.updateSettings(["acceptRoutes": value]), status: "Saving")
                    }
                ))
                .disabled(model.actionInFlight)
                Text("Reach local networks, such as 192.168.10.0/24, through devices that share them.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if network.localIsAdmin || !network.dnsNodeNpubs.isEmpty
                || network.dnsOverride || !network.splitDnsRules.isEmpty {
                NetworkDnsCard(model: model, network: network)
            }
            if network.localIsAdmin || network.policyEnabled {
                AccessRulesCard(model: model, network: network)
            }
        }
    }
}

private struct NetworkDnsCard: View {
    @ObservedObject var model: AppModel
    let network: NetworkState

    private var candidates: [ParticipantState] {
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
        AppCard {
            HStack {
                Text("Network DNS")
                    .font(.headline)
                Spacer()
                if network.localIsAdmin && !candidates.isEmpty {
                    Menu("Add server") {
                        ForEach(candidates) { participant in
                            Button(deviceName(participant, state: model.state)) {
                                setServers(network.dnsNodeNpubs + [participant.npub])
                            }
                        }
                    }
                    .disabled(model.actionInFlight)
                    .accessibilityIdentifier("network-dns-add-server")
                }
            }
            Text(hint)
                .font(.caption)
                .foregroundStyle(network.dnsBlocked ? Color.red : .secondary)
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
                        RemoveButton(label: "Remove \(serverName(npub))", disabled: model.actionInFlight) {
                            setServers(network.dnsNodeNpubs.filter { $0 != npub })
                        }
                    }
                }
            }

            // Still shown without servers, so lookups that are stuck can be freed.
            if !network.dnsNodeNpubs.isEmpty || network.dnsOverride {
                Toggle("Use for all DNS lookups", isOn: Binding(
                    get: { network.dnsOverride },
                    set: { save(servers: network.dnsNodeNpubs, inUse: $0) }
                ))
                .disabled(!network.localIsAdmin || model.actionInFlight)
                .accessibilityIdentifier("network-dns-override-toggle")
            }

            if network.localIsAdmin || !network.splitDnsRules.isEmpty {
                Divider()
                NavigationLink {
                    DomainDnsPage(model: model, networkId: network.id)
                } label: {
                    DetailLinkRow(
                        title: "DNS by domain",
                        value: network.splitDnsRules.isEmpty ? "" : "\(network.splitDnsRules.count)")
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func setServers(_ npubs: [String]) {
        save(servers: npubs, inUse: !npubs.isEmpty && network.dnsOverride)
    }

    private func save(servers: [String], inUse: Bool) {
        model.dispatch(
            NativeActions.setNetworkDns(networkId: network.id, dnsNodeNpubs: servers, dnsOverride: inUse),
            status: "Saving network DNS"
        )
    }

    private func serverName(_ npub: String) -> String {
        network.participants.first { $0.npub == npub }.map { deviceName($0, state: model.state) } ?? npub
    }
}

private struct DomainDnsPage: View {
    @ObservedObject var model: AppModel
    let networkId: String

    @State private var domainDraft = ""
    @State private var targetsDraft = ""

    private var targets: [String] {
        targetsDraft
            .components(separatedBy: CharacterSet(charactersIn: ", \n\r\t"))
            .filter { !$0.isEmpty }
    }

    var body: some View {
        NetworkSubpage(model: model, networkId: networkId, title: "DNS by domain") { network in
            Text("Send lookups for one domain to a device or an IP address.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            ForEach(network.splitDnsRules) { rule in
                AppCard {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(rule.domain)
                                .font(.callout.monospaced())
                            Text(rule.displayTargets)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if network.localIsAdmin {
                            RemoveButton(label: "Remove \(rule.domain)", disabled: model.actionInFlight) {
                                model.dispatch(
                                    NativeActions.setNetworkSplitDns(
                                        networkId: network.id, domain: rule.domain, targets: []),
                                    status: "Removing DNS rule"
                                )
                            }
                        }
                    }
                }
            }
            if network.localIsAdmin {
                AppCard {
                    Text("Add domain")
                        .font(.headline)
                    TextField("corp.internal", text: $domainDraft)
                        .plainInput()
                        .keyboardType(.URL)
                    TextField("Device names or IPs", text: $targetsDraft)
                        .plainInput()
                    Button("Add") {
                        let saved = model.dispatch(
                            NativeActions.setNetworkSplitDns(
                                networkId: network.id, domain: trimmed(domainDraft), targets: targets),
                            status: "Saving DNS rule"
                        )
                        if saved {
                            domainDraft = ""
                            targetsDraft = ""
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(trimmed(domainDraft).isEmpty || targets.isEmpty || model.actionInFlight)
                }
            }
        }
    }
}

private struct AccessRulesCard: View {
    @ObservedObject var model: AppModel
    let network: NetworkState

    var body: some View {
        AppCard {
            HStack {
                Text("Access rules")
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
            if network.localIsAdmin {
                Divider()
                NavigationLink {
                    AccessRulesPage(model: model, networkId: network.id)
                } label: {
                    DetailLinkRow(title: "Edit rules")
                }
                .buttonStyle(.plain)
            }
        }
    }
}

private struct AccessRulesPage: View {
    @ObservedObject var model: AppModel
    let networkId: String

    @State private var draft = ""
    @State private var syncedRules = ""
    @State private var confirmingRemoval = false

    var body: some View {
        NetworkSubpage(model: model, networkId: networkId, title: "Access rules") { network in
            AppCard {
                TextEditor(text: $draft)
                    .font(.system(.callout, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 280)
                    .accessibilityIdentifier("access-rules-editor")
                if draft.isEmpty && !network.policyExampleToml.isEmpty {
                    Button("Start from an example") { draft = network.policyExampleToml }
                }
                Button("Save") { save(draft, network: network) }
                    .buttonStyle(.borderedProminent)
                    .disabled(draft == network.policyToml || model.actionInFlight)
            }
            .onChange(of: network.policyToml, initial: true) { _, next in
                if draft == syncedRules {
                    draft = next
                }
                syncedRules = next
            }
            if network.policyEnabled {
                Button("Remove all rules", role: .destructive) { confirmingRemoval = true }
                    .disabled(model.actionInFlight)
                    .confirmationDialog(
                        "Remove all access rules?", isPresented: $confirmingRemoval, titleVisibility: .visible
                    ) {
                        Button("Remove", role: .destructive) {
                            draft = ""
                            save("", network: network)
                        }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("Every device will be able to connect to every other.")
                    }
            }
        }
    }

    private func save(_ rules: String, network: NetworkState) {
        model.dispatch(
            NativeActions.setNetworkPolicyToml(networkId: network.id, policyToml: rules),
            status: "Saving access rules"
        )
    }
}

private struct DetailLinkRow: View {
    let title: String
    var value = ""

    var body: some View {
        HStack {
            Text(title)
            Spacer()
            Text(value)
                .foregroundStyle(.secondary)
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.tertiary)
        }
        .contentShape(Rectangle())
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
        .accessibilityLabel(label)
    }
}

private extension View {
    /// A field for addresses and names, which autocorrect would only break.
    func plainInput() -> some View {
        textFieldStyle(.roundedBorder)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
    }
}

private func trimmed(_ value: String) -> String {
    value.trimmingCharacters(in: .whitespacesAndNewlines)
}
