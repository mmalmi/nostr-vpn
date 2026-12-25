import Foundation
import SwiftUI

struct NetworkDnsStatusBanner: View {
    let network: NetworkState

    var body: some View {
        if !network.dnsStatusText.isEmpty {
            AppCard {
                HStack(spacing: 8) {
                    Image(systemName: network.dnsBlocked ? "exclamationmark.triangle.fill" : "server.rack")
                        .foregroundStyle(network.dnsBlocked ? Color.red : AppColors.accent)
                    Text(network.dnsStatusText)
                        .font(.subheadline)
                        .foregroundStyle(network.dnsBlocked ? Color.red : .primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

struct DeviceNetworkAdminCard: View {
    @ObservedObject var model: AppModel
    let network: NetworkState
    let participant: ParticipantState

    @State private var customIpDraft = ""
    @State private var routeCidrDraft = ""

    private var unapprovedAdvertisedSubnets: [String] {
        participant.advertisedRoutes.filter { route in
            route != "0.0.0.0/0"
                && route != "::/0"
                && !participant.approvedRoutes.contains(route)
        }
    }

    var body: some View {
        AppCard {
            Text("IP, DNS & Shared Networks")
                .font(.headline)

            TextField("Automatic IP (e.g. 100.64.0.10)", text: $customIpDraft)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onAppear { customIpDraft = participant.customTunnelIp }

            HStack(spacing: 8) {
                Button {
                    model.dispatch(
                        NativeActions.setParticipantTunnelAddress(
                            networkId: network.id,
                            npub: participant.npub,
                            address: customIpDraft
                        ),
                        status: "Saving VPN IP"
                    )
                } label: {
                    Label("Save IP", systemImage: "checkmark")
                }
                .buttonStyle(.bordered)
                .disabled(model.actionInFlight)

                if !participant.customTunnelIp.isEmpty {
                    Button("Automatic") {
                        customIpDraft = ""
                        model.dispatch(
                            NativeActions.setParticipantTunnelAddress(
                                networkId: network.id,
                                npub: participant.npub,
                                address: ""
                            ),
                            status: "Resetting VPN IP"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.actionInFlight)
                }
            }

            Divider()

            HStack(spacing: 8) {
                if !participant.servesNetworkDns {
                    Button("Make DNS server") {
                        var next = network.dnsNodeNpubs.filter { $0 != participant.npub }
                        next.insert(participant.npub, at: 0)
                        model.dispatch(
                            NativeActions.setNetworkDns(
                                networkId: network.id,
                                dnsNodeNpubs: next,
                                dnsOverride: network.dnsOverride
                            ),
                            status: "Saving network DNS"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.actionInFlight)
                }
                if !participant.servesNetworkDns && !participant.servesNetworkDnsBackup {
                    Button("Backup DNS") {
                        var next = network.dnsNodeNpubs.filter { $0 != participant.npub }
                        next.append(participant.npub)
                        model.dispatch(
                            NativeActions.setNetworkDns(
                                networkId: network.id,
                                dnsNodeNpubs: next,
                                dnsOverride: network.dnsOverride
                            ),
                            status: "Saving network DNS"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.actionInFlight || network.dnsNodeNpubs.isEmpty)
                }
                if participant.servesNetworkDns || participant.servesNetworkDnsBackup {
                    Button("Remove DNS") {
                        let next = network.dnsNodeNpubs.filter { $0 != participant.npub }
                        model.dispatch(
                            NativeActions.setNetworkDns(
                                networkId: network.id,
                                dnsNodeNpubs: next,
                                dnsOverride: next.isEmpty ? false : network.dnsOverride
                            ),
                            status: "Saving network DNS"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.actionInFlight)
                }
            }

            Divider()

            Text("Shared local networks")
                .font(.subheadline.weight(.semibold))

            ForEach(participant.approvedRoutes, id: \.self) { cidr in
                HStack {
                    Text(cidr)
                        .font(.callout.monospaced())
                    Spacer()
                    Button(role: .destructive) {
                        model.dispatch(
                            NativeActions.setNetworkApprovedRoute(
                                networkId: network.id,
                                npub: participant.npub,
                                cidr: cidr,
                                approved: false
                            ),
                            status: "Removing subnet route"
                        )
                    } label: {
                        Image(systemName: "trash")
                    }
                    .buttonStyle(.borderless)
                    .disabled(model.actionInFlight)
                }
            }

            ForEach(unapprovedAdvertisedSubnets, id: \.self) { cidr in
                HStack {
                    Text(cidr)
                        .font(.callout.monospaced())
                    Spacer()
                    Button("Approve") {
                        model.dispatch(
                            NativeActions.setNetworkApprovedRoute(
                                networkId: network.id,
                                npub: participant.npub,
                                cidr: cidr,
                                approved: true
                            ),
                            status: "Approving subnet route"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.actionInFlight)
                }
            }

            HStack(spacing: 8) {
                TextField("192.168.10.0/24", text: $routeCidrDraft)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Approve") {
                    let trimmed = routeCidrDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    model.dispatch(
                        NativeActions.setNetworkApprovedRoute(
                            networkId: network.id,
                            npub: participant.npub,
                            cidr: trimmed,
                            approved: true
                        ),
                        status: "Approving subnet route"
                    )
                    routeCidrDraft = ""
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    routeCidrDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || model.actionInFlight
                )
            }
        }
    }
}

struct NetworkDnsSettingsCard: View {
    @ObservedObject var model: AppModel
    let network: NetworkState

    @State private var splitDomainDraft = ""
    @State private var splitTargetsDraft = ""

    private var primaryDnsNpub: String {
        network.dnsNodeNpubs.first ?? ""
    }

    private var dnsHintText: String {
        if !network.dnsOverride {
            return "Selected, but not enforced. Devices keep using their local DNS."
        }
        if network.localIsDnsNode {
            return "This device serves the network's DNS, so it keeps its own resolver settings."
        }
        return "All DNS on this network resolves through the selected server. If it goes offline, lookups fail rather than falling back."
    }

    var body: some View {
        AppCard {
            Text("Network DNS")
                .font(.headline)

            Picker("DNS server", selection: Binding(
                get: { primaryDnsNpub },
                set: { npub in
                    if npub.isEmpty {
                        model.dispatch(
                            NativeActions.setNetworkDns(
                                networkId: network.id,
                                dnsNodeNpubs: [],
                                dnsOverride: false
                            ),
                            status: "Saving network DNS"
                        )
                    } else {
                        var next = [npub]
                        next.append(contentsOf: network.dnsNodeNpubs.filter { $0 != npub })
                        model.dispatch(
                            NativeActions.setNetworkDns(
                                networkId: network.id,
                                dnsNodeNpubs: next,
                                dnsOverride: network.dnsOverride
                            ),
                            status: "Saving network DNS"
                        )
                    }
                }
            )) {
                Text("Off").tag("")
                ForEach(network.participants) { participant in
                    Text(deviceName(participant, state: model.state)).tag(participant.npub)
                }
            }
            .disabled(!network.localIsAdmin || model.actionInFlight)

            if !primaryDnsNpub.isEmpty {
                Toggle("Override local DNS", isOn: Binding(
                    get: { network.dnsOverride },
                    set: { enabled in
                        model.dispatch(
                            NativeActions.setNetworkDns(
                                networkId: network.id,
                                dnsNodeNpubs: network.dnsNodeNpubs,
                                dnsOverride: enabled
                            ),
                            status: "Saving network DNS"
                        )
                    }
                ))
                .disabled(!network.localIsAdmin || model.actionInFlight)

                Text(dnsHintText)
                    .font(.caption)
                    .foregroundStyle(network.dnsBlocked ? Color.red : .secondary)
            }

            Divider()

            Text("Split DNS by domain")
                .font(.subheadline.weight(.semibold))

            ForEach(network.splitDnsRules) { rule in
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
                        Button(role: .destructive) {
                            model.dispatch(
                                NativeActions.setNetworkSplitDns(
                                    networkId: network.id,
                                    domain: rule.domain,
                                    targets: []
                                ),
                                status: "Removing split DNS"
                            )
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                        .disabled(model.actionInFlight)
                    }
                }
            }

            if network.localIsAdmin {
                TextField("corp.internal", text: $splitDomainDraft)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Device name or IP (comma separated)", text: $splitTargetsDraft)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Add split DNS rule") {
                    let domain = splitDomainDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                    let targets = splitTargetsDraft
                        .components(separatedBy: CharacterSet(charactersIn: ", \n\r\t"))
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }
                    guard !domain.isEmpty, !targets.isEmpty else { return }
                    model.dispatch(
                        NativeActions.setNetworkSplitDns(
                            networkId: network.id,
                            domain: domain,
                            targets: targets
                        ),
                        status: "Saving split DNS"
                    )
                    splitDomainDraft = ""
                    splitTargetsDraft = ""
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    splitDomainDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || splitTargetsDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || model.actionInFlight
                )
            }
        }
    }
}

struct NetworkPolicySettingsCard: View {
    @ObservedObject var model: AppModel
    let network: NetworkState

    @State private var expanded = false
    @State private var policyDraft = ""
    @State private var syncedPolicy = ""

    var body: some View {
        AppCard {
            HStack {
                Text("Access Rules")
                    .font(.headline)
                Spacer()
                Text(network.policySummaryText.isEmpty ? "Allow all" : network.policySummaryText)
                    .font(.caption)
                    .foregroundStyle(network.policyEnabled ? AppColors.accent : .secondary)
            }
            Text("When enabled, connections between devices are blocked unless allowed by a rule.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if network.localIsAdmin {
                DisclosureGroup("Edit access rules", isExpanded: $expanded) {
                    VStack(alignment: .leading, spacing: 8) {
                        TextEditor(text: $policyDraft)
                            .font(.system(.body, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .frame(minHeight: 140)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6)
                                    .stroke(Color.secondary.opacity(0.25))
                            )
                        HStack(spacing: 8) {
                            Button("Save Rules") {
                                model.dispatch(
                                    NativeActions.setNetworkPolicyToml(
                                        networkId: network.id,
                                        policyToml: policyDraft
                                    ),
                                    status: "Saving access rules"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.actionInFlight)

                            if network.policyEnabled {
                                Button("Allow All", role: .destructive) {
                                    policyDraft = ""
                                    model.dispatch(
                                        NativeActions.setNetworkPolicyToml(
                                            networkId: network.id,
                                            policyToml: ""
                                        ),
                                        status: "Clearing access rules"
                                    )
                                }
                                .buttonStyle(.bordered)
                                .disabled(model.actionInFlight)
                            }
                        }
                    }
                    .padding(.top, 8)
                }
            }
        }
        .onAppear {
            policyDraft = network.policyToml
            syncedPolicy = network.policyToml
        }
        .onChange(of: network.policyToml) { _, next in
            if policyDraft == syncedPolicy {
                policyDraft = next
            }
            syncedPolicy = next
        }
    }
}
