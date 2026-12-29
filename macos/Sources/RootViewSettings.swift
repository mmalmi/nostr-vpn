import AppKit
import CoreImage
import SwiftUI

extension RootView {
    @ViewBuilder
    var settingsPane: some View {
        switch settingsPage {
        case .network where shownNetwork != nil:
            networkSettingsPane(shownNetwork!)
        case .updates:
            settingsSubpage("Updates and service", "arrow.triangle.2.circlepath") {
                systemSettings
            }
        case .diagnostics:
            settingsSubpage("Diagnostics", "waveform.path.ecg") {
                diagnosticsSection
            }
        case .advanced:
            settingsSubpage("Advanced", "slider.horizontal.3") {
                VStack(alignment: .leading, spacing: 14) {
                    deviceAddressSettings
                    relaySettings
                    fipsSettings
                    publicFipsSettings
                }
            }
        case .network, nil:
            pageScroll {
                pageTitle("Settings", "gearshape")
                VStack(alignment: .leading, spacing: 14) {
                    generalSettings
                    networksSettings
                    appSettings
                }
            }
        }
    }

    /// One page below Settings, starting at its top with a way back.
    func settingsSubpage<Content: View>(
        _ title: String, _ systemImage: String, subtitle: String = "",
        @ViewBuilder content: () -> Content
    ) -> some View {
        pageScroll {
            VStack(alignment: .leading, spacing: 10) {
                Button {
                    settingsPage = nil
                } label: {
                    Label("Settings", systemImage: "chevron.left")
                }
                .buttonStyle(.link)
                .keyboardShortcut("[", modifiers: .command)
                .accessibilityIdentifier("settings-back")
                pageTitle(title, systemImage)
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .foregroundStyle(.secondary)
                }
            }
            content()
        }
        .id(settingsPage)
    }

    func openNetworkSettings(_ network: NativeNetworkState) {
        shownNetworkId = network.id
        selectedSidebarItem = .settings
        settingsPage = .network
    }

    @ViewBuilder
    var networksSettings: some View {
        if !state.networks.isEmpty {
            surface {
                sectionHeader(state.networks.count == 1 ? "Network" : "Networks", systemImage: "rectangle.stack.fill")
                ForEach(state.networks, id: \.id) { network in
                    settingsLinkRow(
                        displayName(network),
                        detail: "DNS, access rules and shared networks",
                        value: !network.enabled ? "Inactive" : network.dnsBlocked ? "DNS problem" : "",
                        attention: network.enabled && network.dnsBlocked,
                        identifier: "settings-network-\(network.id)"
                    ) {
                        openNetworkSettings(network)
                    }
                }
            }
        }
    }

    var appSettings: some View {
        surface {
            sectionHeader("App", systemImage: "gearshape.2.fill")
            settingsLinkRow(
                "Updates and service",
                value: updatesSummary,
                attention: updatesNeedAttention,
                identifier: "settings-updates"
            ) {
                settingsPage = .updates
            }
            settingsLinkRow(
                "Diagnostics",
                value: diagnosticsSummary,
                attention: !state.health.isEmpty,
                identifier: "settings-diagnostics"
            ) {
                settingsPage = .diagnostics
            }
            settingsLinkRow(
                "Advanced",
                detail: "Relays, finding peers and public address",
                identifier: "settings-advanced"
            ) {
                settingsPage = .advanced
            }
        }
    }

    var updatesNeedAttention: Bool {
        !state.serviceInstalled || manager.serviceUpdateRecommended || manager.updateAvailable
    }

    var updatesSummary: String {
        if !state.serviceInstalled { return "Service missing" }
        if manager.serviceUpdateRecommended { return "Service needs update" }
        if manager.updateAvailable { return "Update \(manager.updateVersion)" }
        return "Up to date"
    }

    var diagnosticsSummary: String {
        switch state.health.count {
        case 0: return "No warnings"
        case 1: return "1 warning"
        case let count: return "\(count) warnings"
        }
    }

    func settingsLinkRow(
        _ title: String,
        detail: String = "",
        value: String = "",
        attention: Bool = false,
        identifier: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .lineLimit(1)
                    if !detail.isEmpty {
                        Text(detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 16)
                if !value.isEmpty {
                    Text(value)
                        .foregroundStyle(attention ? Color.orange : Color.secondary)
                }
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            .padding(.vertical, 2)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier(identifier)
    }

    var relaySettings: some View {
        surface {
            sectionHeader("Relays", systemImage: "dot.radiowaves.left.and.right")
            HStack(spacing: 8) {
                TextField("wss://relay.example.com", text: $relayInput)
                    .textFieldStyle(.roundedBorder)
                    .disableAutocorrection(true)
                    .onSubmit { addRelayFromInput() }
                Button {
                    addRelayFromInput()
                } label: {
                    Label("Add", systemImage: "plus")
                }
                .disabled(relayInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || manager.actionInFlight)
            }
            VStack(alignment: .leading, spacing: 6) {
                ForEach(state.relays, id: \.url) { relay in
                    relayRow(relay)
                }
            }
        }
    }

    func relayRow(_ relay: NativeRelayState) -> some View {
        HStack(spacing: 8) {
            Circle()
                .fill(relay.status == "connected" ? Color.green : Color.secondary.opacity(0.65))
                .frame(width: 9, height: 9)
            Text(relay.url)
                .lineLimit(1)
                .truncationMode(.middle)
                .foregroundStyle(relay.enabled ? .primary : .secondary)
            Spacer(minLength: 8)
            Toggle("", isOn: Binding(
                get: { relay.enabled },
                set: { manager.setRelay(relay.url, enabled: $0) }
            ))
            .labelsHidden()
            .disabled(manager.actionInFlight)
            Button(role: .destructive) {
                manager.deleteRelay(relay.url)
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.borderless)
            .disabled(manager.actionInFlight)
        }
        .padding(.vertical, 3)
    }

    func addRelayFromInput() {
        if manager.addRelay(relayInput) {
            relayInput = ""
        }
    }

    var generalSettings: some View {
        surface {
            sectionHeader("General", systemImage: "gearshape.fill")
            VStack(alignment: .leading, spacing: 8) {
                SyncedTextFieldRow(
                    title: "Device name",
                    placeholder: "Name",
                    identity: "node-name",
                    value: state.nodeName,
                    systemImage: "checkmark",
                    disabled: manager.actionInFlight
                ) { manager.saveNodeName($0) }
                settingsToggleRow("Start VPN automatically", isOn: Binding(
                    get: { state.autoconnect },
                    set: { manager.setAutoconnect($0) }
                ))
                settingsToggleRow("Launch on startup", isOn: Binding(
                    get: { state.launchOnStartup },
                    set: { manager.setLaunchOnStartup($0) }
                ), disabled: !state.startupSettingsSupported)
                settingsToggleRow("Menu bar on close", isOn: Binding(
                    get: { state.closeToTrayOnClose },
                    set: { manager.setCloseToTray($0) }
                ), disabled: !state.trayBehaviorSupported)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    var deviceAddressSettings: some View {
        surface {
            sectionHeader("This device", systemImage: "macbook")
            SyncedTextFieldRow(
                title: "Tunnel IP",
                placeholder: "Tunnel IP",
                identity: "tunnel-ip",
                value: state.tunnelIp,
                systemImage: "checkmark",
                disabled: manager.actionInFlight
            ) { manager.saveTunnelIp($0) }
        }
    }

    var publicFipsSettings: some View {
        surface {
            sectionHeader("Public .fips Addresses", systemImage: "network")
            VStack(alignment: .leading, spacing: 8) {
                Text("Public .fips addresses let hosts reach each other with end-to-end encryption, without static IPs, TLS certificates, or NAT port forwarding.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let url = URL(string: "https://learn.fips.network/") {
                    Link("Learn FIPS", destination: url)
                        .font(.caption)
                }
                settingsToggleRow("Let this Mac serve its public .fips address", isOn: Binding(
                    get: { state.fipsHostTunnelEnabled },
                    set: { manager.setFipsHostTunnel($0) }
                ))
                VStack(alignment: .leading, spacing: 8) {
                    detailValueRow("Your public FIPS address", publicFipsAddress)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Public .fips inbound TCP ports")
                            .foregroundStyle(.secondary)
                        TextField("", text: $fipsHostInboundTcpPorts)
                    }
                    Button {
                        manager.saveFipsHostInboundTcpPorts(fipsHostInboundTcpPorts)
                    } label: {
                        Label("Save", systemImage: "checkmark")
                    }
                    .disabled(manager.actionInFlight)
                }
                .disabled(!state.fipsHostTunnelEnabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    var publicFipsAddress: String {
        state.ownNpub.isEmpty ? "" : "\(state.ownNpub).fips"
    }

    var fipsSettings: some View {
        surface {
            sectionHeader("Finding peers", systemImage: "point.3.connected.trianglepath.dotted")
            VStack(alignment: .leading, spacing: 8) {
                settingsToggleRow("Connect to non-roster FIPS peers", isOn: Binding(
                    get: { state.connectToNonRosterFipsPeers },
                    set: { manager.setConnectToNonRosterFipsPeers($0) }
                ))
                settingsToggleRow("Find peers over Nostr relays", isOn: Binding(
                    get: { state.fipsNostrDiscoveryEnabled },
                    set: { manager.setFipsNostrDiscoveryEnabled($0) }
                ))
                settingsToggleRow("Enable WebRTC transport", isOn: Binding(
                    get: { state.fipsWebrtcEnabled },
                    set: { manager.setFipsWebrtcEnabled($0) }
                ))
                settingsToggleRow("Use bootstrap servers", isOn: Binding(
                    get: { state.fipsBootstrapEnabled },
                    set: { manager.setFipsBootstrapEnabled($0) }
                ))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    func settingsToggleRow(_ title: String, isOn: Binding<Bool>, disabled: Bool = false) -> some View {
        HStack(spacing: 12) {
            Text(title)
            Spacer(minLength: 16)
            Toggle("", isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .disabled(disabled)
    }

    var systemSettings: some View {
        surface {
            HStack(spacing: 8) {
                sectionHeader("System", systemImage: "gearshape.2")
                if !systemVersionLabel.isEmpty {
                    Text(systemVersionLabel)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                Spacer()
                if manager.serviceSettling || manager.updateChecking || manager.updateInstalling {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            HStack(spacing: 8) {
                badge(state.serviceInstalled ? "Service installed" : "Service missing", style: state.serviceInstalled ? .ok : .warn)
                badge(state.serviceRunning ? "Running" : "Stopped", style: state.serviceRunning ? .ok : .muted)
                if manager.serviceUpdateRecommended {
                    badge("Update available", style: .warn)
                }
                badge(state.cliInstalled ? "CLI installed" : "CLI missing", style: state.cliInstalled ? .ok : .muted)
                badge(manager.updateAvailable ? "Update \(manager.updateVersion)" : "Up to date", style: manager.updateAvailable ? .warn : .ok)
            }

            if manager.updateView.active {
                updateProgressRow
            } else if manager.serviceUpdateRecommended || !state.serviceStatusDetail.isEmpty || !manager.updateStatus.isEmpty {
                Text(firstNonEmpty(manager.updateStatus, state.serviceStatusDetail, fallback: ""))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            HStack {
                Button {
                    manager.installService()
                } label: {
                    Label(serviceInstallButtonTitle, systemImage: manager.serviceUpdateRecommended ? "arrow.up.circle" : "arrow.down.to.line")
                }
                .disabled(!state.serviceSupported || manager.actionInFlight || manager.serviceSettling)

                Button {
                    manager.checkForUpdates()
                } label: {
                    Label("Check Updates", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(manager.updateChecking || manager.updateInstalling)

                Button {
                    manager.installCli()
                } label: {
                    Label(state.cliInstalled ? "Reinstall CLI" : "Install CLI", systemImage: "terminal")
                }
                .disabled(!state.cliInstallSupported || manager.actionInFlight)
            }
        }
    }

    /// The install step, its detail and actions, as the core words them.
    var updateProgressRow: some View {
        let update = manager.updateView
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(update.title)
                    .font(.callout)
                if update.busy, let progress = update.progress {
                    ProgressView(value: progress)
                        .progressViewStyle(.linear)
                        .frame(maxWidth: 220)
                }
                Spacer()
                if !update.secondaryAction.isEmpty {
                    Button(update.secondaryLabel) {
                        manager.performUpdateAction(update.secondaryAction)
                    }
                }
                if !update.busy && !update.primaryAction.isEmpty {
                    Button(update.primaryLabel) {
                        manager.performUpdateAction(update.primaryAction)
                    }
                    .disabled(manager.updateChecking)
                }
                if update.dismissible {
                    Button {
                        manager.dismissUpdate()
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .help("Dismiss")
                    .accessibilityLabel("Dismiss")
                    .accessibilityIdentifier("update-settings-dismiss")
                }
            }
            if !update.detail.isEmpty {
                Text(update.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(3)
            }
        }
    }

    var diagnosticsSection: some View {
        surface {
            VStack(alignment: .leading, spacing: 12) {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), alignment: .leading)], alignment: .leading, spacing: 10) {
                    metric("Peers", "\(state.connectedPeerCount)/\(state.expectedPeerCount)")
                    metric("Roster FIPS", "\(state.fipsConnectedPeerCount)/\(state.fipsRosterPeerCount) direct")
                    metric("Other FIPS", "\(state.nonFipsRosterPeerCount)")
                    metric("Interface", state.network.defaultInterface.isEmpty ? "unknown" : state.network.defaultInterface)
                    metric("IPv4", state.network.primaryIpv4.isEmpty ? "-" : state.network.primaryIpv4)
                    metric("IPv6", state.network.primaryIpv6.isEmpty ? "-" : state.network.primaryIpv6)
                    metric("Gateway", firstNonEmpty(state.network.gatewayIpv4, state.network.gatewayIpv6, fallback: "unknown"))
                    metric("Mapping", state.portMapping.activeProtocol.isEmpty ? "none" : state.portMapping.activeProtocol)
                    metric("External", state.portMapping.externalEndpoint.isEmpty ? "stun/direct" : state.portMapping.externalEndpoint)
                }
                if state.health.isEmpty {
                    emptyRow("No health warnings", systemImage: "checkmark.circle")
                } else {
                    ForEach(state.health, id: \.code) { issue in
                        HStack(alignment: .top, spacing: 8) {
                            badge(issue.severity, style: healthStyle(issue.severity))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(issue.summary)
                                Text(issue.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    func disclosureSection<Content: View>(
        title: String,
        systemImage: String,
        isExpanded: Binding<Bool>,
        font: Font = .headline,
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        DisclosureSection(title: title, systemImage: systemImage, isExpanded: isExpanded, font: font, content: content)
    }
}

/// A disclosure whose whole title row is clickable.
struct DisclosureSection<Content: View>: View {
    let title: String
    var systemImage = ""
    @Binding var isExpanded: Bool
    var font: Font = .headline
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.14)) {
                    isExpanded.toggle()
                }
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 10)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                    if systemImage.isEmpty {
                        Text(title)
                            .font(font)
                    } else {
                        Label(title, systemImage: systemImage)
                            .font(font)
                    }
                    Spacer(minLength: 0)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(title)
            .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")

            if isExpanded {
                content()
            }
        }
    }
}
