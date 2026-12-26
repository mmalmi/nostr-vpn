import AppKit
import CoreImage
import SwiftUI

let searchVisibilityThreshold = 7

enum AddNetworkMode {
    case create
    case join
}
struct RootView: View {
    @ObservedObject var manager: AppManager

    @State var nodeName = ""
    @State var endpoint = ""
    @State var tunnelIp = ""
    @State var listenPort = ""
    @State var relayInput = ""
    @State var fipsHostInboundTcpPorts = ""
    @State var nostrPubsubMode = "relay"
    @State var nostrPubsubFanout = ""
    @State var nostrPubsubMaxHops = ""
    @State var nostrPubsubMaxEventBytes = ""
    @State var wireguardExitConfig = ""
    @State var exitDnsMode = "automatic"
    @State var exitDnsDohProvider = "cloudflare"
    @State var exitDnsCustomDohUrl = ""
    @State var exitDnsCustomDohBootstrapIps = ""
    @State var exitDnsThroughExitServers = ""
    @State var paidExitPriceMsatPerGb = ""
    @State var manualPaidExitProvider = ""
    @State var paidExitAcceptedMints = ""
    @State var paidExitMaxChannelCapacitySat = ""
    @State var paidExitChannelExpirySecs = ""
    @State var paidExitFreeProbeUnits = ""
    @State var paidExitGraceUnits = ""
    @State var paidExitCountryCode = ""
    @State var paidExitNetworkClass = "unknown"
    @State var paidExitAsn = ""
    @State var paidRouteMintUrl = ""
    @State var paidRouteWalletFlow: PaidRouteWalletFlow?
    @State var paidRouteWalletSelectedMint = ""
    @State var earnedCreditBalance: UInt64?
    @State var paidRouteWalletShowsResult = false
    @State var paidRouteWalletFlowError = ""
    @State var paidRouteWalletHistoryExpanded = false
    @State var paidRouteTopupAmount = "1000"
    @State var paidRouteReceiveToken = ""
    @State var showingWalletTokenScanner = false
    @State var pendingWalletToken = ""
    @State var showingWalletTokenReview = false
    @State var redeemingWalletToken = false
    @State var paidRouteSendAmount = "1000"
    @State var paidRouteWithdrawInvoice = ""
    @State var paidExitAdvancedTermsExpanded = RootView.initialPaidExitAdvancedTermsExpanded()
    @State var paidExitListingAdvancedExpanded = false
    @State var wireGuardUpstreamExpanded = RootView.initialWireGuardUpstreamExpanded()
    @State var settingsScrollToWireGuard = RootView.initialWireGuardUpstreamExpanded()
    @State var expandedPaidRouteOffers: Set<String> = []
    @State var expandedPaidRouteSessions: Set<String> = []
    @State var paidRouteOfferCountryFilter = "all"
    @State var paidRouteOfferSort = "quality"
    @AppStorage("paidRouteHistoryClearedBeforeUnix") var paidRouteHistoryClearedBeforeUnix = 0.0
    @State var networkNameInput = ""
    @State var selectedDevicePubkeyHex: String?
    @State var networkNameDrafts: [String: String] = [:]
    @State var savedNetworksExpanded = false
    @State var networkOptionsShown = RootView.initialNetworkOptionsShown()
    @State var deviceNetworkOptionsExpanded = false
    @State var pendingNetworkRemoval: NativeNetworkState?
    @State var pendingParticipantRemoval: PendingParticipantRemoval?
    @State var pendingJoinRequest: PendingJoinRequest?
    @State var diagnosticsExpanded = false
    @State var showingQrScanner = false
    @State var scanningJoinRequest = false
    @State var scannedQrCode: String?
    @State var selectedSidebarItem: SidebarItem? = RootView.initialSidebarItem()
    @State var shownNetworkId: String?
    @State var addNetworkPresented = false
    @State var addDevicePresented = false
    @State var addNetworkMode: AddNetworkMode?
    @State var joinRequestInput = ""
    @State var manualJoinExpanded = false
    @State var manualJoinAdminId = ""
    @State var manualJoinMeshId = ""
    @State var manualJoinDeviceId = ""
    @State var manualJoinDeviceName = ""
    @State var lastSyncedNodeName = ""
    @State var lastSyncedEndpoint = ""
    @State var lastSyncedTunnelIp = ""
    @State var lastSyncedListenPort: UInt32 = 0
    @State var lastSyncedFipsHostInboundTcpPorts = ""
    @State var lastSyncedNostrPubsubMode = ""
    @State var lastSyncedNostrPubsubFanout: UInt32 = 0
    @State var lastSyncedNostrPubsubMaxHops: UInt8 = 0
    @State var lastSyncedNostrPubsubMaxEventBytes: UInt32 = 0
    @State var lastSyncedWireguardExitConfig: String? = nil
    @State var lastSyncedExitDnsMode: String? = nil
    @State var lastSyncedExitDnsDohProvider: String? = nil
    @State var lastSyncedExitDnsCustomDohUrl: String? = nil
    @State var lastSyncedExitDnsCustomDohBootstrapIps: String? = nil
    @State var lastSyncedExitDnsThroughExitServers: String? = nil
    @State var lastSyncedManualPaidExitProvider: String? = nil
    @State var lastSyncedPaidExitSeller: NativePaidExitSellerState? = nil

    var state: NativeAppState {
        manager.state
    }

    var activeNetwork: NativeNetworkState? {
        manager.activeNetwork
    }

    static func initialSidebarItem() -> SidebarItem {
        let arguments = Set(CommandLine.arguments)
        if arguments.contains("--nvpn-screenshot-paid-seller") {
            return .sharing
        }
        if arguments.contains("--nvpn-screenshot-paid-market") {
            return .publicExits
        }
        if arguments.contains("--nvpn-screenshot-paid-wallet") {
            return .wallet
        }
        if arguments.contains("--nvpn-screenshot-paid-automatic")
            || arguments.contains("--nvpn-screenshot-exit-nodes") {
            return .internet
        }
        if arguments.contains("--nvpn-screenshot-settings")
            || arguments.contains("--nvpn-screenshot-upstream") {
            return .settings
        }
        return .devices
    }

    static func initialNetworkOptionsShown() -> Bool {
        CommandLine.arguments.contains("--nvpn-screenshot-network-options")
    }

    static func initialWireGuardUpstreamExpanded() -> Bool {
        Set(CommandLine.arguments).contains("--nvpn-screenshot-upstream")
    }

    static func initialPaidExitAdvancedTermsExpanded() -> Bool {
        false
    }

    var shownNetwork: NativeNetworkState? {
        if let shownNetworkId,
           let network = state.networks.first(where: { $0.id == shownNetworkId }) {
            return network
        }
        return activeNetwork ?? state.networks.first
    }

    var paidRouteMarketAvailable: Bool {
        state.paidRouteMarket.supported
    }

    var paidExitSellerAvailable: Bool {
        state.paidExitSeller.supported
    }

    var visibleSidebarItem: SidebarItem {
        let item = selectedSidebarItem ?? .devices
        return sidebarItemVisible(item) ? item : .devices
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            if manager.serviceUpdateRecommended {
                serviceUpdateStripe
            }
            if manager.updateBannerVisible {
                updateStripe
            }
            Divider()
            HStack(spacing: 0) {
                sidebar
                    .frame(width: 250)
                Divider()
                detailPane
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .ignoresSafeArea(.container, edges: .top)
        .onAppear {
            syncDrafts()
            normalizeSidebarSelection()
        }
        .onChange(of: manager.paidExitChooserRequested, initial: true) { _, requested in
            if requested {
                selectedSidebarItem = .publicExits
                manager.paidExitChooserRequested = false
            }
        }
        .onChange(of: manager.fileTransfersRequested, initial: true) { _, requested in
            if requested {
                selectedSidebarItem = .files
                manager.fileTransfersRequested = false
            }
        }
        .onChange(of: manager.sellingSettingsRequested, initial: true) { _, requested in
            if requested {
                selectedSidebarItem = .sharing
                manager.sellingSettingsRequested = false
            }
        }
        .onChange(of: state.rev) { _, _ in
            syncDrafts()
            normalizeSidebarSelection()
        }
        .onChange(of: shownNetwork?.enabled) { _, enabled in
            if addDevicePresented && enabled != true {
                addDevicePresented = false
            }
        }
        .onChange(of: addNetworkPresented) { _, presented in
            if !presented {
                addNetworkMode = nil
            }
        }
        .sheet(isPresented: $showingQrScanner, onDismiss: qrScannerDismissed) {
            QRCodeScannerSheet { code in
                scannedQrCode = code
                showingQrScanner = false
            }
        }
        .sheet(isPresented: $addNetworkPresented) {
            addNetworkSheetContent
        }
        .sheet(isPresented: $addDevicePresented) {
            if let network = shownNetwork, network.enabled {
                addDeviceSheetContent(network)
                    .alert("Add device?", isPresented: pendingJoinRequestPresented, presenting: pendingJoinRequest) { pending in
                        Button("Cancel", role: .cancel) {
                            pendingJoinRequest = nil
                        }
                        Button("Add") {
                            manager.importJoinRequest(pending.request)
                            joinRequestInput = ""
                            pendingJoinRequest = nil
                            addDevicePresented = false
                        }
                    } message: { pending in
                        Text("Add the device from this join request to \(pending.networkName)?")
                    }
            }
        }
        .alert("Add device?", isPresented: Binding(
            get: { manager.pendingDeepLinkJoinRequest != nil },
            set: { presented in
                if !presented {
                    manager.pendingDeepLinkJoinRequest = nil
                }
            }
        ), presenting: manager.pendingDeepLinkJoinRequest) { request in
            Button("Cancel", role: .cancel) {
                manager.pendingDeepLinkJoinRequest = nil
            }
            Button("Add") {
                manager.pendingDeepLinkJoinRequest = nil
                manager.importJoinRequest(request)
            }
        } message: { _ in
            let networkName = shownNetwork?.name.isEmpty == false ? shownNetwork!.name : "your network"
            Text("Add the device from this join request link to \(networkName)?")
        }
        .alert("Use paid exit provider?", isPresented: Binding(
            get: { manager.pendingPaidExitLink != nil && !manager.pendingPaidExitLinkConfirmed },
            set: { presented in
                if !presented {
                    manager.pendingPaidExitLink = nil
                    manager.pendingPaidExitLinkConfirmed = false
                }
            }
        ), presenting: manager.pendingPaidExitLink) { _ in
            Button("Cancel", role: .cancel) {
                manager.pendingPaidExitLink = nil
                manager.pendingPaidExitLinkConfirmed = false
            }
            Button("Use provider") {
                manager.pendingPaidExitLinkConfirmed = true
                manager.openPendingPaidExitLink()
            }
        } message: { link in
            Text("Connect to and configure the paid exit provider from \(link)?")
        }
        .alert("Action failed", isPresented: actionErrorPresented) {
            Button("OK") {
                manager.actionError = ""
            }
        } message: {
            Text(manager.actionError)
        }
    }

    var actionErrorPresented: Binding<Bool> {
        Binding(
            get: { !manager.actionError.isEmpty },
            set: { presented in
                if !presented {
                    manager.actionError = ""
                }
            }
        )
    }

    var pendingJoinRequestPresented: Binding<Bool> {
        Binding(
            get: { pendingJoinRequest != nil },
            set: { presented in
                if !presented {
                    pendingJoinRequest = nil
                }
            }
        )
    }

    func qrScannerDismissed() {
        let code = scannedQrCode
        let network = shownNetwork
        let shouldImport = scanningJoinRequest
        scannedQrCode = nil
        scanningJoinRequest = false

        guard shouldImport, let code, let network else {
            return
        }
        DispatchQueue.main.async {
            stageJoinRequest(code, network: network)
        }
    }

    var addNetworkSheetContent: some View {
        VStack(alignment: .leading, spacing: 0) {
            sheetTitleBar("Add Network", systemImage: "plus.circle") {
                addNetworkPresented = false
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    switch addNetworkMode {
                    case nil:
                        addNetworkChoiceSection
                    case .create:
                        addNetworkBackButton
                        createNetworkSection
                    case .join:
                        addNetworkBackButton
                        joinNetworkSection(activeNetwork)
                    }
                }
                .padding(18)
            }
        }
        .frame(width: 560, height: 620)
    }

    func addDeviceSheetContent(_ network: NativeNetworkState) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            sheetTitleBar("Link Device", systemImage: "person.badge.plus") {
                addDevicePresented = false
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    joinRequestInputSection(network)
                    manualAdminSection(network)
                }
                .padding(18)
            }
        }
        .frame(width: 560, height: 620)
    }

    func sheetTitleBar(_ title: String, systemImage: String, close: @escaping () -> Void) -> some View {
        HStack(spacing: 10) {
            Label(title, systemImage: systemImage)
                .font(.title3.weight(.semibold))
            Spacer()
            Button("Done", action: close)
                .keyboardShortcut(.cancelAction)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    var headerBar: some View {
        HStack(spacing: 18) {
            headerIdentity
            Spacer(minLength: 0)
            if shownNetwork?.enabled == false {
                Text(activeNetwork.map { "\(displayName($0)) is active" } ?? "No active network")
                    .font(.callout.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .accessibilityIdentifier("active-network-status")
            }
            headerVpnControl
        }
        .padding(.leading, 104)
        .padding(.trailing, 18)
        .frame(height: 44)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    var serviceUpdateStripe: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Color.orange)
            Text(serviceUpdateStripeText)
                .font(.callout)
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
            Spacer(minLength: 12)
            Button {
                manager.installService()
            } label: {
                Text(manager.serviceSettling ? "Updating…" : "Update")
            }
            .controlSize(.small)
            .disabled(!state.serviceSupported || manager.actionInFlight || manager.serviceSettling)
        }
        .padding(.leading, 104)
        .padding(.trailing, 18)
        .padding(.vertical, 6)
        .background(Color(nsColor: .underPageBackgroundColor))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }

    var serviceUpdateStripeText: String {
        let installed = state.serviceBinaryVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        let expected = state.expectedServiceBinaryVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        if installed.isEmpty || expected.isEmpty {
            return "Background service needs update to match the app"
        }
        return "Background service is on v\(installed); update to match app v\(expected)"
    }

    var updateStripe: some View {
        let update = manager.updateView
        let failed = update.step == "failed"
        let completed = update.step == "updated" || update.step == "up_to_date"
        let iconName = failed ? "exclamationmark.triangle.fill" : completed ? "checkmark.circle.fill" : "arrow.down.circle.fill"
        let iconColor: Color = failed ? .orange : completed ? .green : .secondary
        return HStack(spacing: 10) {
            Image(systemName: iconName)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(iconColor)
            Text(updateStripeText)
                .font(.callout)
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
                .help(update.detail.isEmpty ? manager.updateStatus : update.detail)
            if update.busy {
                if let progress = update.progress {
                    ProgressView(value: progress)
                        .progressViewStyle(.linear)
                        .frame(width: 140)
                } else {
                    ProgressView()
                        .controlSize(.small)
                }
            }
            Spacer(minLength: 12)
            if !update.active {
                Toggle("Install automatically", isOn: $manager.autoInstallUpdates)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if !update.secondaryAction.isEmpty {
                Button(update.secondaryLabel) {
                    manager.performUpdateAction(update.secondaryAction)
                }
                .controlSize(.small)
            }
            if !update.busy && !update.primaryAction.isEmpty {
                Button(update.primaryLabel) {
                    if update.active {
                        manager.performUpdateAction(update.primaryAction)
                    } else {
                        manager.installUpdate()
                    }
                }
                .controlSize(.small)
                .disabled(update.active ? manager.updateChecking : !manager.updateInstallEnabled)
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
                .accessibilityIdentifier("update-dismiss")
            }
        }
        .padding(.leading, 104)
        .padding(.trailing, 18)
        .padding(.vertical, 6)
        .background(Color(nsColor: .underPageBackgroundColor))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }

    var updateStripeText: String {
        if manager.updateView.active {
            return manager.updateView.title
        }
        if !manager.updateStatus.isEmpty {
            return manager.updateStatus
        }
        let current = state.appVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        if current.isEmpty {
            return "Update available: \(manager.updateVersion)"
        }
        return "Update available: \(manager.updateVersion) (you're on \(current))"
    }

    var systemVersionLabel: String {
        let app = state.appVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        let daemon = state.daemonBinaryVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        switch (app.isEmpty, daemon.isEmpty) {
        case (true, true): return ""
        case (false, true): return "gui v\(app)"
        case (true, false): return "daemon v\(daemon)"
        case (false, false) where app == daemon: return "v\(app)"
        case (false, false): return "gui v\(app) · daemon v\(daemon)"
        }
    }

    var headerIdentity: some View {
        HStack(spacing: 6) {
            Picker("View network", selection: headerNetworkSelection) {
                ForEach(state.networks, id: \.id) { network in
                    Text(network.enabled && state.networks.count > 1
                         ? "\(displayName(network)) (active)" : displayName(network))
                        .tag(network.id)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .disabled(state.networks.isEmpty || manager.actionInFlight)
            .help("View a saved network without switching to it")
            .accessibilityIdentifier("network-picker")
            .frame(maxWidth: 180, alignment: .leading)

            if let network = shownNetwork, !network.enabled {
                Button("Activate") {
                    activateNetwork(network)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(manager.actionInFlight)
                .help("Switch to \(displayName(network))")
                .accessibilityIdentifier("activate-shown-network")
            }

            Button {
                addNetworkPresented = true
            } label: {
                Image(systemName: "plus")
                    .font(.system(size: 11, weight: .semibold))
            }
            .buttonStyle(.borderless)
            .help("Add network")
            .accessibilityIdentifier("add-network-open")
        }
    }

    var headerNetworkSelection: Binding<String> {
        Binding(
            get: { shownNetwork?.id ?? state.networks.first?.id ?? "" },
            set: { networkId in
                guard let network = state.networks.first(where: { $0.id == networkId }) else {
                    return
                }
                shownNetworkId = network.id
                if selectedSidebarItem != .settings {
                    selectedSidebarItem = .devices
                }
            }
        )
    }

    var headerVpnControl: some View {
        HStack(spacing: 8) {
            Text(headerVpnStatusText)
                .font(.caption2)
                .foregroundStyle(headerStatusTextColor)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: 150, alignment: .trailing)
                .layoutPriority(1)
            if headerStatusDotVisible {
                Circle()
                    .fill(headerStatusColor)
                    .frame(width: 7, height: 7)
            }
            headerVpnSwitch
        }
        .help(manager.vpnSwitchEnabled ? "Turn VPN off" : "Turn VPN on")
    }

    var headerVpnSwitch: some View {
        let disabled = manager.actionInFlight || !state.vpnControlSupported || activeNetwork == nil
        return Button {
            manager.toggleVpn()
        } label: {
            ZStack(alignment: manager.vpnSwitchEnabled ? .trailing : .leading) {
                Capsule()
                    .fill(manager.vpnSwitchEnabled ? Color.accentColor : Color(nsColor: .tertiaryLabelColor).opacity(0.45))
                    .frame(width: 52, height: 26)
                Circle()
                    .fill(Color.white)
                    .frame(width: 22, height: 22)
                    .shadow(color: .black.opacity(0.22), radius: 1, y: 1)
                    .padding(2)
            }
            .frame(width: 52, height: 26)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .accessibilityIdentifier("vpn-service-toggle")
        .accessibilityLabel(manager.vpnSwitchEnabled ? "Turn VPN off" : "Turn VPN on")
        .accessibilityValue(manager.vpnSwitchEnabled ? "On" : "Off")
    }

    var sidebar: some View {
        VStack(alignment: .leading, spacing: 5) {
            sidebarButton(.devices, "Devices", "circle.grid.2x2.fill")
            let offers = manager.fileTransfersForDisplay.filter(\.isIncomingOffer).count
            sidebarButton(.files, offers == 0 ? "Files" : "Files (\(offers) incoming)", "tray.full.fill")

            Text("Internet")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 12)
                .padding(.top, 18)
                .padding(.bottom, 3)
            sidebarButton(.internet, "Connection", "network")
            if paidRouteMarketAvailable {
                sidebarButton(.publicExits, "Providers", "globe")
            }
            sidebarButton(.sharing, "Sharing", "antenna.radiowaves.left.and.right")

            if paidRouteMarketAvailable {
                sidebarButton(.wallet, walletSidebarTitle, "creditcard.fill")
                    .padding(.top, 18)
            }
            sidebarButton(.settings, "Settings", "gearshape")
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.top, 32)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Color(nsColor: .controlBackgroundColor))
    }

    var walletSidebarTitle: String {
        let balance = state.paidRouteMarket.wallet.navigationBalanceText
        return balance.isEmpty ? "Wallet" : "Wallet \(balance)"
    }

    func sidebarIndicator(_ item: SidebarItem) -> InternetExitIndicator {
        if item == .sharing {
            return InternetExitIndicator(sellingEnabled: state.paidExitSeller.enabled, ready: state.paidExitSeller.ready)
        }
        if item == .internet {
            return InternetExitIndicator(
                vpnEnabled: state.vpnEnabled, source: state.internetSource,
                active: state.exitNodeActive, needsAttention: state.exitNodeNeedsAttention)
        }
        return .hidden
    }

    func sidebarButton(_ item: SidebarItem, _ title: String, _ systemImage: String) -> some View {
        let selected = visibleSidebarItem == item
        return Button {
            selectedSidebarItem = item
            networkOptionsShown = false
        } label: {
            HStack(spacing: 8) {
                Label {
                    Text(title)
                } icon: {
                    Image(systemName: systemImage)
                        .overlay(alignment: .bottomTrailing) {
                            if let color = sidebarIndicator(item).color {
                                Circle().fill(Color(nsColor: color))
                                    .frame(width: 6, height: 6)
                                    .overlay(Circle().stroke(selected ? Color.accentColor : Color(nsColor: .windowBackgroundColor), lineWidth: 1))
                                    .offset(x: 3, y: 1)
                            }
                        }
                }
                    .labelStyle(.titleAndIcon)
                Spacer(minLength: 0)
            }
            .font(.subheadline.weight(.semibold))
            .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12)
                .frame(height: 32)
                .background(selected ? Color.accentColor : Color.clear, in: RoundedRectangle(cornerRadius: 7))
                .foregroundStyle(selected ? Color.white : Color.primary)
                .contentShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("sidebar-\(item)")
        .help(item == .sharing ? state.paidExitSeller.statusText : title)
        .accessibilityLabel(item == .internet ? "\(title), \(state.exitNodeStatusText)"
            : item == .sharing ? "\(title), \(state.paidExitSeller.statusText)" : title)
    }

    @ViewBuilder
    var detailPane: some View {
        switch visibleSidebarItem {
        case .devices:
            if let shownNetwork {
                if networkOptionsShown {
                    networkOptionsPane(shownNetwork)
                } else {
                    devicesPane(shownNetwork)
                }
            } else {
                setupPane
            }
        case .files:
            ScrollViewReader { proxy in
                pageScroll { FileTransfersView(manager: manager) }
                    .onChange(of: manager.highlightedFileTransfer, initial: true) { _, id in
                        if let id { proxy.scrollTo(id, anchor: .top) }
                    }
            }
        case .internet:
            pageScroll {
                pageTitle("Connection", "network")
                if let activeNetwork {
                    internetSection(activeNetwork)
                } else {
                    internetChoiceSettings
                }
            }
        case .publicExits:
            pageScroll {
                pageTitle("Providers", "globe")
                    .labelStyle(.titleOnly)
                Text("Experimental")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(state.exitNodeStatusText)
                    .font(.callout)
                    .foregroundStyle(state.exitNodeBlocked ? Color.red : Color.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityIdentifier("paid-exit-current-internet")
                paidRouteMarketSettings
            }
        case .sharing:
            pageScroll {
                pageTitle("Sharing", "antenna.radiowaves.left.and.right")
                shareInternetSettings
                if paidExitSellerAvailable {
                    paidExitSellerSettings
                }
            }
        case .wallet:
            pageScroll {
                pageTitle("Wallet", "creditcard.fill")
                paidRouteWalletSettings
                paidExitUsageSummary
            }
        case .settings:
            settingsPane
        }
    }

    func sidebarItemVisible(_ item: SidebarItem) -> Bool {
        switch item {
        case .publicExits, .wallet:
            return paidRouteMarketAvailable
        case .devices, .files, .internet, .sharing, .settings:
            return true
        }
    }

    func normalizeSidebarSelection() {
        if let selectedSidebarItem, !sidebarItemVisible(selectedSidebarItem) {
            self.selectedSidebarItem = .devices
        }
    }

    func pageScroll<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                content()
            }
            .padding(.horizontal, 28)
            .padding(.top, 28)
            .padding(.bottom, 32)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .id(visibleSidebarItem)
    }

    func pageTitle(_ title: String, _ systemImage: String) -> some View {
        Label(title, systemImage: systemImage)
            .font(.system(size: 24, weight: .semibold))
    }
}
