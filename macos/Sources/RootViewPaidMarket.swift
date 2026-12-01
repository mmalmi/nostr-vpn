import AppKit
import CoreImage
import SwiftUI

extension RootView {
    func paidExitRatingButtons(seller: String, rating: Int64) -> some View {
        HStack(spacing: 8) {
            Button { manager.ratePaidExit(seller, rating: rating > 0 ? 0 : 1) } label: {
                Image(systemName: "hand.thumbsup.fill")
                    .foregroundStyle(rating > 0 ? Color.green : Color.secondary)
            }
            .help(rating > 0 ? "Clear your public rating" : "Publish a positive rating")
            .accessibilityLabel("Recommend provider")
            .accessibilityIdentifier("paid-exit-thumbs-up")
            Button { manager.ratePaidExit(seller, rating: rating < 0 ? 0 : -1) } label: {
                Image(systemName: "hand.thumbsdown.fill")
                    .foregroundStyle(rating < 0 ? Color.red : Color.secondary)
            }
            .help(rating < 0 ? "Clear your public rating" : "Publish a negative rating and stop using this provider")
            .accessibilityLabel("Avoid provider")
            .accessibilityIdentifier("paid-exit-thumbs-down")
        }
        .buttonStyle(.borderless)
        .disabled(manager.actionInFlight)
    }

    var paidRouteMarketSettings: some View {
        let market = state.paidRouteMarket
        let visibleSessions = paidRouteVisibleSessions(market.sessions)
        return VStack(alignment: .leading, spacing: 14) {
            paidRouteOfferDiscoverySection(market)
            if market.supported && (!visibleSessions.isEmpty || !market.lastPaymentAction.kind.isEmpty) {
                paidRouteActiveSessionSection(market, sessions: visibleSessions)
            }
        }
    }

    func paidRouteActiveSessionSection(
        _ market: NativePaidRouteMarketState,
        sessions: [NativePaidRouteSessionState]
    ) -> some View {
        surface {
            HStack(spacing: 12) {
                sectionHeader("Connections", systemImage: "bolt.horizontal.circle.fill")
                Spacer(minLength: 16)
                if paidRouteHasStreamablePayments(market.sessions) {
                    Button("Pay due usage") { manager.streamPaidRoutePayments() }
                        .controlSize(.small)
                        .disabled(manager.actionInFlight)
                }
                if paidRouteActivityCanClear(market) {
                    Button {
                        paidRouteHistoryClearedBeforeUnix = Date().timeIntervalSince1970
                        manager.clearPaidRouteActivity()
                    } label: {
                        Label("Clear", systemImage: "trash")
                    }
                    .controlSize(.small)
                    .disabled(manager.actionInFlight)
                    .help("Clear past connection activity from this view")
                    .accessibilityIdentifier("paid-exit-clear-activity")
                }
            }
            ScrollView(.vertical) {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(sessions, id: \.sessionId) { session in
                        paidRouteSessionRow(session)
                    }
                    paidRoutePaymentActionResult(market.lastPaymentAction)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 340)
            .accessibilityIdentifier("paid-exit-activity-log")
        }
    }

    func paidRouteVisibleSessions(
        _ sessions: [NativePaidRouteSessionState]
    ) -> [NativePaidRouteSessionState] {
        sessions.filter { session in
            !["closed", "expired", "failed"].contains(session.lifecycleStatus)
                || Double(session.updatedAtUnix) > paidRouteHistoryClearedBeforeUnix
        }
    }

    func paidRouteActivityCanClear(_ market: NativePaidRouteMarketState) -> Bool {
        !market.lastPaymentAction.kind.isEmpty
            || market.sessions.contains { session in
                ["closed", "expired", "failed"].contains(session.lifecycleStatus)
                    && Double(session.updatedAtUnix) > paidRouteHistoryClearedBeforeUnix
            }
    }

    func paidRouteOfferDiscoverySection(_ market: NativePaidRouteMarketState) -> some View {
        let visibleOffers = paidRouteVisibleOffers(market)
        let openingProvider =
            (manager.pendingPaidExitLink != nil && manager.pendingPaidExitLinkConfirmed)
                || manager.openingPaidExitLink != nil
        return surface {
            HStack(spacing: 12) {
                sectionHeader("Find Internet", systemImage: "cart.fill")
                Spacer(minLength: 16)
                Button {
                    manager.discoverPaidRouteOffers()
                } label: {
                    Label("Find", systemImage: "magnifyingglass")
                }
                .controlSize(.small)
                .disabled(manager.actionInFlight || !market.supported)
                .accessibilityIdentifier("paid-exit-discover")
            }

            if !market.statusText.isEmpty {
                Text(market.statusText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if !manager.actionError.isEmpty {
                Label(manager.actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    PaidExitProviderField(text: $manualPaidExitProvider) { provider in
                        manager.setManualPaidExitProvider(provider)
                    }
                        .accessibilityIdentifier("manual-paid-exit-provider")
                    Button("Paste") {
                        if let value = NSPasteboard.general.string(forType: .string) {
                            manualPaidExitProvider = value.trimmingCharacters(in: .whitespacesAndNewlines)
                            manager.setManualPaidExitProvider(manualPaidExitProvider)
                        }
                    }
                    .accessibilityIdentifier("paste-paid-exit-provider")
                    if !market.manualProviderLink.isEmpty {
                        Button("Clear") { manager.clearManualPaidExitProvider() }
                            .disabled(manager.actionInFlight)
                    }
                }
                .disabled(openingProvider)
                if openingProvider {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Opening provider…")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityIdentifier("opening-paid-exit-provider")
                } else if !market.manualProviderStatusText.isEmpty {
                    Text(market.manualProviderStatusText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if market.supported && !market.offers.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        label("Available")
                        Spacer(minLength: 8)
                        Picker("Country", selection: $paidRouteOfferCountryFilter) {
                            Text("Any country").tag("all")
                            ForEach(market.countryOptions, id: \.self) { country in
                                Text(country).tag(country)
                            }
                        }
                        .pickerStyle(.menu)
                        .controlSize(.small)
                        .help("Country")
                        Picker("Sort", selection: $paidRouteOfferSort) {
                            Text("Quality").tag("quality")
                            Text("Price").tag("price")
                            Text("Newest").tag("newest")
                        }
                        .pickerStyle(.segmented)
                        .controlSize(.small)
                        .frame(width: 210)
                    }
                    .onChange(of: paidRouteOfferCountryFilter) { _, _ in
                        applyPaidRouteMarketFilter()
                    }
                    .onChange(of: paidRouteOfferSort) { _, _ in
                        applyPaidRouteMarketFilter()
                    }
                    if visibleOffers.isEmpty {
                        Text("No matching offers")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(visibleOffers, id: \.key) { offer in
                            paidRouteOfferRow(offer)
                        }
                    }
                }
            }
        }
    }

    func paidRouteOfferRow(_ offer: NativePaidRouteOfferState) -> some View {
        let compatibleMint = offer.priceMsatPerGb == 0 || offer.acceptedMints.contains { accepted in
            state.paidRouteMarket.wallet.mints.contains { $0.url == accepted }
        }
        let expanded = Binding(
            get: { expandedPaidRouteOffers.contains(offer.key) },
            set: { isExpanded in
                if isExpanded { expandedPaidRouteOffers.insert(offer.key) }
                else { expandedPaidRouteOffers.remove(offer.key) }
            }
        )
        return VStack(alignment: .leading, spacing: 6) {
            DisclosureGroup(isExpanded: expanded) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(offer.statusText)
                    if offer.hasRating {
                        Text("Rating \(offer.ratingScore)").help("Ratings from you and people you trust")
                    }
                    let metricText = paidRouteMetricText(
                        fallbackText(
                            offer.qualityText,
                            paidRouteQualityText(
                                latencyMs: offer.latencyMs, jitterMs: offer.jitterMs,
                                packetLossPpm: offer.packetLossPpm)), offer.bandwidthText)
                    if !metricText.isEmpty { Text(metricText) }
                    Text(paidRouteIpText(ipv4: offer.ipv4, ipv6: offer.ipv6))
                    Text(offer.sellerNpub).textSelection(.enabled)
                    if compatibleMint { paidRouteAcceptedMints(offer) }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 4)
            } label: {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(offer.displayName)
                            .fontWeight(.medium)
                            .lineLimit(1)
                        Spacer(minLength: 12)
                        if offer.canRate {
                            paidExitRatingButtons(seller: offer.sellerNpub, rating: offer.personalRating)
                        }
                        Text(offer.priceText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        if state.internetSource == "paid_manual" && state.exitNode == offer.sellerNpub {
                            Label(
                                state.exitNodeActive ? "Active" : "Connecting",
                                systemImage: state.exitNodeActive ? "checkmark.circle.fill" : "clock.fill"
                            )
                            .font(.caption)
                            .foregroundStyle(state.exitNodeActive ? Color.green : Color.orange)
                        } else if paidRouteOfferHasBuyerChannel(offer) {
                            Label("Ready", systemImage: "checkmark.circle")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Button {
                                manager.buyPaidRouteOffer(offer)
                            } label: {
                                Label("Buy", systemImage: "cart.fill")
                            }
                            .controlSize(.small)
                            .disabled(manager.actionInFlight || !compatibleMint || offer.personalRating < 0)
                        }
                    }
                    HStack(spacing: 10) {
                        Text(paidRouteOfferTitle(offer))
                        if offer.networkClass != "unknown" && !offer.networkClass.isEmpty {
                            Text(offer.networkClass.capitalized)
                                .help("Network type is declared by the provider")
                        }
                        if offer.personalRating < 0 { Text("Avoided").foregroundStyle(.red) }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.leading, 6)
                .contentShape(Rectangle())
                .onTapGesture { expanded.wrappedValue.toggle() }
            }
            if !compatibleMint {
                paidRouteAcceptedMints(offer).padding(.leading, 20)
            }
        }
        .accessibilityIdentifier("paid-exit-offer-details-\(offer.key)")
    }

    func paidRouteAcceptedMints(_ offer: NativePaidRouteOfferState) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Accepted mints")
                .foregroundStyle(.secondary)
            ForEach(offer.acceptedMints, id: \.self) { mint in
                HStack(spacing: 8) {
                    Text(mint)
                        .textSelection(.enabled)
                        .lineLimit(2)
                        .help(mint)
                    Spacer(minLength: 8)
                    if state.paidRouteMarket.wallet.mints.contains(where: { $0.url == mint }) {
                        Label("Trusted", systemImage: "checkmark")
                    } else {
                        Button("Trust mint") { manager.addPaidRouteWalletMint(url: mint) }
                            .controlSize(.small)
                            .disabled(manager.actionInFlight)
                            .help("Allow this wallet to hold funds at \(mint)")
                    }
                }
            }
        }
        .font(.caption)
    }

    func paidRouteOfferHasBuyerChannel(_ offer: NativePaidRouteOfferState) -> Bool {
        state.paidRouteMarket.channels.contains { channel in
            channel.offerId == offer.offerId
                && channel.counterpartyNpub == offer.sellerNpub
                && channel.role == "buyer"
                && ["opening", "probing", "active", "paused"].contains(channel.status)
                && state.paidRouteMarket.sessions.contains { session in
                    session.channelId == channel.channelId && session.allowRouting
                }
        }
    }

    func paidRouteSessionIsSelected(_ session: NativePaidRouteSessionState) -> Bool {
        let seller = paidRouteSessionSellerNpub(session)
        guard !seller.isEmpty,
              ["paid_automatic", "paid_manual"].contains(state.internetSource),
              state.exitNode == seller
        else {
            return false
        }
        let nowUnix = UInt64(Date().timeIntervalSince1970)
        let current = state.paidRouteMarket.sessions.first { candidate in
            paidRouteSessionSellerNpub(candidate) == seller
                && ["opening", "probing", "active", "paused"].contains(candidate.lifecycleStatus)
                && (candidate.expiresAtUnix == 0 || candidate.expiresAtUnix > nowUnix)
        }
        return current?.sessionId == session.sessionId
    }

    func paidRouteSessionSellerNpub(_ session: NativePaidRouteSessionState) -> String {
        state.paidRouteMarket.channels.first { channel in
            channel.channelId == session.channelId && channel.role == "buyer"
        }?.counterpartyNpub ?? ""
    }

    func paidRouteMarketChannel(for session: NativePaidRouteSessionState) -> NativePaidRouteChannelState? {
        state.paidRouteMarket.channels.first { $0.channelId == session.channelId }
    }

    func paidRouteSessionLiveMetaText(
        _ session: NativePaidRouteSessionState,
        channel: NativePaidRouteChannelState?,
        counterpartyLabel: String
    ) -> String {
        var parts: [String] = []
        if let channel {
            if !channel.counterpartyNpub.isEmpty {
                parts.append("\(counterpartyLabel) \(paidRouteShortIdentifier(channel.counterpartyNpub))")
            }
            if !channel.status.isEmpty {
                parts.append("channel \(paidRoutePlainStatus(channel.status, fallback: channel.status).lowercased())")
            }
            if !channel.capacityText.isEmpty {
                parts.append("\(channel.capacityText) capacity")
            }
        } else if !session.channelId.isEmpty {
            parts.append("channel \(paidRouteShortIdentifier(session.channelId))")
        }
        if !session.accessState.isEmpty {
            parts.append(paidRouteAccessTitle(session.accessState, fallback: session.lifecycleStatus))
        }
        if session.updatedAtUnix > 0 {
            parts.append("updated \(paidRouteRelativePastText(session.updatedAtUnix))")
        }
        if session.expiresAtUnix > 0 {
            parts.append(paidRouteExpiryText(session.expiresAtUnix))
        }
        return parts.joined(separator: " · ")
    }

    func paidRouteSessionRow(_ session: NativePaidRouteSessionState) -> some View {
        let selected = paidRouteSessionIsSelected(session)
        let channel = paidRouteMarketChannel(for: session)
        let offer = state.paidRouteMarket.offers.first { $0.sellerNpub == session.sellerNpub }
        let country = session.observedCountryCode.isEmpty ? session.claimedCountryCode : session.observedCountryCode
        let location = Locale.current.localizedString(forRegionCode: country) ?? country
        let provider = offer?.displayName ?? paidRouteShortIdentifier(session.sellerNpub)
        let expanded = Binding(
            get: { expandedPaidRouteSessions.contains(session.sessionId) },
            set: { isExpanded in
                if isExpanded { expandedPaidRouteSessions.insert(session.sessionId) }
                else { expandedPaidRouteSessions.remove(session.sessionId) }
            }
        )
        return DisclosureGroup(isExpanded: expanded) {
            VStack(alignment: .leading, spacing: 8) {
                Text(fallbackText(session.amountDueText, "\(formatPaidRouteMsat(session.amountDueMsat)) due"))
                if session.unpaidMsat > 0 {
                    Text(fallbackText(session.unpaidText, "\(formatPaidRouteMsat(session.unpaidMsat)) behind"))
                }
                if !session.channelBalanceText.isEmpty { Text(session.channelBalanceText) }
                if !session.locationText.isEmpty {
                    Text(session.locationText)
                } else {
                    Text(
                        [
                            session.realizedExitIp, session.observedCountryCode,
                            paidRouteCountryClaimText(session) ?? "",
                        ].filter { !$0.isEmpty }.joined(separator: " · "))
                }
                Text(paidRouteSessionLiveMetaText(session, channel: channel, counterpartyLabel: "seller"))
                let metricText = paidRouteMetricText(
                    fallbackText(
                        session.qualityText,
                        paidRouteQualityText(
                            latencyMs: session.latencyMs, jitterMs: session.jitterMs,
                            packetLossPpm: session.packetLossPpm)), session.bandwidthText)
                if !metricText.isEmpty { Text(metricText) }
                if !session.settlementText.isEmpty { Text(session.settlementText) }
                HStack(spacing: 12) {
                    Button("Check connection quality") { manager.probePaidRouteSession(session) }
                        .disabled(manager.actionInFlight)
                    if !selected && paidRouteSessionCanCloseChannel(session) {
                        Button("Close and settle") { manager.closePaidRouteChannelFromWallet(session) }
                            .disabled(manager.actionInFlight)
                    }
                    if paidRouteSessionHasSendableEnvelope(session) {
                        Button("Send payment") {
                            manager.sendPaidRoutePaymentEnvelope(state.paidRouteMarket.lastPaymentAction.envelopeJson)
                        }
                        .disabled(manager.actionInFlight)
                    }
                }
                .controlSize(.small)
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 4)
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: session.allowRouting ? "checkmark.circle.fill" : "pause.circle.fill")
                        .foregroundStyle(session.allowRouting ? .green : .orange)
                    Text(provider.isEmpty ? "Provider" : provider).fontWeight(.medium)
                    Text(paidRouteBuyerSessionTitle(session, selected: selected))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 12)
                    if session.canRate {
                        paidExitRatingButtons(seller: session.sellerNpub, rating: session.personalRating)
                    }
                    if selected {
                        Button("Disconnect") { manager.selectDirectExit() }
                            .controlSize(.small)
                            .disabled(manager.actionInFlight)
                            .help("Stop using this seller")
                    } else {
                        Button("Connect") { manager.usePaidRouteSession(session) }
                            .controlSize(.small)
                            .disabled(
                                manager.actionInFlight || !paidRouteSessionCanConnect(session)
                                    || session.personalRating < 0)
                    }
                }
                HStack(spacing: 12) {
                    if !location.isEmpty { Text(location) }
                    if let offer { Text(offer.priceText) }
                    Text(fallbackText(session.usageText, paidRouteUsageText(session)))
                    Text(fallbackText(session.paidText, "\(formatPaidRouteMsat(session.paidMsat)) paid"))
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                if let channel, !channel.error.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(channel.error)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                if session.countryClaimStatus == "mismatch" {
                    Label(
                        "Provider location does not match its advertised country",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.caption).foregroundStyle(.orange)
                }
                if paidRouteSessionCanOpenChannel(session) {
                    Button("Add funds") { manager.openPaidRouteChannelFromWallet(session) }
                        .disabled(manager.actionInFlight || state.paidRouteMarket.wallet.defaultMint.isEmpty)
                }
                if paidRouteSessionCanSignPayment(session) {
                    Button("Pay due usage") { manager.signPaidRoutePaymentEnvelopeFromWallet(session) }
                        .disabled(manager.actionInFlight)
                }
            }
            .padding(.leading, 6)
            .contentShape(Rectangle())
            .onTapGesture { expanded.wrappedValue.toggle() }
        }
        .padding(.vertical, 4)
        .accessibilityIdentifier("paid-exit-session-details-\(session.sessionId)")
    }

    func paidRouteSessionCanOpenChannel(_ session: NativePaidRouteSessionState) -> Bool {
        !session.paymentChannelReady
            && ["free_probe", "grace", "suspended"].contains(session.accessState)
            && ["opening", "probing", "active", "paused"].contains(session.lifecycleStatus)
            && (session.expiresAtUnix == 0 || session.expiresAtUnix > UInt64(Date().timeIntervalSince1970))
    }

    func paidRouteSessionCanSignPayment(_ session: NativePaidRouteSessionState) -> Bool {
        session.paymentChannelReady
            && session.amountDueMsat > session.paidMsat
            && ["grace", "suspended"].contains(session.accessState)
            && ["probing", "active", "paused"].contains(session.lifecycleStatus)
    }

    func paidRouteSessionCanCloseChannel(_ session: NativePaidRouteSessionState) -> Bool {
        session.paymentChannelReady
            && !session.sessionId.isEmpty
            && ["closed", "expired"].contains(session.lifecycleStatus) == false
    }

    func paidRouteSessionCanConnect(_ session: NativePaidRouteSessionState) -> Bool {
        session.allowRouting
            || (session.lifecycleStatus == "failed" && session.paymentChannelReady)
    }

    func paidRouteHasStreamablePayments(_ sessions: [NativePaidRouteSessionState]) -> Bool {
        sessions.contains { paidRouteSessionCanSignPayment($0) }
    }

    func paidRouteSessionHasSendableEnvelope(_ session: NativePaidRouteSessionState) -> Bool {
        let action = state.paidRouteMarket.lastPaymentAction
        return ["create", "open_channel", "sign", "close"].contains(action.kind)
            && action.sessionId == session.sessionId
            && !action.envelopeJson.isEmpty
    }

    func paidRouteCountryClaimText(_ session: NativePaidRouteSessionState) -> String? {
        switch session.countryClaimStatus {
        case "match":
            return session.claimedCountryCode.isEmpty ? nil : "verified"
        case "mismatch":
            return session.claimedCountryCode.isEmpty ? "country mismatch" : "claimed \(session.claimedCountryCode)"
        default:
            return nil
        }
    }

    func paidRouteBuyerSessionTitle(_ session: NativePaidRouteSessionState, selected: Bool) -> String {
        switch session.lifecycleStatus {
        case "expired":
            return "Ended"
        case "closed":
            return "Closed"
        case "failed":
            return "Connection failed"
        default:
            break
        }
        if selected {
            if state.exitNodeActive {
                return "Connected"
            }
            if state.exitNodeBlocked {
                return "Unavailable"
            }
            return "Connecting"
        }
        if !session.titleText.isEmpty {
            return session.titleText
        }
        if session.allowRouting {
            return "Ready"
        }
        if session.unpaidMsat > 0 {
            return "Payment needed"
        }
        if !session.paymentChannelReady {
            return "Needs funds"
        }
        return paidRoutePlainStatus(session.statusText, fallback: session.lifecycleStatus)
    }

    func paidPublicExitSubtitle(_ session: NativePaidRouteSessionState) -> String {
        if !session.observedCountryCode.isEmpty && !session.realizedExitIp.isEmpty {
            return "\(session.observedCountryCode), \(session.realizedExitIp)"
        }
        if !session.statusText.isEmpty {
            return session.statusText
        }
        return "Paid internet seller"
    }

    func paidRouteOfferTitle(_ offer: NativePaidRouteOfferState) -> String {
        offer.countryCode.isEmpty ? "Unknown country"
            : Locale.current.localizedString(forRegionCode: offer.countryCode) ?? offer.countryCode
    }

    func paidRouteVisibleOffers(_ market: NativePaidRouteMarketState) -> [NativePaidRouteOfferState] {
        if market.hiddenOfferCount > 0 || !market.visibleOffers.isEmpty {
            return market.visibleOffers
        }
        return market.offers
    }

    func applyPaidRouteMarketFilter() {
        manager.setPaidRouteMarketFilter(
            countryCode: paidRouteOfferCountryFilter,
            sort: paidRouteOfferSort
        )
    }

    func paidRouteWalletActionTitle(_ kind: String) -> String {
        switch kind {
        case "topup": return "Top up"
        case "receive": return "Received"
        case "send": return "Token ready"
        case "withdraw": return "Withdrawn"
        case "refresh": return "Wallet refreshed"
        case "open_channel": return "Exit funded"
        case "close": return "Channel closed"
        default: return kind
        }
    }

    func paidRouteWalletActionIcon(_ kind: String) -> String {
        switch kind {
        case "topup": return "arrow.down.circle.fill"
        case "receive": return "tray.and.arrow.down.fill"
        case "send": return "paperplane.fill"
        case "withdraw": return "bolt.fill"
        case "open_channel": return "creditcard.fill"
        default: return "creditcard.fill"
        }
    }

    func paidRoutePaymentActionTitle(_ kind: String) -> String {
        switch kind {
        case "send": return "Payment sent"
        case "receive": return "Payment received"
        case "apply": return "Payment applied"
        case "create": return "Payment ready"
        case "open_channel": return "Exit funded"
        case "sign": return "Payment ready"
        case "close": return "Channel closed"
        case "collect": return "Collected"
        case "stream": return "Payments sent"
        case "probe": return "Quality checked"
        default:
            return kind.isEmpty ? "Payment" : kind.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    func paidRoutePaymentActionIcon(_ kind: String) -> String {
        switch kind {
        case "send": return "paperplane.fill"
        case "receive": return "tray.and.arrow.down.fill"
        case "apply": return "checkmark.seal.fill"
        case "create": return "doc.badge.plus"
        case "open_channel": return "creditcard.fill"
        case "sign": return "arrow.up.forward.circle.fill"
        case "close": return "checkmark.seal.fill"
        case "collect": return "checkmark.seal.fill"
        case "stream": return "arrow.up.right.circle.fill"
        case "probe": return "speedometer"
        default: return "creditcard.fill"
        }
    }

    func paidRouteIpText(ipv4: Bool, ipv6: Bool) -> String {
        switch (ipv4, ipv6) {
        case (true, true): return "IPv4/IPv6"
        case (true, false): return "IPv4"
        case (false, true): return "IPv6"
        default: return "IP unknown"
        }
    }

    func paidRouteQualityText(latencyMs: UInt32, jitterMs: UInt32, packetLossPpm: UInt32) -> String {
        if latencyMs == 0, jitterMs == 0, packetLossPpm == 0 {
            return "Quality unmeasured"
        }
        let lossPercent = Double(packetLossPpm) / 10_000.0
        return "\(latencyMs) ms · \(jitterMs) ms jitter · \(String(format: "%.2f", lossPercent))% loss"
    }

    func paidRouteMetricText(_ qualityText: String, _ bandwidthText: String) -> String {
        [qualityText, bandwidthText]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "Quality unmeasured" }
            .joined(separator: " · ")
    }

    func paidRouteSessionDetail(_ session: NativePaidRouteSessionState) -> String {
        if !session.detailText.isEmpty {
            return session.detailText
        }
        let access = paidRouteAccessTitle(session.accessState, fallback: session.lifecycleStatus)
        let used = paidRouteUsageText(session)
        return "\(access), \(used), \(formatPaidRouteMsat(session.amountDueMsat)) due"
    }

    func paidRouteUsageText(_ session: NativePaidRouteSessionState) -> String {
        if !session.usageText.isEmpty {
            return session.usageText
        }
        if session.bytes > 0 {
            return "\(formatBytes(session.bytes)) used"
        }
        if session.packets > 0 {
            return "\(session.packets) packets"
        }
        return "\(session.deliveredUnits) units"
    }

    func paidRouteAccessTitle(_ value: String, fallback: String) -> String {
        switch value {
        case "paid": return "Paid"
        case "free_probe": return "Free test"
        case "grace": return "Grace"
        case "suspended": return "Paused"
        default:
            return paidRoutePlainStatus(value, fallback: fallback)
        }
    }

    func paidRoutePlainStatus(_ value: String, fallback: String) -> String {
        let raw = value.isEmpty ? fallback : value
        switch raw {
        case "opening": return "Opening"
        case "probing": return "Checking quality"
        case "active": return "Active"
        case "paused": return "Paused"
        case "closed": return "Closed"
        case "session": return "Session"
        default:
            return raw
                .replacingOccurrences(of: "_", with: " ")
                .capitalized
        }
    }

    func formatPaidRouteMsat(_ msat: UInt64) -> String {
        if msat >= 1_000 {
            let sats = Double(msat) / 1_000.0
            return "\(String(format: "%.3f", sats)) sat"
        }
        return "\(msat) msat"
    }

    func fallbackText(_ value: String, _ fallback: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? fallback : value
    }

}

// AppKit's field editor consumes Paste before SwiftUI's onPasteCommand runs.
// Use its paste callback so ordinary typing and state refreshes never open a provider.
struct PaidExitProviderField: NSViewRepresentable {
    @Environment(\.isEnabled) private var isEnabled
    @Binding var text: String
    var open: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSTextField {
        let field = NSTextField()
        let cell = ProviderCell(textCell: "")
        cell.isScrollable = true
        cell.usesSingleLineMode = true
        cell.sendsActionOnEndEditing = false
        cell.editor.isFieldEditor = true
        cell.editor.didPaste = { [weak coordinator = context.coordinator] value in
            coordinator?.parent.text = value
            coordinator?.parent.open(value)
        }
        field.cell = cell
        field.placeholderString = "Provider npub or paid exit link"
        field.isEditable = true
        field.isSelectable = true
        field.isBezeled = true
        field.bezelStyle = .roundedBezel
        field.font = .systemFont(ofSize: NSFont.systemFontSize)
        field.delegate = context.coordinator
        field.target = context.coordinator
        field.action = #selector(Coordinator.submit(_:))
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        context.coordinator.parent = self
        if !isEnabled, field.currentEditor() != nil {
            field.window?.makeFirstResponder(nil)
        }
        field.isEnabled = isEnabled
        field.isEditable = isEnabled
        field.isSelectable = isEnabled
        if field.stringValue != text {
            field.stringValue = text
            field.currentEditor()?.string = text
        }
    }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: PaidExitProviderField
        init(_ parent: PaidExitProviderField) { self.parent = parent }
        func controlTextDidChange(_ notification: Notification) {
            guard let field = notification.object as? NSTextField else { return }
            parent.text = field.stringValue
        }
        @objc func submit(_ field: NSTextField) {
            guard field.isEnabled else { return }
            parent.open(field.stringValue)
        }
    }

    final class ProviderCell: NSTextFieldCell {
        let editor = ProviderEditor()
        override func fieldEditor(for controlView: NSView) -> NSTextView? { editor }
    }

    final class ProviderEditor: NSTextView {
        var didPaste: ((String) -> Void)?
        override func paste(_ sender: Any?) {
            super.paste(sender)
            didPaste?(string)
        }
    }
}
