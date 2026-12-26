using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using NostrVpn.Windows.Core;

namespace NostrVpn.Windows.ViewModels;

public sealed record NetworkDnsServer(string Npub, string Name, string Role);

public sealed partial class AppViewModel
{
    private string _participantCustomIpDraft = "";
    private string _participantRouteCidrDraft = "";
    private string _splitDnsDomainDraft = "";
    private string _splitDnsTargetsDraft = "";
    private string _networkPolicyDraft = "";
    private string _lastSyncedPolicyNetworkId = "";
    private string _lastSyncedPolicyToml = "";
    private string _lastSyncedIpKey = "";
    private string _lastSyncedIp = "";

    public string ParticipantCustomIpDraft
    {
        get => _participantCustomIpDraft;
        set => SetField(ref _participantCustomIpDraft, value);
    }

    public string ParticipantRouteCidrDraft
    {
        get => _participantRouteCidrDraft;
        set => SetField(ref _participantRouteCidrDraft, value);
    }

    public string SplitDnsDomainDraft
    {
        get => _splitDnsDomainDraft;
        set => SetField(ref _splitDnsDomainDraft, value);
    }

    public string SplitDnsTargetsDraft
    {
        get => _splitDnsTargetsDraft;
        set => SetField(ref _splitDnsTargetsDraft, value);
    }

    public string NetworkPolicyDraft
    {
        get => _networkPolicyDraft;
        set
        {
            SetField(ref _networkPolicyDraft, value);
            OnPropertyChanged(nameof(CanSaveNetworkPolicy));
            OnPropertyChanged(nameof(ShowNetworkPolicyExample));
        }
    }

    public string NetworkOptionsSubtitle => ActiveNetwork?.LocalIsAdmin == false
        ? $"{ActiveNetworkName} · Only admins can change DNS and access rules"
        : ActiveNetworkName;

    public List<NativeNetworkState> SavedNetworks => State.Networks
        .Where(network => !network.Enabled && network.Id != ActiveNetwork?.Id).ToList();

    public bool ShowSavedNetworks => SavedNetworks.Count > 0;

    public string SavedNetworksTitle => $"Saved networks ({SavedNetworks.Count})";

    public bool ShowNetworkDns => ActiveNetwork is { } network
        && (network.LocalIsAdmin || network.DnsNodeNpubs.Count > 0
            || network.DnsOverride || network.SplitDnsRules.Count > 0);

    public bool ShowNetworkDnsOverride => ActiveNetwork is { } network
        && (network.DnsNodeNpubs.Count > 0 || network.DnsOverride);

    public bool ShowDomainDns => ActiveNetwork is { } network
        && (network.LocalIsAdmin || network.SplitDnsRules.Count > 0);

    public string DomainDnsTitle => ActiveNetwork is { SplitDnsRules.Count: > 0 } network
        ? $"DNS by domain ({network.SplitDnsRules.Count})"
        : "DNS by domain";

    public List<NativeParticipantState> NetworkDnsCandidates => ActiveNetwork is { } network
        ? network.Participants.Where(item => !network.DnsNodeNpubs.Contains(item.Npub)).ToList()
        : [];

    public bool CanAddDnsServer => ActiveNetwork?.LocalIsAdmin == true && NetworkDnsCandidates.Count > 0;

    public List<NetworkDnsServer> NetworkDnsServers => ActiveNetwork is { } network
        ? network.DnsNodeNpubs.Select((npub, index) => new NetworkDnsServer(
            npub,
            network.Participants.FirstOrDefault(item => item.Npub == npub)?.DisplayName ?? npub,
            index == 0 ? "Primary" : "Backup")).ToList()
        : [];

    public string NetworkDnsHintText => ActiveNetwork switch
    {
        null => "",
        { DnsBlocked: true } network => network.DnsStatusText,
        { DnsNodeNpubs.Count: 0 } => "Let your own devices answer DNS lookups for this network.",
        { DnsOverride: false } => "Not in use yet. Devices keep their own DNS settings.",
        { LocalIsDnsNode: true } => "This device is a DNS server, so it keeps its own DNS settings.",
        _ => "Every device looks up names here. If no server is online, lookups stop.",
    };

    public bool ShowAccessRules => ActiveNetwork is { } network && (network.LocalIsAdmin || network.PolicyEnabled);

    public string NetworkPolicySummaryDisplay => ActiveNetwork is { PolicyEnabled: true } network
        ? network.PolicySummaryText
        : "Off";

    public string NetworkPolicyHintText => ActiveNetwork?.PolicyEnabled == true
        ? "Devices can only make the connections these rules allow."
        : "Every device can connect to every other. Add rules to limit that.";

    public bool CanSaveNetworkPolicy => ActiveNetwork is { } network
        && WithPlainLineEnds(NetworkPolicyDraft) != WithPlainLineEnds(network.PolicyToml);

    public bool ShowNetworkPolicyExample => string.IsNullOrEmpty(NetworkPolicyDraft)
        && !string.IsNullOrEmpty(ActiveNetwork?.PolicyExampleToml);

    // Text boxes insert Windows line ends; saved rules have plain ones.
    private static string WithPlainLineEnds(string? text) => (text ?? "").Replace("\r\n", "\n");

    /// Follows saved values, but never replaces what someone is still typing.
    private void SyncNetworkControlsDrafts()
    {
        var network = ActiveNetwork;
        var networkId = network?.Id ?? "";
        var policy = network?.PolicyToml ?? "";
        if (networkId != _lastSyncedPolicyNetworkId
            || WithPlainLineEnds(NetworkPolicyDraft) == WithPlainLineEnds(_lastSyncedPolicyToml))
        {
            NetworkPolicyDraft = policy;
        }
        _lastSyncedPolicyNetworkId = networkId;
        _lastSyncedPolicyToml = policy;

        var participant = SelectedParticipant;
        var ipKey = $"{networkId}/{participant?.Npub}";
        var ip = participant?.CustomTunnelIp ?? "";
        if (ipKey != _lastSyncedIpKey)
        {
            ParticipantRouteCidrDraft = "";
        }
        if (ipKey != _lastSyncedIpKey || ParticipantCustomIpDraft == _lastSyncedIp)
        {
            ParticipantCustomIpDraft = ip;
        }
        _lastSyncedIpKey = ipKey;
        _lastSyncedIp = ip;
    }

    private void RaiseNetworkControlsChanged()
    {
        SyncNetworkControlsDrafts();
        OnPropertyChanged(nameof(NetworkOptionsSubtitle));
        OnPropertyChanged(nameof(SavedNetworks));
        OnPropertyChanged(nameof(ShowSavedNetworks));
        OnPropertyChanged(nameof(SavedNetworksTitle));
        OnPropertyChanged(nameof(ShowNetworkDns));
        OnPropertyChanged(nameof(ShowNetworkDnsOverride));
        OnPropertyChanged(nameof(ShowDomainDns));
        OnPropertyChanged(nameof(DomainDnsTitle));
        OnPropertyChanged(nameof(CanAddDnsServer));
        OnPropertyChanged(nameof(NetworkDnsServers));
        OnPropertyChanged(nameof(NetworkDnsHintText));
        OnPropertyChanged(nameof(ShowAccessRules));
        OnPropertyChanged(nameof(NetworkPolicySummaryDisplay));
        OnPropertyChanged(nameof(NetworkPolicyHintText));
        OnPropertyChanged(nameof(CanSaveNetworkPolicy));
        OnPropertyChanged(nameof(ShowNetworkPolicyExample));
    }

    public Task SetAcceptRoutesAsync(bool enabled) => DispatchAsync(
        NativeActions.UpdateSettings(new SettingsPatch { AcceptRoutes = enabled }),
        "Saving shared networks");

    public Task SetParticipantTunnelAddressAsync(NativeParticipantState participant, string address) =>
        DispatchAsAdminAsync(
            network => NativeActions.SetParticipantTunnelAddress(network.Id, participant.Npub, address.Trim()),
            "Saving VPN IP");

    public Task AddNetworkDnsServerAsync(string npub) => DispatchAsAdminAsync(
        network => NativeActions.SetNetworkDns(
            network.Id,
            network.DnsNodeNpubs.Where(item => item != npub).Append(npub).ToList(),
            network.DnsOverride),
        "Saving network DNS");

    public Task RemoveNetworkDnsServerAsync(string npub) => DispatchAsAdminAsync(
        network =>
        {
            var next = network.DnsNodeNpubs.Where(item => item != npub).ToList();
            return NativeActions.SetNetworkDns(network.Id, next, next.Count > 0 && network.DnsOverride);
        },
        "Saving network DNS");

    public Task SetNetworkDnsOverrideAsync(bool enabled) => DispatchAsAdminAsync(
        network => NativeActions.SetNetworkDns(network.Id, network.DnsNodeNpubs, enabled),
        "Saving network DNS");

    public Task<bool> SetNetworkSplitDnsAsync(string domain, List<string> targets) => DispatchAsAdminAsync(
        network => NativeActions.SetNetworkSplitDns(network.Id, domain.Trim(), targets),
        "Saving DNS by domain");

    public async Task AddSplitDnsFromDraftAsync()
    {
        var domain = SplitDnsDomainDraft.Trim();
        var targets = SplitDnsTargetsDraft
            .Split([',', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        if (domain.Length > 0 && targets.Count > 0 && await SetNetworkSplitDnsAsync(domain, targets))
        {
            SplitDnsDomainDraft = "";
            SplitDnsTargetsDraft = "";
        }
    }

    public Task<bool> SetNetworkApprovedRouteAsync(NativeParticipantState participant, string cidr, bool approved) =>
        string.IsNullOrWhiteSpace(cidr)
            ? Task.FromResult(false)
            : DispatchAsAdminAsync(
                network => NativeActions.SetNetworkApprovedRoute(network.Id, participant.Npub, cidr.Trim(), approved),
                "Saving shared networks");

    public async Task SaveNetworkPolicyAsync(string policyToml)
    {
        if (await DispatchAsAdminAsync(
            network => NativeActions.SetNetworkPolicyToml(network.Id, WithPlainLineEnds(policyToml)),
            "Saving access rules"))
        {
            NetworkPolicyDraft = ActiveNetwork?.PolicyToml ?? "";
        }
    }

    private Task<bool> DispatchAsAdminAsync(Func<NativeNetworkState, string> action, string status) =>
        ActiveNetwork is { LocalIsAdmin: true } network
            ? DispatchAsync(action(network), status)
            : Task.FromResult(false);
}
