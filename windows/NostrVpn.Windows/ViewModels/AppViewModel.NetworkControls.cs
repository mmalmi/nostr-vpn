using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using NostrVpn.Windows.Core;

namespace NostrVpn.Windows.ViewModels;

public sealed record NetworkDnsOption(string Npub, string Label);

public sealed partial class AppViewModel
{
    private string _participantCustomIpDraft = "";
    private string _participantRouteCidrDraft = "";
    private string _splitDnsDomainDraft = "";
    private string _splitDnsTargetsDraft = "";
    private string _networkPolicyDraft = "";
    private string _lastSyncedPolicyNetworkId = "";
    private string _lastSyncedPolicyToml = "";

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
        set => SetField(ref _networkPolicyDraft, value);
    }

    public bool HasNetworkDnsPrimary => ActiveNetwork?.DnsNodeNpubs.Count > 0;

    public bool CanAssignBackupDns => HasNetworkDnsPrimary
        && SelectedParticipant is { CanMakeBackupDns: true };

    public string SelectedNetworkDnsPrimaryNpub => ActiveNetwork?.DnsNodeNpubs.FirstOrDefault() ?? "";

    public List<NetworkDnsOption> NetworkDnsOptions
    {
        get
        {
            var options = new List<NetworkDnsOption> { new("", "Off") };
            if (ActiveNetwork is { } network)
            {
                options.AddRange(network.Participants.Select(participant =>
                    new NetworkDnsOption(participant.Npub, participant.DisplayName)));
            }
            return options;
        }
    }

    public string NetworkDnsHintText
    {
        get
        {
            var network = ActiveNetwork;
            if (network is null || network.DnsNodeNpubs.Count == 0)
            {
                return "";
            }
            if (!network.DnsOverride)
            {
                return "Selected, but not enforced. Devices keep using their local DNS.";
            }
            if (network.LocalIsDnsNode)
            {
                return "This device serves the network's DNS, so it keeps its own resolver settings.";
            }
            return "All DNS resolves through the selected server. If it goes offline, lookups fail instead of falling back.";
        }
    }

    public string NetworkPolicySummaryDisplay =>
        string.IsNullOrWhiteSpace(ActiveNetwork?.PolicySummaryText)
            ? "Allow all (no access rules)"
            : ActiveNetwork!.PolicySummaryText;

    private void SyncNetworkControlsDrafts(NativeAppState state)
    {
        var network = state.Networks.FirstOrDefault(item => item.Id == _shownNetworkId)
            ?? state.Networks.FirstOrDefault(item => item.Enabled)
            ?? state.Networks.FirstOrDefault();
        if (network is null)
        {
            _networkPolicyDraft = "";
            _lastSyncedPolicyNetworkId = "";
            _lastSyncedPolicyToml = "";
            OnPropertyChanged(nameof(NetworkPolicyDraft));
        }
        else if (_lastSyncedPolicyNetworkId != network.Id || _networkPolicyDraft == _lastSyncedPolicyToml)
        {
            _networkPolicyDraft = network.PolicyToml;
            _lastSyncedPolicyNetworkId = network.Id;
            _lastSyncedPolicyToml = network.PolicyToml;
            OnPropertyChanged(nameof(NetworkPolicyDraft));
        }
        else
        {
            _lastSyncedPolicyToml = network.PolicyToml;
        }

        if (SelectedParticipant is { } participant)
        {
            ParticipantCustomIpDraft = participant.CustomTunnelIp;
        }
    }

    private void RaiseNetworkControlsChanged()
    {
        OnPropertyChanged(nameof(HasNetworkDnsPrimary));
        OnPropertyChanged(nameof(CanAssignBackupDns));
        OnPropertyChanged(nameof(SelectedNetworkDnsPrimaryNpub));
        OnPropertyChanged(nameof(NetworkDnsOptions));
        OnPropertyChanged(nameof(NetworkDnsHintText));
        OnPropertyChanged(nameof(NetworkPolicySummaryDisplay));
        if (SelectedParticipant is { } participant)
        {
            ParticipantCustomIpDraft = participant.CustomTunnelIp;
        }
    }

    public Task SetAcceptRoutesAsync(bool enabled)
    {
        return DispatchAsync(
            NativeActions.UpdateSettings(new SettingsPatch { AcceptRoutes = enabled }),
            "Saving routing option");
    }

    public Task SetParticipantTunnelAddressAsync(NativeParticipantState participant, string address)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true)
        {
            return Task.CompletedTask;
        }
        return DispatchAsync(
            NativeActions.SetParticipantTunnelAddress(network.Id, participant.Npub, address.Trim()),
            string.IsNullOrWhiteSpace(address) ? "Resetting VPN IP" : "Saving VPN IP");
    }

    public Task SetParticipantDnsRoleAsync(NativeParticipantState participant, string role)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true)
        {
            return Task.CompletedTask;
        }
        var next = network.DnsNodeNpubs.Where(item => item != participant.Npub).ToList();
        switch (role)
        {
            case "primary":
                next.Insert(0, participant.Npub);
                break;
            case "backup":
                next.Add(participant.Npub);
                break;
        }
        var nextOverride = next.Count > 0 && network.DnsOverride;
        return DispatchAsync(
            NativeActions.SetNetworkDns(network.Id, next, nextOverride),
            "Saving network DNS");
    }

    public Task SetNetworkDnsPrimaryAsync(string npub)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true)
        {
            return Task.CompletedTask;
        }
        if (string.IsNullOrWhiteSpace(npub))
        {
            return DispatchAsync(
                NativeActions.SetNetworkDns(network.Id, [], false),
                "Saving network DNS");
        }
        var next = new List<string> { npub };
        next.AddRange(network.DnsNodeNpubs.Where(item => item != npub));
        return DispatchAsync(
            NativeActions.SetNetworkDns(network.Id, next, network.DnsOverride),
            "Saving network DNS");
    }

    public Task SetNetworkDnsOverrideAsync(bool enabled)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true || network.DnsNodeNpubs.Count == 0)
        {
            return Task.CompletedTask;
        }
        return DispatchAsync(
            NativeActions.SetNetworkDns(network.Id, network.DnsNodeNpubs, enabled),
            "Saving network DNS");
    }

    public Task SetNetworkSplitDnsAsync(string domain, List<string> targets)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true || string.IsNullOrWhiteSpace(domain))
        {
            return Task.CompletedTask;
        }
        return DispatchAsync(
            NativeActions.SetNetworkSplitDns(network.Id, domain.Trim(), targets),
            targets.Count == 0 ? "Removing split DNS" : "Saving split DNS");
    }

    public Task AddSplitDnsFromDraftAsync()
    {
        var domain = SplitDnsDomainDraft.Trim();
        var targets = SplitDnsTargetsDraft
            .Split([',', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        if (string.IsNullOrWhiteSpace(domain) || targets.Count == 0)
        {
            return Task.CompletedTask;
        }
        SplitDnsDomainDraft = "";
        SplitDnsTargetsDraft = "";
        return SetNetworkSplitDnsAsync(domain, targets);
    }

    public Task SetNetworkApprovedRouteAsync(NativeParticipantState participant, string cidr, bool approved)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true || string.IsNullOrWhiteSpace(cidr))
        {
            return Task.CompletedTask;
        }
        return DispatchAsync(
            NativeActions.SetNetworkApprovedRoute(network.Id, participant.Npub, cidr.Trim(), approved),
            approved ? "Approving subnet route" : "Removing subnet route");
    }

    public Task SaveNetworkPolicyAsync(string policyToml)
    {
        var network = ActiveNetwork;
        if (network?.LocalIsAdmin != true)
        {
            return Task.CompletedTask;
        }
        return DispatchAsync(
            NativeActions.SetNetworkPolicyToml(network.Id, policyToml),
            string.IsNullOrWhiteSpace(policyToml) ? "Clearing access rules" : "Saving access rules");
    }
}
