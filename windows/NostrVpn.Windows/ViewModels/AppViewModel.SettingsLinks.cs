using System.Collections.Generic;
using System.Linq;
using System.Windows.Input;

namespace NostrVpn.Windows.ViewModels;

/// A row in Settings that opens a page below it.
public sealed record SettingsLink(
    AppPage Page, string Title, string Detail = "", string Status = "", bool Attention = false, string NetworkId = "")
{
    public string AutomationId => NetworkId.Length > 0 ? $"SettingsNetwork-{NetworkId}" : $"Settings{Page}";
}

public sealed partial class AppViewModel
{
    private List<SettingsLink>? _settingsNetworkLinks;
    private List<SettingsLink>? _settingsAppLinks;
    private ICommand? _backToSettingsCommand;

    public List<SettingsLink> SettingsNetworkLinks => _settingsNetworkLinks ?? [];

    public List<SettingsLink> SettingsAppLinks => _settingsAppLinks ?? [];

    public string SettingsNetworksTitle => SettingsNetworkLinks.Count == 1 ? "Network" : "Networks";

    /// Alt+Left leaves a page below Settings, like the button at its top.
    public ICommand BackToSettingsCommand => _backToSettingsCommand ??= new RelayCommand(
        _ => Page = AppPage.Settings,
        _ => Page is AppPage.NetworkSettings or AppPage.Updates or AppPage.Diagnostics or AppPage.Advanced);

    public void OpenSettingsLink(SettingsLink? link)
    {
        if (link is null)
        {
            return;
        }
        if (link.NetworkId.Length > 0)
        {
            SelectShownNetwork(link.NetworkId);
        }
        Page = link.Page;
    }

    /// Replaces rows only when they change: a refresh would otherwise take the
    /// keyboard focus away from the row someone is on.
    private void RaiseSettingsLinksChanged()
    {
        var networks = State.Networks.Select(network => new SettingsLink(
            AppPage.NetworkSettings,
            DisplayNetworkName(network),
            "DNS, access rules and shared networks",
            !network.Enabled ? "Inactive" : network.DnsBlocked ? "DNS problem" : "",
            network.Enabled && network.DnsBlocked,
            network.Id)).ToList();
        if (!networks.SequenceEqual(SettingsNetworkLinks))
        {
            _settingsNetworkLinks = networks;
            OnPropertyChanged(nameof(SettingsNetworkLinks));
            OnPropertyChanged(nameof(SettingsNetworksTitle));
        }

        var serviceMissing = State.ServiceSupported && !State.ServiceInstalled;
        var warnings = State.Health.Count;
        List<SettingsLink> app =
        [
            new(AppPage.Updates, "Updates and service",
                Status: UpdateAvailable ? "Update available" : serviceMissing ? "Service missing" : "Up to date",
                Attention: UpdateAvailable || serviceMissing),
            new(AppPage.Diagnostics, "Diagnostics",
                Status: warnings switch { 0 => "No warnings", 1 => "1 warning", _ => $"{warnings} warnings" },
                Attention: warnings > 0),
            new(AppPage.Advanced, "Advanced", "Relays, finding peers and public address"),
        ];
        if (!app.SequenceEqual(SettingsAppLinks))
        {
            _settingsAppLinks = app;
            OnPropertyChanged(nameof(SettingsAppLinks));
        }
    }
}
