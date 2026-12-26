using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using NostrVpn.Windows.ViewModels;

namespace NostrVpn.Windows.Controls;

/// Everything that belongs to a network as a whole: its name and ID, DNS, access
/// rules, shared networks and the other saved networks. Most people never need
/// these, so they live one level below Devices.
public partial class NetworkControlsSection : UserControl
{
    public NetworkControlsSection()
    {
        InitializeComponent();
    }

    private AppViewModel? ViewModel => DataContext as AppViewModel;

    private async void RemoveNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string networkId }
            || ViewModel is not { } vm || Window.GetWindow(this) is not { } window) return;
        var name = vm.State.Networks.FirstOrDefault(network => network.Id == networkId)?.Name;
        var result = MessageBox.Show(
            window,
            "This deletes the network from this device.",
            $"Remove {(string.IsNullOrWhiteSpace(name) ? "this network" : name)}?",
            MessageBoxButton.OKCancel,
            MessageBoxImage.Warning,
            MessageBoxResult.Cancel);
        if (result == MessageBoxResult.OK)
            await vm.RemoveNetworkAsync(networkId);
    }

    private async void AcceptRoutes_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox && ViewModel is { } vm)
            await vm.SetAcceptRoutesAsync(checkBox.IsChecked == true);
    }

    private void AddDnsServer_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || ViewModel is not { } vm) return;
        var menu = new ContextMenu { PlacementTarget = button, Placement = PlacementMode.Bottom };
        foreach (var participant in vm.NetworkDnsCandidates)
        {
            // A plain string header would read "_" in a name as a shortcut key.
            var item = new MenuItem { Header = new TextBlock { Text = participant.DisplayName } };
            var npub = participant.Npub;
            item.Click += async (_, _) => await vm.AddNetworkDnsServerAsync(npub);
            menu.Items.Add(item);
        }
        menu.IsOpen = true;
    }

    private async void RemoveDnsServer_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string npub } && ViewModel is { } vm)
            await vm.RemoveNetworkDnsServerAsync(npub);
    }

    private async void DnsOverride_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox && ViewModel is { } vm)
            await vm.SetNetworkDnsOverrideAsync(checkBox.IsChecked == true);
    }

    private async void AddSplitDns_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { } vm)
            await vm.AddSplitDnsFromDraftAsync();
    }

    private async void RemoveSplitDns_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string domain } && ViewModel is { } vm)
            await vm.SetNetworkSplitDnsAsync(domain, new List<string>());
    }

    private async void SavePolicy_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { } vm)
            await vm.SaveNetworkPolicyAsync(vm.NetworkPolicyDraft);
    }

    private void UseExamplePolicy_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { ActiveNetwork: { } network } vm)
            vm.NetworkPolicyDraft = network.PolicyExampleToml;
    }

    private async void ClearPolicy_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || Window.GetWindow(this) is not { } window) return;
        var result = MessageBox.Show(
            window,
            "Every device will be able to connect to every other.",
            "Remove all access rules?",
            MessageBoxButton.OKCancel,
            MessageBoxImage.Warning,
            MessageBoxResult.Cancel);
        if (result == MessageBoxResult.OK)
            await vm.SaveNetworkPolicyAsync("");
    }
}
