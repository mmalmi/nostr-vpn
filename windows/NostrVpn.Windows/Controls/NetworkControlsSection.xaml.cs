using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using NostrVpn.Windows.ViewModels;

namespace NostrVpn.Windows.Controls;

public partial class NetworkControlsSection : UserControl
{
    public NetworkControlsSection()
    {
        InitializeComponent();
    }

    private AppViewModel? ViewModel => DataContext as AppViewModel;

    private async void AcceptRoutes_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox && ViewModel is { } vm)
            await vm.SetAcceptRoutesAsync(checkBox.IsChecked == true);
    }

    private async void DnsServer_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is ComboBox { IsDropDownOpen: true, SelectedValue: string npub } && ViewModel is { } vm)
        {
            if (npub != vm.SelectedNetworkDnsPrimaryNpub)
                await vm.SetNetworkDnsPrimaryAsync(npub);
        }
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

    private async void ClearPolicy_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { } vm)
        {
            vm.NetworkPolicyDraft = "";
            await vm.SaveNetworkPolicyAsync("");
        }
    }
}
