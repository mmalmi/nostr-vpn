using System.Windows;
using System.Windows.Controls;
using NostrVpn.Windows.ViewModels;

namespace NostrVpn.Windows.Controls;

public partial class DeviceNetworkControls : UserControl
{
    public DeviceNetworkControls()
    {
        InitializeComponent();
    }

    private AppViewModel? ViewModel => DataContext as AppViewModel;

    private async void SaveCustomIp_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetParticipantTunnelAddressAsync(participant, vm.ParticipantCustomIpDraft);
    }

    private async void ResetCustomIp_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetParticipantTunnelAddressAsync(participant, "");
    }

    private async void MakePrimaryDns_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetParticipantDnsRoleAsync(participant, "primary");
    }

    private async void MakeBackupDns_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetParticipantDnsRoleAsync(participant, "backup");
    }

    private async void RemoveDns_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetParticipantDnsRoleAsync(participant, "none");
    }

    private async void RemoveRoute_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string cidr } && ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetNetworkApprovedRouteAsync(participant, cidr, false);
    }

    private async void ApproveAdvertisedRoute_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string cidr } && ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetNetworkApprovedRouteAsync(participant, cidr, true);
    }

    private async void ApproveDraftRoute_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm && !string.IsNullOrWhiteSpace(vm.ParticipantRouteCidrDraft))
        {
            var cidr = vm.ParticipantRouteCidrDraft.Trim();
            vm.ParticipantRouteCidrDraft = "";
            await vm.SetNetworkApprovedRouteAsync(participant, cidr, true);
        }
    }
}
