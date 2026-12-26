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

    private async void RemoveSharedNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string cidr } && ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetNetworkApprovedRouteAsync(participant, cidr, false);
    }

    private async void AllowRequestedNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string cidr } && ViewModel is { SelectedParticipant: { } participant } vm)
            await vm.SetNetworkApprovedRouteAsync(participant, cidr, true);
    }

    private async void AllowDraftNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is { SelectedParticipant: { } participant } vm
            && await vm.SetNetworkApprovedRouteAsync(participant, vm.ParticipantRouteCidrDraft, true))
            vm.ParticipantRouteCidrDraft = "";
    }
}
