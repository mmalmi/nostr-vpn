using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;
using NostrVpn.Windows.Core;
using NostrVpn.Windows.ViewModels;

namespace NostrVpn.Windows.Controls;

/// Settings and the pages below it. What most people never touch stays one
/// level down, so Settings itself fits on one screen.
public partial class SettingsPages : UserControl
{
    public SettingsPages()
    {
        InitializeComponent();
    }

    private AppViewModel ViewModel => (AppViewModel)DataContext;

    private async void RelayEnabled_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox { Tag: NativeRelayState relay } checkBox)
        {
            await ViewModel.SetRelayEnabledAsync(relay, checkBox.IsChecked == true);
        }
    }

    private async void RemoveRelay_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: NativeRelayState relay })
        {
            await ViewModel.RemoveRelayAsync(relay);
        }
    }

    private async void Autoconnect_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetAutoconnectAsync(checkBox.IsChecked == true);
        }
    }

    private async void FipsHostTunnel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetFipsHostTunnelAsync(checkBox.IsChecked == true);
        }
    }

    private async void ConnectToNonRosterFipsPeers_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetConnectToNonRosterFipsPeersAsync(checkBox.IsChecked == true);
        }
    }

    private async void FipsNostrDiscoveryEnabled_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetFipsNostrDiscoveryEnabledAsync(checkBox.IsChecked == true);
        }
    }

    private async void FipsBootstrapEnabled_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetFipsBootstrapEnabledAsync(checkBox.IsChecked == true);
        }
    }

    private async void LaunchOnStartup_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetLaunchOnStartupAsync(checkBox.IsChecked == true);
        }
    }

    private async void CloseToTray_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox checkBox)
        {
            await ViewModel.SetCloseToTrayAsync(checkBox.IsChecked == true);
        }
    }

    private void OpenHyperlink_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        e.Handled = true;
    }
}
