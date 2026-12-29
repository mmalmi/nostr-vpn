using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using NostrVpn.Windows.Controls;
using NostrVpn.Windows.Core;
using NostrVpn.Windows.ViewModels;

internal static class Program
{
    private const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
    private const string Participant = "participant";
    private static int _passed;

    [STAThread]
    private static void Main(string[] args)
    {
        var pending = Create(accepted: false);
        Complete(pending);
        Require(pending.Page == AppPage.Devices, "pending submission must reveal the roster");
        Require(pending.ParticipantInput == "" && pending.ParticipantAliasInput == "", "submitted draft clears");
        Require(pending.Notice == "", "pending participant must not claim acceptance");
        Require(pending.ActiveNetwork!.Participants[0].AcceptedRosterAutomationId == "", "pending row is not accepted");
        typeof(AppViewModel).GetProperty(nameof(AppViewModel.State))!
            .GetSetMethod(nonPublic: true)!.Invoke(pending, [State(accepted: true)]);
        Require(pending.Page == AppPage.Devices, "later snapshot keeps the roster visible");
        Require(pending.ActiveNetwork!.Participants[0].AcceptedRosterAutomationId == $"RosterParticipantAccepted-{Participant}",
            "later snapshot exposes the exact accepted row");
        Pass("pending submission then accepted snapshot");

        var immediate = Create(accepted: true);
        Complete(immediate);
        Require(immediate.Page == AppPage.Devices && immediate.Notice == "Device added", "immediate acceptance");
        Pass("immediate acceptance");

        var failed = Create(accepted: false);
        Complete(failed, added: false);
        Require(failed.Page == AppPage.AddDevice && failed.ParticipantInput == Participant
            && failed.ParticipantAliasInput == "alias" && failed.Notice == "", "failed submission preserves form");
        var timer = (DispatcherTimer)typeof(AppViewModel).GetField("_refreshTimer", Private)!.GetValue(failed)!;
        Require(timer.Interval == TimeSpan.FromSeconds(15), "failed submission does not start coordination refresh");
        Pass("failed submission");

        Preserve("navigation during dispatch", model => model.Page = AppPage.Settings);
        Preserve("network selection during dispatch", model => Set(model, "_shownNetworkId", "other-network"));
        Preserve("participant edit during dispatch", model => model.ParticipantInput = "different-participant");
        Preserve("alias edit during dispatch", model => model.ParticipantAliasInput = "different-alias");
        Console.WriteLine($"WINDOWS_JOIN_NAVIGATION_OK: {_passed} cases");

        new NostrVpn.Windows.App().InitializeComponent();
        var shots = args.Length > 0 ? args[0] : null;
        Settings(shots);
        NetworkSettings(shots);
        Console.WriteLine($"WINDOWS_NETWORK_OPTIONS_OK: {_passed} cases");

        UpdateSteps(shots);
        Console.WriteLine($"WINDOWS_UPDATE_STEPS_OK: {_passed} cases");
    }

    /// Settings lists every network and the pages below it, each with its status.
    private static void Settings(string? shots)
    {
        var model = Create(accepted: true);
        Set(model, "_nodeName", "laptop");
        model.Page = AppPage.Settings;
        Refresh(model, network => network.Name = "Home");
        Require(model.SettingsNetworksTitle == "Networks"
            && model.SettingsNetworkLinks.Select(link => (link.Title, link.Status)).SequenceEqual([("Home", ""), ("Cabin", "Inactive")]),
            "every network has its own row");
        Require(model.SettingsAppLinks.Select(link => link.Status).SequenceEqual(["Up to date", "No warnings", ""]),
            "nothing needs attention");
        Render(new SettingsPages { DataContext = model }, shots, "settings");
        var rows = model.SettingsNetworkLinks;
        Refresh(model, network => network.Name = "Home");
        Require(ReferenceEquals(rows, model.SettingsNetworkLinks), "a refresh without news keeps the rows and their focus");

        model.OpenSettingsLink(rows[1]);
        Require(model.Page == AppPage.NetworkSettings && model.ActiveNetwork!.Id == "other-network",
            "a network's row opens that network");
        foreach (var link in model.SettingsAppLinks)
        {
            model.OpenSettingsLink(link);
            Require(model.Page == link.Page, $"{link.Title} opens its own page");
            Render(new SettingsPages { DataContext = model }, shots, $"settings-{link.Page}");
            Require(model.BackToSettingsCommand.CanExecute(null), $"Alt+Left works on {link.Title}");
            model.BackToSettingsCommand.Execute(null);
            Require(model.Page == AppPage.Settings && !model.BackToSettingsCommand.CanExecute(null),
                "Alt+Left leads back to Settings and no further");
        }

        Refresh(model, network => network.DnsBlocked = true, state =>
        {
            state.ServiceSupported = true;
            state.Health.Add(new NativeHealthIssue { Severity = "warning", Summary = "No route" });
        });
        Require(model.SettingsNetworkLinks[0] is { Status: "DNS problem", Attention: true }
            && model.SettingsAppLinks[0] is { Status: "Service missing", Attention: true }
            && model.SettingsAppLinks[1] is { Status: "1 warning", Attention: true }, "problems show on the row that explains them");
        model.Page = AppPage.Settings;
        Render(new SettingsPages { DataContext = model }, shots, "settings-attention");
        Pass("settings pages");
    }

    /// DNS, access rules and shared networks stay quiet until they are in use,
    /// and a refresh never replaces what someone is still typing.
    private static void NetworkSettings(string? shots)
    {
        var model = Create(accepted: true);
        Refresh(model, network => network.PolicyExampleToml = "example");
        Require(model.ShowNetworkDns && !model.ShowNetworkDnsOverride && model.NetworkDnsServers.Count == 0
            && model.CanAddDnsServer && model.NetworkPolicySummaryDisplay == "Off" && model.ShowNetworkPolicyExample,
            "an admin starts with nothing in use");
        Render(new NetworkControlsSection { DataContext = model }, shots, "network-settings-unused");

        Refresh(model, network => network.LocalIsAdmin = false);
        Require(!model.ShowNetworkDns && !model.ShowAccessRules,
            "other people do not see options that are not in use");
        Render(new NetworkControlsSection { DataContext = model }, shots, "network-settings-member");
        Refresh(model, network =>
        {
            network.DnsBlocked = true;
            network.DnsOverride = true;
            network.DnsStatusText = "No DNS server is online";
        });
        Require(model.ShowNetworkDnsOverride && model.NetworkDnsHintText == "No DNS server is online"
            && model.ActiveNetwork!.ShowDnsWarning, "stuck lookups are explained and can be freed");
        Pass("network options follow what is in use");

        Set(model, "_selectedParticipantKey", Participant);
        Refresh(model, network => network.Participants[0].CustomTunnelIp = "10.44.0.5");
        Require(model.ParticipantCustomIpDraft == "10.44.0.5", "the saved IP is shown");
        model.ParticipantCustomIpDraft = "10.44.0.";
        model.NetworkPolicyDraft = "half a rule";
        Refresh(model, network => network.Participants[0].CustomTunnelIp = "10.44.0.5");
        Require(model.ParticipantCustomIpDraft == "10.44.0." && model.NetworkPolicyDraft == "half a rule"
            && model.CanSaveNetworkPolicy, "a refresh keeps unfinished edits");
        model.NetworkPolicyDraft = "";
        Pass("network option drafts survive a refresh");

        Refresh(model, network =>
        {
            network.Name = "Home";
            network.Participants[0].Alias = "server";
            network.Participants[0].AdvertisedRoutes = ["0.0.0.0/0", "192.168.10.0/24", "192.168.20.0/24"];
            network.Participants[0].ApprovedRoutes = ["192.168.10.0/24"];
            network.Participants.Add(new NativeParticipantState { Npub = "laptop", Alias = "laptop" });
            network.Participants.Add(new NativeParticipantState { Npub = "phone", Alias = "phone" });
            network.DnsNodeNpubs = [Participant, "laptop"];
            network.DnsOverride = true;
            network.SplitDnsRules.Add(new NativeSplitDnsRuleState { Domain = "corp.internal", DisplayTargets = "server" });
            network.PolicyEnabled = true;
            network.PolicySummaryText = "Restricted · 1 rule";
            network.PolicyToml = "[[grants]]\nsrc = \"*\"\ndst = \"*\"\nservices = [\"*\"]\n";
        });
        Require(model.NetworkDnsServers.Select(server => server.Role).SequenceEqual(["Primary", "Backup"])
            && model.NetworkDnsCandidates.Single().Npub == "phone", "servers are listed in order, once");
        Require(model.NetworkPolicyDraft == model.ActiveNetwork!.PolicyToml && !model.CanSaveNetworkPolicy,
            "saved rules load into the editor");
        model.NetworkNameDraft = "Home";
        model.NetworkMeshIdDraft = "1234-5678-9abc-def0";
        Render(new NetworkControlsSection { DataContext = model }, shots, "network-settings");
        Render(Expanded(new NetworkControlsSection { DataContext = model }), shots, "network-settings-open");
        Render(new DeviceNetworkControls { DataContext = model }, shots, "device-network");
        Render(Expanded(new DeviceNetworkControls { DataContext = model }), shots, "device-network-open");
        Pass("network options in use");
    }

    private static void Refresh(
        AppViewModel model, Action<NativeNetworkState> change, Action<NativeAppState>? changeState = null)
    {
        var state = State(accepted: true);
        change(state.Networks[0]);
        changeState?.Invoke(state);
        typeof(AppViewModel).GetProperty(nameof(AppViewModel.State))!
            .GetSetMethod(nonPublic: true)!.Invoke(model, [state]);
    }

    private static FrameworkElement Expanded(FrameworkElement view)
    {
        view.ApplyTemplate();
        foreach (var expander in Descendants(view).OfType<System.Windows.Controls.Expander>()) expander.IsExpanded = true;
        return view;
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root) =>
        LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>()
            .SelectMany(child => Descendants(child).Prepend(child));

    /// The banner renders each install step the core reports: progress while
    /// busy, then a plain failure with Retry and a fallback, or the result.
    private static void UpdateSteps(string? shots)
    {
        var model = Create(accepted: false);
        Set(model, "_updateAvailable", true);
        Set(model, "_updateVersion", "v4.1.22");
        Set(model, "_updateStatus", "");
        var dir = Path.Combine(Path.GetTempPath(), $"nvpn-update-steps-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var config = Path.Combine(dir, "config.toml");
        var marker = Path.Combine(dir, "update-pending.json");
        try
        {
            Show(model, AppCoreClient.DesktopUpdate("view", "4.1.19", config));
            Require(!model.UpdateView.Active && model.UpdatePrimaryVisible && model.UpdatePrimaryLabel == "Install"
                && model.UpdateAutoInstallVisible && model.UpdateStripeText.StartsWith("Update available: v4.1.22"),
                "an available update offers Install");
            Render(model, shots, "01-available");
            Pass("update available");

            // Views the core produced during a live install of v4.1.22.
            Show(model, Captured("""{"step":"fetching","active":true,"busy":true,"title":"Finding the update…","progress":null}"""));
            Require(model.UpdateStripeText == "Finding the update…" && model.UpdateProgressVisible
                && model.UpdateProgressIndeterminate && !model.UpdatePrimaryVisible && !model.UpdateAutoInstallVisible,
                "finding shows an indeterminate bar and no Install button");
            Render(model, shots, "02-finding");
            Show(model, Captured("""{"step":"downloading","active":true,"busy":true,"title":"Downloading v4.1.22… 55%","detail":"38 MB of 69 MB","progress":0.5462487078253117}"""));
            Require(model.UpdateStripeText == "Downloading v4.1.22… 55%" && !model.UpdateProgressIndeterminate
                && Math.Abs(model.UpdateProgressPercent - 54.62) < 0.01 && model.UpdateDetail == "38 MB of 69 MB",
                "downloading shows the percentage and a determinate bar");
            Render(model, shots, "03-downloading");
            Show(model, Captured("""{"step":"verifying","active":true,"busy":true,"title":"Checking the download…","progress":1.0}"""));
            Require(model.UpdateStripeText == "Checking the download…" && model.UpdateProgressPercent == 100, "verifying");
            Render(model, shots, "04-verifying");
            Pass("install progress steps");

            File.WriteAllText(marker, """{"version":"v4.1.22"}""");
            Show(model, AppCoreClient.DesktopUpdate("resume", "4.1.19", config));
            Require(model.UpdateFailed && model.UpdateBannerVisible && !model.UpdateProgressVisible
                && model.UpdateDismissVisible
                && model.UpdateStripeText == "The update to v4.1.22 didn't finish."
                && model.UpdatePrimaryVisible && model.UpdatePrimaryLabel == "Retry"
                && model.UpdateSecondaryVisible && model.UpdateSecondaryLabel == "Download page",
                "an unfinished install says so and offers Retry and the download page");
            Require(model.UpdateSettingsText == "The update to v4.1.22 didn't finish.", "Settings repeats the failure");
            Render(model, shots, "05-did-not-finish");
            Pass("failure with Retry");

            Set(model, "_updateAvailable", false);
            File.WriteAllText(marker, """{"version":"v4.1.22"}""");
            Show(model, AppCoreClient.DesktopUpdate("resume", "4.1.22", config));
            Require(model.UpdateBannerVisible && model.UpdateStripeText == "Updated to v4.1.22"
                && model.UpdateDismissVisible && model.UpdateView.AutoDismissMs == 20_000
                && !model.UpdatePrimaryVisible && !File.Exists(marker), "a finished install reports the new version once");
            Render(model, shots, "06-updated");
            Pass("update result after restart");

            Show(model, AppCoreClient.DesktopUpdate("dismiss", "4.1.22", config));
            Require(!model.UpdateBannerVisible && !model.UpdateDismissVisible && !model.UpdateView.Active,
                "dismissing the update notice hides the banner");
            Pass("dismiss update notice");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static DesktopUpdateView Captured(string json) =>
        JsonSerializer.Deserialize<DesktopUpdateView>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;

    private static void Show(AppViewModel model, DesktopUpdateView view) =>
        typeof(AppViewModel).GetProperty(nameof(AppViewModel.UpdateView))!.GetSetMethod(nonPublic: true)!.Invoke(model, [view]);

    private static void Render(AppViewModel model, string? shots, string name) =>
        Render(new UpdateBanner { DataContext = model }, shots, name);

    private static void Render(FrameworkElement view, string? shots, string name)
    {
        if (shots is null)
        {
            return;
        }
        view.Width = 920;
        view.Measure(new Size(920, double.PositiveInfinity));
        view.Arrange(new Rect(new Size(920, view.DesiredSize.Height)));
        view.UpdateLayout();
        var bitmap = new RenderTargetBitmap(920, Math.Max(1, (int)Math.Ceiling(view.ActualHeight)), 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(view);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(shots);
        using var file = File.Create(Path.Combine(shots, $"{name}.png"));
        encoder.Save(file);
    }

    private static NativeAppState State(bool accepted)
    {
        var state = new NativeAppState();
        var network = new NativeNetworkState { Id = "network", Enabled = true, LocalIsAdmin = true };
        network.Participants.Add(new NativeParticipantState { Npub = Participant, RosterAccepted = accepted });
        state.Networks.Add(network);
        state.Networks.Add(new NativeNetworkState { Id = "other-network", Name = "Cabin", LocalIsAdmin = true });
        return state;
    }

    private static AppViewModel Create(bool accepted)
    {
        // Exercise the real view model without starting its native core, timers,
        // update checks, or user startup-registration side effects.
        var model = (AppViewModel)RuntimeHelpers.GetUninitializedObject(typeof(AppViewModel));
        Set(model, "_refreshTimer", new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) });
        Set(model, "_state", State(accepted));
        Set(model, "_page", AppPage.AddDevice);
        Set(model, "_shownNetworkId", "network");
        Set(model, "_participantInput", Participant);
        Set(model, "_participantAliasInput", "alias");
        Set(model, "_notice", "");
        return model;
    }

    private static void Complete(AppViewModel model, bool added = true) => typeof(AppViewModel)
        .GetMethod("CompleteParticipantSubmission", Private)!.Invoke(model, [added, "network", Participant, "alias"]);

    private static void Preserve(string label, Action<AppViewModel> change)
    {
        var model = Create(accepted: true);
        change(model);
        var before = (model.Page, model.ActiveNetwork!.Id, model.ParticipantInput, model.ParticipantAliasInput, model.Notice);
        Complete(model);
        Require(before == (model.Page, model.ActiveNetwork!.Id, model.ParticipantInput, model.ParticipantAliasInput, model.Notice), label);
        Pass(label);
    }

    private static void Set(AppViewModel model, string field, object value) =>
        typeof(AppViewModel).GetField(field, Private)!.SetValue(model, value);

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Pass(string label)
    {
        _passed++;
        Console.WriteLine($"PASS: {label}");
    }
}
