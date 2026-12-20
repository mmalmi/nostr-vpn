import AppKit
import SwiftUI

// Run in a test .app bundle. AppManager registers notification actions on launch.
@main
struct NetworkSelectionTests {
    @MainActor static func main() throws {
        NSApplication.shared.setActivationPolicy(.prohibited)
        // A fixture manager has no app, so it silently drops even an erroneous
        // activation. Use an isolated app with no access to the installed CLI.
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        setenv("NVPN_APP_DATA_DIR", directory.path, 1)
        setenv("NVPN_CLI_PATH", directory.appendingPathComponent("no-cli").path, 1)
        unsetenv("NVPN_MACOS_FIXTURE_MODE")
        let manager = AppManager()
        precondition(manager.app != nil)
        manager.state = AppManager.screenshotFixtureState()
        let active = manager.state.networks[0]
        var saved = active
        saved.id = "saved"
        saved.name = "Work"
        saved.enabled = false
        manager.state.networks.append(saved)

        let root = RootView(manager: manager)
        root.headerNetworkSelection.wrappedValue = saved.id
        precondition(!manager.actionInFlight, "Browsing a network must not dispatch an activation")
        let preview = RootView(manager: manager, shownNetworkId: saved.id)
        precondition(preview.shownNetwork?.id == saved.id && preview.activeNetwork?.id == active.id)
        precondition(preview.deviceAvailabilityText(saved).hasPrefix("Inactive"))
        preview.activateNetwork(saved)
        precondition(manager.actionInFlight, "Only Activate should dispatch the switch")
        let deadline = Date().addingTimeInterval(3)
        while manager.actionInFlight && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        precondition(!manager.actionInFlight)
        print("Network preview and explicit activation passed")
    }
}
