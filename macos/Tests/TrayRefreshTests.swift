import AppKit
import Combine
import SwiftUI

@main
struct TrayRefreshTests {
    @MainActor static func main() {
        NSApplication.shared.setActivationPolicy(.accessory)
        NSApplication.shared.finishLaunching()
        let manager = AppManager()
        precondition(manager.fixtureMode && manager.state.closeToTrayOnClose)
        let delegate = AppDelegate()
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1100, height: 760),
            styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false
        )
        window.center()
        window.title = "Nostr VPN"
        window.contentView = NSHostingView(rootView: RootView(manager: manager))
        delegate.configure(manager: manager)
        waitUntil { manager.mainWindowVisible }
        window.performClose(nil)
        waitUntil { !manager.mainWindowVisible }

        var windowUpdates = 0
        let windowObserver = manager.objectWillChange.sink { windowUpdates += 1 }
        defer { withExtendedLifetime((windowObserver, delegate)) {} }

        for revision in 1...20 {
            var next = manager.state
            next.rev += 1
            next.exitNodeActive = false
            next.vpnStatus = "Refresh \(revision)"
            manager.state = next
        }
        waitUntil {
            NSApp.windows.compactMap(\.contentView).contains { hasStatus("Refresh 20", in: $0) }
        }
        precondition(windowUpdates == 0)
        delegate.showMainWindow()
        waitUntil { manager.mainWindowVisible }
        precondition(windowUpdates == 1 && manager.state.vpnStatus == "Refresh 20")
        manager.state.vpnActive.toggle()
        precondition(windowUpdates == 2)
        window.orderOut(nil)
        print("Tray refresh, window restoration and visible updates passed")
    }

    @MainActor static func hasStatus(_ status: String, in view: NSView) -> Bool {
        if let button = view as? NSStatusBarButton {
            return button.toolTip?.contains(status) == true
        }
        return view.subviews.contains { hasStatus(status, in: $0) }
    }

    @MainActor static func waitUntil(line: UInt = #line, _ ready: () -> Bool) {
        let deadline = Date().addingTimeInterval(3)
        while !ready() && Date() < deadline {
            if let event = NSApp.nextEvent(matching: .any, until: Date().addingTimeInterval(0.01),
                                          inMode: .default, dequeue: true) {
                NSApp.sendEvent(event)
            }
        }
        precondition(ready(), "AppKit did not settle", line: line)
    }
}
