import CryptoKit
import Foundation
import XCTest

/// The host prepares an isolated recipient snapshot and verifies the durable
/// command and copied bytes through USB after this real Files share-sheet flow.
final class NostrVpnFileShareUITests: XCTestCase {
    func testDismissFailedTransferSurvivesRelaunch() throws {
        #if targetEnvironment(simulator)
        guard let path = ProcessInfo.processInfo.environment["NVPN_XCUITEST_FILE_TRANSFER_STATE_PATH"],
              !path.isEmpty, !path.hasPrefix("$(") else {
            throw XCTSkip("Requires an isolated simulator's transfer state path")
        }
        let stateURL = URL(fileURLWithPath: path)
        let manager = FileManager.default
        guard !manager.fileExists(atPath: path) else {
            throw XCTSkip("Preserve existing transfer history; use a fresh simulator installation")
        }
        continueAfterFailure = false
        let id = UUID().uuidString
        let rows: [[String: Any]] = [
            ["id": id, "peerNpub": "fixture", "peerName": "Test device", "isSender": true,
             "files": [], "status": "failed", "transferredBytes": 0, "totalBytes": 0,
             "error": "This device is not in an enabled private network"],
            ["id": "incoming-\(id)", "peerNpub": "fixture", "peerName": "Test device", "isSender": false,
             "files": [["name": "Incoming fixture.txt", "sizeBytes": 12]], "status": "offered",
             "transferredBytes": 0, "totalBytes": 12],
            ["id": "active-\(id)", "peerNpub": "fixture", "peerName": "Test device", "isSender": true,
             "files": [["name": "Queued fixture.txt", "sizeBytes": 12]], "status": "queued",
             "transferredBytes": 0, "totalBytes": 12],
        ]
        let snapshot = try JSONSerialization.data(withJSONObject: rows)
        try manager.createDirectory(at: stateURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try snapshot.write(to: stateURL, options: .withoutOverwriting)
        defer { try? manager.removeItem(at: stateURL) }
        let app = XCUIApplication()
        app.launchArguments = ["--nvpn-debug-add-network", "File dismissal check",
            "--nvpn-debug-isolate-idle-network", "--nvpn-disconnect", "--nvpn-screenshot-tab", "devices",
            "-vpnDesiredEnabled", "NO", "-vpnDisclosureAccepted", "YES"]
        app.launch()
        let dismiss = app.buttons["dismiss-file-transfer-\(id)"]
        XCTAssertTrue(dismiss.waitForExistence(timeout: 10), app.debugDescription)
        XCTAssertTrue(app.staticTexts["Could not transfer files"].exists)
        screenshot("failed-transfer-before-dismissal")
        dismiss.tap()
        XCTAssertTrue(dismiss.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["Incoming fixture.txt"].exists)
        XCTAssertTrue(app.buttons["Decline"].isEnabled)
        XCTAssertTrue(app.staticTexts["Queued fixture.txt"].exists)
        XCTAssertTrue(app.buttons["Cancel"].isEnabled)
        screenshot("failed-transfer-dismissed")

        app.tabBars.buttons["Settings"].tap()
        app.tabBars.buttons["Devices"].tap()
        XCTAssertFalse(dismiss.exists)
        app.terminate()
        app.launchArguments = ["--nvpn-screenshot-tab", "devices", "-vpnDesiredEnabled", "NO",
            "-vpnDisclosureAccepted", "YES"]
        app.launch()
        XCTAssertTrue(app.staticTexts["Incoming fixture.txt"].waitForExistence(timeout: 10))
        XCTAssertFalse(dismiss.exists)
        XCTAssertFalse(app.staticTexts["Could not transfer files"].exists)
        XCTAssertTrue(app.buttons["Decline"].isEnabled)
        XCTAssertTrue(app.staticTexts["Queued fixture.txt"].exists)
        XCTAssertTrue(app.buttons["Cancel"].isEnabled)
        XCTAssertEqual(try Data(contentsOf: stateURL), snapshot, "Dismissal must preserve the transfer service's state")
        screenshot("dismissal-persisted-after-relaunch")
        app.terminate()
        #else
        throw XCTSkip("This persistence check uses an isolated simulator.")
        #endif
    }

    func testEnableFileNotifications() throws {
        #if targetEnvironment(simulator)
        let app = XCUIApplication()
        app.launchArguments = ["--nvpn-fixture-mode", "--nvpn-screenshot-tab", "devices"]
        app.launch()
        let enable = app.buttons["Enable notifications"]
        XCTAssertTrue(enable.waitForExistence(timeout: 8))
        XCTAssertTrue(enable.isHittable)
        screenshot("enable-file-notifications")

        enable.tap()
        let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").alerts.buttons["Allow"]
        if allow.waitForExistence(timeout: 5) { allow.tap() }
        let enabled = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: enable)
        XCTAssertEqual(XCTWaiter.wait(for: [enabled], timeout: 5), .completed)
        XCTAssertEqual(app.state, .runningForeground)
        #else
        throw XCTSkip("This opt-in test uses a simulator.")
        #endif
    }

    func testFilesShareQueuesWithMainAppClosed() throws {
        guard let recipient = ProcessInfo.processInfo.environment["NVPN_XCUITEST_FILE_SHARE_PEER_NAME"],
              !recipient.isEmpty else {
            throw XCTSkip("Requires an explicitly prepared file-share recipient")
        }
        continueAfterFailure = false
        PhysicalGateMarker.reset()
        let nvpn = XCUIApplication(bundleIdentifier: "fi.siriusbusiness.nvpn")
        XCTAssertEqual(nvpn.state, .notRunning, "The host must preserve a stopped app baseline")
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let name = "nvpn-share-check-\(UUID().uuidString.prefix(8)).txt"
        let bytes = Data(String(repeating: "nvpn file transfer verification\n", count: 6000).utf8)
        let source = documents.appendingPathComponent(name)
        try bytes.write(to: source, options: .withoutOverwriting)
        let receipt: [String: Any] = [
            "filename": name,
            "bytes": bytes.count,
            "sha256": SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined(),
            "recipient": recipient,
        ]
        try JSONSerialization.data(withJSONObject: receipt).write(
            to: documents.appendingPathComponent("nvpn-file-share-source.json"), options: .atomic)

        let files = XCUIApplication(bundleIdentifier: "com.apple.DocumentsApp")
        files.launch()
        tap("Browse", in: files)
        tap("On My iPhone", in: files)
        tap("Nostr VPN Test Files", in: files)
        let displayName = source.deletingPathExtension().lastPathComponent
        let file = files.cells.matching(NSPredicate(
            format: "label BEGINSWITH %@ OR identifier BEGINSWITH %@", displayName, displayName
        )).firstMatch
        XCTAssertTrue(file.waitForExistence(timeout: 8), files.debugDescription)
        file.press(forDuration: 1)
        tap("Share", in: files)
        let activity = files.buttons["nvpn"].firstMatch
        if !activity.waitForExistence(timeout: 3) { tap("More", in: files) }
        tap("nvpn", in: files)
        XCTAssertTrue(files.staticTexts["Send files with nvpn"].waitForExistence(timeout: 8), files.debugDescription)
        screenshot("file-share-device-picker")
        tap(recipient, in: files)
        let queued = files.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "Queued for \(recipient)")).firstMatch
        XCTAssertTrue(queued.waitForExistence(timeout: 15), files.debugDescription)
        XCTAssertTrue(queued.label.contains("If VPN is off"))
        screenshot("file-share-queued")
        tap("Done", in: files)
        XCTAssertEqual(nvpn.state, .notRunning, "Sharing must not require launching the main app")
        XCTAssertEqual(try Data(contentsOf: source), bytes, "Sharing must preserve the original")
        PhysicalGateMarker.emit("NVPN_FILE_SHARE_QUEUED=1")
    }

    private func tap(_ label: String, in app: XCUIApplication) {
        let target = app.descendants(matching: .any).matching(NSPredicate(
            format: "label == %@ OR identifier == %@", label, label
        )).firstMatch
        XCTAssertTrue(target.waitForExistence(timeout: 5), app.debugDescription)
        target.tap()
    }

    private func screenshot(_ name: String) {
        let attachment = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}
