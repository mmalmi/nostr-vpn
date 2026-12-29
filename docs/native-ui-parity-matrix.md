# Native UI Parity

This document records the current native-shell contract and known platform
differences. It is a source snapshot, not a migration backlog. Product state,
validation, and policy belong in Rust; native code owns presentation, lifecycle,
permissions, and operating-system integrations.

## Architecture

| Platform | Native shell           | Core boundary              | VPN runtime                                         | Release package             |
| -------- | ---------------------- | -------------------------- | --------------------------------------------------- | --------------------------- |
| macOS    | SwiftUI/AppKit         | UniFFI typed state/actions | `nvpn` background service                           | DMG and updater app archive |
| Windows  | WPF/.NET 8             | JSON C ABI                 | Windows service with Wintun                         | Inno Setup executable       |
| Linux    | GTK4/libadwaita Rust   | Direct typed Rust API      | `nvpn` background service                           | Debian package              |
| Android  | Kotlin/Jetpack Compose | JSON C ABI over JNI        | `VpnService` + Rust mobile tunnel                   | AAB/APK, ARM64              |
| iOS      | SwiftUI/UIKit          | JSON C ABI                 | NetworkExtension Packet Tunnel + Rust mobile tunnel | App Store/TestFlight IPA    |

All shells consume the same `UiState`/native action model. The desktop shells
delegate long-running VPN work to `nvpn`; Android and iOS attach their platform
TUN packet APIs directly to the Rust mobile tunnel.

## Product parity

| Capability                                               | macOS                   | Windows                      | Linux                                    | Android                      | iOS                                          |
| -------------------------------------------------------- | ----------------------- | ---------------------------- | ---------------------------------------- | ---------------------------- | -------------------------------------------- |
| Create, join, activate, and remove networks              | Yes                     | Yes                          | Yes                                      | Yes                          | Yes                                          |
| Signed join-request approval and manual pairing          | Yes                     | Yes                          | Yes                                      | Yes                          | Yes                                          |
| Device detail, alias, endpoint hints, admin, and removal | Yes                     | Yes                          | Yes                                      | Yes                          | Yes                                          |
| Direct, WireGuard, and trusted-device Internet sources   | Yes                     | Yes                          | Yes                                      | Yes                          | Yes                                          |
| Exit leak protection and exit DNS policy                 | Yes                     | Yes                          | Yes                                      | Yes                          | Yes                                          |
| Network settings: DNS, access rules, shared networks     | Settings page           | Settings page                | Settings page                            | Settings page                | Settings page                                |
| Diagnostics, relay, FIPS, and device settings            | Yes                     | Yes                          | Yes                                      | Yes                          | Yes                                          |
| Deep links into an already-running app                   | Yes                     | Yes                          | Yes                                      | Android task routing         | iOS scene routing                            |
| Desktop service and CLI management                       | Yes                     | Yes                          | Yes                                      | N/A                          | N/A                                          |
| Startup and tray/menu integration                        | LaunchAgent + menu bar  | Registry + notification area | desktop entry + StatusNotifier           | OS VPN/boot behavior         | OS VPN lifecycle                             |
| Update delivery                                          | Native verified updater | Native verified updater      | Download/open package                    | Release self-updater         | App Store/TestFlight                         |
| Join-request QR capture                                  | Live camera             | Image import                 | Camera with `zbarcam`, plus image import | Live camera and image import | Live camera; image import is test-build-only |

The Android `VpnService` and iOS Packet Tunnel packet loops are implemented, not
stubs. `just mobile-test-kit-device` exercises physical TUN traffic, and
`just mobile-test-kit-exit` verifies the production WireGuard exit/DNS path. See
[Mobile Test Kit](mobile-test-kit.md) for the evidence boundary.

## Settings

Settings is one short page on every platform, the web panel included: the
device's name and everyday switches, a row for each network, and rows for
updates, diagnostics and Advanced. Each row opens a page below Settings and
shows its status, so a problem is visible without opening it. Relays, finding
peers, addresses and ports live under Advanced. Put new options on the page
they belong to; add to Settings itself only what most people will change.

Each of these pages starts with "‹ Settings". Cmd+[ on macOS, Alt+Left on Linux
and Windows, Back in the browser and the phones' own back gestures do the same.
The browser's Back returns to Devices when the page was opened from there. On a
narrow screen it also goes from a device back to the list.

DNS servers, DNS by domain, access rules and the shared-network switch live on
the network's own page, which the network menu also opens as "<name> settings".
On desktop and the web panel that page also holds the network's name and ID.
Delete is at its bottom. On Linux the row is for the network in use, with the
saved ones listed under it. New networks are added from the network menu.
Sections that are not in use stay collapsed, and people who are not admins only
see the ones in use. Custom IPs and shared networks for a single device sit in a
collapsed section of that device's details.

What decides how this device reaches the internet (its source, Exit DNS,
WireGuard and the block switch) belongs on the Internet page, and how amounts
are shown belongs on Wallet. Nostr Pubsub tuning is in the config file only.

## Intentional differences and remaining gaps

- iOS compiles the App Store edition without paid Internet/wallet features.
- Windows has QR image import but no live camera scanner.
- Linux live camera scanning depends on `zbarcam` and an available camera;
  image import remains available without either.
- Desktop join QRs come from the running background service. Linux installs
  that service on request, so its Join card offers to install or enable it
  when no QR is available.
- Production iOS image import is disabled; the file-import path is built only
  for the release join test variant.
- Android currently packages only `arm64-v8a`.
- Mobile shells use store/OS lifecycle instead of desktop service, CLI, tray,
  and login-startup controls.

Keep additions behind the shared Rust state/action boundary. Update this file
only for user-visible parity or an intentional platform difference; build and
test instructions belong in the platform READMEs.
