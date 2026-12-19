# Linux

The Linux app is a Rust GTK4/libadwaita shell that uses
`nostr-vpn-app-core` directly. It includes native device, Internet, optional
wallet, settings, tray, deep-link, updater, and QR import/scanning surfaces.

## Use a running system service

If the systemd service uses a named configuration, quit any running desktop app
and open the same file as your normal user:

```sh
nostr-vpn --config "$HOME/.config/nvpn/laptop.toml"
```

The desktop uses that file for the identity and for status queries. Under
Settings, check that the Config path matches the service. To check the daemon
from the same account, run `nvpn status --config "$HOME/.config/nvpn/laptop.toml" --json`.
A live daemon reports `status_source=daemon`. The app needs the existing read
permissions for the profile and daemon status. Service changes use their usual
authorization.

Without `--config`, the GUI and CLI use the normal Linux profile selection.
`NVPN_APP_DATA_DIR` selects a directory containing `config.toml`.
`NVPN_EXTERNAL_DAEMON` alone does not select a configuration file.

## Development

Background polling reads local VPN status and connection statistics, updating
labels and relay indicators in place.
Traffic counters, latency, timestamps, and diagnostic updates do not rebuild
the page or replace open expanders and form controls. Navigation, configuration,
permissions, and roster changes still rebuild the page when necessary.

Navigation stays compact as the window grows. On Devices, drag the divider
between the device list and device details to adjust their widths. The app keeps
the divider position across selection changes, navigation and refreshes for the
current session. Files uses the page's scrollbar so transfer actions remain
accessible without a second, clipped scroll area.

Docker is required. From the repository root:

```sh
just run-linux
just linux-build
just linux-e2e-gui
```

The runner builds the development image, starts an Xvfb/Fluxbox desktop, and
runs commands inside the Linux workspace. With no explicit command it launches
the app. The Compose file publishes VNC on port `5902` on all host interfaces,
with the development password `nostrvpn`; use it only on a trusted development
host or firewall the port.

Run focused Cargo commands through the same environment:

```sh
./tools/run-linux cargo check
./tools/run-linux cargo test
```

The GTK regression test uses a display, a D-Bus session, and `xdotool` to exercise
real device-row clicks with GTK critical messages treated as test failures.
These tools are included in the development image. In a headless native build
environment, run the tests with `xvfb-run -a dbus-run-session -- cargo test`.

Installed packages register `nvpn://` through the desktop entry. A development
deep link can be passed directly to the app:

```sh
./tools/run-linux cargo run -- nvpn://debug/tick
```

Live camera scanning uses `zbarcam` when a camera is available. Use the Camera
dropdown in the scanner to select a built-in or external webcam. Cameras are
listed by name and device path; changing the selection restarts the scan.
Only accessible video-capture nodes are listed; metadata-only nodes are hidden.
QR image import works without a camera. Release packaging currently produces a
Debian package through the release workflow.

See the [native UI parity matrix](../docs/native-ui-parity-matrix.md) for the
shared platform contract.
