# Nostr VPN on StartOS

Under **Actions**, choose **Set Control Panel Password** and save the generated
password. Open the HTTPS web UI in StartOS and sign in as `admin`. If you
already set a password in the community package, use your existing password.

Create a private network, then use
each new device's signed join-request QR or link to approve phones, laptops,
or other Nostr VPN devices.

The package runs separate daemon and web-control processes. Both use the `main`
volume, which is included in StartOS backups.
