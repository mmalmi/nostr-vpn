# Connect an agent to your private network

Nostr VPN connects computers, phones, servers, and agent hosts without an email,
phone number, or VPN provider account. Each device generates and keeps its own
keys. An administrator explicitly approves membership in a private network.

Use the [`nostr-vpn` agent plugin](../plugins/nostr-vpn/README.md) for supported agent clients,
or follow this guide with the `nvpn` CLI. The plugin uses the same CLI.

## Install and check the environment

Use a matching CLI archive from the [releases](https://github.com/mmalmi/nostr-vpn/releases/latest),
or `cargo install nvpn`. Check `nvpn --version` and `nvpn join-requests --help`.
If an older CLI lacks `join-requests` or `join-request --json`, use the
interactive `nvpn join-request` and approve the link in an admin app.

For a Linux host tunnel, the environment needs root or the appropriate network
permissions, `/dev/net/tun`, and `iproute2`. Containers need `NET_ADMIN` and an
explicitly supplied TUN device. macOS and Windows require their platform's
elevated networking/service setup. A hosted agent's terminal does not imply it
has these privileges. Use an authorized host when its cloud environment cannot
create a tunnel. If you already have an approved profile, the
[userspace proxy](../README.md#userspace-proxy) gives proxy-aware applications
TCP access without those privileges. Run it on a trusted host because other
local processes can use the listener.

This walkthrough creates a private mesh. Paid exits are a separate, experimental
feature that needs funds and provider selection; they are not needed here.

## Create a network on the admin host

Choose a persistent, absolute config path. Use that same path for every command,
including elevated commands, so they don't select another identity.

```sh
export NVPN_CONFIG="$HOME/.config/nvpn/agent-network.toml"
nvpn init --config "$NVPN_CONFIG"
```

Copy the public `nostr_pubkey` printed by `init`, then include the admin device:

```sh
export ADMIN_DEVICE_ID='<public device ID from init>'
nvpn set --config "$NVPN_CONFIG" --device "$ADMIN_DEVICE_ID"
nvpn start --config "$NVPN_CONFIG" --daemon --connect
```

Keep the config and its key sidecars together and private. Do not copy the
admin's private keys onto the joining machine. Do not use `init --force` on an
existing profile.

## Request access from the agent host

Initialize a separate config on the joining host, then start its daemon:

```sh
export NVPN_CONFIG="$HOME/.config/nvpn/agent-device.toml"
nvpn init --config "$NVPN_CONFIG"
nvpn start --config "$NVPN_CONFIG" --daemon --connect
nvpn join-request --config "$NVPN_CONFIG" --json
```

The JSON contains `join_request`, an `nvpn://join-request/…` link. Share that link
with the intended administrator through an agreed channel. It contains a request
secret; keep it out of public logs, posts, and repository files. The device's
private key stays on the device.

Keep the daemon connected. On macOS and Linux the pending link belongs to the
running daemon; if it restarts, obtain and review the current link again.
Interactive users can run `nvpn join-request --config "$NVPN_CONFIG"` to show a
QR and wait for approval. `--json` returns immediately and does not resume a
paused daemon.

## Review and approve on the admin host

Save only the received link to a private file, represented by `$REQUEST_FILE`
below. A path avoids putting the link's secret into shell history or process
arguments. Review its public device ID and name:

```sh
nvpn join-requests inspect --request-file "$REQUEST_FILE" --json
```

Inspection changes nothing and omits the request secret. Verify the device ID
with the joining person or agent. The link is an invitation to approve that
device; its label is not proof of who owns it.

After deciding to admit that device to the admin config's **active network**:

```sh
nvpn join-requests approve --config "$NVPN_CONFIG" \
  --request-file "$REQUEST_FILE" --json
```

Pass `--request-file -` to read a link from stdin, and pass repeatable
`--group <name>` flags when the active network already has a default-deny access
policy (`nvpn policy set`) to place the device into policy groups in the same
signed roster update. `--group` fails safely if no policy is configured so it
does not enable default-deny unexpectedly.

Approval requires the local identity to be an administrator. It signs the updated
roster and queues it for the existing daemon's FIPS delivery path. A running,
paused admin daemon resumes to deliver it. `"delivery": "queued"` means the
approval is saved, not that the joiner has received it. Start the admin daemon
if it is stopped and keep both devices connected until receipt.

For requests received by the admin daemon, choose a verified device ID from
the pending list. Shared links can be inspected and approved directly even
when the list is empty.

```sh
nvpn join-requests list --config "$NVPN_CONFIG" --json
nvpn join-requests approve --config "$NVPN_CONFIG" \
  --device "$JOINING_DEVICE_ID" --json
```

## Join manually with exchanged IDs

Use this alternative when exchanging IDs directly. The admin runs
`nvpn status --config "$NVPN_CONFIG" --json` and shares the public `device_id`
and `network_id`. On the joining host, use those two values with the joining
device's own config.

```sh
nvpn join-manual --config "$NVPN_CONFIG" --admin-device-id "$ADMIN_DEVICE_ID" \
  --network-id "$NETWORK_ID" --json
```

Send the resulting public `device_id` to the admin. A manual join creates no
pending request, so `join-requests approve --device` will reject that ID.
On the admin host, verify the ID and the active network before adding it.

```sh
nvpn add-device --config "$NVPN_CONFIG" --device "$JOINING_DEVICE_ID" --json
```

`add-device` also accepts repeatable `--group <name>` flags when an access
policy is already configured on the active network.

Keep both daemons connected. The admin's roster change alone does not confirm
that the joining device received it.

## Manage DNS, routes, policies, and SSH fleet migrations

Admins can configure v2 roster features directly from the CLI (`--json` is
supported on each command):

```sh
nvpn alias --config "$NVPN_CONFIG" "$DEVICE_ID" web-1 --json
nvpn set --config "$NVPN_CONFIG" --member-ip "$DEVICE_ID=10.44.10.1" --json
nvpn dns set --config "$NVPN_CONFIG" --node "$DNS_DEVICE_ID" --override true --json
nvpn dns split-add --config "$NVPN_CONFIG" internal.example "$DNS_DEVICE_ID" --json
nvpn route approve --config "$NVPN_CONFIG" "$ROUTER_DEVICE_ID" 192.168.10.0/24 --json
nvpn policy check --config "$NVPN_CONFIG" policy.toml
nvpn policy set --config "$NVPN_CONFIG" policy.toml --json
nvpn policy explain --config "$NVPN_CONFIG" --src self --dst web-1 --service tcp:22 --json
```

For an agent migrating servers from Tailscale over SSH from an admin host, keep
Tailscale running as fallback while onboarding each host, pipe each host's
`nvpn join-request --json` link directly into `nvpn join-requests approve --request-file -`
(with `--group` if using a policy), apply aliases/DNS/routes/policies, and
verify `nvpn status --json`, `nvpn ping`, and live services before turning
Tailscale off.

## Verify a useful connection

```sh
nvpn status --config "$NVPN_CONFIG" --json
nvpn ip --config "$NVPN_CONFIG" --peer --json
nvpn ping --config "$NVPN_CONFIG" "$PEER_TUNNEL_IP"
```

Require `status_source == "daemon"` before interpreting `mesh_ready`. Config-only
status has unknown readiness. Then reach the intended service, for example
`curl --fail --max-time 10 "http://$PEER_TUNNEL_IP:$SERVICE_PORT/health"` when that
service intentionally exposes HTTP on the mesh. Use its normal authentication.
A successful mesh ping does not establish that DNS or the service works.

For a short demo, show the two public device IDs, the reviewed approval, daemon
readiness, and the service response. Record install-to-first-response time and
any manual steps. Exclude join links, secrets, and private host details from a
public recording. Stop only the task's daemon when the demo is finished:
`nvpn stop --config "$NVPN_CONFIG"`.

## Troubleshooting and scope

- **Command missing:** check the installed version and `--help`; use the admin
  app until your CLI includes headless approval.
- **Permission denied / no TUN:** check the host's network privileges before
  retrying. Do not change the host's default route to troubleshoot enrollment.
- **Approved but not joined:** distinguish the saved roster from delivery.
  Check both daemons' status and connectivity; inspect a fresh link after a
  joining-daemon restart. There is no need to share private keys.
- **No system name resolution:** a working private mesh does not automatically
  configure the container's resolver. See the [container notes](../README.md#containers-and-headless-nodes).

See [protocol and privacy details](protocol.md), [verification tiers](verification-tiers.md),
and `nvpn doctor --help` for bounded diagnostics.
