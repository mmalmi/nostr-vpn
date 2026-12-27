---
name: nostr-vpn
description: Connect authorized machines to a Nostr VPN private mesh, manage network DNS/routes/ACLs, migrate fleets from Tailscale, and verify access with the nvpn CLI. Use for account-free private networking between agent hosts, people, and servers.
---

# Nostr VPN

Use the `nvpn` CLI for private networking without a VPN provider account.
Every device retains its own identity; network membership still needs an
administrator's approval. This workflow does not require paid exits.

## Establish the execution context

- Run `nvpn --version`, `nvpn join-requests --help`, and
  `nvpn join-request --help`. Install a matching
  binary from https://github.com/mmalmi/nostr-vpn/releases/latest or use
  `cargo install nvpn`. Check the release's supported architecture.
- Choose an explicit, persistent absolute config path and pass `--config` on
  every command, including elevated ones. Reuse a designated profile; never
  overwrite an existing one with `init --force`.
- A Linux tunnel needs network privileges, `/dev/net/tun`, and `iproute2`;
  containers need `NET_ADMIN` and the TUN device. macOS/Windows need elevated
  platform networking setup. A cloud terminal or plugin does not confer this
  access. If unavailable, report that specific limitation and use an authorized
  machine with those capabilities.
- Persist config and key sidecars privately. Give separate devices separate
  keys. Do not print private keys, copy the admin identity to a joining device,
  or put join links into public output.

## Create or join

On a new admin host, run `nvpn init --config "$NVPN_CONFIG"`, then use the
printed public `nostr_pubkey` with
`nvpn set --config "$NVPN_CONFIG" --device "$ADMIN_DEVICE_ID"`.
Start it with `nvpn start --config "$NVPN_CONFIG" --daemon --connect`.

On the joining host, initialize its own config and start its daemon the same
way, then run `nvpn join-request --config "$NVPN_CONFIG" --json`. The
`join_request` field contains the link to share with the intended admin through
the user's selected channel. JSON output returns immediately and does not
resume a paused daemon. Keep the daemon connected; obtain a fresh link if a
macOS/Linux joining daemon restarts.

On the admin host, save the received link in a private file (or pipe it over
stdin with `--request-file -`) and inspect before approving:

```sh
nvpn join-requests inspect --request-file "$REQUEST_FILE" --json
```

Inspection is read-only. Check the returned device ID with the intended joiner;
the supplied name alone is not proof. When admission of that device to the
config's active network is authorized, run:

```sh
nvpn join-requests approve --config "$NVPN_CONFIG" \
  --request-file "$REQUEST_FILE" --json
```

If the active network already has an access policy (`nvpn policy show --json`),
pass one or more `--group <name>` flags to assign the device to policy groups
in the same signed roster update. `--group` fails safely if no policy is active
so it never turns on default-deny unexpectedly.

Approval signs the roster, queues delivery, and resumes an already-running
paused admin daemon. If it is stopped, start it. `delivery: queued` is not a
delivery receipt. Keep both daemons connected until the joiner receives
approval.

For requests received by the admin daemon, use
`nvpn join-requests list --config "$NVPN_CONFIG" --json`, then approve exactly
the selected pending ID with
`join-requests approve --device "$DEVICE_ID" [--group <name>]` and the same
config. Shared links need not appear in that list.

`join-manual` creates no pending request. If the joining device used it,
verify the public device ID it returned and the admin's active network.
With approval to admit that device, run
`nvpn add-device --config "$NVPN_CONFIG" --device "$DEVICE_ID" [--group <name>] --json`
on the admin host.

If the installed CLI lacks `join-requests`, `--group`, or `join-request --json`,
use the interactive `join-request` and the native admin app's
**Devices → Add Join Request**, or build current source with
`cargo install --locked --path crates/nostr-vpn-cli` from its checkout. Do not
substitute private-key sharing or manual signed-roster edits.

## Admin network controls

Admins configure v2 roster settings from the CLI (each supports `--json`, and
saves/reloads the running daemon automatically):

- **Aliases & custom IPs:** `nvpn alias --config "$NVPN_CONFIG" <device> <label> --json`
  (omit args to list), `nvpn set --config "$NVPN_CONFIG" --member-ip <device>=<ipv4|auto> --json`,
  and `nvpn whois --config "$NVPN_CONFIG" <name|ip|id> --json`.
- **Network & split DNS:** `nvpn dns show --config "$NVPN_CONFIG" --json`,
  `nvpn dns set --config "$NVPN_CONFIG" --node <device> --override true --json`,
  `nvpn dns split-add --config "$NVPN_CONFIG" <domain> <target...> --json`, and
  `nvpn dns split-remove --config "$NVPN_CONFIG" <domain> --json`.
- **Subnet routes:** On the router, advertise with
  `nvpn set --config "$NVPN_CONFIG" --advertise-routes <cidr,...>`. On the
  admin host, approve with
  `nvpn route approve --config "$NVPN_CONFIG" <device> <cidr...> --json`
  (`route show`, `route remove`). Clients opt in with
  `nvpn set --config "$NVPN_CONFIG" --accept-routes true`.
- **Access control policy (default-deny):** Validate first with
  `nvpn policy check --config "$NVPN_CONFIG" <policy.toml|json>`, apply with
  `nvpn policy set --config "$NVPN_CONFIG" <file> --json` (or `--allow-all` to
  start permissive before adding groups/grants), inspect with
  `nvpn policy show --json`, test reachability with
  `nvpn policy explain --config "$NVPN_CONFIG" --src <device> --dst <device|ip|internet> --service <*|icmp|tcp:port|udp:port> --json`,
  or remove with `nvpn policy clear --json`.

## Fleet onboarding and Tailscale migration over SSH

When migrating servers from Tailscale (or onboarding a fleet) from an admin
host with SSH access:

1. **Inventory first and keep Tailscale up as fallback.** Capture current hosts,
   advertised routes, exit nodes, DNS/split-DNS, and ACLs (`tailscale status --json`)
   so SSH stays reachable throughout migration.
2. **Prepare the admin network.** Ensure the admin daemon is running; if using
   default-deny groups, apply the starter or target policy first with
   `nvpn policy set` so `--group` can place each host as it joins.
3. **Install, join, and approve per host.** On each remote host, install `nvpn`,
   initialize a persistent `--config`, set `--node-name` if needed, start the
   daemon (or `sudo nvpn service install --config <path>` for boot persistence),
   and pipe only the `join_request` value straight into the admin host's stdin
   without printing the link secret to logs:

   ```sh
   ssh "$HOST" 'nvpn join-request --config "$REMOTE_CONFIG" --json' \
     | jq -r '.join_request' \
     | nvpn join-requests approve --config "$ADMIN_CONFIG" \
         --request-file - --group servers --json
   ```

4. **Port aliases, DNS, routes, and ACLs.** Apply `nvpn alias`, `nvpn dns`,
   `nvpn route approve`, `nvpn set --accept-routes true`, and `nvpn policy set`
   (after `nvpn policy check` and `nvpn policy explain` for critical SSH/app
   flows so you do not lock yourself out).
5. **Cut over only after verification.** Confirm daemon readiness, mesh ping,
   DNS, and target service responses on every migrated host before running
   `tailscale down` or removing Tailscale.

## Verify the requested result

Run `nvpn status --config "$NVPN_CONFIG" --json`. Interpret readiness only when
`status_source` is `daemon`; config-only readiness is unknown. Use
`nvpn ip --config "$NVPN_CONFIG" --peer --json`,
`nvpn whois --config "$NVPN_CONFIG" <peer> --json`, and
`nvpn ping --config "$NVPN_CONFIG" "$PEER_TUNNEL_IP"`, then access the actual
service the user requested using its normal authentication. Report queued
approval, mesh reachability, DNS, policy checks, and service access separately
when they differ.

Avoid changing default routes, selecting paid exits, or spending funds unless
that is part of the user's request. Stop only a daemon started for a temporary
task with `nvpn stop --config "$NVPN_CONFIG"`; preserve existing services.

Detailed guide: https://github.com/mmalmi/nostr-vpn/blob/master/docs/agents.md
