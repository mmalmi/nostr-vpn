# Protocol

This document describes the protocol shape currently implemented by
`nostr-vpn`. FIPS wire formats are owned by FIPS; nvpn adds membership, routing,
and application control above the FIPS endpoint API.

## Scope

The system has four related layers:

- signed device enrollment and admin-managed network rosters
- FIPS discovery and authenticated peer connectivity
- roster-gated private IP routing over the FIPS dataplane
- optional private, paid, or local WireGuard internet egress

Only one configured network is active in the live runtime. The legacy relay
peer-announcement and WireGuard mesh modes are removed.

## Identity And Network IDs

The Nostr identity key authenticates the device, signed rosters, admin actions,
FIPS identity, and paid-exit offers/control. User-facing `nsec`/`npub` values
are normalized to hex internally.

`network_id` scopes the roster, LAN discovery, and deterministic tunnel
addresses. Runtime normalization trims the legacy `nostr-vpn:` prefix. UUID-like
hex IDs also ignore whitespace and hyphens and normalize to lowercase.

The derived IPv4 address is:

```text
digest = SHA256(normalized_network_id + "\n" + device_pubkey_hex)
address = 10.44.(digest[0] % 254 + 1).(digest[1] % 254 + 1)/32
```

The address is deterministic, not an identity credential. Packet admission is
still tied to the authenticated FIPS source and current route map.

## Join Approval

An unapproved device creates a short-lived `nvpn://join-request/…` bootstrap.
It contains the stable device AppKey, a separate ephemeral request identity and
secret, timestamps, and an optional device label. It contains no network ID,
membership, admin list, or trusted relay configuration, and ordinary join
requests do not nominate Nostr approval relays.

An admin imports the request, adds the device to an administered network, and
creates a fresh Nostr-signed roster bound to that request secret. Delivery is a
stateful FIPS-TCP control exchange. The joiner accepts it only when the request
matches, the signature is valid, the signer is listed as an admin, the joiner
is in the roster, and freshness checks pass. The joiner persists the roster
before acknowledging it; the admin retains the durable delivery outbox until
that exact receipt arrives.

Receipt-backed manual join uses an out-of-band network/admin/device tuple, but
the admin's roster signature remains the authority.

## Signed Rosters And Capabilities

A version-1 signed roster event (`v="1"`) contains:

- network ID and name
- device and admin public keys
- per-member aliases
- signing time and signer identity

A version-2 signed roster event (`v="2"`) is emitted when any v2 network feature
is configured (or after a network has ratcheted to v2) and adds optional
admin-signed tags:

- `address` — per-member custom tunnel IPv4 override (`10.44.0.0/16` or
  `100.64.0.0/10`, excluding `.0`, `.255`, and `10.44.0.53`)
- `dns-node` — ordered list of member DNS servers (first is primary; remaining
  entries are backups raced concurrently)
- `dns-override` — whether non-DNS-server members must route all DNS through
  the network DNS servers (fail-closed)
- `split-dns` — per-domain DNS suffix to target member/IPv4 list
- `route` — admin-approved non-default IPv4 subnet CIDR per router member
- `policy`, `group`, `grant` — optional default-deny mesh access control policy

To prevent an older v1 admin client from silently stripping access policy, DNS,
subnet routes, or custom IPs, once a network applies a v2 roster it ratchets
`min_roster_version = 2` and rejects incoming v1 downgrades. A v2-aware admin
explicitly clearing those fields publishes a v2 roster with empty tags.

For an existing network, a newer roster is accepted only from a configured
admin. Removing the local device removes that network locally. Stale, duplicate,
invalid, or far-future updates are ignored or rejected.

Advertised routes and transport addresses are carried in authenticated
capability frames (alongside `roster_versions` capability negotiation).
Capabilities expire from runtime use and never grant membership; non-default
subnet routes are only installed by members when both advertised by the router
and approved in the admin-signed roster (and skipped if they overlap a local
underlay interface subnet).

## FIPS Connectivity And Control

FIPS is the only private-mesh dataplane. Depending on configuration it can use
UDP, LAN discovery, static endpoints, authenticated bootstrap/transit peers,
Nostr-assisted endpoint discovery, WebSocket, and optional WebRTC transport.
Nostr relays carry signed discovery/pubsub events, not private IP datagrams.

Public bootstrap or discovered peers may relay/connect FIPS traffic without
joining the private network. Before an IP packet reaches the TUN,
`FipsMeshRuntime` maps the authenticated FIPS identity to a roster or paid-route
admission and validates the packet source and destination.

`FipsControlFrame` is a versioned nvpn application envelope carried as opaque
FIPS payload. Stateful roster, capability, approval, and paid-exit messages use
FIPS-TCP. Ping/pong probes may use endpoint datagrams. This envelope is not a
FIPS protocol message or wire-format extension.

## Discovery And NAT

nvpn passes configured endpoint hints, STUN servers, discovery policy, and the
listen port into FIPS. FIPS observes and advertises its overlay endpoints and
performs NAT traversal/path recovery. Publishing the operator-supplied exact
UDP endpoint publicly is opt-in and off by default; FIPS can still share
observed endpoints through its configured discovery paths.

PCP, NAT-PMP, and UPnP mapping remains an nvpn runtime aid and diagnostic. The
daemon state's `advertised_endpoint` mirrors the local endpoint and is not a
separate precomputed STUN result.

## Routing, Access Rules, And Exits

Each roster member receives its admin-assigned tunnel IPv4 or derived `/32`.
When `accept_routes` is enabled (default), admin-approved non-default IPv4
subnet routes are installed per advertising router unless the CIDR overlaps a
local non-tunnel underlay subnet. Outbound selection uses longest-prefix
matching; equal-specificity routes from different peers are ambiguous and are
dropped. A selected private exit becomes usable only when the advertising peer
is connected. Leak protection withholds or blocks default routing while the
requested protected path is not ready.

When an admin-signed network policy is active, `FipsMeshRuntime` enforces
default-deny access rules on inbound mesh packets, forwarded subnet traffic,
and private exit egress. Inbound TCP SYNs and active inbound flows are checked
against current grants so grant revocation blocks active sessions immediately;
restart and bounded flow-table eviction fail closed. Outbound-initiated replies
are admitted via a separate bounded stateful flow table.

An exit provider forwards admitted member traffic through its selected local
internet source: the host's direct path, a local WireGuard upstream, or another
private FIPS exit. WireGuard can also be selected directly as this device's
internet source. It is never a private-mesh transport.

## Paid Exits

Paid-exit offers are separate expiring, parameterized Nostr events signed by the
seller. They advertise price, Cashu mint/channel terms, IP support, coarse
location, and endpoint hints without granting roster membership.

A buyer selects an offer, establishes a Cashu Spilman payment channel, and sends
a paid-route session-open frame over authenticated FIPS-TCP. The seller validates
the authenticated buyer and terms before returning an admission. Default-route
traffic is not enabled for that seller until the admission is current. The
admission is scoped to the paid session and does not expose the seller's private
network. Before host forwarding, seller packet admission rejects private,
loopback, link-local, multicast, and private-mesh destinations, including
configured local or mesh subnets that use public addresses. Default-route
admission never overrides these exclusions. Private roster access remains
separate from paid Internet access.

Usage is byte-metered at the FIPS/nvpn boundary. Buyer-to-exit IP packets are
billable immediately. Exit-to-buyer UDP is billable only for a recent
buyer-originated flow. TCP download payload becomes billable when acknowledged
by the buyer, without billing retransmitted bytes twice; other inbound protocols
are not billed. Signed payment updates and acknowledgements use FIPS control,
while durable channel/session state governs whether routing remains admitted.

While the daemon runs, expired seller channels with pending signed credit are
collected automatically into the existing wallet. Collection runs independently
of VPN control work, retries failures with backoff, and resumes after a restart.
A completed mint settlement is not marked collected locally until its proceeds
have been imported into the wallet. Disabling new sales does not abandon already
earned credit; live channels and buyer channels are not collected by this worker.
Pending credit is not a spendable wallet balance or a guarantee that an expired
channel can still be redeemed at its mint.

## Exit DNS, Network DNS, And Inbound Safety

MagicDNS names are always answered locally (and per-domain Split DNS rules
forward matching suffixes to their configured member/IPv4 resolvers, fail-closed
with `SERVFAIL`). When an admin enables Network DNS override, non-DNS-server
members resolve all DNS through the ordered network DNS servers (fail-closed if
unavailable), while designated DNS server devices keep their own local resolver
settings. Otherwise, with an active exit, `automatic` uses DNS IPs from a ready
WireGuard profile or built-in Cloudflare DNS-over-HTTPS for other exits.
`encrypted` selects Cloudflare, Quad9, or a custom HTTPS resolver with literal
bootstrap IPs. `through_exit` sends DNS wire messages to explicit IP resolvers
over the selected exit. Resolver or path failure is fail-closed; secure DNS does
not fall back to system or plaintext DNS.

For custom DoH, bootstrap IPs must be addresses of the HTTPS DNS server named
in the URL. They are connection destinations, not recursive DNS servers used
to look up that hostname. Use the endpoint addresses supplied by that provider;
the URL hostname is still used for TLS certificate validation.

DoH hides DNS contents from the exit, but the resolver sees the query and the
exit still sees destination IPs, timing, volume, and sometimes TLS hostnames.
A WireGuard profile resolver is visible to that WireGuard provider.

Selected FIPS exits are treated as hostile inbound networks. TCP, UDP, and echo
replies are admitted only for locally originated flows, along with valid ICMP
errors quoting tracked flows. Unsolicited, malformed, fragmented, private,
loopback, link-local, multicast, or spoofed mesh-source traffic is dropped
before the TUN for IPv4 and IPv6.

## Canonical Source

If this document and code differ, code wins. The main implementations are:

- `crates/nostr-vpn-core/src/join_requests.rs`, `signed_rosters.rs`, and
  `fips_control.rs`
- `crates/nostr-vpn-core/src/fips_mesh.rs`
- `crates/nostr-vpn-core/src/paid_routes.rs`, `paid_route_store/`, and
  `paid_route_accounting.rs`
- `crates/nostr-vpn-cli/src/fips_private_mesh/`
- `crates/nostr-vpn-cli/src/session_runtime/`
- `crates/nostr-vpn-cli/src/secure_dns_runtime.rs`
- `crates/nostr-vpn-app-core/src/join_approval.rs` and `mobile_tunnel/`
