<script lang="ts">
  import type { NetworkView, ParticipantView } from './types';

  export let network: NetworkView;
  export let participant: ParticipantView;
  export let busy = false;
  export let run: (path: string, body: Record<string, unknown>, label: string) => Promise<boolean>;

  let customIpDraft = '';
  let routeCidrDraft = '';
  let syncedKey = '';
  let syncedIp = '';

  $: {
    const key = participant.pubkeyHex || participant.npub;
    const currentIp = participant.customTunnelIp ?? '';
    if (key !== syncedKey || customIpDraft === syncedIp) {
      customIpDraft = currentIp;
    }
    syncedKey = key;
    syncedIp = currentIp;
  }

  $: approvedRoutes = participant.approvedRoutes ?? [];
  $: unapprovedAdvertised = (participant.advertisedRoutes ?? []).filter(
    (route) => route !== '0.0.0.0/0' && route !== '::/0' && !approvedRoutes.includes(route),
  );
  $: dnsNodes = network.dnsNodeNpubs ?? [];

  async function saveTunnelIp(address: string) {
    await run(
      '/api/set_participant_tunnel_address',
      { networkId: network.id, npub: participant.npub, address: address.trim() },
      address.trim() ? 'Saving VPN IP' : 'Resetting VPN IP',
    );
  }

  async function setDnsRole(role: 'primary' | 'backup' | 'none') {
    const next = dnsNodes.filter((item) => item !== participant.npub);
    if (role === 'primary') {
      next.unshift(participant.npub);
    } else if (role === 'backup') {
      next.push(participant.npub);
    }
    await run(
      '/api/set_network_dns',
      {
        networkId: network.id,
        dnsNodeNpubs: next,
        dnsOverride: next.length > 0 && Boolean(network.dnsOverride),
      },
      'Saving network DNS',
    );
  }

  async function setRoute(cidr: string, approved: boolean) {
    const trimmed = cidr.trim();
    if (!trimmed) return;
    const ok = await run(
      '/api/set_network_approved_route',
      { networkId: network.id, npub: participant.npub, cidr: trimmed, approved },
      approved ? 'Approving subnet route' : 'Removing subnet route',
    );
    if (ok && approved && trimmed === routeCidrDraft.trim()) {
      routeCidrDraft = '';
    }
  }
</script>

<div class="inline-form">
  <input
    aria-label="VPN IP"
    placeholder="Automatic IP (e.g. 100.64.0.10)"
    bind:value={customIpDraft}
    disabled={busy}
  />
  <button type="button" class="small-button" disabled={busy} on:click={() => saveTunnelIp(customIpDraft)}>
    Save IP
  </button>
  {#if participant.customTunnelIp}
    <button type="button" class="small-button" disabled={busy} on:click={() => saveTunnelIp('')}>
      Auto
    </button>
  {/if}
</div>

<div class="button-row">
  {#if !participant.servesNetworkDns}
    <button type="button" class="small-button" disabled={busy} on:click={() => setDnsRole('primary')}>
      Make DNS server
    </button>
  {/if}
  {#if !participant.servesNetworkDns && !participant.servesNetworkDnsBackup}
    <button
      type="button"
      class="small-button"
      disabled={busy || dnsNodes.length === 0}
      on:click={() => setDnsRole('backup')}
    >
      Backup DNS
    </button>
  {/if}
  {#if participant.servesNetworkDns || participant.servesNetworkDnsBackup}
    <button type="button" class="small-button" disabled={busy} on:click={() => setDnsRole('none')}>
      Remove DNS
    </button>
  {/if}
</div>

<div class="detail-list">
  <div>
    <span>Shared local networks</span>
  </div>
  {#each approvedRoutes as cidr (cidr)}
    <div class="inline-form">
      <code>{cidr}</code>
      <button type="button" class="small-button danger" disabled={busy} on:click={() => setRoute(cidr, false)}>
        Remove
      </button>
    </div>
  {/each}
  {#each unapprovedAdvertised as cidr (cidr)}
    <div class="inline-form">
      <code>{cidr} (requested)</code>
      <button type="button" class="small-button" disabled={busy} on:click={() => setRoute(cidr, true)}>
        Approve
      </button>
    </div>
  {/each}
  <div class="inline-form">
    <input
      aria-label="Approve subnet route"
      placeholder="192.168.10.0/24"
      bind:value={routeCidrDraft}
      disabled={busy}
    />
    <button
      type="button"
      class="small-button"
      disabled={busy || !routeCidrDraft.trim()}
      on:click={() => setRoute(routeCidrDraft, true)}
    >
      Approve
    </button>
  </div>
</div>
