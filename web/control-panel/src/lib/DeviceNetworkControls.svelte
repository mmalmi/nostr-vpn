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

  $: savedIp = participant.customTunnelIp ?? '';
  $: {
    const key = `${network.id}/${participant.npub}`;
    if (key !== syncedKey || customIpDraft === syncedIp) {
      customIpDraft = savedIp;
    }
    if (key !== syncedKey) {
      routeCidrDraft = '';
    }
    syncedKey = key;
    syncedIp = savedIp;
  }

  $: approvedRoutes = participant.approvedRoutes ?? [];
  $: requestedRoutes = (participant.advertisedRoutes ?? []).filter(
    (route) => route !== '0.0.0.0/0' && route !== '::/0' && !approvedRoutes.includes(route),
  );

  async function saveTunnelIp() {
    await run(
      '/api/set_participant_tunnel_address',
      { networkId: network.id, npub: participant.npub, address: customIpDraft.trim() },
      'Saving VPN IP',
    );
  }

  async function setRoute(cidr: string, approved: boolean): Promise<boolean> {
    return run(
      '/api/set_network_approved_route',
      { networkId: network.id, npub: participant.npub, cidr, approved },
      'Saving shared networks',
    );
  }

  async function addRoute() {
    const cidr = routeCidrDraft.trim();
    if (cidr && (await setRoute(cidr, true))) {
      routeCidrDraft = '';
    }
  }
</script>

{#each requestedRoutes as cidr (cidr)}
  <div class="option-row">
    <span>Wants to share {cidr}</span>
    <button
      type="button"
      class="small-button primary"
      aria-label={`Allow ${cidr}`}
      disabled={busy}
      on:click={() => setRoute(cidr, true)}
    >
      Allow
    </button>
  </div>
{/each}

<details class="options">
  <summary>IP and shared networks</summary>
  <div class="options-body">
    <form class="inline-form" on:submit|preventDefault={saveTunnelIp}>
      <label>
        <span>VPN IP</span>
        <input placeholder="Automatic" bind:value={customIpDraft} disabled={busy} />
      </label>
      <button type="submit" class="small-button" disabled={busy || customIpDraft.trim() === savedIp}>Save</button>
    </form>
    <p class="settings-panel-help">Leave empty for an automatic address.</p>

    <span class="option-label">Shared networks</span>
    {#each approvedRoutes as cidr (cidr)}
      <div class="option-row">
        <span>{cidr}</span>
        <button
          type="button"
          class="small-button"
          aria-label={`Remove ${cidr}`}
          disabled={busy}
          on:click={() => setRoute(cidr, false)}
        >
          Remove
        </button>
      </div>
    {/each}
    <form class="inline-form" on:submit|preventDefault={addRoute}>
      <input
        aria-label="Network to share"
        placeholder="192.168.10.0/24"
        bind:value={routeCidrDraft}
        disabled={busy}
      />
      <button type="submit" class="small-button" disabled={busy || !routeCidrDraft.trim()}>Allow</button>
    </form>
  </div>
</details>
