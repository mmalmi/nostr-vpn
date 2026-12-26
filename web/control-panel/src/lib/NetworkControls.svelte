<script lang="ts">
  import { tick } from 'svelte';
  import CopyButton from './CopyButton.svelte';
  import { displayNetworkId, normalizeNetworkIdInput } from './format';
  import type { NetworkView, ParticipantView } from './types';

  export let network: NetworkView;
  export let savedNetworks: NetworkView[] = [];
  export let acceptRoutes = true;
  export let busy = false;
  export let participantName: (participant: ParticipantView) => string;
  export let run: (path: string, body: Record<string, unknown>, label: string) => Promise<boolean>;
  export let onActivate: (network: NetworkView) => Promise<void>;
  export let onRemove: (network: NetworkView) => Promise<void>;
  export let onCopied: (event: CustomEvent<{ label: string }>) => void;
  export let onBack: () => void;

  let nameDraft = '';
  let networkIdDraft = '';
  let syncedName = '';
  let syncedId = '';
  let splitDomainDraft = '';
  let splitTargetsDraft = '';
  let policyDraft = '';
  let syncedNetworkId = '';
  let syncedPolicy = '';

  $: savedPolicy = network.policyToml ?? '';
  $: savedName = network.name;
  $: savedId = displayNetworkId(network.networkId);
  // Follow saved values, but never replace what someone is still typing.
  $: {
    const switched = network.id !== syncedNetworkId;
    if (switched || policyDraft === syncedPolicy) policyDraft = savedPolicy;
    if (switched || nameDraft === syncedName) nameDraft = savedName;
    if (switched || networkIdDraft === syncedId) networkIdDraft = savedId;
    syncedNetworkId = network.id;
    syncedPolicy = savedPolicy;
    syncedName = savedName;
    syncedId = savedId;
  }
  $: nameChanged = Boolean(nameDraft.trim()) && nameDraft.trim() !== savedName;
  $: idChanged = Boolean(normalizeNetworkIdInput(networkIdDraft))
    && normalizeNetworkIdInput(networkIdDraft) !== normalizeNetworkIdInput(network.networkId);

  $: isAdmin = Boolean(network.localIsAdmin);
  $: servers = network.dnsNodeNpubs ?? [];
  $: candidates = (network.participants).filter((item) => !servers.includes(item.npub));
  $: splitDnsRules = network.splitDnsRules ?? [];
  $: showDns = isAdmin || servers.length > 0 || Boolean(network.dnsOverride) || splitDnsRules.length > 0;
  $: showRules = isAdmin || Boolean(network.policyEnabled);
  $: dnsHint = network.dnsBlocked
    ? network.dnsStatusText ?? ''
    : servers.length === 0
      ? 'Let your own devices answer DNS lookups for this network.'
      : !network.dnsOverride
        ? 'Not in use yet. Devices keep their own DNS settings.'
        : network.localIsDnsNode
          ? 'This device is a DNS server, so it keeps its own DNS settings.'
          : 'Every device looks up names here. If no server is online, lookups stop.';

  function serverName(npub: string): string {
    const participant = network.participants.find((item) => item.npub === npub);
    return participant ? participantName(participant) : npub;
  }

  async function saveNetwork() {
    const networkId = network.id;
    const meshId = normalizeNetworkIdInput(networkIdDraft);
    const saveId = idChanged;
    if (nameChanged) {
      const ok = await run('/api/rename_network', { networkId, name: nameDraft.trim() }, 'Saving network');
      if (!ok) return;
    }
    if (saveId) {
      const ok = await run('/api/set_network_mesh_id', { networkId, meshId }, 'Saving network ID');
      if (!ok) return;
    }
    await tick();
    nameDraft = network.name;
    networkIdDraft = displayNetworkId(network.networkId);
  }

  async function saveDns(dnsNodeNpubs: string[], dnsOverride: boolean) {
    await run(
      '/api/set_network_dns',
      { networkId: network.id, dnsNodeNpubs, dnsOverride },
      'Saving network DNS',
    );
  }

  async function addServer(event: Event) {
    const select = event.currentTarget as HTMLSelectElement;
    const npub = select.value;
    select.value = '';
    if (npub) await saveDns([...servers, npub], Boolean(network.dnsOverride));
  }

  async function removeServer(npub: string) {
    const next = servers.filter((item) => item !== npub);
    await saveDns(next, next.length > 0 && Boolean(network.dnsOverride));
  }

  async function setSwitch(event: Event, saved: () => boolean, save: (value: boolean) => Promise<unknown>) {
    const input = event.currentTarget as HTMLInputElement;
    await save(input.checked);
    await tick();
    // Show what is saved, also when the change was rejected.
    input.checked = saved();
  }

  async function addSplitDns() {
    const domain = splitDomainDraft.trim();
    const targets = splitTargetsDraft.split(/[\s,]+/).filter(Boolean);
    if (!domain || targets.length === 0) return;
    const ok = await run(
      '/api/set_network_split_dns',
      { networkId: network.id, domain, targets },
      'Saving DNS by domain',
    );
    if (ok) {
      splitDomainDraft = '';
      splitTargetsDraft = '';
    }
  }

  async function removeSplitDns(domain: string) {
    await run(
      '/api/set_network_split_dns',
      { networkId: network.id, domain, targets: [] },
      'Removing DNS by domain',
    );
  }

  async function savePolicy(policyToml: string) {
    const ok = await run(
      '/api/set_network_policy_toml',
      { networkId: network.id, policyToml },
      'Saving access rules',
    );
    if (ok) {
      await tick();
      policyDraft = network.policyToml ?? '';
    }
  }

  async function removePolicy() {
    if (window.confirm('Remove all access rules?\n\nEvery device will be able to connect to every other.')) {
      await savePolicy('');
    }
  }
</script>

<section class="subpage">
  <header class="subpage-header">
    <button type="button" class="small-button" aria-label="Back to Devices" on:click={onBack}>Back</button>
    <div>
      <h2>Network options</h2>
      <p>{network.name}{isAdmin ? '' : ' · Only admins can change DNS and access rules'}</p>
    </div>
  </header>

  <div class="panel">
    <div class="section-heading">
      <h3>Network</h3>
      {#if !network.enabled}
        <button type="button" class="small-button primary" disabled={busy} on:click={() => onActivate(network)}>
          Activate
        </button>
      {/if}
    </div>
    {#if isAdmin}
      <form class="network-form" on:submit|preventDefault={saveNetwork}>
        <label>
          <span>Name</span>
          <input bind:value={nameDraft} autocomplete="off" disabled={busy} />
        </label>
        <label>
          <span>Network ID</span>
          <input bind:value={networkIdDraft} autocomplete="off" spellcheck="false" disabled={busy} />
        </label>
        <CopyButton value={network.networkId} label="Network ID" on:copied={onCopied} />
        <button type="submit" class="small-button" disabled={busy || !(nameChanged || idChanged)}>Save</button>
      </form>
    {:else}
      <div class="option-row network-id">
        <span class="option-role">Network ID</span>
        <strong>{savedId}</strong>
        <CopyButton value={network.networkId} label="Network ID" on:copied={onCopied} />
      </div>
    {/if}
  </div>

  <div class="panel">
    <div class="section-heading"><h3>Shared networks</h3></div>
    <label class="switch-row">
      <span>Use networks shared by other devices</span>
      <input
        type="checkbox"
        checked={acceptRoutes}
        disabled={busy}
        on:change={(event) =>
          setSwitch(event, () => acceptRoutes, (value) =>
            run('/api/update_settings', { acceptRoutes: value }, 'Saving settings'))}
      />
    </label>
    <p class="settings-panel-help">
      Reach local networks, such as 192.168.10.0/24, through devices that share them.
    </p>
  </div>

  {#if showDns}
    <div class="panel">
      <div class="section-heading">
        <h3>Network DNS</h3>
        {#if isAdmin && candidates.length > 0}
          <select class="add-server" aria-label="Add server" disabled={busy} on:change={addServer}>
            <option value="">Add server</option>
            {#each candidates as participant (participant.npub)}
              <option value={participant.npub}>{participantName(participant)}</option>
            {/each}
          </select>
        {/if}
      </div>
      <p class="settings-panel-help" class:blocked={network.dnsBlocked}>{dnsHint}</p>

      {#each servers as npub, index (npub)}
        <div class="option-row">
          <span>{serverName(npub)}</span>
          <span class="option-role">{index === 0 ? 'Primary' : 'Backup'}</span>
          {#if isAdmin}
            <button
              type="button"
              class="small-button"
              aria-label={`Remove ${serverName(npub)}`}
              disabled={busy}
              on:click={() => removeServer(npub)}
            >
              Remove
            </button>
          {/if}
        </div>
      {/each}

      <!-- Still shown without servers, so lookups that are stuck can be freed. -->
      {#if servers.length > 0 || network.dnsOverride}
        <label class="switch-row">
          <span>Use for all DNS lookups</span>
          <input
            type="checkbox"
            checked={Boolean(network.dnsOverride)}
            disabled={!isAdmin || busy}
            on:change={(event) =>
              setSwitch(event, () => Boolean(network.dnsOverride), (value) => saveDns(servers, value))}
          />
        </label>
      {/if}

      {#if isAdmin || splitDnsRules.length > 0}
        <details class="options">
          <summary>DNS by domain{splitDnsRules.length > 0 ? ` (${splitDnsRules.length})` : ''}</summary>
          <div class="options-body">
            <p class="settings-panel-help">Send lookups for one domain to a device or an IP address.</p>
            {#each splitDnsRules as rule (rule.domain)}
              <div class="option-row">
                <span>{rule.domain} &rarr; {rule.displayTargets}</span>
                {#if isAdmin}
                  <button
                    type="button"
                    class="small-button"
                    aria-label={`Remove ${rule.domain}`}
                    disabled={busy}
                    on:click={() => removeSplitDns(rule.domain)}
                  >
                    Remove
                  </button>
                {/if}
              </div>
            {/each}
            {#if isAdmin}
              <form class="inline-form domain-form" on:submit|preventDefault={addSplitDns}>
                <input aria-label="Domain" placeholder="corp.internal" bind:value={splitDomainDraft} disabled={busy} />
                <input
                  aria-label="Device names or IPs"
                  placeholder="Device names or IPs"
                  bind:value={splitTargetsDraft}
                  disabled={busy}
                />
                <button
                  type="submit"
                  class="small-button"
                  disabled={busy || !splitDomainDraft.trim() || !splitTargetsDraft.trim()}
                >
                  Add
                </button>
              </form>
            {/if}
          </div>
        </details>
      {/if}
    </div>
  {/if}

  {#if showRules}
    <div class="panel">
      <div class="section-heading">
        <h3>Access rules</h3>
        <p>{network.policyEnabled ? network.policySummaryText : 'Off'}</p>
      </div>
      <p class="settings-panel-help">
        {network.policyEnabled
          ? 'Devices can only make the connections these rules allow.'
          : 'Every device can connect to every other. Add rules to limit that.'}
      </p>

      {#if isAdmin}
        <details class="options">
          <summary>Edit rules</summary>
          <div class="options-body">
            <textarea
              class="rules-editor"
              aria-label="Access rules"
              rows="10"
              spellcheck="false"
              bind:value={policyDraft}
              disabled={busy}
            ></textarea>
            <div class="button-row">
              <button
                type="button"
                class="small-button primary"
                disabled={busy || policyDraft === savedPolicy}
                on:click={() => savePolicy(policyDraft)}
              >
                Save
              </button>
              {#if !policyDraft && network.policyExampleToml}
                <button
                  type="button"
                  class="small-button"
                  disabled={busy}
                  on:click={() => (policyDraft = network.policyExampleToml ?? '')}
                >
                  Start from an example
                </button>
              {/if}
              {#if network.policyEnabled}
                <button type="button" class="small-button danger" disabled={busy} on:click={removePolicy}>
                  Remove all rules
                </button>
              {/if}
            </div>
          </div>
        </details>
      {/if}
    </div>
  {/if}

  {#if savedNetworks.length > 0}
    <div class="panel">
      <details class="options">
        <summary>Saved networks ({savedNetworks.length})</summary>
        <div class="options-body">
          {#each savedNetworks as saved (saved.id)}
            <div class="option-row">
              <span>{saved.name}</span>
              <button
                type="button"
                class="small-button"
                aria-label={`Activate ${saved.name}`}
                disabled={busy}
                on:click={() => onActivate(saved)}
              >
                Activate
              </button>
              <button
                type="button"
                class="small-button"
                aria-label={`Remove ${saved.name}`}
                disabled={busy}
                on:click={() => onRemove(saved)}
              >
                Remove
              </button>
            </div>
          {/each}
        </div>
      </details>
    </div>
  {/if}

  <div class="button-row">
    <button type="button" class="small-button danger" disabled={busy} on:click={() => onRemove(network)}>
      Delete this network
    </button>
  </div>
</section>
