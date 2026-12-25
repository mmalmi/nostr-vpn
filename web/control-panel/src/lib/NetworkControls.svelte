<script lang="ts">
  import type { NetworkView, ParticipantView } from './types';

  export let network: NetworkView;
  export let busy = false;
  export let participantName: (participant: ParticipantView) => string;
  export let run: (path: string, body: Record<string, unknown>, label: string) => Promise<boolean>;

  let splitDomainDraft = '';
  let splitTargetsDraft = '';
  let policyExpanded = false;
  let policyDraft = '';
  let syncedNetworkId = '';
  let syncedPolicy = '';

  $: {
    const incoming = network.policyToml ?? '';
    if (network.id !== syncedNetworkId || policyDraft === syncedPolicy) {
      policyDraft = incoming;
    }
    syncedNetworkId = network.id;
    syncedPolicy = incoming;
  }

  $: dnsNodes = network.dnsNodeNpubs ?? [];
  $: primaryDnsNpub = dnsNodes[0] ?? '';
  $: splitDnsRules = network.splitDnsRules ?? [];

  $: dnsHint = !network.dnsOverride
    ? 'Selected, but not enforced. Devices keep using their local DNS.'
    : network.localIsDnsNode
      ? "This device serves the network's DNS, so it keeps its own resolver settings."
      : 'All DNS on this network resolves through the selected server. If it goes offline, lookups fail rather than falling back to the local network.';

  async function onSelectPrimaryDns(event: Event) {
    const chosen = (event.currentTarget as HTMLSelectElement).value;
    if (!chosen) {
      await run(
        '/api/set_network_dns',
        { networkId: network.id, dnsNodeNpubs: [], dnsOverride: false },
        'Saving network DNS',
      );
      return;
    }
    const next = [chosen, ...dnsNodes.filter((item) => item !== chosen)];
    await run(
      '/api/set_network_dns',
      { networkId: network.id, dnsNodeNpubs: next, dnsOverride: Boolean(network.dnsOverride) },
      'Saving network DNS',
    );
  }

  async function onToggleDnsOverride(event: Event) {
    const checked = (event.currentTarget as HTMLInputElement).checked;
    await run(
      '/api/set_network_dns',
      { networkId: network.id, dnsNodeNpubs: dnsNodes, dnsOverride: checked },
      'Saving network DNS',
    );
  }

  async function addSplitDns() {
    const domain = splitDomainDraft.trim();
    const targets = splitTargetsDraft
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (!domain || targets.length === 0) return;
    const ok = await run(
      '/api/set_network_split_dns',
      { networkId: network.id, domain, targets },
      'Saving split DNS',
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
      'Removing split DNS',
    );
  }

  async function savePolicy(toml: string) {
    await run(
      '/api/set_network_policy_toml',
      { networkId: network.id, policyToml: toml },
      toml.trim() ? 'Saving access rules' : 'Clearing access rules',
    );
  }
</script>

<div class="panel wide">
  <div class="section-heading">
    <div>
      <h3>Network DNS</h3>
      {#if network.dnsStatusText}
        <p class:blocked={network.dnsBlocked}>{network.dnsStatusText}</p>
      {/if}
    </div>
  </div>

  <label>
    <span>DNS server</span>
    <select value={primaryDnsNpub} disabled={!network.localIsAdmin || busy} on:change={onSelectPrimaryDns}>
      <option value="">Off</option>
      {#each network.participants as participant (participant.npub)}
        <option value={participant.npub}>{participantName(participant)}</option>
      {/each}
    </select>
  </label>

  {#if primaryDnsNpub}
    <label class="switch-row">
      <span>Override local DNS</span>
      <input
        type="checkbox"
        checked={Boolean(network.dnsOverride)}
        disabled={!network.localIsAdmin || busy}
        on:change={onToggleDnsOverride}
      />
    </label>
    <p class="settings-panel-help">{dnsHint}</p>
  {/if}

  <div class="detail-list">
    <div>
      <span>Split DNS by domain</span>
    </div>
    {#each splitDnsRules as rule (rule.domain)}
      <div class="inline-form">
        <span><code>{rule.domain}</code> &rarr; {rule.displayTargets}</span>
        {#if network.localIsAdmin}
          <button type="button" class="small-button danger" disabled={busy} on:click={() => removeSplitDns(rule.domain)}>
            Remove
          </button>
        {/if}
      </div>
    {/each}
    {#if network.localIsAdmin}
      <form class="inline-form" on:submit|preventDefault={addSplitDns}>
        <input placeholder="corp.internal" bind:value={splitDomainDraft} disabled={busy} />
        <input placeholder="Device name or IP" bind:value={splitTargetsDraft} disabled={busy} />
        <button type="submit" class="small-button" disabled={busy || !splitDomainDraft.trim() || !splitTargetsDraft.trim()}>
          Add
        </button>
      </form>
    {/if}
  </div>
</div>

<div class="panel wide">
  <div class="section-heading">
    <div>
      <h3>Access Rules</h3>
      <p>{network.policySummaryText || 'Allow all (no access rules)'}</p>
    </div>
  </div>
  <p class="settings-panel-help">
    When enabled, connections between devices are blocked unless allowed by a rule.
  </p>

  {#if network.localIsAdmin}
    <button type="button" class="secondary-button" on:click={() => (policyExpanded = !policyExpanded)}>
      {policyExpanded ? 'Hide access rules editor' : 'Edit access rules'}
    </button>
    {#if policyExpanded}
      <label>
        <span>Access rules (TOML)</span>
        <textarea rows="8" bind:value={policyDraft} disabled={busy}></textarea>
      </label>
      <div class="button-row">
        <button type="button" class="small-button primary" disabled={busy} on:click={() => savePolicy(policyDraft)}>
          Save Rules
        </button>
        {#if network.policyEnabled}
          <button
            type="button"
            class="small-button danger"
            disabled={busy}
            on:click={() => {
              policyDraft = '';
              savePolicy('');
            }}
          >
            Allow All
          </button>
        {/if}
      </div>
    {/if}
  {/if}
</div>
