import { expect, test, type Page } from '@playwright/test';
import type { NetworkView, ParticipantView, UiState } from '../src/lib/types';

import { state } from './fixtures';

const EXAMPLE = '[[grants]]\nsrc = "*"\ndst = "*"\nservices = ["*"]\n';

function device(npub: string, name: string, extra: Partial<ParticipantView> = {}): ParticipantView {
  return {
    npub, pubkeyHex: npub, alias: name, isAdmin: false, tunnelIp: '10.44.1.2/32',
    magicDnsAlias: name, magicDnsName: `${name}.nvpn`, txBytes: 0, rxBytes: 0,
    advertisedRoutes: [], offersExitNode: false, reachable: true,
    fipsEndpointNpub: '', fipsEndpointHints: [], fipsTransportAddr: '', fipsTransportType: '',
    fipsPacketsSent: 0, fipsPacketsRecv: 0, fipsBytesSent: 0, fipsBytesRecv: 0,
    state: 'online', meshState: 'present', statusText: 'Online', lastSeenText: '', ...extra,
  };
}

/** Answers like the control panel's API, holding one network in memory. */
async function open(page: Page, network: Partial<NetworkView> = {}) {
  const ui: UiState = state('Connected', true);
  Object.assign(ui.networks[0], {
    name: 'Home', policyExampleToml: EXAMPLE,
    participants: [device('npub1server', 'server'), device('npub1laptop', 'laptop')],
    ...network,
  });
  const home = ui.networks[0];
  ui.networks.push({
    ...home, id: 'cabin', name: 'Cabin', enabled: false, networkId: 'aabbccdd',
    participants: [device('npub1stove', 'stove')],
  });
  const requests: { path: string; body: Record<string, unknown> }[] = [];
  await page.route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname.replace('/api/', '');
    const body = path === 'tick' ? {} : route.request().postDataJSON();
    if (path !== 'tick') requests.push({ path, body });
    if (path === 'update_settings') Object.assign(ui, body);
    if (path === 'set_network_dns') {
      Object.assign(home, { dnsNodeNpubs: body.dnsNodeNpubs, dnsOverride: body.dnsOverride });
    }
    if (path === 'set_network_policy_toml') {
      Object.assign(home, {
        policyToml: body.policyToml, policyEnabled: Boolean(body.policyToml), policySummaryText: 'Restricted · 1 rule',
        policyExampleToml: body.policyToml ? '' : EXAMPLE,
      });
    }
    if (path === 'rename_network') home.name = String(body.name);
    if (path === 'set_network_enabled') ui.networks.forEach((item) => (item.enabled = item.id === body.networkId));
    if (path === 'remove_network') ui.networks = ui.networks.filter((item) => item.id !== body.networkId);
    if (path === 'remove_participant') {
      home.participants = home.participants.filter((item) => item.npub !== body.npub);
    }
    if (path === 'set_network_approved_route') home.participants[0].approvedRoutes = [body.cidr];
    await route.fulfill({ json: ui });
  });
  await page.goto('/');
  return requests;
}

test('a network has its own settings page, one press away', async ({ page }) => {
  const requests = await open(page);
  await expect(page.getByText('Network DNS')).toHaveCount(0);
  await page.getByRole('button', { name: 'Home settings' }).click();
  await expect(page.getByRole('heading', { name: 'Home' })).toBeVisible();
  await expect(page.getByLabel('Use for all DNS lookups')).toHaveCount(0);

  await page.getByLabel('Add server').selectOption({ label: 'server.nvpn' });
  await expect(page.getByText('Not in use yet.')).toBeVisible();
  await page.getByLabel('Use for all DNS lookups').check();
  await expect(page.getByText('If no server is online, lookups stop.')).toBeVisible();
  await page.getByRole('button', { name: 'Remove server.nvpn' }).click();
  await expect(page.getByLabel('Use for all DNS lookups')).toHaveCount(0);
  expect(requests.at(-1)?.body).toEqual({ networkId: 'test', dnsNodeNpubs: [], dnsOverride: false });

  await page.getByRole('button', { name: 'Back to Settings' }).click();
  await expect(page.getByRole('heading', { name: 'General' })).toBeVisible();
});

test('a change that is not saved flips its switch back', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Home settings' }).click();
  await page.route('**/api/update_settings', (route) => route.fulfill({ status: 400, json: { error: 'Not saved' } }));
  const shared = page.getByLabel('Use networks shared by other devices');
  await shared.click();
  await expect(page.getByText('Not saved')).toBeVisible();
  await expect(shared).toBeChecked();
});

test('access rules start from an example and can be removed', async ({ page }) => {
  const requests = await open(page);
  await page.getByRole('button', { name: 'Home settings' }).click();
  await page.getByText('Edit rules').click();
  const save = page.locator('.options').getByRole('button', { name: 'Save', exact: true });
  await expect(save).toBeDisabled();
  await page.getByRole('button', { name: 'Start from an example' }).click();
  await save.click();
  await expect(page.getByText('Restricted · 1 rule')).toBeVisible();
  await expect(save).toBeDisabled();
  expect(requests.at(-1)?.body).toEqual({ networkId: 'test', policyToml: EXAMPLE });

  page.on('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: 'Remove all rules' }).click();
  await expect(page.getByText('Every device can connect to every other.')).toBeVisible();
  await expect(page.getByLabel('Access rules')).toHaveValue('');
});

test('people who are not admins only see what is in use', async ({ page }) => {
  await open(page, { localIsAdmin: false });
  await page.getByRole('button', { name: 'Home settings' }).click();
  await expect(page.getByText('Only admins can change DNS and access rules')).toBeVisible();
  await expect(page.getByLabel('Use networks shared by other devices')).toBeChecked();
  await expect(page.getByRole('heading', { name: 'Network DNS' })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Access rules' })).toHaveCount(0);
  await expect(page.getByLabel('Name', { exact: true })).toHaveCount(0);
  await expect(page.getByText('Network ID', { exact: true })).toBeVisible();
});

test('Settings stays short and lists every network', async ({ page }) => {
  await open(page, { dnsBlocked: true, dnsStatusText: 'No DNS server is online' });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByLabel('Device name')).toBeVisible();
  for (const moved of ['Tunnel IP', 'Relay addresses', 'Connect to non-roster FIPS peers', 'Network ID']) {
    await expect(page.getByLabel(moved)).toHaveCount(0);
  }

  await page.getByRole('button', { name: /^Diagnostics/ }).click();
  await expect(page.getByText('Roster FIPS')).toBeVisible();
  await page.getByRole('button', { name: 'Back to Settings' }).click();
  await page.getByRole('button', { name: /^Advanced/ }).click();
  await expect(page.getByLabel('Tunnel IP')).toBeVisible();
  await page.getByRole('button', { name: 'Back to Settings' }).click();
  await page.getByRole('button', { name: /^Cabin/ }).click();
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Cabin');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByRole('button', { name: /^Home .*DNS problem$/ })).toBeVisible();

  await page.getByRole('combobox', { name: 'Network' }).selectOption({ label: 'Home' });
  await page.getByRole('button', { name: 'Devices' }).click();
  await page.getByRole('button', { name: 'No DNS server is online' }).click();
  await expect(page.getByRole('heading', { name: 'Network DNS' })).toBeVisible();
});

test('a network is renamed, activated and deleted on its own page', async ({ page }) => {
  const requests = await open(page);
  await page.getByRole('button', { name: 'Home settings' }).click();
  const save = page.locator('.network-form').getByRole('button', { name: 'Save', exact: true });
  await expect(save).toBeDisabled();
  await page.getByLabel('Name', { exact: true }).fill('House');
  await save.click();
  await expect(save).toBeDisabled();
  // The network ID was left alone, so it is not sent.
  expect(requests).toEqual([{ path: 'rename_network', body: { networkId: 'test', name: 'House' } }]);

  await page.getByRole('button', { name: 'Back to Settings' }).click();
  await page.getByRole('button', { name: /^Cabin .*Inactive$/ }).click();
  await page.getByRole('button', { name: 'Activate' }).click();
  await expect(page.getByRole('button', { name: 'Activate' })).toHaveCount(0);
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Cabin');
  await expect(page.getByLabel('Network ID', { exact: true })).toHaveValue('aabb-ccdd');

  page.on('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: 'Delete this network' }).click();
  await expect(page.getByRole('heading', { name: 'General' })).toBeVisible();
  await expect(page.getByRole('button', { name: /^Cabin/ })).toHaveCount(0);
  expect(requests.at(-1)).toEqual({ path: 'remove_network', body: { networkId: 'cabin' } });
});

test('a device asking to share a network is shown up front', async ({ page }) => {
  const requests = await open(page, {
    participants: [device('npub1server', 'server', { advertisedRoutes: ['0.0.0.0/0', '192.168.10.0/24'] })],
  });
  await page.getByRole('button', { name: /server\.nvpn/ }).click();
  await page.getByRole('button', { name: 'Allow 192.168.10.0/24' }).click();
  await expect(page.getByText('Wants to share')).toHaveCount(0);
  expect(requests.at(-1)?.body).toMatchObject({ cidr: '192.168.10.0/24', approved: true });
  await page.getByText('IP and shared networks').click();
  await expect(page.getByRole('button', { name: 'Remove 192.168.10.0/24' })).toBeVisible();
});

test('the browser goes back and forward between Settings and its pages', async ({ page }) => {
  await page.goto('about:blank');
  await open(page, { dnsBlocked: true, dnsStatusText: 'No DNS server is online' });
  const general = page.getByRole('heading', { name: 'General' });
  const diagnostics = page.getByRole('heading', { name: 'Diagnostics' });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await page.getByRole('button', { name: /^Diagnostics/ }).click();
  await expect(diagnostics).toBeVisible();
  await page.goBack();
  await expect(general).toBeVisible();
  await page.goForward();
  await expect(diagnostics).toBeVisible();
  await page.reload();
  await expect(diagnostics).toBeVisible();

  // Going from one page straight to another still leads back to Settings.
  await page.getByRole('button', { name: 'Home settings' }).click();
  await expect(page.getByRole('heading', { name: 'Home' })).toBeVisible();
  await page.getByRole('button', { name: 'Back to Settings' }).click();
  await expect(general).toBeVisible();
  await page.getByRole('button', { name: /^Cabin/ }).click();
  await page.reload();
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Cabin');

  // A page opened from Devices leads back there.
  await page.getByRole('combobox', { name: 'Network' }).selectOption({ label: 'Home' });
  await page.getByRole('button', { name: 'Devices' }).click();
  await page.getByRole('button', { name: 'No DNS server is online' }).click();
  await expect(page.getByRole('heading', { name: 'Network DNS' })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('button', { name: 'No DNS server is online' })).toBeVisible();

  // Closed pages leave nothing behind: one more Back leaves the panel.
  await page.goBack();
  expect(page.url()).toBe('about:blank');
});

test('on a narrow screen the browser goes back from a device to the list', async ({ page }) => {
  await page.goto('about:blank');
  await page.setViewportSize({ width: 390, height: 700 });
  const names = Array.from({ length: 30 }, (_, index) => `device${index + 1}`);
  await open(page, { participants: names.map((name) => device(`npub1${name}`, name)) });
  const row = page.locator('.device-list-row', { hasText: 'device25' });
  const opened = page.locator('.detail-header').getByRole('heading', { name: 'device25' });
  const removed = page.locator('.device-list-row', { hasText: 'device24' });

  // The device starts at its top, and going back keeps the place in the list.
  await row.click();
  await expect(opened).toBeInViewport();
  await page.goBack();
  await expect(row).toBeInViewport();
  await page.goForward();
  await expect(opened).toBeVisible();
  await page.reload();
  await expect(opened).toBeVisible();
  await page.getByRole('button', { name: 'Back to Devices' }).click();
  await expect(row).toBeVisible();

  // Settings opened from a device lead back to it, or all the way out from the panel.
  await row.click();
  await page.getByRole('button', { name: 'Home settings' }).click();
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Home');
  await page.goBack();
  await expect(opened).toBeVisible();
  await page.getByRole('button', { name: 'Home settings' }).click();
  await page.getByRole('button', { name: 'Back to Settings' }).click();
  await expect(page.getByRole('heading', { name: 'General' })).toBeVisible();
  await page.getByRole('button', { name: 'Devices', exact: true }).click();
  await expect(row).toBeVisible();

  // Another network has other devices, so its list is shown.
  await row.click();
  await page.getByRole('combobox', { name: 'Network' }).selectOption({ label: 'Cabin' });
  await expect(page.locator('.device-list-row', { hasText: 'stove' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Network' }).selectOption({ label: 'Home' });

  // A removed device closes instead of turning into another one.
  page.on('dialog', (dialog) => dialog.accept());
  await removed.click();
  await page.getByRole('button', { name: 'Remove', exact: true }).click();
  await expect(row).toBeVisible();
  await expect(removed).toHaveCount(0);

  // With room for both, a device opens beside the list and is no step of its own.
  await row.click();
  await expect(opened).toBeVisible();
  await page.setViewportSize({ width: 1280, height: 700 });
  await expect(row).toBeVisible();
  await expect(opened).toBeVisible();
  await page.locator('.device-list-row', { hasText: 'device23' }).click();
  await expect(page.locator('.detail-header').getByRole('heading', { name: 'device23' })).toBeVisible();
  await page.goBack();
  expect(page.url()).toBe('about:blank');
});
