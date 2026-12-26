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
    if (path === 'set_network_approved_route') home.participants[0].approvedRoutes = [body.cidr];
    await route.fulfill({ json: ui });
  });
  await page.goto('/');
  return requests;
}

test('network options stay out of the way until opened from Devices', async ({ page }) => {
  const requests = await open(page);
  await expect(page.getByText('Network DNS')).toHaveCount(0);
  await page.getByRole('button', { name: 'Network options' }).click();
  await expect(page.getByRole('heading', { name: 'Network options' })).toBeVisible();
  await expect(page.getByLabel('Use for all DNS lookups')).toHaveCount(0);

  await page.getByLabel('Add server').selectOption({ label: 'server.nvpn' });
  await expect(page.getByText('Not in use yet.')).toBeVisible();
  await page.getByLabel('Use for all DNS lookups').check();
  await expect(page.getByText('If no server is online, lookups stop.')).toBeVisible();
  await page.getByRole('button', { name: 'Remove server.nvpn' }).click();
  await expect(page.getByLabel('Use for all DNS lookups')).toHaveCount(0);
  expect(requests.at(-1)?.body).toEqual({ networkId: 'test', dnsNodeNpubs: [], dnsOverride: false });

  await page.getByRole('button', { name: 'Back to Devices' }).click();
  await expect(page.getByRole('heading', { name: 'Devices' })).toBeVisible();
});

test('a change that is not saved flips its switch back', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Network options' }).click();
  await page.route('**/api/update_settings', (route) => route.fulfill({ status: 400, json: { error: 'Not saved' } }));
  const shared = page.getByLabel('Use networks shared by other devices');
  await shared.click();
  await expect(page.getByText('Not saved')).toBeVisible();
  await expect(shared).toBeChecked();
});

test('access rules start from an example and can be removed', async ({ page }) => {
  const requests = await open(page);
  await page.getByRole('button', { name: 'Network options' }).click();
  await page.getByText('Edit rules').click();
  const save = page.getByRole('button', { name: 'Save', exact: true });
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
  await page.getByRole('button', { name: 'Network options' }).click();
  await expect(page.getByText('Only admins can change DNS and access rules')).toBeVisible();
  await expect(page.getByLabel('Use networks shared by other devices')).toBeChecked();
  await expect(page.getByRole('heading', { name: 'Network DNS' })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Access rules' })).toHaveCount(0);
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
