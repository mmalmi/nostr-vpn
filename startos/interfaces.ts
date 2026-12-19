import { i18n } from './i18n'
import { panelStore } from './panelStore'
import { sdk } from './sdk'
import { panelUsername, uiPort } from './utils'

export const setInterfaces = sdk.setupInterfaces(async ({ effects }) => {
  // Keep the raw peer binding on the daemon's default port, separate from HTTP.
  const peerPort = 51820
  const peerHost = sdk.MultiHost.of(effects, 'fips-udp')
  // SDK 2.0.9 forwards the StartOS transport option for raw bindings.
  const peerOptions = {
    protocol: null,
    transport: 'udp',
    preferredExternalPort: peerPort,
    addSsl: null,
    secure: { ssl: false },
  }
  const peerOrigin = await peerHost.bindPort(peerPort, peerOptions)
  const peer = sdk.createInterface(effects, {
    id: 'fips-udp',
    name: i18n('FIPS peer connections'),
    description: i18n('UDP port for direct VPN peer connections'),
    type: 'api',
    masked: false,
    schemeOverride: { noSsl: 'udp', ssl: null },
    username: null,
    path: '',
    query: {},
  })
  const peers = await peerOrigin.export([peer])

  const password = await panelStore
    .read((s) => s.controlPanelPassword)
    .const(effects)
  if (!password) return [peers]

  const uiMulti = sdk.MultiHost.of(effects, 'ui-multi')
  const uiOrigin = await uiMulti.bindPort(uiPort, {
    protocol: 'http',
    addSsl: {
      auth: {
        type: 'basic',
        credentials: [{ username: panelUsername, password }],
        realm: null,
      },
    },
  })
  const ui = sdk.createInterface(effects, {
    name: i18n('Web UI'),
    id: 'ui',
    description: i18n('Open the Nostr VPN control panel'),
    type: 'ui',
    masked: false,
    schemeOverride: null,
    username: null,
    path: '',
    query: {},
  })

  return [peers, await uiOrigin.export([ui])]
})
