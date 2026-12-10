const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { after, test } = require('node:test')

const root = path.resolve(__dirname, '..')
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nvpn-startos-test-'))
after(() => fs.rmSync(temp, { recursive: true, force: true }))
fs.symlinkSync(
  path.join(root, 'node_modules'),
  path.join(temp, 'node_modules'),
  'dir',
)
execFileSync(process.execPath, [
  require.resolve('typescript/bin/tsc'),
  '-p',
  path.join(root, 'tsconfig.json'),
  '--outDir',
  temp,
])
const { sdk } = require(path.join(temp, 'sdk'))
const store = require(path.join(temp, 'panelStore'))
const { setPanelPassword } = require(path.join(temp, 'actions'))
const { setInterfaces } = require(path.join(temp, 'interfaces'))
const { main } = require(path.join(temp, 'main'))
const { manifest } = require(path.join(temp, 'index'))

// Exercise the real package and pinned SDK, recording the calls made to StartOS.
async function configure(t, stored) {
  const file = path.join(temp, t.name + '.json')
  if (stored) fs.writeFileSync(file, JSON.stringify(stored))
  const original = store.panelStore
  store.panelStore = original.withPath(file)
  t.after(() => {
    store.panelStore = original
  })
  const effects = { isInContext: true }
  for (const method of [
    'bind',
    'exportServiceInterface',
    'clearBindings',
    'clearServiceInterfaces',
  ]) {
    effects[method] = t.mock.fn(async () => {})
  }
  t.mock.method(sdk.Daemons, 'dynamic', (effects, build) => build({ effects }))
  async function render() {
    await setInterfaces(effects)
    return (await main({ effects })).entries
  }
  return { effects, file, render }
}

test('fresh install exports the peer port and clears prior UI bindings', async (t) => {
  const { effects, render } = await configure(t)
  assert.deepEqual(
    (await render()).map((d) => d.id),
    ['prepare-data', 'daemon'],
  )
  assert.deepEqual(
    effects.bind.mock.calls.map((call) => call.arguments[0]),
    [
      {
        id: 'fips-udp',
        internalPort: 51820,
        protocol: null,
        preferredExternalPort: 51820,
        transport: 'udp',
        secure: { ssl: false },
        addSsl: null,
      },
    ],
  )
  const peers = effects.exportServiceInterface.mock.calls.map(
    (call) => call.arguments[0],
  )
  assert.deepEqual(
    peers.map((peer) => peer.id),
    ['fips-udp'],
  )
  assert.deepEqual(peers[0].addressInfo, {
    hostId: 'fips-udp',
    internalPort: 51820,
    scheme: 'udp',
    sslScheme: null,
    suffix: '',
    username: null,
  })
  assert.deepEqual(effects.clearBindings.mock.calls[0].arguments, [
    { except: [{ id: 'fips-udp', internalPort: 51820 }] },
  ])
  assert.deepEqual(effects.clearServiceInterfaces.mock.calls[0].arguments, [
    { except: ['fips-udp'] },
  ])
})

test('community credential configures the authenticated StartOS route to the loopback panel', async (t) => {
  const password = 'existing-fixture-password'
  const { effects, render } = await configure(t, {
    controlPanelPassword: password,
  })
  const daemons = await render()
  const bindings = effects.bind.mock.calls.map((call) => call.arguments[0])
  assert.deepEqual(bindings.map((binding) => binding.id).sort(), [
    'fips-udp',
    'ui-multi',
  ])
  const binding = bindings.find((item) => item.id === 'ui-multi')
  const ui = effects.exportServiceInterface.mock.calls
    .map((call) => call.arguments[0])
    .find((item) => item.id === 'ui')
  assert.deepEqual(binding.addSsl.auth, {
    type: 'basic',
    realm: null,
    credentials: [{ username: 'admin', password }],
  })
  assert.equal(ui.addressInfo.sslScheme, 'https')
  assert.equal(ui.addressInfo.hostId, binding.id)
  assert.equal(ui.addressInfo.internalPort, binding.internalPort)
  assert.equal(manifest.osVersion, '0.4.1')
  const backend = daemons.find((d) => d.id === 'web')
  const listener = daemons.find((d) => d.id === 'web-listener')
  assert.deepEqual(listener.requires, ['web'])
  assert.equal(listener.subcontainer, backend.subcontainer)
  assert.deepEqual(backend.exec.command.slice(0, 4), [
    '/usr/local/bin/nvpn-web',
    '--listen',
    '127.0.0.1:38081',
    '--behind-trusted-proxy',
  ])
  assert.deepEqual(listener.exec.command, [
    'socat',
    `TCP4-LISTEN:${binding.internalPort},so-bindtodevice=eth0,fork,reuseaddr`,
    'TCP4:127.0.0.1:38081',
  ])
})

test('password setup and rotation preserve other settings and register only the current credential', async (t) => {
  const { effects, file, render } = await configure(t, { otherSetting: 'keep' })
  assert.equal(
    (await render()).some((d) => d.id === 'web-listener'),
    false,
  )
  let previous
  for (let i = 0; i < 2; i++) {
    const { result } = await setPanelPassword.run({ effects })
    assert.equal(result.masked, true)
    assert.ok(result.value && result.value !== previous)
    assert.deepEqual(JSON.parse(fs.readFileSync(file)), {
      controlPanelPassword: result.value,
      otherSetting: 'keep',
    })
    assert.ok((await render()).some((d) => d.id === 'web-listener'))
    const [binding] = effects.bind.mock.calls.at(-1).arguments
    assert.deepEqual(binding.addSsl.auth.credentials, [
      { username: 'admin', password: result.value },
    ])
    previous = result.value
  }
})
