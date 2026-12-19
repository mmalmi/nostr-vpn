import type { T } from '@start9labs/start-sdk'
import { i18n } from './i18n'
import { sdk } from './sdk'
import { panelStore } from './panelStore'
import { dataMount, panelBackend, uiPort } from './utils'

const commonEnv = {
  HOME: '/data/home',
  XDG_CONFIG_HOME: '/data/config',
  RUST_LOG: 'info',
}

export const main = sdk.setupMain(async ({ effects }) =>
  sdk.Daemons.dynamic(effects, planDaemons),
)

async function planDaemons({ effects }: { effects: T.Effects }) {
  console.info(i18n('Starting Nostr VPN'))

  const daemonSub = sdk.SubContainer.of(
    effects,
    { imageId: 'app' },
    dataMount,
    'nostr-vpn-daemon',
  )
  const webSub = sdk.SubContainer.of(
    effects,
    { imageId: 'app' },
    dataMount,
    'nostr-vpn-web',
  )

  const daemons = sdk.Daemons.of(effects)
    .addOneshot('prepare-data', {
      subcontainer: daemonSub,
      exec: {
        command: ['mkdir', '-p', '/data/home', '/data/config/nvpn'],
        user: 'root',
      },
      requires: [],
    })
    .addDaemon('daemon', {
      subcontainer: daemonSub,
      exec: {
        command: [
          '/usr/local/bin/nvpn',
          'daemon',
          '--paused',
          '--config',
          '/data/config/nvpn/config.toml',
        ],
        env: commonEnv,
      },
      ready: {
        display: i18n('Mesh daemon'),
        fn: () =>
          sdk.healthCheck.runHealthScript(['pgrep', '-x', 'nvpn'], daemonSub, {
            message: () => i18n('The mesh daemon is running'),
            errorMessage: i18n('The mesh daemon is not running'),
          }),
      },
      requires: ['prepare-data'],
    })

  const enabled = await panelStore
    .read((s) => Boolean(s.controlPanelPassword))
    .const(effects)
  if (!enabled) return daemons

  return daemons
    .addDaemon('web', {
      subcontainer: webSub,
      exec: {
        command: [
          '/usr/local/bin/nvpn-web',
          '--listen',
          panelBackend,
          '--behind-trusted-proxy',
          '--config',
          '/data/config/nvpn/config.toml',
        ],
        env: {
          ...commonEnv,
          NVPN_CLI_PATH: '/usr/local/bin/nvpn',
          NVPN_DAEMON_STATUS_MODE: 'state-file',
          NVPN_EXTERNAL_DAEMON: 'true',
        },
      },
      ready: {
        display: null,
        fn: () =>
          sdk.healthCheck.runHealthScript(['pgrep', '-x', 'nvpn-web'], webSub),
      },
      requires: ['daemon'],
    })
    .addDaemon('web-listener', {
      subcontainer: webSub,
      exec: {
        command: [
          'socat',
          `TCP4-LISTEN:${uiPort},so-bindtodevice=eth0,fork,reuseaddr`,
          `TCP4:${panelBackend}`,
        ],
      },
      ready: {
        display: i18n('Web Interface'),
        fn: () =>
          sdk.healthCheck.checkPortListening(effects, uiPort, {
            successMessage: i18n('The web interface is ready'),
            errorMessage: i18n('The web interface is not ready'),
          }),
      },
      requires: ['web'],
    })
}
