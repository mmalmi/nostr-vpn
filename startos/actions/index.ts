import { utils } from '@start9labs/start-sdk'
import { i18n } from '../i18n'
import { panelStore } from '../panelStore'
import { sdk } from '../sdk'

export const setPanelPassword = sdk.Action.withoutInput(
  'set-control-panel-password',
  async ({ effects }) => ({
    name: i18n('Set Control Panel Password'),
    description: i18n('Generate a password for the Nostr VPN control panel.'),
    warning: (await panelStore
      .read((s) => Boolean(s.controlPanelPassword))
      .const(effects))
      ? i18n('This replaces the current password.')
      : null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),
  async ({ effects }) => {
    const password = utils.getDefaultString({ charset: 'a-z,A-Z,0-9', len: 24 })
    await panelStore.merge(effects, { controlPanelPassword: password })
    return {
      version: '1',
      title: i18n('Control Panel Password'),
      message: i18n('Sign in as admin with this password.'),
      result: {
        type: 'single',
        name: i18n('Password'),
        description: null,
        value: password,
        masked: true,
        copyable: true,
        qr: false,
        launchable: false,
      },
    }
  },
)

export const actions = sdk.Actions.of().addAction(setPanelPassword)
