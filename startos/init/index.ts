import { actions, setPanelPassword } from '../actions'
import { restoreInit } from '../backups'
import { setDependencies } from '../dependencies'
import { setInterfaces } from '../interfaces'
import { i18n } from '../i18n'
import { panelStore } from '../panelStore'
import { sdk } from '../sdk'
import { versionGraph } from '../versions'

export const init = sdk.setupInit(
  restoreInit,
  versionGraph,
  setInterfaces,
  setDependencies,
  actions,
  sdk.setupOnInit(async (effects) => {
    if (
      !(await panelStore
        .read((s) => Boolean(s.controlPanelPassword))
        .const(effects))
    ) {
      await sdk.action.createOwnTask(effects, setPanelPassword, 'critical', {
        reason: i18n('Set a password to open the control panel.'),
      })
    }
  }),
)

export const uninit = sdk.setupUninit(versionGraph)
