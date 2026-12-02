import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from './sdk'

// Reuse the community wrapper's credential and preserve its other settings.
export const panelStore = FileHelper.json(
  { base: sdk.volumes.main, subpath: 'store.json' },
  z.looseObject({
    controlPanelPassword: z.string().optional().catch(undefined),
  }),
)
