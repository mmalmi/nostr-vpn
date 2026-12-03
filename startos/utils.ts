import { sdk } from './sdk'

export const uiPort = 38080
export const panelBackend = '127.0.0.1:38081'
export const panelUsername = 'admin'

export const dataMount = sdk.Mounts.of().mountVolume({
  volumeId: 'main',
  subpath: null,
  mountpoint: '/data',
  readonly: false,
})
