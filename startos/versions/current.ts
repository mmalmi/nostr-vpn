import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const currentVersion = VersionInfo.of({
  version: '4.1.28:1',
  releaseNotes: {
    en_US:
      'Add a UDP interface for direct FIPS peer connections. The control panel requires a password at the StartOS proxy.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
