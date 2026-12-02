import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const currentVersion = VersionInfo.of({
  version: '4.1.24:1',
  releaseNotes: {
    en_US:
      'Restrict the control panel to the StartOS interface and require a password at the StartOS proxy.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
