import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const currentVersion = VersionInfo.of({
  version: '4.2.0:0',
  releaseNotes: {
    en_US:
      'Add network DNS, Split DNS, access rules, custom tunnel IPv4 addresses, admin-approved subnet routes, a dedicated Network options view, and FIPS 0.4.136.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
