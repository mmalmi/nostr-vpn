export const DEFAULT_LANG = 'en_US'

const dict = {
  'Starting Nostr VPN': 0,
  'Mesh daemon': 1,
  'The mesh daemon is running': 2,
  'Web Interface': 3,
  'The web interface is ready': 4,
  'The web interface is not ready': 5,
  'Web UI': 6,
  'Open the Nostr VPN control panel': 7,
  'The mesh daemon is not running': 8,
  'Set Control Panel Password': 9,
  'Generate a password for the Nostr VPN control panel.': 10,
  'This replaces the current password.': 11,
  'Control Panel Password': 12,
  'Sign in as admin with this password.': 13,
  Password: 14,
  'Set a password to open the control panel.': 15,
  'FIPS peer connections': 16,
  'UDP port for direct VPN peer connections': 17,
} as const

export type I18nKey = keyof typeof dict
export type LangDict = Record<(typeof dict)[I18nKey], string>
export default dict
