// Tipi e utilità condivise del blocco app (vedi src-tauri/src/app_lock.rs).

export type LockStatus = {
  enabled: boolean
  locked: boolean
  duress: boolean
  biometric: boolean
  biometricAvailable: boolean
  lockAfterSecs: number
  retryAfterMs: number
}

export type UnlockOutcome = 'unlocked' | 'restart'

export type PinSetupMode = 'set' | 'change' | 'disable' | 'duress' | 'duressRemove'

export const lockAfterChoices = [0, 60, 300, 900, 3600] as const

export const disabledLockStatus: LockStatus = {
  enabled: false,
  locked: false,
  duress: false,
  biometric: false,
  biometricAvailable: false,
  lockAfterSecs: 60,
  retryAfterMs: 0,
}

type Translate = (key: string, vars?: Record<string, string | number>) => string

/** Traduce gli errori (in inglese) del backend del blocco app. */
export function lockErrorMessage(error: string, t: Translate): string {
  const message = error.replace(/^Error:\s*/, '')
  const wait = /^wrong PIN; try again in (\d+) seconds$/.exec(message)
  if (wait) return t('lock.error.wait', { seconds: wait[1] })
  if (message === 'wrong PIN') return t('lock.error.wrong')
  if (message.startsWith('the PIN must be')) return t('lock.error.format')
  if (message === 'the PIN must differ from the emergency PIN') return t('lock.error.sameAsDuress')
  if (message === 'the emergency PIN must differ from the app PIN') return t('lock.error.sameAsPin')
  if (message === 'unlock failed, try again') return t('lock.error.failed')
  return message
}

/** Il blocco scatta dopo `lockAfterSecs` in background (0 = subito). */
export function shouldLockAfter(hiddenAt: number | null, now: number, lockAfterSecs: number): boolean {
  return hiddenAt !== null && now - hiddenAt >= lockAfterSecs * 1000
}
