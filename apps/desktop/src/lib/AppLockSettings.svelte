<script lang="ts">
  // Impostazioni → Sicurezza: PIN di accesso, blocco automatico, impronta e
  // PIN di emergenza. Ogni modifica a blocco attivo chiede il PIN attuale.
  import { invoke } from '@tauri-apps/api/core'
  import { Fingerprint, KeyRound, LockKeyhole, ShieldAlert } from '@lucide/svelte'
  import { t } from './i18n'
  import { lockAfterChoices, lockErrorMessage, type LockStatus, type PinSetupMode } from './appLock'
  import PinSetup from './PinSetup.svelte'

  let {
    status,
    onchange,
    startWithSetup = false,
  }: {
    status: LockStatus
    onchange: () => Promise<void> | void
    startWithSetup?: boolean
  } = $props()

  // svelte-ignore state_referenced_locally
  let mode = $state<PinSetupMode | null>(startWithSetup && !status.enabled ? 'set' : null)
  let error = $state('')

  async function closeSetup(changed: boolean) {
    mode = null
    if (changed) await onchange()
  }

  async function setOptions(biometric: boolean, lockAfterSecs: number) {
    error = ''
    try {
      await invoke('app_lock_set_options', {
        biometric,
        lockAfterSecs,
        reason: $t('lock.fingerprintEnableReason'),
        cancel: $t('confirm.cancel'),
      })
    } catch (failure) {
      error = lockErrorMessage(String(failure), $t)
    }
    await onchange()
  }

  function lockAfterLabel(seconds: number) {
    if (seconds === 0) return $t('lock.after.now')
    if (seconds < 3600) return $t('lock.after.minutes', { count: seconds / 60 })
    return $t('lock.after.hour')
  }

</script>

<section class="settings-panel" aria-labelledby="security-panel-title">
  <header class="settings-panel-heading">
    <h3 id="security-panel-title">{$t('lock.settings.title')}</h3>
    <p>{$t('lock.settings.body')}</p>
  </header>

  {#if mode}
    <PinSetup {mode} onclose={closeSetup} />
  {/if}
  {#if !status.enabled}
    <div class="settings-empty">
      <LockKeyhole size={22} />
      <strong>{$t('lock.settings.offTitle')}</strong>
      <small>{$t('lock.settings.offBody')}</small>
      <button class="primary-button" onclick={() => mode = 'set'}><KeyRound size={14} /> {$t('lock.settings.setPin')}</button>
    </div>
  {:else}
    <div class="settings-list">
      <div class="settings-row">
        <span><strong>{$t('lock.settings.pinOn')}</strong><small>{$t('lock.settings.pinOnHint')}</small></span>
        <span class="app-lock-row-actions">
          <button class="secondary-button" onclick={() => mode = 'change'}>{$t('lock.settings.change')}</button>
          <button class="danger-button" onclick={() => mode = 'disable'}>{$t('lock.settings.turnOff')}</button>
        </span>
      </div>
      <label class="settings-row">
        <span><strong>{$t('lock.settings.autoLock')}</strong><small>{$t('lock.settings.autoLockHint')}</small></span>
        <select value={status.lockAfterSecs} onchange={(event) => void setOptions(status.biometric, Number(event.currentTarget.value))}>
          {#each lockAfterChoices as seconds (seconds)}<option value={seconds}>{lockAfterLabel(seconds)}</option>{/each}
        </select>
      </label>
      {#if status.biometricAvailable}
        <label class="settings-row">
          <span class="settings-row-lead"><Fingerprint size={18} /><span><strong>{$t('lock.settings.fingerprint')}</strong><small>{$t('lock.settings.fingerprintHint')}</small></span></span>
          <input type="checkbox" checked={status.biometric} onchange={(event) => void setOptions(event.currentTarget.checked, status.lockAfterSecs)} />
        </label>
      {/if}
    </div>

    <div class="app-lock-duress">
      <div class="app-lock-duress-head">
        <ShieldAlert size={18} />
        <div>
          <strong>{$t('lock.duress.title')}</strong>
          <small>{$t('lock.duress.body')}</small>
        </div>
      </div>
      <div class="settings-action-row">
        <button class="secondary-button" onclick={() => mode = 'duress'}>{$t('lock.duress.set')}</button>
        <button class="danger-button" onclick={() => mode = 'duressRemove'}>{$t('lock.duress.remove')}</button>
      </div>
      <small class="app-lock-duress-hidden">{$t('lock.duress.hidden')}</small>
    </div>
    {#if error}<p class="app-lock-form-error" role="alert">{error}</p>{/if}
  {/if}
  <p class="app-lock-note">{$t('lock.settings.note')}</p>
</section>

<style>
  .app-lock-form-error { margin: 0; color: var(--danger); font-size: 13px; }

  .app-lock-row-actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }

  .app-lock-duress {
    margin-top: 14px;
    padding: 14px;
    border: 1px solid color-mix(in srgb, var(--danger) 30%, var(--line));
    border-radius: var(--radius);
    background: var(--danger-soft);
  }

  .app-lock-duress-head { display: flex; gap: 10px; align-items: flex-start; color: var(--danger); }

  .app-lock-duress-head :global(svg) { flex: none; margin-top: 1px; }

  .app-lock-duress-head div { display: flex; flex-direction: column; gap: 4px; color: var(--text); }

  .app-lock-duress-head strong { font-size: 13px; color: var(--text-strong); }

  .app-lock-duress-head small { font-size: 12px; color: var(--muted); line-height: 1.45; }

  .app-lock-duress .settings-action-row { margin-top: 10px; }

  .app-lock-duress-hidden { display: block; margin-top: 8px; font-size: 12px; color: var(--muted); line-height: 1.45; }

  .app-lock-note { margin-top: 14px; color: var(--faint); font-size: 12px; line-height: 1.4; }
</style>
