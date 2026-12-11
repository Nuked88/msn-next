<script lang="ts">
  // Impostazioni → Sicurezza: PIN di accesso, blocco automatico, impronta e
  // PIN di emergenza. Ogni modifica a blocco attivo chiede il PIN attuale.
  import { invoke } from '@tauri-apps/api/core'
  import { Fingerprint, KeyRound, LockKeyhole, ShieldAlert, TriangleAlert } from '@lucide/svelte'
  import { t } from './i18n'
  import { lockAfterChoices, lockErrorMessage, type LockStatus } from './appLock'

  let {
    status,
    onchange,
    startWithSetup = false,
  }: {
    status: LockStatus
    onchange: () => Promise<void> | void
    startWithSetup?: boolean
  } = $props()

  type Mode = 'set' | 'change' | 'disable' | 'duress' | 'duressRemove'
  // svelte-ignore state_referenced_locally
  let mode = $state<Mode | null>(startWithSetup && !status.enabled ? 'set' : null)
  let current = $state('')
  let next = $state('')
  let confirm = $state('')
  let busy = $state(false)
  let error = $state('')

  const needsCurrent = $derived(mode !== null && mode !== 'set')
  const needsNext = $derived(mode === 'set' || mode === 'change' || mode === 'duress')
  const valid = $derived(
    (!needsCurrent || /^\d{4,12}$/.test(current))
    && (!needsNext || (/^\d{4,12}$/.test(next) && next === confirm)),
  )

  function open(value: Mode) {
    mode = value
    current = ''
    next = ''
    confirm = ''
    error = ''
  }

  function close() {
    mode = null
    current = next = confirm = ''
    error = ''
  }

  const digitsOnly = (value: string) => value.replace(/\D/g, '').slice(0, 12)

  async function submit() {
    if (!mode || !valid || busy) return
    busy = true
    error = ''
    try {
      if (mode === 'set') await invoke('app_lock_set_pin', { current: null, pin: next })
      else if (mode === 'change') await invoke('app_lock_set_pin', { current, pin: next })
      else if (mode === 'disable') await invoke('app_lock_disable', { current })
      else if (mode === 'duress') await invoke('app_lock_set_duress', { current, duress: next })
      else await invoke('app_lock_set_duress', { current, duress: null })
      close()
      await onchange()
    } catch (failure) {
      error = lockErrorMessage(String(failure), $t)
    } finally {
      busy = false
    }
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

  const titles: Record<Mode, string> = {
    set: 'lock.form.setTitle',
    change: 'lock.form.changeTitle',
    disable: 'lock.form.disableTitle',
    duress: 'lock.form.duressTitle',
    duressRemove: 'lock.form.duressRemoveTitle',
  }
</script>

<section class="settings-panel" aria-labelledby="security-panel-title">
  <header class="settings-panel-heading">
    <h3 id="security-panel-title">{$t('lock.settings.title')}</h3>
    <p>{$t('lock.settings.body')}</p>
  </header>

  {#if mode}
    <form class="app-lock-form" onsubmit={(event) => { event.preventDefault(); void submit() }}>
      <strong>{$t(titles[mode])}</strong>
      {#if mode === 'duress'}
        <div class="security-caveat danger"><TriangleAlert size={16} /><p>{$t('lock.duress.warning')}</p></div>
      {/if}
      {#if needsCurrent}
        <label class="settings-field">{$t('lock.form.current')}
          <input type="password" inputmode="numeric" autocomplete="off" maxlength="12" bind:value={current} oninput={() => current = digitsOnly(current)} />
        </label>
      {/if}
      {#if needsNext}
        <label class="settings-field">{mode === 'duress' ? $t('lock.form.newDuress') : $t('lock.form.new')}
          <input type="password" inputmode="numeric" autocomplete="off" maxlength="12" bind:value={next} oninput={() => next = digitsOnly(next)} />
        </label>
        <label class="settings-field">{$t('lock.form.confirm')}
          <input type="password" inputmode="numeric" autocomplete="off" maxlength="12" bind:value={confirm} oninput={() => confirm = digitsOnly(confirm)} />
        </label>
        <small class="app-lock-form-hint">{confirm && next !== confirm ? $t('lock.form.mismatch') : $t('lock.form.hint')}</small>
      {/if}
      {#if error}<p class="app-lock-form-error" role="alert">{error}</p>{/if}
      <div class="settings-action-row">
        <button type="button" class="secondary-button" onclick={close}>{$t('confirm.cancel')}</button>
        <button class={mode === 'disable' || mode === 'duressRemove' ? 'danger-button' : 'primary-button'} disabled={!valid || busy}>
          {busy ? $t('lock.form.saving') : $t('lock.form.save')}
        </button>
      </div>
    </form>
  {:else if !status.enabled}
    <div class="settings-empty">
      <LockKeyhole size={22} />
      <strong>{$t('lock.settings.offTitle')}</strong>
      <small>{$t('lock.settings.offBody')}</small>
      <button class="primary-button" onclick={() => open('set')}><KeyRound size={14} /> {$t('lock.settings.setPin')}</button>
    </div>
  {:else}
    <div class="settings-list">
      <div class="settings-row">
        <span><strong>{$t('lock.settings.pinOn')}</strong><small>{$t('lock.settings.pinOnHint')}</small></span>
        <span class="app-lock-row-actions">
          <button class="secondary-button" onclick={() => open('change')}>{$t('lock.settings.change')}</button>
          <button class="danger-button" onclick={() => open('disable')}>{$t('lock.settings.turnOff')}</button>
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
        {#if status.duress}
          <button class="secondary-button" onclick={() => open('duress')}>{$t('lock.duress.change')}</button>
          <button class="danger-button" onclick={() => open('duressRemove')}>{$t('lock.duress.remove')}</button>
        {:else}
          <button class="secondary-button" onclick={() => open('duress')}>{$t('lock.duress.set')}</button>
        {/if}
      </div>
    </div>
    {#if error}<p class="app-lock-form-error" role="alert">{error}</p>{/if}
  {/if}
  <p class="app-lock-note">{$t('lock.settings.note')}</p>
</section>

<style>
  .app-lock-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius);
    background: var(--surface-raised);
  }

  .app-lock-form input { letter-spacing: 0.3em; }

  .app-lock-form-hint { color: var(--muted); }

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

  .security-caveat.danger { color: var(--danger); }

  .app-lock-note { margin-top: 14px; color: var(--faint); font-size: 12px; line-height: 1.4; }
</style>
