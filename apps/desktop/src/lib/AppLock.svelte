<script lang="ts">
  // Schermata di blocco: PIN (tastiera o tastierino) e, su mobile, impronta.
  // Il PIN di emergenza passa da qui come un PIN qualsiasi: la risposta del
  // backend dice solo se ricaricare l'app, l'aspetto resta lo stesso.
  import { invoke } from '@tauri-apps/api/core'
  import { Delete, Fingerprint, LockKeyhole } from '@lucide/svelte'
  import { onMount, tick } from 'svelte'
  import { t, locale } from './i18n'
  import { lockErrorMessage, type LockStatus, type UnlockOutcome } from './appLock'

  let {
    status,
    name = '',
    avatar = '',
    onunlock,
  }: {
    status: LockStatus
    name?: string
    avatar?: string
    onunlock: (outcome: UnlockOutcome) => void
  } = $props()

  const maxLength = 12
  let pin = $state('')
  let busy = $state(false)
  let error = $state('')
  let shake = $state(false)
  let waitUntil = $state(0)
  let now = $state(Date.now())
  let input: HTMLInputElement | undefined = $state()

  const waiting = $derived(waitUntil > now)
  const waitSeconds = $derived(Math.ceil((waitUntil - now) / 1000))

  onMount(() => {
    if (status.retryAfterMs > 0) waitUntil = Date.now() + status.retryAfterMs
    const timer = setInterval(() => now = Date.now(), 500)
    void tick().then(() => input?.focus())
    if (status.biometric) void unlockWithFingerprint()
    return () => clearInterval(timer)
  })

  function press(digit: string) {
    if (busy || waiting || pin.length >= maxLength) return
    error = ''
    pin += digit
  }

  function backspace() {
    if (busy) return
    pin = pin.slice(0, -1)
  }

  async function submit() {
    if (busy || waiting || pin.length < 4) return
    busy = true
    error = ''
    try {
      const outcome = await invoke<UnlockOutcome>('app_lock_unlock', { pin, locale: $locale })
      pin = ''
      onunlock(outcome)
    } catch (failure) {
      pin = ''
      const message = String(failure)
      const seconds = /(\d+) seconds/.exec(message)
      if (seconds) waitUntil = Date.now() + Number(seconds[1]) * 1000
      error = lockErrorMessage(message, $t)
      shake = true
      setTimeout(() => shake = false, 420)
    } finally {
      busy = false
      void tick().then(() => input?.focus())
    }
  }

  async function unlockWithFingerprint() {
    if (busy) return
    busy = true
    error = ''
    try {
      await invoke('app_lock_unlock_biometric', {
        reason: $t('lock.fingerprintReason'),
        cancel: $t('lock.usePin'),
      })
      onunlock('unlocked')
    } catch {
      // Annullata o non riconosciuta: resta il PIN.
    } finally {
      busy = false
    }
  }

  function onKeydown(event: KeyboardEvent) {
    if (event.key === 'Enter') {
      event.preventDefault()
      void submit()
    }
  }
</script>

<div class="app-lock" role="dialog" aria-modal="true" aria-labelledby="app-lock-title">
  <div class="app-lock-card" class:shake>
    <div class="app-lock-avatar" aria-hidden="true">
      {#if avatar}<img src={avatar} alt="" />{:else if name}<span>{name.slice(0, 1).toUpperCase()}</span>{:else}<LockKeyhole size={28} />{/if}
    </div>
    <h2 id="app-lock-title">{name ? $t('lock.titleNamed', { name }) : $t('lock.title')}</h2>
    <p class="app-lock-hint">{waiting ? $t('lock.wait', { seconds: waitSeconds }) : $t('lock.enterPin')}</p>

    <label class="app-lock-field">
      <span class="sr-only">{$t('lock.pin')}</span>
      <input
        bind:this={input}
        bind:value={pin}
        type="password"
        inputmode="numeric"
        autocomplete="off"
        maxlength={maxLength}
        disabled={busy || waiting}
        oninput={() => { pin = pin.replace(/\D/g, '').slice(0, maxLength); error = '' }}
        onkeydown={onKeydown}
      />
      <span class="app-lock-dots" aria-hidden="true">
        {#each Array(Math.max(4, pin.length)) as _, index (index)}<i class:filled={index < pin.length}></i>{/each}
      </span>
    </label>

    <p class="app-lock-error" role="alert">{error}</p>

    <div class="app-lock-keypad">
      {#each ['1', '2', '3', '4', '5', '6', '7', '8', '9'] as digit (digit)}
        <button type="button" disabled={busy || waiting} onclick={() => press(digit)}>{digit}</button>
      {/each}
      {#if status.biometric}
        <button type="button" class="app-lock-icon-key" aria-label={$t('lock.useFingerprint')} title={$t('lock.useFingerprint')} disabled={busy} onclick={unlockWithFingerprint}><Fingerprint size={24} /></button>
      {:else}
        <span></span>
      {/if}
      <button type="button" disabled={busy || waiting} onclick={() => press('0')}>0</button>
      <button type="button" class="app-lock-icon-key" aria-label={$t('lock.delete')} title={$t('lock.delete')} disabled={busy || !pin} onclick={backspace}><Delete size={22} /></button>
    </div>

    <button type="button" class="primary-button wide app-lock-submit" disabled={busy || waiting || pin.length < 4} onclick={submit}>
      {busy ? $t('lock.unlocking') : $t('lock.unlock')}
    </button>
  </div>
</div>

<style>
  .app-lock {
    position: fixed;
    inset: 0;
    z-index: 10000;
    display: grid;
    place-items: center;
    padding: max(24px, env(safe-area-inset-top)) 20px max(24px, env(safe-area-inset-bottom));
    background:
      radial-gradient(120% 80% at 50% 0%, color-mix(in srgb, var(--blue) 22%, transparent), transparent 70%),
      var(--app-bg);
    overflow-y: auto;
  }

  .app-lock-card {
    width: min(340px, 100%);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    text-align: center;
    color: var(--text);
  }

  .app-lock-card.shake { animation: app-lock-shake 0.4s ease; }

  @keyframes app-lock-shake {
    20%, 60% { transform: translateX(-8px); }
    40%, 80% { transform: translateX(8px); }
  }

  .app-lock-avatar {
    width: 76px;
    height: 76px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    overflow: hidden;
    background: var(--surface-raised);
    color: var(--blue);
    border: 1px solid var(--line);
    box-shadow: var(--shadow-small);
    font-size: 30px;
    font-weight: 700;
  }

  .app-lock-avatar img { width: 100%; height: 100%; object-fit: cover; }

  h2 { margin: 6px 0 0; font-size: 20px; color: var(--text-strong); }

  .app-lock-hint { margin: 0; color: var(--muted); font-size: 14px; min-height: 1.3em; }

  .app-lock-field {
    position: relative;
    display: grid;
    place-items: center;
    width: 100%;
    height: 40px;
    margin-top: 8px;
  }

  .app-lock-field input {
    position: absolute;
    inset: 0;
    opacity: 0;
    width: 100%;
    font-size: 16px;
  }

  .app-lock-dots { display: flex; gap: 14px; pointer-events: none; }

  .app-lock-dots i {
    width: 13px;
    height: 13px;
    border-radius: 50%;
    border: 2px solid var(--line-strong);
    transition: background 0.12s, border-color 0.12s, transform 0.12s;
  }

  .app-lock-dots i.filled { background: var(--blue); border-color: var(--blue); transform: scale(1.08); }

  .app-lock-field:focus-within .app-lock-dots i:not(.filled) { border-color: var(--selected-border); }

  .app-lock-error { margin: 0; min-height: 1.3em; color: var(--danger); font-size: 13px; }

  .app-lock-keypad {
    display: grid;
    grid-template-columns: repeat(3, 72px);
    gap: 14px 22px;
    margin: 4px 0 10px;
  }

  .app-lock-keypad button {
    width: 72px;
    height: 72px;
    border-radius: 50%;
    border: 1px solid var(--line);
    background: var(--surface-raised);
    color: var(--text-strong);
    font-size: 26px;
    font-weight: 500;
    box-shadow: var(--shadow-small);
    cursor: pointer;
    display: grid;
    place-items: center;
    transition: background 0.1s, transform 0.08s;
  }

  .app-lock-keypad button:active:not(:disabled) { transform: scale(0.94); background: var(--selected); }
  .app-lock-keypad button:disabled { opacity: 0.45; cursor: default; }
  .app-lock-keypad .app-lock-icon-key { background: transparent; border-color: transparent; box-shadow: none; color: var(--blue); }

  .app-lock-submit { width: 100%; }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }

  @media (max-height: 640px) {
    .app-lock-keypad { grid-template-columns: repeat(3, 60px); gap: 10px 18px; }
    .app-lock-keypad button { width: 60px; height: 60px; font-size: 22px; }
  }
</style>
