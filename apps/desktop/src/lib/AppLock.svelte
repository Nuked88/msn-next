<script lang="ts">
  // Schermata di blocco: PIN (tastiera o tastierino) e, su mobile, impronta.
  // Il PIN di emergenza passa da qui come un PIN qualsiasi: la risposta del
  // backend dice solo se ricaricare l'app, l'aspetto resta lo stesso.
  import { invoke } from '@tauri-apps/api/core'
  import { Fingerprint, LockKeyhole } from '@lucide/svelte'
  import { onMount } from 'svelte'
  import { t, locale } from './i18n'
  import { lockErrorMessage, type LockStatus, type UnlockOutcome } from './appLock'
  import PinPad from './PinPad.svelte'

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

  let pin = $state('')
  let busy = $state(false)
  let error = $state('')
  let shake = $state(false)
  let waitUntil = $state(0)
  let now = $state(Date.now())

  const waiting = $derived(waitUntil > now)
  const waitSeconds = $derived(Math.ceil((waitUntil - now) / 1000))

  onMount(() => {
    if (status.retryAfterMs > 0) waitUntil = Date.now() + status.retryAfterMs
    const timer = setInterval(() => now = Date.now(), 500)
    let stopped = false
    let unlisten = () => {}
    if (status.biometric) {
      // L'impronta si chiede solo con l'app in primo piano e la schermata di
      // blocco già disegnata: il prompt di sistema è trasparente e, chiesto
      // prima, lascerebbe vedere le chat sotto.
      const prompt = () => {
        if (document.visibilityState !== 'visible') return
        unlisten()
        requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(() => {
          if (!stopped && document.visibilityState === 'visible') void unlockWithFingerprint()
        }, 250)))
      }
      document.addEventListener('visibilitychange', prompt)
      unlisten = () => document.removeEventListener('visibilitychange', prompt)
      prompt()
    }
    return () => {
      stopped = true
      unlisten()
      clearInterval(timer)
    }
  })

  $effect(() => {
    if (pin) error = ''
  })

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
</script>

<div class="app-lock" role="dialog" aria-modal="true" aria-labelledby="app-lock-title">
  <div class="app-lock-card">
    <div class="app-lock-avatar" aria-hidden="true">
      {#if avatar}<img src={avatar} alt="" />{:else if name}<span>{name.slice(0, 1).toUpperCase()}</span>{:else}<LockKeyhole size={28} />{/if}
    </div>
    <h2 id="app-lock-title">{name ? $t('lock.titleNamed', { name }) : $t('lock.title')}</h2>
    <p class="app-lock-hint">{waiting ? $t('lock.wait', { seconds: waitSeconds }) : $t('lock.enterPin')}</p>

    <PinPad bind:value={pin} disabled={busy || waiting} {shake} onsubmit={submit}>
      {#snippet leftKey()}
        {#if status.biometric}
          <button type="button" class="pin-pad-icon-key" aria-label={$t('lock.useFingerprint')} title={$t('lock.useFingerprint')} disabled={busy} onclick={unlockWithFingerprint}><Fingerprint size={24} /></button>
        {:else}
          <span></span>
        {/if}
      {/snippet}
    </PinPad>

    <p class="app-lock-error" role="alert">{error}</p>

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

  .app-lock-hint { margin: 0 0 4px; color: var(--muted); font-size: 14px; min-height: 1.3em; }

  .app-lock-error { margin: 0; min-height: 1.3em; color: var(--danger); font-size: 13px; }

  .app-lock-submit { width: 100%; }
</style>
