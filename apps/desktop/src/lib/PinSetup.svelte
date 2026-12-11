<script lang="ts">
  // Schermata a tutto schermo per impostare, cambiare o togliere i PIN.
  // Un passo alla volta col tastierino: la conferma parte da sola quando il
  // PIN ripetuto ha la stessa lunghezza, e alla prima impostazione propone
  // anche il PIN di emergenza.
  import { invoke } from '@tauri-apps/api/core'
  import { ArrowLeft, CircleCheck, KeyRound, LockKeyhole, ShieldAlert, TriangleAlert, X } from '@lucide/svelte'
  import { t } from './i18n'
  import { lockErrorMessage, type PinSetupMode } from './appLock'
  import PinPad from './PinPad.svelte'

  type Step = 'current' | 'new' | 'confirm' | 'askDuress' | 'duress' | 'duressConfirm' | 'done'

  let {
    mode,
    onclose,
  }: {
    mode: PinSetupMode
    onclose: (changed: boolean) => void
  } = $props()

  // svelte-ignore state_referenced_locally
  let step = $state<Step>(mode === 'set' ? 'new' : 'current')
  let current = $state('')
  let first = $state('')
  let entry = $state('')
  let busy = $state(false)
  let error = $state('')
  let shake = $state(false)
  let changed = $state(false)
  let doneText = $state('')

  const order: Step[] = $derived(
    mode === 'set' ? ['new', 'confirm', 'askDuress', 'duress', 'duressConfirm']
      : mode === 'change' ? ['current', 'new', 'confirm']
      : mode === 'duress' ? ['current', 'duress', 'duressConfirm']
      : ['current'],
  )
  const confirming = $derived(step === 'confirm' || step === 'duressConfirm')
  const keypad = $derived(step !== 'askDuress' && step !== 'done')
  const canContinue = $derived(entry.length >= 4 && !busy)

  $effect(() => {
    if (entry) error = ''
  })

  function fail(message: string, back?: Step) {
    error = message
    entry = ''
    if (back) step = back
    shake = true
    setTimeout(() => shake = false, 420)
  }

  function finish(text: string) {
    changed = true
    doneText = text
    step = 'done'
  }

  async function next() {
    if (!canContinue) return
    const value = entry
    if (step === 'current') {
      current = value
      entry = ''
      if (mode === 'change') step = 'new'
      else if (mode === 'duress') step = 'duress'
      else await save()
    } else if (step === 'new' || step === 'duress') {
      first = value
      entry = ''
      step = step === 'new' ? 'confirm' : 'duressConfirm'
    } else if (confirming) {
      if (value !== first) {
        fail($t('setup.mismatch'), step === 'confirm' ? 'new' : 'duress')
        first = ''
        return
      }
      await save()
    }
  }

  async function save() {
    busy = true
    try {
      if (step === 'confirm' && mode === 'set') {
        await invoke('app_lock_set_pin', { current: null, pin: first })
        changed = true
        current = first
        first = ''
        entry = ''
        step = 'askDuress'
      } else if (step === 'confirm') {
        await invoke('app_lock_set_pin', { current, pin: first })
        finish($t('setup.done.changed'))
      } else if (step === 'duressConfirm') {
        await invoke('app_lock_set_duress', { current, duress: first })
        finish($t(mode === 'set' ? 'setup.done.setWithDuress' : 'setup.done.duress'))
      } else if (mode === 'disable') {
        await invoke('app_lock_disable', { current })
        finish($t('setup.done.disabled'))
      } else if (mode === 'duressRemove') {
        await invoke('app_lock_set_duress', { current, duress: null })
        finish($t('setup.done.duressRemoved'))
      }
    } catch (failure) {
      const message = lockErrorMessage(String(failure), $t)
      const wrongCurrent = /^wrong PIN/.test(String(failure).replace(/^Error:\s*/, ''))
      first = ''
      if (wrongCurrent) {
        current = ''
        fail(message, 'current')
      } else {
        fail(message, step === 'duressConfirm' ? 'duress' : step === 'confirm' ? 'new' : step)
      }
    } finally {
      busy = false
    }
  }

  function back() {
    error = ''
    entry = ''
    if (step === 'confirm') step = 'new'
    else if (step === 'duressConfirm') step = 'duress'
    else if (step === 'duress' && mode === 'set') step = 'askDuress'
    else if (step === 'duress' || (step === 'new' && mode === 'change')) step = 'current'
    else onclose(changed)
  }

  const canGoBack = $derived(
    step === 'confirm' || step === 'duressConfirm' || step === 'duress' || (step === 'new' && mode === 'change'),
  )

  const titles: Record<Step, string> = {
    current: 'setup.current.title',
    new: 'setup.new.title',
    confirm: 'setup.confirm.title',
    askDuress: 'setup.askDuress.title',
    duress: 'setup.duress.title',
    duressConfirm: 'setup.duressConfirm.title',
    done: 'setup.done.title',
  }
  const hints: Record<Step, string> = {
    current: 'setup.current.hint',
    new: 'setup.new.hint',
    confirm: 'setup.confirm.hint',
    askDuress: 'lock.duress.body',
    duress: 'setup.duress.hint',
    duressConfirm: 'setup.confirm.hint',
    done: '',
  }
  // Montata nel body: dentro la finestra delle impostazioni `position: fixed`
  // resterebbe ritagliata dal suo contenitore.
  function portal(node: HTMLElement) {
    document.body.appendChild(node)
    return { destroy: () => node.remove() }
  }

  const stepIndex = $derived(Math.max(0, order.indexOf(step)))
  const isDuressStep = $derived(step === 'duress' || step === 'duressConfirm' || step === 'askDuress')
</script>

<div class="pin-setup" use:portal role="dialog" aria-modal="true" aria-labelledby="pin-setup-title">
  <header class="pin-setup-bar">
    {#if canGoBack}
      <button type="button" class="pin-setup-nav" aria-label={$t('setup.back')} title={$t('setup.back')} onclick={back}><ArrowLeft size={20} /></button>
    {:else}
      <button type="button" class="pin-setup-nav" aria-label={$t('window.close')} title={$t('window.close')} onclick={() => onclose(changed)}><X size={20} /></button>
    {/if}
    {#if order.length > 1 && step !== 'done'}
      <div class="pin-setup-progress" aria-hidden="true">
        {#each order as item, index (item)}<i class:active={index <= stepIndex}></i>{/each}
      </div>
    {/if}
    <span class="pin-setup-nav-spacer"></span>
  </header>

  <div class="pin-setup-body">
    <div class="pin-setup-icon" class:danger={isDuressStep} class:done={step === 'done'} aria-hidden="true">
      {#if step === 'done'}<CircleCheck size={30} />{:else if isDuressStep}<ShieldAlert size={30} />{:else if step === 'current'}<LockKeyhole size={30} />{:else}<KeyRound size={30} />{/if}
    </div>
    <h2 id="pin-setup-title">{$t(titles[step])}</h2>
    {#if step === 'done'}
      <p class="pin-setup-hint">{doneText}</p>
    {:else}
      <p class="pin-setup-hint">{$t(hints[step])}</p>
    {/if}

    {#if step === 'askDuress'}
      <div class="security-caveat pin-setup-warning"><TriangleAlert size={16} /><p>{$t('lock.duress.warning')}</p></div>
      <div class="pin-setup-actions">
        <button type="button" class="primary-button wide" onclick={() => { error = ''; step = 'duress' }}>{$t('setup.askDuress.yes')}</button>
        <button type="button" class="secondary-button wide" onclick={() => finish($t('setup.done.set'))}>{$t('setup.askDuress.no')}</button>
      </div>
    {:else if step === 'done'}
      <div class="pin-setup-actions">
        <button type="button" class="primary-button wide" onclick={() => onclose(true)}>{$t('setup.finish')}</button>
      </div>
    {:else if keypad}
      {#key step}
        <PinPad bind:value={entry} disabled={busy} {shake} expected={confirming ? first.length : 0} onsubmit={next} />
      {/key}
      <p class="pin-setup-error" role="alert">{error}</p>
      {#if !confirming}
        <div class="pin-setup-actions">
          <button type="button" class="primary-button wide" class:danger-button={mode === 'disable' || mode === 'duressRemove'} disabled={!canContinue} onclick={next}>
            {busy ? $t('lock.form.saving') : step === 'current' && (mode === 'disable' || mode === 'duressRemove') ? $t(mode === 'disable' ? 'lock.settings.turnOff' : 'lock.duress.remove') : $t('setup.continue')}
          </button>
        </div>
      {/if}
    {/if}
  </div>
</div>

<style>
  .pin-setup {
    position: fixed;
    inset: 0;
    z-index: 10001;
    display: flex;
    flex-direction: column;
    padding: max(14px, env(safe-area-inset-top)) 16px max(20px, env(safe-area-inset-bottom));
    background:
      radial-gradient(120% 80% at 50% 0%, color-mix(in srgb, var(--blue) 22%, transparent), transparent 70%),
      var(--app-bg);
    color: var(--text);
    overflow-y: auto;
  }

  .pin-setup-bar { display: flex; align-items: center; gap: 12px; min-height: 40px; }

  .pin-setup-nav, .pin-setup-nav-spacer { width: 40px; height: 40px; flex: none; }

  .pin-setup-nav {
    display: grid;
    place-items: center;
    border: 0;
    border-radius: 50%;
    background: transparent;
    color: var(--text-strong);
    cursor: pointer;
  }

  .pin-setup-nav:hover { background: var(--surface-sunken); }

  .pin-setup-progress { flex: 1; display: flex; justify-content: center; gap: 6px; }

  .pin-setup-progress i {
    width: 28px;
    height: 4px;
    border-radius: var(--radius-pill);
    background: var(--line-strong);
    transition: background 0.2s;
  }

  .pin-setup-progress i.active { background: var(--blue); }

  .pin-setup-body {
    flex: 1;
    width: min(360px, 100%);
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    text-align: center;
  }

  .pin-setup-icon {
    width: 68px;
    height: 68px;
    border-radius: 22px;
    display: grid;
    place-items: center;
    background: var(--surface-raised);
    color: var(--blue);
    border: 1px solid var(--line);
    box-shadow: var(--shadow-small);
  }

  .pin-setup-icon.danger { color: var(--danger); }

  .pin-setup-icon.done { color: var(--green); }

  h2 { margin: 6px 0 0; font-size: 22px; color: var(--text-strong); }

  .pin-setup-hint { margin: 0 0 8px; color: var(--muted); font-size: 14px; line-height: 1.45; }

  .pin-setup-warning { text-align: left; color: var(--danger); }

  .pin-setup-error { margin: 0; min-height: 1.3em; color: var(--danger); font-size: 13px; }

  .pin-setup-actions { width: 100%; display: flex; flex-direction: column; gap: 10px; margin-top: 6px; }
</style>
