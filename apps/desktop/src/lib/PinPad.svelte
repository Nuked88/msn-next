<script lang="ts">
  // Pallini + tastierino numerico, usati dalla schermata di blocco e da quella
  // per impostare il PIN. Funziona anche con la tastiera fisica (campo nascosto
  // sempre a fuoco): Invio conferma, Backspace cancella. `inputmode="none"`
  // evita che su Android si apra la tastiera di sistema sopra il tastierino.
  import { Delete } from '@lucide/svelte'
  import { onMount, tick, type Snippet } from 'svelte'
  import { t } from './i18n'

  let {
    value = $bindable(''),
    disabled = false,
    shake = false,
    expected = 0,
    onsubmit,
    leftKey,
  }: {
    value?: string
    disabled?: boolean
    shake?: boolean
    /** Lunghezza attesa: se > 0 i pallini sono fissi e si conferma da soli. */
    expected?: number
    onsubmit: () => void
    leftKey?: Snippet
  } = $props()

  const maxLength = 12
  let input: HTMLInputElement | undefined = $state()
  const dots = $derived(expected || Math.max(4, value.length))

  // Su touch (o su Android/iOS anche se il puntatore non è "coarse") non c'è
  // il campo nascosto: si usa solo il tastierino.
  const touch = typeof window !== 'undefined' && (
    window.matchMedia?.('(pointer: coarse)').matches ||
    /Android|iPhone|iPad|iPod/i.test(navigator.userAgent)
  )

  export function focus() {
    if (touch) return
    void tick().then(() => input?.focus())
  }

  onMount(focus)

  $effect(() => {
    if (!disabled) focus()
  })

  function changed(next: string) {
    value = next.replace(/\D/g, '').slice(0, expected || maxLength)
    if (expected && value.length === expected) onsubmit()
  }

  function press(digit: string) {
    if (disabled) return
    changed(value + digit)
    focus()
  }

  function onKeydown(event: KeyboardEvent) {
    if (event.key === 'Enter') {
      event.preventDefault()
      onsubmit()
    }
  }
</script>

<div class="pin-pad" class:shake>
  <!-- Su touch niente campo di testo: un campo, anche nascosto e con
       inputmode="none", può prendere il fuoco e su Android aprire la
       tastiera di sistema sopra il tastierino. -->
  {#if touch}
    <div class="pin-pad-field" role="status" aria-label={$t('lock.pin')}>
      <span class="pin-pad-dots" aria-hidden="true">
        {#each Array(dots) as _, index (index)}<i class:filled={index < value.length}></i>{/each}
      </span>
    </div>
  {:else}
    <label class="pin-pad-field">
      <span class="sr-only">{$t('lock.pin')}</span>
      <input
        bind:this={input}
        value={value}
        type="password"
        inputmode="none"
        autocomplete="off"
        maxlength={expected || maxLength}
        {disabled}
        oninput={(event) => changed(event.currentTarget.value)}
        onkeydown={onKeydown}
      />
      <span class="pin-pad-dots" aria-hidden="true">
        {#each Array(dots) as _, index (index)}<i class:filled={index < value.length}></i>{/each}
      </span>
    </label>
  {/if}

  <div class="pin-pad-keys">
    {#each ['1', '2', '3', '4', '5', '6', '7', '8', '9'] as digit (digit)}
      <button type="button" {disabled} onclick={() => press(digit)}>{digit}</button>
    {/each}
    {#if leftKey}{@render leftKey()}{:else}<span></span>{/if}
    <button type="button" {disabled} onclick={() => press('0')}>0</button>
    <button type="button" class="pin-pad-icon-key" aria-label={$t('lock.delete')} title={$t('lock.delete')} disabled={disabled || !value} onclick={() => { value = value.slice(0, -1); focus() }}><Delete size={22} /></button>
  </div>
</div>

<style>
  .pin-pad { display: flex; flex-direction: column; align-items: center; gap: 18px; }

  .pin-pad.shake { animation: pin-pad-shake 0.4s ease; }

  @keyframes pin-pad-shake {
    20%, 60% { transform: translateX(-8px); }
    40%, 80% { transform: translateX(8px); }
  }

  .pin-pad-field {
    position: relative;
    display: grid;
    place-items: center;
    width: 100%;
    height: 40px;
  }

  .pin-pad-field input {
    position: absolute;
    inset: 0;
    opacity: 0;
    width: 100%;
    font-size: 16px;
  }

  .pin-pad-dots { display: flex; gap: 14px; pointer-events: none; }

  .pin-pad-dots i {
    width: 13px;
    height: 13px;
    border-radius: 50%;
    border: 2px solid var(--line-strong);
    transition: background 0.12s, border-color 0.12s, transform 0.12s;
  }

  .pin-pad-dots i.filled { background: var(--blue); border-color: var(--blue); transform: scale(1.08); }

  .pin-pad-field:focus-within .pin-pad-dots i:not(.filled) { border-color: var(--selected-border); }

  .pin-pad-keys {
    display: grid;
    grid-template-columns: repeat(3, 72px);
    gap: 14px 22px;
  }

  .pin-pad-keys :global(button) {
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

  .pin-pad-keys :global(button:active:not(:disabled)) { transform: scale(0.94); background: var(--selected); }
  .pin-pad-keys :global(button:disabled) { opacity: 0.45; cursor: default; }
  .pin-pad-keys :global(.pin-pad-icon-key) { background: transparent; border-color: transparent; box-shadow: none; color: var(--blue); }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }

  @media (max-height: 680px) {
    .pin-pad-keys { grid-template-columns: repeat(3, 60px); gap: 10px 18px; }
    .pin-pad-keys :global(button) { width: 60px; height: 60px; font-size: 22px; }
  }
</style>
