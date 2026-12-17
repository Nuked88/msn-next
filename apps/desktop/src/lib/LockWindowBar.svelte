<script lang="ts">
  // Barra sopra la schermata di blocco (e la copertura privacy) su desktop:
  // la finestra è senza decorazioni e la titlebar dell'app resta sotto, inerte,
  // quindi qui servono di nuovo trascinamento e riduci/ingrandisci/chiudi.
  import { Minus, Square, X } from '@lucide/svelte'
  import type { Window } from '@tauri-apps/api/window'
  import { t } from './i18n'

  let { appWindow }: { appWindow: Window } = $props()

  function drag(event: MouseEvent) {
    // Il focus resta sul campo del PIN: si può continuare a digitarlo.
    event.preventDefault()
    if (event.button === 0 && !(event.target as HTMLElement).closest('button')) void appWindow.startDragging()
  }

  function maximize(event: MouseEvent) {
    if (!(event.target as HTMLElement).closest('button')) void appWindow.toggleMaximize()
  }
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -- native window drag has keyboard-accessible controls beside it -->
<div class="lock-window-bar" onmousedown={drag} ondblclick={maximize}>
  <div class="window-controls">
    <button aria-label={$t('window.minimize')} title={$t('window.minimize')} onclick={() => void appWindow.minimize()}><Minus size={15} /></button>
    <button aria-label={$t('window.maximize')} title={$t('window.maximize')} onclick={() => void appWindow.toggleMaximize()}><Square size={12} /></button>
    <button class="window-close" aria-label={$t('window.close')} title={$t('window.close')} onclick={() => void appWindow.close()}><X size={16} /></button>
  </div>
</div>

<style>
  .lock-window-bar {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 10001;
    height: 42px;
    display: flex;
    justify-content: flex-end;
    color: var(--title-ink);
  }

  .lock-window-bar .window-controls { border-left: 0; }

  @media (max-width: 720px) {
    .lock-window-bar { display: none; }
  }
</style>
