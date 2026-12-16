// Su Android l'app è edge-to-edge: MainActivity (scripts/patch-android-project.sh)
// restringe la WebView sopra la tastiera e passa qui gli inset veri delle barre
// di sistema, in px CSS. Diventano --safe-* su <html>; con la tastiera aperta
// l'inset in basso vale 0 e <html> ha la classe `keyboard-open`.

export type NativeInsets = {
  top: number
  right: number
  bottom: number
  left: number
  keyboard: boolean
}

type InsetsBridge = { get(): string }

declare global {
  interface Window {
    __msnInsets?: (insets: Partial<NativeInsets>) => void
    MsnNativeInsets?: InsetsBridge
  }
}

const px = (value: unknown) => {
  const number = Number(value)
  return Number.isFinite(number) && number >= 0 ? `${Math.round(number * 10) / 10}px` : null
}

export function applyNativeInsets(insets: Partial<NativeInsets>, root: HTMLElement = document.documentElement) {
  for (const side of ['top', 'right', 'bottom', 'left'] as const) {
    const value = px(insets[side])
    if (value) root.style.setProperty(`--safe-${side}`, value)
  }
  const keyboard = Boolean(insets.keyboard)
  const changed = root.classList.contains('keyboard-open') !== keyboard
  root.classList.toggle('keyboard-open', keyboard)
  if (changed) window.dispatchEvent(new CustomEvent('msn-keyboard', { detail: keyboard }))
}

export function installNativeInsets() {
  if (typeof window === 'undefined') return
  window.__msnInsets = (insets) => applyNativeInsets(insets ?? {})
  try {
    const raw = window.MsnNativeInsets?.get()
    if (raw) applyNativeInsets(JSON.parse(raw))
  } catch (error) {
    console.warn('inset di sistema non disponibili', error)
  }
  // L'app non scorre mai come documento: se la WebView prova a spostarla per
  // mostrare un campo a fuoco, si torna subito in cima.
  window.addEventListener('scroll', () => {
    if (window.scrollX || window.scrollY) window.scrollTo(0, 0)
  }, { passive: true })
}
