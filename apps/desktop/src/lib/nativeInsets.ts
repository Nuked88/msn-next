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

type InsetsBridge = { get(): string; setBackdrop?(color: string): void }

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
  trackKeyboardHeight(root)
}

// Pannello emoticon "come WhatsApp": prende esattamente il posto della
// tastiera, così passando dall'una all'altro la barra di scrittura non si
// muove. Servono due misure, in px CSS, messe su <html>:
// --full-h: altezza della pagina senza tastiera (la più alta vista a questa
//           larghezza; cambia solo ruotando lo schermo);
// --kb-h:   altezza dell'ultima tastiera vista (salvata, per orientamento).
// Il pannello è alto `--kb-h - (--full-h - 100vh)`: mentre la tastiera c'è
// ancora vale 0, e cresce nello stesso frame in cui la WebView si allarga.
const KEYBOARD_KEY = 'msnnext-keyboard-h-v1'
let fullWidth = 0
let fullHeight = 0

function orientation() {
  return window.innerWidth > fullHeight ? 'landscape' : 'portrait'
}

function savedKeyboardHeights(): Record<string, number> {
  try {
    const parsed = JSON.parse(localStorage.getItem(KEYBOARD_KEY) || '{}')
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

export function trackKeyboardHeight(root: HTMLElement = document.documentElement) {
  if (typeof window === 'undefined') return
  const width = window.innerWidth
  const height = window.innerHeight
  if (width !== fullWidth) {
    fullWidth = width
    fullHeight = height
  } else if (height > fullHeight) {
    fullHeight = height
  }
  root.style.setProperty('--full-h', `${fullHeight}px`)
  const saved = savedKeyboardHeights()
  const key = orientation()
  const keyboard = fullHeight - height
  // Sotto i 120px non è una tastiera (barra degli indirizzi, suggerimenti...).
  if (root.classList.contains('keyboard-open') && keyboard >= 120 && keyboard < fullHeight * 0.8) {
    if (saved[key] !== keyboard) {
      saved[key] = keyboard
      try { localStorage.setItem(KEYBOARD_KEY, JSON.stringify(saved)) } catch { /* pazienza */ }
    }
  }
  if (saved[key]) root.style.setProperty('--kb-h', `${saved[key]}px`)
  else root.style.removeProperty('--kb-h')
}

/** Colore dell'area sotto la pagina che si vede mentre la tastiera scorre. */
export function setNativeBackdrop(color: string) {
  try {
    window.MsnNativeInsets?.setBackdrop?.(color)
  } catch {
    // build Android senza il metodo: niente di grave
  }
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
  trackKeyboardHeight()
  window.addEventListener('resize', () => trackKeyboardHeight())
  window.addEventListener('scroll', () => {
    if (window.scrollX || window.scrollY) window.scrollTo(0, 0)
  }, { passive: true })
}
