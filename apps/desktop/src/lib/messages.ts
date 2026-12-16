// Logica dei messaggi senza dipendenze dalla UI, così si può testare da sola.

export type Emoticon = { glyph: string; shortcut: string; label: string }
export type EmoticonSpan = { start: number; end: number; assetId: string }
export type MessagePart<Custom> = { text: string; emoticon?: Emoticon; custom?: Custom }

export const BUILTIN_EMOTICONS: Emoticon[] = [
  { glyph: '🙂', shortcut: ':)', label: 'Sorriso' },
  { glyph: '😄', shortcut: ':D', label: 'Risata' },
  { glyph: '😉', shortcut: ';)', label: 'Occhiolino' },
  { glyph: '😛', shortcut: ':P', label: 'Linguaccia' },
  { glyph: '😢', shortcut: ':(', label: 'Triste' },
  { glyph: '😮', shortcut: ':o', label: 'Sorpresa' },
  { glyph: '❤️', shortcut: '<3', label: 'Cuore' },
  { glyph: '😎', shortcut: '8)', label: 'Forte' },
  { glyph: '😐', shortcut: ':|', label: 'Neutro' },
  { glyph: '😳', shortcut: ':$', label: 'Imbarazzato' },
  { glyph: '😘', shortcut: ':*', label: 'Bacio' },
  { glyph: '😠', shortcut: ':@', label: 'Arrabbiato' },
  { glyph: '😇', shortcut: 'O:)', label: 'Angelo' },
  { glyph: '😈', shortcut: '}:)', label: 'Diavoletto' },
  { glyph: '😴', shortcut: '|-)', label: 'Assonnato' },
  { glyph: '👍', shortcut: '(y)', label: 'Pollice su' },
  { glyph: '👎', shortcut: '(n)', label: 'Pollice giù' },
  { glyph: '🌹', shortcut: '@}-', label: 'Rosa' },
  { glyph: '🎉', shortcut: '\\o/', label: 'Festa' },
]

/** Estensioni per l'auto-accept: separate da virgole o spazi, senza punto. */
export function parseExtensions(value: string): string[] {
  return value.split(/[\s,]+/).map((ext) => ext.trim().replace(/^\./, '').toLowerCase()).filter(Boolean)
}

export function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`
}

/** Il core indica le emoticon in byte UTF-8; JavaScript conta in unità UTF-16. */
export function textIndexAtByteOffset(text: string, offset: number) {
  let bytes = 0
  let index = 0
  for (const character of text) {
    if (bytes >= offset) break
    bytes += new TextEncoder().encode(character).length
    index += character.length
  }
  return index
}

const BUILTIN_MATCHER = new RegExp(`(${BUILTIN_EMOTICONS
  .map((item) => item.shortcut.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  .join('|')})`, 'g')
const WORD = /[\p{L}\p{N}]/u

/**
 * Emoticon predefinite nel testo. Una scorciatoia che comincia (o finisce) con
 * una lettera o una cifra vale solo se non è attaccata a un'altra lettera o
 * cifra da quel lato: così "Nota:Domani" non diventa "Nota😄omani" e "punto8)"
 * resta testo, mentre "ciao:)" funziona ancora.
 */
export function builtinMessageParts<Custom>(text: string): MessagePart<Custom>[] {
  const parts: MessagePart<Custom>[] = []
  let cursor = 0
  for (const match of text.matchAll(BUILTIN_MATCHER)) {
    const shortcut = match[0]
    const start = match.index ?? 0
    const end = start + shortcut.length
    if (WORD.test(shortcut[0]) && WORD.test(text[start - 1] || '')) continue
    if (WORD.test(shortcut[shortcut.length - 1]) && WORD.test(text[end] || '')) continue
    if (start > cursor) parts.push({ text: text.slice(cursor, start) })
    parts.push({ text: shortcut, emoticon: BUILTIN_EMOTICONS.find((item) => item.shortcut === shortcut) })
    cursor = end
  }
  if (cursor < text.length) parts.push({ text: text.slice(cursor) })
  return parts
}

/** Divide il testo in parti: testo, emoticon predefinite e personalizzate. */
export function messageParts<Custom extends { assetId: string; aliases?: string[] }>(
  body: string,
  spans: EmoticonSpan[],
  available: Custom[],
): MessagePart<Custom>[] {
  if (!spans.length) return builtinMessageParts(body)
  const parts: MessagePart<Custom>[] = []
  let cursor = 0
  for (const span of [...spans].sort((a, b) => a.start - b.start)) {
    const start = textIndexAtByteOffset(body, span.start)
    const end = textIndexAtByteOffset(body, span.end)
    if (start < cursor || end <= start) continue
    parts.push(...builtinMessageParts<Custom>(body.slice(cursor, start)))
    const custom = available.find((item) => item.assetId === span.assetId)
      ?? available.find((item) => item.aliases?.includes(span.assetId))
    parts.push(custom
      ? { text: body.slice(start, end), custom }
      : { text: body.slice(start, end) })
    cursor = end
  }
  parts.push(...builtinMessageParts<Custom>(body.slice(cursor)))
  return parts
}

/** Antepone una pagina di messaggi più vecchi, senza duplicare quelli già presenti. */
export function prependOlderMessages<Message extends { id: string }>(current: Message[], older: Message[]) {
  const known = new Set(current.map((message) => message.id))
  return [...older.filter((message) => !known.has(message.id)), ...current]
}

// Segnaposto (area d'uso privato Unicode) per le emoticon personalizzate,
// che il core indica per posizione: il markdown sposterebbe le posizioni.
const PLACEHOLDER_BASE = 0xe000

export type PreparedMessage<Custom> = {
  /** Testo con le emoticon personalizzate al posto dei segnaposto. */
  text: string
  slots: { text: string; custom?: Custom }[]
}

export function prepareMessageText<Custom extends { assetId: string; aliases?: string[] }>(
  body: string,
  spans: EmoticonSpan[],
  available: Custom[],
): PreparedMessage<Custom> {
  // Un carattere privato già nel testo non deve fingersi un segnaposto.
  const clean = (value: string) => value.replace(/[\ue000-\uf8ff]/g, '\ufffd')
  const slots: PreparedMessage<Custom>['slots'] = []
  let text = ''
  let cursor = 0
  for (const span of [...spans].sort((a, b) => a.start - b.start)) {
    const start = textIndexAtByteOffset(body, span.start)
    const end = textIndexAtByteOffset(body, span.end)
    if (start < cursor || end <= start || slots.length >= 6000) continue
    const custom = available.find((item) => item.assetId === span.assetId)
      ?? available.find((item) => item.aliases?.includes(span.assetId))
    text += clean(body.slice(cursor, start)) + String.fromCharCode(PLACEHOLDER_BASE + slots.length)
    slots.push({ text: body.slice(start, end), custom })
    cursor = end
  }
  return { text: text + clean(body.slice(cursor)), slots }
}

/** Parti di un pezzo di testo semplice: testo, segnaposto e emoticon predefinite. */
export function textParts<Custom>(text: string, slots: PreparedMessage<Custom>['slots']): MessagePart<Custom>[] {
  if (!slots.length) return builtinMessageParts(text)
  const parts: MessagePart<Custom>[] = []
  let cursor = 0
  for (let index = 0; index < text.length; index++) {
    const slot = slots[text.charCodeAt(index) - PLACEHOLDER_BASE]
    if (!slot) continue
    parts.push(...builtinMessageParts<Custom>(text.slice(cursor, index)))
    parts.push(slot.custom ? { text: slot.text, custom: slot.custom } : { text: slot.text })
    cursor = index + 1
  }
  parts.push(...builtinMessageParts<Custom>(text.slice(cursor)))
  return parts
}

/** Testo letterale (codice, indirizzi): i segnaposto tornano la scorciatoia. */
export function restoreSlots<Custom>(text: string, slots: PreparedMessage<Custom>['slots']) {
  if (!slots.length) return text
  return text.replace(/[\ue000-\uf8ff]/g, (character) => slots[character.charCodeAt(0) - PLACEHOLDER_BASE]?.text ?? character)
}
