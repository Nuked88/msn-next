// Markdown leggero per i messaggi (i bot lo usano molto). Niente HTML: il
// testo diventa un albero di nodi che AppMsn disegna con elementi Svelte, così
// nessun messaggio può iniettare markup.
//
// Convivenza con le emoticon: prima si riconosce il markdown, poi le emoticon
// si cercano solo nei pezzi di testo semplice (mai dentro codice o indirizzi).
// Le regole di apertura/chiusura di * e _ (simbolo attaccato al testo che
// racchiude) fanno sì che `:*` o `8)` restino emoticon; gli elenchi numerati
// accettano solo `1.` e non `1)`, per non rubare `8)`.

export type Inline =
  | { type: 'text'; text: string }
  | { type: 'code'; text: string }
  | { type: 'strong' | 'em' | 'del'; children: Inline[] }
  | { type: 'link'; href: string; children: Inline[] }
  | { type: 'br' }

export type Block =
  | { type: 'p'; children: Inline[] }
  | { type: 'h'; level: 1 | 2 | 3; children: Inline[] }
  | { type: 'code'; text: string; lang: string }
  | { type: 'quote'; children: Block[] }
  | { type: 'ul'; items: Inline[][] }
  | { type: 'ol'; start: number; items: Inline[][] }
  | { type: 'hr' }

const FENCE = /^\s{0,3}(`{3,}|~{3,})\s*([\w+#.-]*)\s*$/
const HEADING = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/
const HR = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/
const QUOTE = /^\s{0,3}>\s?(.*)$/
const BULLET = /^\s{0,3}[-*+]\s+(.*)$/
const ORDERED = /^\s{0,3}(\d{1,9})\.\s+(.*)$/

/** Il testo contiene qualcosa che il markdown cambierebbe? */
export function looksLikeMarkdown(text: string) {
  return /[*_~`[#>]|^\s*[-+]\s|^\s*\d+\.\s|https?:\/\//m.test(text)
}

export function parseMarkdown(source: string): Block[] {
  return parseBlocks(source.replace(/\r\n?/g, '\n').split('\n'))
}

function parseBlocks(lines: string[]): Block[] {
  const blocks: Block[] = []
  let paragraph: string[] = []
  const flush = () => {
    if (paragraph.length) blocks.push({ type: 'p', children: parseInline(paragraph.join('\n')) })
    paragraph = []
  }

  for (let index = 0; index < lines.length; index++) {
    const line = lines[index]
    const fence = FENCE.exec(line)
    if (fence) {
      flush()
      const marker = fence[1]
      const body: string[] = []
      index++
      while (index < lines.length && !lines[index].trim().startsWith(marker)) body.push(lines[index++])
      blocks.push({ type: 'code', text: body.join('\n'), lang: fence[2] })
      continue
    }
    if (!line.trim()) { flush(); continue }
    const heading = HEADING.exec(line)
    if (heading) {
      flush()
      blocks.push({ type: 'h', level: Math.min(3, heading[1].length) as 1 | 2 | 3, children: parseInline(heading[2]) })
      continue
    }
    if (HR.test(line)) { flush(); blocks.push({ type: 'hr' }); continue }
    if (QUOTE.test(line)) {
      flush()
      const quoted: string[] = []
      while (index < lines.length && QUOTE.test(lines[index])) quoted.push(QUOTE.exec(lines[index++])![1])
      index--
      blocks.push({ type: 'quote', children: parseBlocks(quoted) })
      continue
    }
    const bullet = BULLET.exec(line)
    const ordered = ORDERED.exec(line)
    if (bullet || ordered) {
      flush()
      const pattern = bullet ? BULLET : ORDERED
      const items: string[] = []
      while (index < lines.length) {
        const current = lines[index]
        const item = pattern.exec(current)
        if (item) items.push(item[bullet ? 1 : 2])
        // Riga rientrata: continua la voce precedente.
        else if (/^\s{2,}\S/.test(current) && items.length) items[items.length - 1] += `\n${current.trim()}`
        else break
        index++
      }
      index--
      const parsed = items.map((item) => parseInline(item))
      blocks.push(bullet ? { type: 'ul', items: parsed } : { type: 'ol', start: Number(ordered![1]), items: parsed })
      continue
    }
    paragraph.push(line)
  }
  flush()
  return blocks
}

const PUNCTUATION = /[!-/:-@[-`{-~]/
const isSpace = (character: string | undefined) => !character || /\s/.test(character)
const isWord = (character: string | undefined) => !!character && /[\p{L}\p{N}]/u.test(character)
const SAFE_LINK = /^(https?:\/\/|mailto:)[^\s<>"]+$/i

function canOpen(text: string, at: number, marker: string) {
  const after = text[at + marker.length]
  if (isSpace(after)) return false
  // `_` dentro le parole (nomi_di_file) non è enfasi.
  if (marker[0] === '_' && isWord(text[at - 1])) return false
  return true
}

function canClose(text: string, at: number, marker: string) {
  if (isSpace(text[at - 1])) return false
  if (marker[0] === '_' && isWord(text[at + marker.length])) return false
  return true
}

function findClose(text: string, from: number, marker: string) {
  for (let at = from; at < text.length; at++) {
    if (text[at] === '\\') { at++; continue }
    if (text[at] === '`') {
      const run = /^`+/.exec(text.slice(at))![0]
      const end = text.indexOf(run, at + run.length)
      if (end > 0) { at = end + run.length - 1; continue }
    }
    if (!text.startsWith(marker, at)) continue
    // Un `*` singolo non chiude su un `**` (che è un altro grassetto).
    if (marker.length === 1 && text[at + 1] === marker) { at++; continue }
    if (at > from && canClose(text, at, marker)) return at
  }
  return -1
}

function trimAutolink(url: string) {
  let end = url.length
  while (end > 0) {
    const last = url[end - 1]
    if (/[.,;:!?'"]/.test(last)) { end--; continue }
    if (last === ')') {
      const slice = url.slice(0, end)
      if ((slice.match(/\(/g) || []).length < (slice.match(/\)/g) || []).length) { end--; continue }
    }
    break
  }
  return url.slice(0, end)
}

export function parseInline(text: string): Inline[] {
  const nodes: Inline[] = []
  let buffer = ''
  const pushText = () => {
    if (buffer) nodes.push({ type: 'text', text: buffer })
    buffer = ''
  }

  for (let at = 0; at < text.length; at++) {
    const character = text[at]

    if (character === '\\' && PUNCTUATION.test(text[at + 1] || '')) {
      buffer += text[++at]
      continue
    }
    if (character === '\n') { pushText(); nodes.push({ type: 'br' }); continue }

    if (character === '`') {
      const run = /^`+/.exec(text.slice(at))![0]
      const end = text.indexOf(run, at + run.length)
      if (end > at) {
        pushText()
        const code = text.slice(at + run.length, end)
        nodes.push({ type: 'code', text: code.length > 2 && code.startsWith(' ') && code.endsWith(' ') ? code.slice(1, -1) : code })
        at = end + run.length - 1
        continue
      }
      buffer += run
      at += run.length - 1
      continue
    }

    if (character === '[') {
      const link = /^\[([^\]\n]+)\]\(([^)\s]+)\)/.exec(text.slice(at))
      if (link && SAFE_LINK.test(link[2])) {
        pushText()
        nodes.push({ type: 'link', href: link[2], children: parseInline(link[1]) })
        at += link[0].length - 1
        continue
      }
    }

    if ((character === 'h' || character === 'H') && !isWord(text[at - 1])) {
      const auto = /^https?:\/\/[^\s<>"]+/i.exec(text.slice(at))
      if (auto) {
        const url = trimAutolink(auto[0])
        if (url.length > 'https://'.length) {
          pushText()
          nodes.push({ type: 'link', href: url, children: [{ type: 'text', text: url }] })
          at += url.length - 1
          continue
        }
      }
    }

    const marker = ['**', '__', '~~', '*', '_'].find((candidate) => text.startsWith(candidate, at))
    if (marker && canOpen(text, at, marker)) {
      const close = findClose(text, at + marker.length, marker)
      if (close > 0) {
        pushText()
        const type = marker === '~~' ? 'del' : marker.length === 2 ? 'strong' : 'em'
        nodes.push({ type, children: parseInline(text.slice(at + marker.length, close)) })
        at = close + marker.length - 1
        continue
      }
    }
    if (marker) {
      buffer += marker
      at += marker.length - 1
      continue
    }

    buffer += character
  }
  pushText()
  return nodes
}

/** Testo senza simboli markdown, per anteprime e notifiche. */
export function markdownToPlain(source: string) {
  if (!looksLikeMarkdown(source)) return source
  const inline = (nodes: Inline[]): string => nodes.map((node) =>
    node.type === 'text' || node.type === 'code' ? node.text
      : node.type === 'br' ? ' '
        : node.type === 'link' ? inline(node.children)
          : inline(node.children)).join('')
  const block = (blocks: Block[]): string[] => blocks.flatMap((item): string[] =>
    item.type === 'p' || item.type === 'h' ? [inline(item.children)]
      : item.type === 'code' ? [item.text.replace(/\s+/g, ' ')]
        : item.type === 'quote' ? block(item.children)
          : item.type === 'ul' || item.type === 'ol' ? item.items.map(inline)
            : [])
  return block(parseMarkdown(source)).join(' ').replace(/\s+/g, ' ').trim()
}
