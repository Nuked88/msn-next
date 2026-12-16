import assert from 'node:assert/strict'
import { test } from 'node:test'
import { markdownToPlain, parseInline, parseMarkdown } from '../src/lib/markdown.ts'
import { builtinMessageParts, prepareMessageText, restoreSlots, textParts } from '../src/lib/messages.ts'

test('inline emphasis, code and links', () => {
  assert.deepEqual(parseInline('**grassetto** e *corsivo* e `x*y` e ~~no~~'), [
    { type: 'strong', children: [{ type: 'text', text: 'grassetto' }] },
    { type: 'text', text: ' e ' },
    { type: 'em', children: [{ type: 'text', text: 'corsivo' }] },
    { type: 'text', text: ' e ' },
    { type: 'code', text: 'x*y' },
    { type: 'text', text: ' e ' },
    { type: 'del', children: [{ type: 'text', text: 'no' }] },
  ])
  assert.deepEqual(parseInline('vai su https://example.com/a_(b). ok'), [
    { type: 'text', text: 'vai su ' },
    { type: 'link', href: 'https://example.com/a_(b)', children: [{ type: 'text', text: 'https://example.com/a_(b)' }] },
    { type: 'text', text: '. ok' },
  ])
  assert.deepEqual(parseInline('[doc](javascript:alert(1))')[0], { type: 'text', text: '[doc](javascript:alert(1))' })
})

test('emoticons keep working next to markdown symbols', () => {
  // `:*` (bacio) e `8)` non sono enfasi né elenchi.
  assert.deepEqual(parseInline('ciao :* a dopo *bello*'), [
    { type: 'text', text: 'ciao :* a dopo ' },
    { type: 'em', children: [{ type: 'text', text: 'bello' }] },
  ])
  assert.deepEqual(parseMarkdown('8) forte'), [{ type: 'p', children: [{ type: 'text', text: '8) forte' }] }])
  assert.deepEqual(parseInline('nome_di_file.txt \\o/'), [{ type: 'text', text: 'nome_di_file.txt \\o/' }])
})

test('block structure', () => {
  const blocks = parseMarkdown('# Titolo\n\n- uno\n- due\n\n1. a\n2. b\n\n> citazione\n\n```js\nconst a = 1 :)\n```')
  assert.deepEqual(blocks.map((block) => block.type), ['h', 'ul', 'ol', 'quote', 'code'])
  assert.deepEqual(blocks[4], { type: 'code', text: 'const a = 1 :)', lang: 'js' })
  assert.equal(markdownToPlain('**Ciao** a _tutti_: `x`'), 'Ciao a tutti: x')
})

test('builtin emoticons need a word boundary on alphanumeric sides', () => {
  assert.deepEqual(builtinMessageParts('Nota:Domani ciao:) ok :D').filter((part) => part.emoticon).map((part) => part.text), [':)', ':D'])
})

test('custom emoticon spans survive markdown via placeholders', () => {
  const custom = { assetId: 'abc', name: 'gatto' }
  const body = '**ciao** :gatto:'
  const start = new TextEncoder().encode('**ciao** ').length
  const prepared = prepareMessageText(body, [{ start, end: start + 7, assetId: 'abc' }], [custom])
  const [paragraph] = parseMarkdown(prepared.text)
  assert.equal(paragraph.type, 'p')
  const last = paragraph.type === 'p' ? paragraph.children.at(-1) : undefined
  assert.equal(last?.type, 'text')
  const parts = textParts(last?.type === 'text' ? last.text : '', prepared.slots)
  assert.equal(parts.at(-1)?.custom, custom)
  assert.equal(restoreSlots(prepared.text, prepared.slots), body)
})
