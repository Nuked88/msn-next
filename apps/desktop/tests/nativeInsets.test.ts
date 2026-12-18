import { test } from 'node:test'
import assert from 'node:assert/strict'
import { applyNativeInsets } from '../src/lib/nativeInsets.ts'

function fakeRoot() {
  const props = new Map<string, string>()
  const classes = new Set<string>()
  return {
    props,
    classes,
    style: {
      setProperty: (name: string, value: string) => props.set(name, value),
      removeProperty: (name: string) => { const old = props.get(name) ?? ''; props.delete(name); return old },
    },
    classList: {
      contains: (name: string) => classes.has(name),
      toggle: (name: string, on: boolean) => { if (on) classes.add(name); else classes.delete(name); return on },
    },
  }
}

test('native insets become --safe-* variables and the keyboard class', () => {
  const events: boolean[] = []
  ;(globalThis as any).window = { dispatchEvent: (event: CustomEvent) => events.push(event.detail) }
  ;(globalThis as any).CustomEvent ??= class { detail: unknown; constructor(_: string, init: { detail: unknown }) { this.detail = init.detail } }
  const root = fakeRoot()
  applyNativeInsets({ top: 38.095, right: 0, bottom: 24, left: 0, keyboard: false }, root as unknown as HTMLElement)
  assert.equal(root.props.get('--safe-top'), '38.1px')
  assert.equal(root.props.get('--safe-bottom'), '24px')
  assert.equal(root.classes.has('keyboard-open'), false)

  applyNativeInsets({ top: 38, bottom: 0, keyboard: true }, root as unknown as HTMLElement)
  assert.equal(root.props.get('--safe-bottom'), '0px')
  assert.equal(root.classes.has('keyboard-open'), true)
  assert.deepEqual(events, [true])
})

test('invalid inset values are ignored', () => {
  const root = fakeRoot()
  applyNativeInsets({ top: Number.NaN, bottom: -3 } as never, root as unknown as HTMLElement)
  assert.deepEqual([...root.props.keys()].filter((name) => name.startsWith('--safe-')), [])
})
