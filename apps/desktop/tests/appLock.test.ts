import assert from 'node:assert/strict'
import { test } from 'node:test'
import { lockErrorMessage, shouldLockAfter } from '../src/lib/appLock.ts'

const t = (key: string, vars?: Record<string, string | number>) => vars ? `${key}:${JSON.stringify(vars)}` : key

test('gli errori del blocco vengono tradotti', () => {
  assert.equal(lockErrorMessage('wrong PIN', t), 'lock.error.wrong')
  assert.equal(lockErrorMessage('wrong PIN; try again in 30 seconds', t), 'lock.error.wait:{"seconds":"30"}')
  assert.equal(lockErrorMessage('the PIN must be 4 to 12 digits', t), 'lock.error.format')
  assert.equal(lockErrorMessage('unlock failed, try again', t), 'lock.error.failed')
  assert.equal(lockErrorMessage('qualcos\'altro', t), 'qualcos\'altro')
})

test('il blocco automatico rispetta il ritardo scelto', () => {
  assert.equal(shouldLockAfter(null, 10_000, 0), false)
  assert.equal(shouldLockAfter(1_000, 1_000, 0), true)
  assert.equal(shouldLockAfter(0, 59_000, 60), false)
  assert.equal(shouldLockAfter(0, 60_000, 60), true)
})
