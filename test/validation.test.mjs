import test from 'node:test'
import assert from 'node:assert/strict'

import {
  isValidRefName,
  assertValidRefName,
  validateRefList,
  assertExecSafeEnvName,
  validateRequestArgs,
  validateSubmitPayload,
  validateConfig,
} from '../src/host/validation.js'

test('isValidRefName accepts valid POSIX env identifiers and rejects invalid ones', () => {
  assert.equal(isValidRefName('EXA_API_KEY'), true)
  assert.equal(isValidRefName('_FOO1'), true)
  assert.equal(isValidRefName('a'), true)
  assert.equal(isValidRefName('A'.repeat(128)), true)

  for (const bad of ['', '1ABC', 'bad-name', 'A B', 'A'.repeat(129), 'FOO\nBAR', null, undefined, 123, {}]) {
    assert.equal(isValidRefName(bad), false, `expected ${JSON.stringify(bad)} to be invalid`)
  }
  assert.throws(() => assertValidRefName('bad-name'), /invalid/i)
})

test('validateRefList deduplicates valid refs, enforces max, and checks exec denylist', () => {
  assert.deepEqual(validateRefList(['EXA_API_KEY', 'XRAY_UUID', 'EXA_API_KEY'], { max: 32 }), [
    'EXA_API_KEY',
    'XRAY_UUID',
  ])

  assert.throws(() => validateRefList([], { max: 32 }), /non-empty/i)
  assert.throws(() => validateRefList(['A', 'B', 'C'], { max: 2 }), /at most 2/i)

  const forbidden = [
    'DSH_HOME',
    'DSH_CUSTOM',
    'PATH',
    'HOME',
    'SHELL',
    'USER',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'LD_AUDIT',
    'DYLD_INSERT_LIBRARIES',
    'NODE_OPTIONS',
    'BASH_ENV',
    'ENV',
    'IFS',
  ]
  for (const name of forbidden) {
    assert.throws(() => assertExecSafeEnvName(name), /reserved|forbidden|not allowed/i, `expected ${name} blocked`)
    assert.throws(
      () => validateRefList([name], { max: 32, checkExecDenylist: true }),
      /reserved|forbidden|not allowed/i,
      `expected ${name} blocked in ref list`,
    )
  }
  assert.doesNotThrow(() => assertExecSafeEnvName('XRAY_UUID'))
  assert.doesNotThrow(() => assertExecSafeEnvName('EXA_API_KEY'))
})

test('validateRequestArgs normalizes valid fields and rejects invalid inputs', () => {
  const normalized = validateRequestArgs(
    {
      reason: 'Configure Xray server UUID and Exa API key',
      fields: [
        { ref: 'XRAY_UUID' },
        { ref: 'EXA_API_KEY', label: 'Exa Key', description: 'API key for Exa', multiline: true, required: false },
      ],
    },
    10,
  )
  assert.equal(normalized.reason, 'Configure Xray server UUID and Exa API key')
  assert.deepEqual(normalized.fields, [
    { ref: 'XRAY_UUID', label: 'XRAY_UUID', description: '', multiline: false, required: true },
    { ref: 'EXA_API_KEY', label: 'Exa Key', description: 'API key for Exa', multiline: true, required: false },
  ])

  assert.throws(() => validateRequestArgs({ reason: '   ', fields: [{ ref: 'A' }] }), /reason/i)
  assert.throws(() => validateRequestArgs({ reason: 'ok', fields: [] }), /fields/i)
  assert.throws(() => validateRequestArgs({ reason: 'ok', fields: [{ ref: 'A' }, { ref: 'A' }] }), /duplicate/i)
  assert.throws(
    () => validateRequestArgs({ reason: 'ok', fields: [{ ref: 'A' }, { ref: 'B' }] }, 1),
    /at most 1/i,
  )
})

test('validateSubmitPayload enforces set/keep/skip rules and maxSecretBytes without leaking values', () => {
  const activeRequest = {
    requestId: 'req-1',
    fields: [
      { ref: 'XRAY_UUID', required: true, existing: { configured: true, writable: true } },
      { ref: 'OPT_TOKEN', required: false, existing: { configured: false, writable: true } },
      { ref: 'READONLY_KEY', required: false, existing: { configured: true, writable: false } },
    ],
  }

  const okEntries = validateSubmitPayload(
    {
      requestId: 'req-1',
      entries: [
        { ref: 'XRAY_UUID', action: 'set', value: '  exact-value-with-spaces\n' },
        { ref: 'OPT_TOKEN', action: 'skip' },
        { ref: 'READONLY_KEY', action: 'keep' },
      ],
    },
    activeRequest,
    1024,
  )
  assert.deepEqual(okEntries, [
    { ref: 'XRAY_UUID', action: 'set', value: '  exact-value-with-spaces\n' },
    { ref: 'OPT_TOKEN', action: 'skip' },
    { ref: 'READONLY_KEY', action: 'keep' },
  ])

  // Cannot skip required field
  assert.throws(
    () =>
      validateSubmitPayload(
        {
          requestId: 'req-1',
          entries: [
            { ref: 'XRAY_UUID', action: 'skip' },
            { ref: 'OPT_TOKEN', action: 'skip' },
            { ref: 'READONLY_KEY', action: 'keep' },
          ],
        },
        activeRequest,
      ),
    /required/i,
  )

  // Cannot keep unconfigured field
  assert.throws(
    () =>
      validateSubmitPayload(
        {
          requestId: 'req-1',
          entries: [
            { ref: 'XRAY_UUID', action: 'keep' },
            { ref: 'OPT_TOKEN', action: 'keep' },
            { ref: 'READONLY_KEY', action: 'keep' },
          ],
        },
        activeRequest,
      ),
    /configured/i,
  )

  // Cannot set empty value or oversized value, and error must never echo value
  const hugeSecret = 'SUPER_SECRET_LEAK_CHECK_'.repeat(100)
  assert.throws(
    () =>
      validateSubmitPayload(
        {
          requestId: 'req-1',
          entries: [
            { ref: 'XRAY_UUID', action: 'set', value: hugeSecret },
            { ref: 'OPT_TOKEN', action: 'skip' },
            { ref: 'READONLY_KEY', action: 'keep' },
          ],
        },
        activeRequest,
        32,
      ),
    (err) => {
      assert.match(err.message, /size|limit|bytes/i)
      assert.equal(err.message.includes('SUPER_SECRET_LEAK_CHECK_'), false)
      return true
    },
  )

  // Cannot set read-only credential
  assert.throws(
    () =>
      validateSubmitPayload(
        {
          requestId: 'req-1',
          entries: [
            { ref: 'XRAY_UUID', action: 'keep' },
            { ref: 'OPT_TOKEN', action: 'skip' },
            { ref: 'READONLY_KEY', action: 'set', value: 'newval' },
          ],
        },
        activeRequest,
      ),
    /writable/i,
  )
})

test('validateConfig applies defaults and rejects invalid overrides', () => {
  const defaults = validateConfig({})
  assert.equal(defaults.watchHoldMs, 25_000)
  assert.equal(defaults.maxFieldsPerRequest, 10)
  assert.equal(defaults.maxExecRefs, 32)
  assert.equal(defaults.maxSecretBytes, 131_072)

  assert.throws(() => validateConfig({ watchHoldMs: 0 }), /watchHoldMs/i)
  assert.throws(() => validateConfig({ maxFieldsPerRequest: 99 }), /maxFieldsPerRequest/i)
  assert.throws(() => validateConfig({ maxExecRefs: -1 }), /maxExecRefs/i)
  assert.throws(() => validateConfig({ maxSecretBytes: 0 }), /maxSecretBytes/i)
})
