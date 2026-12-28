import test from 'node:test'
import assert from 'node:assert/strict'

import { PendingSecretStore } from '../src/host/pending.js'
import { registerSecretRpc } from '../src/host/rpc.js'
import { RPC_ENDPOINTS } from '../src/shared/protocol.js'

function makeField(ref, overrides = {}) {
  return {
    ref,
    label: ref,
    description: '',
    multiline: false,
    required: true,
    existing: { configured: false, writable: true },
    ...overrides,
  }
}

test('PendingSecretStore enforces per-session FIFO queue and promotes next request on submit', async () => {
  const store = new PendingSecretStore()
  const p1 = store.open({
    sessionId: 'sess-1',
    callId: 'call-1',
    reason: 'First request',
    fields: [makeField('XRAY_UUID')],
  })
  const p2 = store.open({
    sessionId: 'sess-1',
    callId: 'call-2',
    reason: 'Second request',
    fields: [makeField('EXA_API_KEY')],
  })

  const heads1 = store.listActiveHeads()
  assert.equal(heads1.length, 1)
  assert.equal(heads1[0].reason, 'First request')

  const saved = new Map()
  const submitRes = await store.submit(
    heads1[0].requestId,
    [{ ref: 'XRAY_UUID', action: 'set', value: 'uuid-secret-1234' }],
    async (ref, val) => {
      saved.set(ref, val)
    },
    async (ref) => ({ configured: saved.has(ref) }),
  )

  assert.equal(saved.get('XRAY_UUID'), 'uuid-secret-1234')
  assert.deepEqual(submitRes, {
    status: 'submitted',
    results: [{ ref: 'XRAY_UUID', outcome: 'saved', configured: true }],
  })
  assert.deepEqual(await p1, submitRes)

  // Second request is now promoted to active head
  const heads2 = store.listActiveHeads()
  assert.equal(heads2.length, 1)
  assert.equal(heads2[0].reason, 'Second request')

  assert.equal(store.cancel(heads2[0].requestId), true)
  const res2 = await p2
  assert.equal(res2.status, 'cancelled')
  assert.equal(store.listActiveHeads().length, 0)
})

test('PendingSecretStore handles AbortSignal on active and queued requests cleanly', async () => {
  const store = new PendingSecretStore()
  const ac1 = new AbortController()
  const ac2 = new AbortController()
  const ac3 = new AbortController()

  const p1 = store.open({ sessionId: 's1', callId: 'c1', reason: 'r1', fields: [makeField('A')] }, ac1.signal)
  const p2 = store.open({ sessionId: 's1', callId: 'c2', reason: 'r2', fields: [makeField('B')] }, ac2.signal)
  const p3 = store.open({ sessionId: 's1', callId: 'c3', reason: 'r3', fields: [makeField('C')] }, ac3.signal)

  // Abort queued item #2: #1 stays active
  ac2.abort(new Error('queued cancelled'))
  await assert.rejects(p2, /abort|cancel/i)
  assert.equal(store.listActiveHeads()[0].reason, 'r1')

  // Abort active item #1: #3 gets promoted
  ac1.abort(new Error('active cancelled'))
  await assert.rejects(p1, /abort|cancel/i)
  assert.equal(store.listActiveHeads()[0].reason, 'r3')

  store.dispose()
  await assert.rejects(p3, /disposed|abort/i)
})

test('PendingSecretStore keeps request open on partial credential write failure without leaking secret', async () => {
  const store = new PendingSecretStore()
  const p = store.open({
    sessionId: 's1',
    callId: 'c1',
    reason: 'Two secrets',
    fields: [makeField('KEY_ONE'), makeField('KEY_TWO')],
  })
  const [{ requestId }] = store.listActiveHeads()

  const saved = new Map()
  let shouldFail = true
  const secretVal = 'TOP_SECRET_VALUE_SHOULD_NOT_APPEAR'

  await assert.rejects(
    store.submit(
      requestId,
      [
        { ref: 'KEY_ONE', action: 'set', value: 'first-secret' },
        { ref: 'KEY_TWO', action: 'set', value: secretVal },
      ],
      async (ref, val) => {
        if (ref === 'KEY_TWO' && shouldFail) {
          throw new Error(`disk full while writing ${val}`)
        }
        saved.set(ref, val)
      },
      async (ref) => ({ configured: saved.has(ref) }),
    ),
    (err) => {
      assert.equal(err.message.includes(secretVal), false)
      assert.match(err.message, /KEY_TWO/)
      return true
    },
  )

  // Still open for retry
  assert.equal(store.listActiveHeads().length, 1)
  shouldFail = false
  const retryRes = await store.submit(
    requestId,
    [
      { ref: 'KEY_ONE', action: 'set', value: 'first-secret' },
      { ref: 'KEY_TWO', action: 'set', value: secretVal },
    ],
    async (ref, val) => {
      saved.set(ref, val)
    },
    async (ref) => ({ configured: saved.has(ref) }),
  )
  assert.equal(retryRes.status, 'submitted')
  assert.deepEqual(await p, retryRes)
})

test('registerSecretRpc enforces owner peer, wakes watch on changes, and never leaks secrets or masked values in submit', async () => {
  const store = new PendingSecretStore()
  let registeredMatcher
  let registeredHandler
  let disposed = false

  const mockCtx = {
    connection: {
      rpc: {
        intercept(channel, matcher, handler) {
          assert.equal(channel, '/api')
          registeredMatcher = matcher
          registeredHandler = handler
          return async () => {
            disposed = true
          }
        },
      },
    },
  }

  const saved = new Map()
  const mockCredentials = {
    async set(ref, value) {
      saved.set(ref, value)
    },
    async describe(ref) {
      return {
        configured: saved.has(ref),
        source: saved.has(ref) ? 'file' : undefined,
        writable: true,
        masked: saved.has(ref) ? 'LEAKY_MASKED_PREVIEW' : undefined,
      }
    },
  }

  const disposeRpc = registerSecretRpc(mockCtx, store, {
    credentials: mockCredentials,
    config: { watchHoldMs: 5000, maxSecretBytes: 1024 },
  })

  assert.equal(registeredMatcher(RPC_ENDPOINTS.WATCH), true)
  assert.equal(registeredMatcher('other/endpoint'), false)

  const ownerPeer = { principal: { kind: 'owner' } }
  const guestPeer = { principal: { kind: 'guest' } }
  const ac = new AbortController()

  // Non-owner rejected
  const denied = await registeredHandler(RPC_ENDPOINTS.WATCH, {}, ac.signal, guestPeer)
  assert.equal(denied.ok, false)
  assert.equal(denied.error.code, 'dsh-secret-io/forbidden')

  // Missing peer rejected
  const deniedNoPeer = await registeredHandler(RPC_ENDPOINTS.WATCH, {}, ac.signal, undefined)
  assert.equal(deniedNoPeer.ok, false)
  assert.equal(deniedNoPeer.error.code, 'dsh-secret-io/forbidden')

  // Initial watch returns immediately
  const initial = await registeredHandler(RPC_ENDPOINTS.WATCH, {}, ac.signal, ownerPeer)
  assert.equal(initial.ok, true)
  assert.deepEqual(initial.value.requests, [])

  // Next watch waits until a request opens
  const waitingWatch = registeredHandler(
    RPC_ENDPOINTS.WATCH,
    { sinceVersion: initial.value.version },
    ac.signal,
    ownerPeer,
  )

  const openPromise = store.open({
    sessionId: 'sess-rpc',
    callId: 'call-rpc',
    reason: 'Need API key',
    fields: [makeField('EXA_API_KEY')],
  })

  const woken = await waitingWatch
  assert.equal(woken.ok, true)
  assert.equal(woken.value.requests.length, 1)
  const reqId = woken.value.requests[0].requestId

  // Submit via RPC
  const secretVal = 'exa-live-secret-9999'
  const submitResp = await registeredHandler(
    RPC_ENDPOINTS.SUBMIT,
    {
      requestId: reqId,
      entries: [{ ref: 'EXA_API_KEY', action: 'set', value: secretVal }],
    },
    ac.signal,
    ownerPeer,
  )
  assert.equal(submitResp.ok, true)
  const serialized = JSON.stringify(submitResp)
  assert.equal(serialized.includes(secretVal), false)
  assert.equal(serialized.includes('LEAKY_MASKED_PREVIEW'), false)
  assert.equal(serialized.includes('masked'), false)

  const outcome = await openPromise
  assert.equal(outcome.status, 'submitted')

  // Double-submit / stale requestId returns not-found
  const staleResp = await registeredHandler(
    RPC_ENDPOINTS.SUBMIT,
    {
      requestId: reqId,
      entries: [{ ref: 'EXA_API_KEY', action: 'set', value: 'again' }],
    },
    ac.signal,
    ownerPeer,
  )
  assert.equal(staleResp.ok, false)
  assert.equal(staleResp.error.code, 'dsh-secret-io/not-found')

  await disposeRpc()
  assert.equal(disposed, true)
})
