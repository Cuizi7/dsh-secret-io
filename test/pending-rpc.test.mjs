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

async function callFetchRoute(routes, endpoint, payload, signal) {
  const route = routes.get(`/api/${endpoint}`)
  assert.ok(route, `expected exact Fetch route /api/${endpoint}`)
  assert.deepEqual(route.methods, ['POST'])
  assert.equal(route.requestBody, 'buffered')
  const req = new Request(`http://127.0.0.1/api/${endpoint}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      type: 'client-request',
      rpcId: 'rpc-test-1',
      method: endpoint,
      payload,
    }),
    signal,
  })
  const resp = await route.fetch(req)
  assert.equal(resp.status, 200)
  assert.equal(resp.headers.get('cache-control'), 'no-store')
  const envelope = await resp.json()
  assert.equal(envelope.type, 'server-response')
  assert.equal(envelope.rpcId, 'rpc-test-1')
  return envelope.result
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

  ac2.abort(new Error('queued cancelled'))
  await assert.rejects(p2, /abort|cancel/i)
  assert.equal(store.listActiveHeads()[0].reason, 'r1')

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

test('registerSecretRpc mounts exact owner-only Fetch routes on /api, wakes watch, and never leaks secrets or masked values', async () => {
  const store = new PendingSecretStore()
  const routes = new Map()

  const mockCtx = {
    connection: {
      fetch: {
        register(route) {
          routes.set(route.path, route)
          return async () => {
            routes.delete(route.path)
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

  assert.deepEqual([...routes.keys()].sort(), [
    '/api/dsh-secret-io/cancel',
    '/api/dsh-secret-io/submit',
    '/api/dsh-secret-io/watch',
  ])

  const ac = new AbortController()
  const initial = await callFetchRoute(routes, RPC_ENDPOINTS.WATCH, {}, ac.signal)
  assert.equal(initial.ok, true)
  assert.deepEqual(initial.value.requests, [])

  const waitingWatch = callFetchRoute(routes, RPC_ENDPOINTS.WATCH, { sinceVersion: initial.value.version }, ac.signal)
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

  const secretVal = 'exa-live-secret-9999'
  const submitResp = await callFetchRoute(
    routes,
    RPC_ENDPOINTS.SUBMIT,
    {
      requestId: reqId,
      entries: [{ ref: 'EXA_API_KEY', action: 'set', value: secretVal }],
    },
    ac.signal,
  )
  assert.equal(submitResp.ok, true)
  const serialized = JSON.stringify(submitResp)
  assert.equal(serialized.includes(secretVal), false)
  assert.equal(serialized.includes('LEAKY_MASKED_PREVIEW'), false)
  assert.equal(serialized.includes('masked'), false)

  const outcome = await openPromise
  assert.equal(outcome.status, 'submitted')

  const staleResp = await callFetchRoute(
    routes,
    RPC_ENDPOINTS.SUBMIT,
    {
      requestId: reqId,
      entries: [{ ref: 'EXA_API_KEY', action: 'set', value: 'again' }],
    },
    ac.signal,
  )
  assert.equal(staleResp.ok, false)
  assert.equal(staleResp.error.code, 'dsh-secret-io/not-found')

  await disposeRpc()
  assert.equal(routes.size, 0)
})

test('PendingSecretStore stops writing remaining credentials if aborted mid-submit', async () => {
  const store = new PendingSecretStore()
  const ac = new AbortController()
  const p = store.open(
    {
      sessionId: 's-abort',
      callId: 'c-abort',
      reason: 'Two fields',
      fields: [makeField('FIRST_KEY'), makeField('SECOND_KEY')],
    },
    ac.signal,
  )
  const [{ requestId }] = store.listActiveHeads()
  const written = []

  const submitPromise = store.submit(
    requestId,
    [
      { ref: 'FIRST_KEY', action: 'set', value: 'secret-1' },
      { ref: 'SECOND_KEY', action: 'set', value: 'secret-2' },
    ],
    async (ref) => {
      written.push(ref)
      if (ref === 'FIRST_KEY') {
        ac.abort(new Error('turn stopped mid-submit'))
      }
    },
    async () => ({ configured: true }),
  )

  await assert.rejects(p, /abort/i)
  await assert.rejects(submitPromise, /cancelled|not-found/i)
  assert.deepEqual(written, ['FIRST_KEY'], 'SECOND_KEY must not be saved after request aborted')
})

test('registerSecretRpc rejects non-JSON Content-Type with 415 and oversized bodies with 413', async () => {
  const store = new PendingSecretStore()
  const routes = new Map()
  const mockCtx = {
    connection: {
      fetch: {
        register(route) {
          routes.set(route.path, route)
          return async () => routes.delete(route.path)
        },
      },
    },
  }
  const disposeRpc = registerSecretRpc(mockCtx, store, {
    credentials: { async set() {}, async describe() { return { configured: false } } },
    config: { watchHoldMs: 5000, maxFieldsPerRequest: 2, maxSecretBytes: 1024 },
  })

  const watchRoute = routes.get('/api/dsh-secret-io/watch')
  const wrongTypeResp = await watchRoute.fetch(
    new Request('http://127.0.0.1/api/dsh-secret-io/watch', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: '{}',
    }),
  )
  assert.equal(wrongTypeResp.status, 415)
  assert.equal(wrongTypeResp.headers.get('cache-control'), 'no-store')

  const oversizedWatchResp = await watchRoute.fetch(
    new Request('http://127.0.0.1/api/dsh-secret-io/watch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: 'x'.repeat(16_384),
    }),
  )
  assert.equal(oversizedWatchResp.status, 413)
  assert.equal(oversizedWatchResp.headers.get('cache-control'), 'no-store')

  await disposeRpc()
})
