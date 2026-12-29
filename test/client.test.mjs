import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import path from 'node:path'
import vm from 'node:vm'

const CLIENT_PATH = path.resolve(import.meta.dirname, '..', 'client.js')

async function loadClientFactory() {
  const source = await fs.readFile(CLIENT_PATH, 'utf8')
  let loaded = null
  const sandbox = {
    window: {
      __ModuleLoader__: {
        load(mod) {
          loaded = mod
        },
      },
    },
    document: {
      head: {
        children: [],
        appendChild(el) {
          this.children.push(el)
        },
      },
      createElement(tag) {
        return {
          tagName: tag.toUpperCase(),
          textContent: '',
          attrs: {},
          setAttribute(k, v) {
            this.attrs[k] = v
          },
          remove() {
            const idx = sandbox.document.head.children.indexOf(this)
            if (idx !== -1) sandbox.document.head.children.splice(idx, 1)
          },
        }
      },
      activeElement: null,
      hasFocus: () => true,
    },
    AbortController,
    setTimeout,
    clearTimeout,
    Promise,
    console,
  }
  vm.runInNewContext(source, sandbox, { filename: 'client.js' })
  assert.ok(loaded, 'client.js must call window.__ModuleLoader__.load')
  assert.equal(loaded.id, 'dsh-secret-io')
  return { loaded, sandbox }
}

test('client.js complies with DSH static security & isolation rules', async () => {
  const source = await fs.readFile(CLIENT_PATH, 'utf8')
  assert.equal(source.includes('localStorage'), false, 'must never touch localStorage')
  assert.equal(source.includes('sessionStorage'), false, 'must never touch sessionStorage')
  assert.equal(source.includes('dsh-client-ui-primitives'), false, 'must not import dsh-client-ui-primitives')
  assert.equal(source.includes('new-password'), true, 'must set autocomplete="new-password"')
  assert.equal(source.includes("'password'") || source.includes('"password"'), true, 'must use type="password"')
  assert.equal(source.includes('--dsw-alias-'), true, 'must style with --dsw-alias-* theme tokens')
  assert.equal(source.includes('CSS.supports'), true, 'must feature-detect -webkit-text-security for Firefox fallback')
  assert.equal(source.includes('min-height: 44px'), true, 'must give coarse-pointer inputs >=44px height')
})

test('client.js registers composer takeover slot on pending request and disposes cleanly on settlement and unload', async () => {
  const { loaded, sandbox } = await loadClientFactory()

  const fakeReact = {
    createElement(type, props, ...children) {
      return { type, props: props ?? {}, children }
    },
    useState(init) {
      return [typeof init === 'function' ? init() : init, () => {}]
    },
    useEffect() {},
    useRef(init) {
      return { current: init }
    },
    useCallback(fn) {
      return fn
    },
  }

  const plugin = loaded.factory((id) => {
    if (id === 'react') return fakeReact
    throw new Error(`unexpected require(${id})`)
  })

  assert.deepEqual([...plugin.inject], ['slots', 'connection'])

  const slotRegs = new Map()
  let nextSlotId = 1
  const effects = []
  const listeners = new Map()

  let watchCallCount = 0
  let releaseSecondWatch
  const rpcCalls = []

  const pendingReq = {
    requestId: 'req-ui-1',
    sessionId: 'sess-alpha',
    callId: 'call-1',
    reason: 'Deploy Xray UUID',
    fields: [
      {
        ref: 'XRAY_UUID',
        label: 'Xray UUID',
        description: 'Client connection UUID',
        multiline: false,
        required: true,
        existing: { configured: false, writable: true },
      },
    ],
  }

  const ctx = {
    slots: {
      inject(_ownerKey, fn) {
        const dispose = fn()
        return () => dispose?.()
      },
      register(opts, comp) {
        const id = nextSlotId++
        slotRegs.set(id, { opts, comp })
        return () => slotRegs.delete(id)
      },
    },
    connection: {
      rpc: {
        async call(channel, endpoint, payload, signal) {
          rpcCalls.push({ channel, endpoint, payload })
          if (endpoint === 'dsh-secret-io/watch') {
            watchCallCount += 1
            if (watchCallCount === 1) {
              return { ok: true, value: { version: 2, requests: [pendingReq] } }
            }
            if (watchCallCount === 2) {
              return await new Promise((resolve) => {
                releaseSecondWatch = () => resolve({ ok: true, value: { version: 3, requests: [] } })
                signal?.addEventListener('abort', () => resolve({ ok: false, error: { code: 'gateway/cancelled' } }))
              })
            }
            return await new Promise((resolve) => {
              signal?.addEventListener('abort', () => resolve({ ok: false, error: { code: 'gateway/cancelled' } }))
            })
          }
          return { ok: true, value: {} }
        },
      },
    },
    locale: {
      register(_ns, _dict) {
        return () => {}
      },
      bind() {
        return (k) => k
      },
    },
    get(key) {
      return ctx[key]
    },
    on(event, fn) {
      listeners.set(event, fn)
      return () => listeners.delete(event)
    },
    effect(fn) {
      const dispose = fn()
      if (typeof dispose === 'function') effects.push(dispose)
      return () => {}
    },
  }

  plugin.apply(ctx)

  // Allow first watch microtask to settle
  await new Promise((r) => setTimeout(r, 20))

  assert.equal(sandbox.document.head.children.length, 1, 'scoped stylesheet injected')
  assert.equal(slotRegs.size, 1, 'composer slot registered for active request')
  const reg = [...slotRegs.values()][0]
  assert.equal(reg.opts.name, 'conversation.composer')
  assert.equal(reg.opts.select({ sessionId: 'sess-alpha' })?.requestId, 'req-ui-1')
  assert.equal(reg.opts.select({ sessionId: 'sess-other' }), null)

  // Clear pending request on second watch response
  releaseSecondWatch()
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(slotRegs.size, 0, 'composer slot disposed when request settles')

  // Unload tears down style and watch loop
  for (const fn of effects.reverse()) fn()
  assert.equal(sandbox.document.head.children.length, 0, 'stylesheet removed on dispose')
})

test('client.js connection/reset does not get cancelled by aborted pollLoop backoff or spawn duplicate loops', async () => {
  const { loaded } = await loadClientFactory()
  const fakeReact = {
    createElement(type, props, ...children) { return { type, props: props ?? {}, children } },
    useState(init) { return [typeof init === 'function' ? init() : init, () => {}] },
    useEffect() {},
    useRef(init) { return { current: init } },
    useCallback(fn) { return fn },
  }
  const plugin = loaded.factory((id) => {
    if (id === 'react') return fakeReact
    throw new Error(`unexpected require(${id})`)
  })

  const effects = []
  const listeners = new Map()
  let activeCalls = 0
  let maxConcurrent = 0
  let callIndex = 0
  const seenPayloads = []

  const ctx = {
    slots: { inject: () => () => {}, register: () => () => {} },
    connection: {
      rpc: {
        async call(_ch, ep, payload, signal) {
          if (ep !== 'dsh-secret-io/watch') return { ok: true, value: {} }
          activeCalls += 1
          maxConcurrent = Math.max(maxConcurrent, activeCalls)
          const idx = ++callIndex
          seenPayloads.push(payload)
          try {
            if (idx === 1) {
              return { ok: true, value: { version: 1, requests: [] } }
            }
            return await new Promise((resolve) => {
              const onAbort = () => resolve({ ok: false, error: { code: 'gateway/cancelled' } })
              if (signal?.aborted) return onAbort()
              signal?.addEventListener('abort', onAbort, { once: true })
            })
          } finally {
            activeCalls -= 1
          }
        },
      },
    },
    get(k) { return ctx[k] },
    on(ev, fn) { listeners.set(ev, fn); return () => listeners.delete(ev) },
    effect(fn) { const d = fn(); if (typeof d === 'function') effects.push(d); return () => {} },
  }

  plugin.apply(ctx)
  await new Promise((r) => setTimeout(r, 25))
  assert.equal(callIndex, 2)

  // Trigger connection/reset while watch #2 is hanging; must recover in ~50ms (NOT 500ms backoff!) with fresh {} payload
  listeners.get('connection/reset')()
  await new Promise((r) => setTimeout(r, 120))

  assert.equal(callIndex >= 3, true, `expected fast reset retry within 120ms, got callIndex=${callIndex}`)
  assert.deepEqual({ ...seenPayloads[2] }, {}, 'reset watch must omit sinceVersion')
  assert.equal(maxConcurrent, 1, 'must never run duplicate concurrent watch loops')

  for (const fn of effects.reverse()) fn()
})

test('client styles enforce centered side clearance, chat-width cap, single-line existing badge, and drop keepExisting/subtitle', async () => {
  const src = await fs.readFile(CLIENT_PATH, 'utf8')
  assert.match(src, /\.dsh-secret-io-frame\s*\{[\s\S]*padding:\s*8px\s+calc\(var\(--dsh-composer-side-clearance,\s*16px\)\s*\+\s*16px\)\s+16px/)
  assert.match(src, /\.dsh-secret-io-card\s*\{[\s\S]*max-width:\s*var\(--dsh-chat-content-width,\s*720px\)/)
  assert.match(src, /\.dsh-secret-io-existing-label\s*\{[\s\S]*white-space:\s*nowrap[\s\S]*flex-shrink:\s*0/)
  assert.match(src, /\.dsh-secret-io-link-btn\s*\{[\s\S]*white-space:\s*nowrap/)
  assert.match(src, /className:\s*'dsh-secret-io-frame'/)
  assert.match(src, /className:\s*'dsh-secret-io-existing-label'/)
  assert.doesNotMatch(src, /keepExisting|保留已有值|Keep existing value/)
  assert.doesNotMatch(src, /\bsubtitle\s*:/)
})
