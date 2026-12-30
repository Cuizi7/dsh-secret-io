import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

import { name as pluginName, inject as pluginInject, apply } from '../index.js'
import { RPC_ENDPOINTS } from '../src/shared/protocol.js'

function createMockCtx(services = {}) {
  const tools = new Map()
  const effects = []
  const fetchRoutes = new Map()

  const ctx = {
    ...services,
    tools: {
      register(def) {
        tools.set(def.name, def)
        return () => tools.delete(def.name)
      },
    },
    get(key) {
      return ctx[key]
    },
    inject(deps, cb) {
      const list = Array.isArray(deps) ? deps : [deps]
      if (list.every((k) => ctx[k] !== undefined)) {
        const res = cb(ctx)
        if (typeof res === 'function') effects.push(res)
      }
      return () => {}
    },
    effect(fn) {
      const dispose = fn()
      if (typeof dispose === 'function') effects.push(dispose)
      return () => {}
    },
  }

  if (services.connection === true) {
    ctx.connection = {
      fetch: {
        register(route) {
          fetchRoutes.set(route.path, route)
          return async () => {
            fetchRoutes.delete(route.path)
          }
        },
      },
    }
  }

  async function callRpc(endpoint, payload, signal) {
    const route = fetchRoutes.get(`/api/${endpoint}`)
    assert.ok(route, `missing route /api/${endpoint}`)
    const resp = await route.fetch(
      new Request(`http://127.0.0.1/api/${endpoint}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: 'int-1',
          method: endpoint,
          payload,
        }),
        signal,
      }),
    )
    const env = await resp.json()
    return env.result
  }

  return {
    ctx,
    tools,
    callRpc,
    getRouteCount: () => fetchRoutes.size,
    async disposeAll() {
      for (const fn of effects.reverse()) {
        await fn()
      }
    },
  }
}

test('plugin exports name, inject, and registers tools with zero masked/plaintext leaks to LLM', async () => {
  assert.equal(pluginName, 'dsh-secret-io')
  assert.deepEqual(pluginInject, ['tools', 'credentials'])

  const secretStore = new Map([
    ['DB_URL', 'postgres://admin:SuperSecretPass@host/my-db?sslmode=require'],
    ['XRAY_UUID', '11111111-2222-3333-4444-555555555555'],
  ])
  const leakyMasked = 'postgres://admin:SuperSecretPass@host/my-db?ss•••••••••uire'

  const credentials = {
    async describe(ref) {
      const configured = secretStore.has(ref)
      return {
        configured,
        ...(configured ? { source: 'file', masked: ref === 'DB_URL' ? leakyMasked : '11111111-2222••••5555' } : {}),
        writable: true,
      }
    },
    async resolve(ref) {
      return secretStore.has(ref) ? { value: secretStore.get(ref), source: 'file' } : undefined
    },
    async set(ref, value) {
      secretStore.set(ref, value)
    },
  }

  const shell = {
    sandboxMode: 'workspace-write',
    resolve(req) {
      return { ...req, timeoutMs: 10000 }
    },
    async execute() {
      return {
        async result() {
          return {
            exitCode: 0,
            signal: null,
            timedOut: false,
            aborted: false,
            timeoutMs: 10000,
            stdout: { text: 'ok', truncated: false },
            stderr: { text: '', truncated: false },
          }
        },
      }
    },
  }

  const { ctx, tools, callRpc, getRouteCount, disposeAll } = createMockCtx({
    credentials,
    connection: true,
    shell,
    sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: os.tmpdir() }) },
  })

  apply(ctx, {})

  assert.deepEqual([...tools.keys()].sort(), [
    'secret_check',
    'secret_exec',
    'secret_render',
    'secret_request',
  ])

  // Review Focus: secret_check MUST strip masked preview from LLM output
  const checkTool = tools.get('secret_check')
  assert.equal(checkTool.isConcurrencySafe(), true)
  assert.equal(checkTool.host, 'independent')
  const checkVal = await checkTool.execute({ refs: ['DB_URL', 'UNSET_KEY'] }, { signal: new AbortController().signal })
  const checkRendered = checkTool.output.render({ refs: ['DB_URL', 'UNSET_KEY'] }, checkVal)
  const checkDump = JSON.stringify({ checkVal, checkRendered })
  assert.equal(checkDump.includes('SuperSecretPass'), false)
  assert.equal(checkDump.includes('masked'), false)
  assert.deepEqual(checkVal, {
    results: [
      { ref: 'DB_URL', configured: true, source: 'file', writable: true },
      { ref: 'UNSET_KEY', configured: false, writable: true },
    ],
  })

  // Review Focus: secret_request submits via RPC, owner UI sees existing.masked, LLM output NEVER sees masked or plaintext
  const reqTool = tools.get('secret_request')
  const reqPromise = reqTool.execute(
    {
      reason: 'Configure DB and Exa',
      fields: [{ ref: 'DB_URL' }, { ref: 'EXA_API_KEY' }],
    },
    {
      callId: 'call-99',
      agent: { id: 'sess-main', session: { id: 'sess-main', origin: 'user' } },
      signal: new AbortController().signal,
    },
  )

  const watchRes = await callRpc(RPC_ENDPOINTS.WATCH, { sinceVersion: 1 }, new AbortController().signal)
  assert.equal(watchRes.ok, true)
  assert.equal(watchRes.value.requests.length, 1)
  const pendingReq = watchRes.value.requests[0]
  assert.equal(pendingReq.fields[0].existing.masked, leakyMasked)

  const submitRes = await callRpc(
    RPC_ENDPOINTS.SUBMIT,
    {
      requestId: pendingReq.requestId,
      entries: [
        { ref: 'DB_URL', action: 'keep' },
        { ref: 'EXA_API_KEY', action: 'set', value: 'exa-brand-new-secret-key' },
      ],
    },
    new AbortController().signal,
  )
  assert.equal(submitRes.ok, true)

  const reqVal = await reqPromise
  const reqRendered = reqTool.output.render({}, reqVal)
  const reqDump = JSON.stringify({ reqVal, reqRendered })
  assert.equal(reqDump.includes('exa-brand-new-secret-key'), false)
  assert.equal(reqDump.includes('SuperSecretPass'), false)
  assert.equal(reqDump.includes('masked'), false)
  assert.deepEqual(reqVal, {
    status: 'submitted',
    results: [
      { ref: 'DB_URL', outcome: 'kept', configured: true },
      { ref: 'EXA_API_KEY', outcome: 'saved', configured: true },
    ],
  })
  assert.equal(secretStore.get('EXA_API_KEY'), 'exa-brand-new-secret-key')

  // Subagent rejection
  await assert.rejects(
    reqTool.execute(
      { reason: 'Need key', fields: [{ ref: 'X' }] },
      {
        callId: 'call-sub',
        agent: { id: 'sess-sub', session: { id: 'sess-sub', origin: 'subagent' } },
        signal: new AbortController().signal,
      },
    ),
    /subagent/i,
  )

  await disposeAll()
  assert.equal(tools.size, 0)
  assert.equal(getRouteCount(), 0)
})

test('degrades cleanly without connection or shell services', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-secret-headless-'))
  try {
    const credentials = {
      async describe() {
        return { configured: true, source: 'env', writable: true }
      },
      async resolve(ref) {
        return ref === 'TOK' ? { value: 'abc12345', source: 'env' } : undefined
      },
      async set() {},
    }

    const { ctx, tools, disposeAll } = createMockCtx({ credentials })
    apply(ctx, {})

    // Without shell, secret_exec is not registered; check, request, render still exist
    assert.deepEqual([...tools.keys()].sort(), ['secret_check', 'secret_render', 'secret_request'])

    // secret_request fails closed with SECRET_UI_UNAVAILABLE
    await assert.rejects(
      tools.get('secret_request').execute(
        { reason: 'Need token', fields: [{ ref: 'TOK' }] },
        { agent: { id: 's1' }, signal: new AbortController().signal },
      ),
      /SECRET_UI_UNAVAILABLE/,
    )

    // secret_render works unconfined when neither sandboxPolicy nor fs.sandboxMode exists
    const outFile = path.join(tmpDir, 'out.env')
    const renderRes = await tools.get('secret_render').execute(
      { template: 'TOK=${credential:TOK}\n', outputPath: outFile },
      { signal: new AbortController().signal },
    )
    assert.equal(renderRes.ok, true)
    assert.equal(await fs.readFile(outFile, 'utf8'), 'TOK=abc12345\n')

    await disposeAll()
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true })
  }
})

test('secret_render reactively exposes sandbox_permissions when sandboxPolicy mounts after plugin apply', async () => {
  const credentials = {
    async describe() { return { configured: true, writable: true } },
    async resolve() { return { value: 'abc12345', source: 'file' } },
    async set() {},
  }
  const tools = new Map()
  const pendingInjects = []
  const services = { credentials }
  const ctx = {
    credentials,
    tools: {
      register(def) {
        tools.set(def.name, def)
        return () => tools.delete(def.name)
      },
    },
    get(k) { return services[k] },
    inject(deps, cb) {
      pendingInjects.push({ deps: Array.isArray(deps) ? deps : [deps], cb })
      return () => {}
    },
    effect(fn) {
      fn()
      return () => {}
    },
  }

  apply(ctx, {})
  assert.equal('sandbox_permissions' in tools.get('secret_render').parameters.properties, false)

  // Simulate late mount of sandboxPolicy after plugin apply
  services.sandboxPolicy = { resolve: () => ({ mode: 'workspace-write', workspaceRoot: '/tmp' }) }
  for (const item of pendingInjects) {
    if (item.deps.every((k) => services[k] !== undefined)) {
      item.cb(ctx)
    }
  }
  assert.equal('sandbox_permissions' in tools.get('secret_render').parameters.properties, true)
})

test('tool descriptions document boundaries/semantics clearly and locale descriptions match approved copy', async () => {
  const { ctx, tools, disposeAll } = createMockCtx({
    credentials: {
      async describe() { return { configured: false, writable: true } },
      async resolve() { return undefined },
      async set() {},
    },
    shell: {
      sandboxMode: 'workspace-write',
      resolve(req) { return req },
      async execute() { return { exitCode: 0, stdout: '', stderr: '' } },
    },
  })

  apply(ctx, {})
  const checkDesc = tools.get('secret_check').description
  const reqTool = tools.get('secret_request')
  const execDesc = tools.get('secret_exec').description

  assert.match(checkDesc, /not.*validat/i)
  assert.match(checkDesc, /writable:\s*false/i)
  assert.match(reqTool.description, /cancel/i)
  assert.match(reqTool.description, /masked|kept/i)
  assert.match(reqTool.parameters.properties.reason.description, /privacy|disclaimer/i)
  assert.match(reqTool.parameters.properties.fields.items.properties.description.description, /privacy|disclaimer/i)
  assert.match(execDesc, /files written|disk/i)
  assert.match(execDesc, /network/i)
  assert.match(execDesc, /\/tmp/i)
  assert.match(execDesc, /workspace|cwd/i)
  assert.equal('run_in_background' in tools.get('secret_exec').parameters.properties, false)
  assert.deepEqual(tools.get('secret_exec').output.presentationMeta({}, { cwd: '/srv/ws' }), { cwd: '/srv/ws' })

  const zh = JSON.parse(await fs.readFile(path.resolve(import.meta.dirname, '..', 'locale', 'zh.json'), 'utf8'))
  const en = JSON.parse(await fs.readFile(path.resolve(import.meta.dirname, '..', 'locale', 'en.json'), 'utf8'))
  assert.equal(zh.meta.title, '安全密钥输入与执行')
  assert.equal(en.meta.title, 'Secret Input & Exec')
  assert.equal(zh.meta.detail, 'README.zh.md')
  assert.equal(en.meta.detail, 'README.md')
  assert.equal(zh.meta.description.startsWith('接管密钥的安全录入与受控使用，让密钥明文始终远离 LLM 上下文与会话日志。'), true)
  assert.equal(zh.meta.description.includes('job_output/job_kill'), true)
  assert.equal(zh.meta.description.includes('停用后仅移除'), false)
  assert.equal(en.meta.description.startsWith('Handles secure secret input and controlled command execution so plaintext stays out of LLM context and session logs.'), true)
  assert.equal(en.meta.description.includes('job_output/job_kill'), true)
  assert.equal(en.meta.description.includes('disabling the plugin'), false)

  await disposeAll()
})

test('secret_exec reactively exposes run_in_background when jobs service mounts after plugin apply', async () => {
  const credentials = {
    async describe() { return { configured: true, writable: true } },
    async resolve() { return { value: 'abc12345', source: 'file' } },
    async set() {},
  }
  const shell = {
    sandboxMode: 'workspace-write',
    resolve(req) { return req },
    async execute() { return {} },
  }
  const tools = new Map()
  const pendingInjects = []
  const services = { credentials, shell }
  const ctx = {
    credentials,
    shell,
    tools: {
      register(def) {
        tools.set(def.name, def)
        return () => tools.delete(def.name)
      },
    },
    get(k) { return services[k] },
    inject(deps, cb) {
      const list = Array.isArray(deps) ? deps : [deps]
      pendingInjects.push({ deps: list, cb, ran: false })
      if (list.every((k) => services[k] !== undefined)) {
        pendingInjects[pendingInjects.length - 1].ran = true
        cb(ctx)
      }
      return () => {}
    },
    effect(fn) {
      fn()
      return () => {}
    },
  }

  apply(ctx, {})
  assert.equal('run_in_background' in tools.get('secret_exec').parameters.properties, false)

  services.jobs = { start() { return 'secret-exec-1' } }
  for (const item of pendingInjects) {
    if (!item.ran && item.deps.every((k) => services[k] !== undefined)) {
      item.ran = true
      item.cb(ctx)
    }
  }
  assert.equal('run_in_background' in tools.get('secret_exec').parameters.properties, true)
})
