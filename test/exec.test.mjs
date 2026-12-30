import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

import { executeSecretExec, renderSecretExecText } from '../src/host/exec.js'

test('executeSecretExec blocks reserved env names and missing credentials before spawning shell', async () => {
  let executed = false
  const shell = {
    resolve(req) {
      return req
    },
    async execute() {
      executed = true
      return { result: async () => ({}) }
    },
  }
  const credentials = {
    async resolve(ref) {
      return ref === 'XRAY_UUID' ? { value: 'uuid-1234-secret', source: 'file' } : undefined
    },
  }

  await assert.rejects(
    executeSecretExec(
      { description: 'Bad env test', command: 'echo hi', refs: ['DSH_HOME'] },
      { credentials, shell },
    ),
    /reserved|not allowed/i,
  )
  assert.equal(executed, false)

  await assert.rejects(
    executeSecretExec(
      { description: 'Bad loader env', command: 'echo hi', refs: ['LD_PRELOAD'] },
      { credentials, shell },
    ),
    /reserved|not allowed/i,
  )
  assert.equal(executed, false)

  await assert.rejects(
    executeSecretExec(
      { description: 'Missing cred', command: 'echo hi', refs: ['XRAY_UUID', 'MISSING_TOK'] },
      { credentials, shell },
    ),
    /MISSING_TOK/,
  )
  assert.equal(executed, false)
})

test('executeSecretExec injects secrets into env, redacts stdout/stderr/errors, and deletes spill files', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-secret-exec-'))
  const outSpill = path.join(tmpDir, 'stdout.spill')
  const errSpill = path.join(tmpDir, 'stderr.spill')
  await fs.writeFile(outSpill, 'raw spill containing MY_REAL_SECRET_9876', 'utf8')
  await fs.writeFile(errSpill, 'err spill containing MY_REAL_SECRET_9876', 'utf8')

  try {
    const secretVal = 'MY_REAL_SECRET_9876'
    const b64Val = Buffer.from(secretVal, 'utf8').toString('base64')
    const credentials = {
      async resolve(ref) {
        return ref === 'API_TOKEN' ? { value: secretVal, source: 'file' } : undefined
      },
    }

    let capturedSpec
    const shell = {
      sandboxMode: 'workspace-write',
      resolve(req) {
        return { ...req, workdir: req.workdir ?? tmpDir, timeoutMs: req.timeoutMs ?? 60_000 }
      },
      async execute(spec) {
        capturedSpec = spec
        return {
          async result() {
            return {
              exitCode: 0,
              signal: null,
              timedOut: false,
              aborted: false,
              timeoutMs: spec.timeoutMs,
              stdout: {
                text: `token=${secretVal} b64=${b64Val}`,
                truncated: true,
                spillPath: outSpill,
              },
              stderr: {
                text: `warn: ${encodeURIComponent(secretVal)}`,
                truncated: true,
                spillPath: errSpill,
              },
              sandbox: { mode: 'workspace-write', denied: false },
            }
          },
        }
      },
    }
    const sandboxPolicy = {
      resolve() {
        return { mode: 'workspace-write', workspaceRoot: tmpDir }
      },
    }
    let capturedShellEnvInput = null
    const shellEnv = {
      collect(input) {
        capturedShellEnvInput = input
        return { DSH_HOME: '/tmp/dsh', DSH_SHELL: '1' }
      },
    }

    const fakeExec = { callId: 'call-exec-1', name: 'secret_exec', agent: { id: 'a1' } }
    const res = await executeSecretExec(
      {
        description: 'Deploy config over SSH',
        command: 'echo "$API_TOKEN"',
        refs: ['API_TOKEN'],
      },
      { credentials, shell, sandboxPolicy, shellEnv, agent: { id: 'a1' }, exec: fakeExec },
    )

    assert.equal(capturedShellEnvInput, fakeExec)

    assert.deepEqual(capturedSpec.env, { API_TOKEN: secretVal })
    assert.deepEqual(capturedSpec.dshEnv, { DSH_HOME: '/tmp/dsh', DSH_SHELL: '1' })
    assert.equal(res.kind, 'foreground')
    assert.equal(res.cwd, tmpDir)
    assert.equal(res.stdout, 'token=[REDACTED] b64=[REDACTED]')
    assert.equal(res.stderr, 'warn: [REDACTED]')
    assert.equal(res.redactedCount, 3)
    assert.equal(res.stdoutTruncated, true)
    assert.equal(res.stderrTruncated, true)

    // Review Focus: spill files must be unlinked and NEVER present in result or rendered text
    await assert.rejects(fs.stat(outSpill), { code: 'ENOENT' })
    await assert.rejects(fs.stat(errSpill), { code: 'ENOENT' })
    const rendered = renderSecretExecText(res)
    assert.equal(rendered.includes(outSpill), false)
    assert.equal(rendered.includes(errSpill), false)
    assert.equal(rendered.includes(secretVal), false)
    assert.match(rendered, /\[output truncated; spill file discarded to protect secrets\]/)
    assert.match(rendered, /\[secret-io: redacted 3 secret occurrence\(s\)\]/)
    assert.equal(rendered.includes(`[cwd: ${tmpDir}]`), true)
    assert.match(rendered, /\[exit code: 0\]/)

    // Thrown shell error containing secret must also be redacted
    const throwingShell = {
      resolve(req) {
        return req
      },
      async execute() {
        throw new Error(`spawn failed with leaked ${secretVal}`)
      },
    }
    await assert.rejects(
      executeSecretExec(
        { description: 'Fail test', command: 'false', refs: ['API_TOKEN'] },
        { credentials, shell: throwingShell },
      ),
      (err) => {
        assert.equal(err.message.includes(secretVal), false)
        assert.equal(err.message.includes('[REDACTED]'), true)
        return true
      },
    )
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true })
  }
})

test('executeSecretExec fails closed without sandboxPolicy when shell sandboxes, and enforces approval for escalation', async () => {
  const credentials = {
    async resolve() {
      return { value: 'secret-value-1234', source: 'file' }
    },
  }

  let ran = false
  const sandboxedShell = {
    sandboxMode: 'workspace-write',
    resolve(req) {
      return req
    },
    async execute() {
      ran = true
      return {
        async result() {
          return {
            exitCode: 0,
            signal: null,
            timedOut: false,
            aborted: false,
            timeoutMs: 1000,
            stdout: { text: 'ok', truncated: false },
            stderr: { text: '', truncated: false },
            sandbox: { mode: 'danger-full-access', denied: false },
          }
        },
      }
    },
  }

  // Missing sandboxPolicy fails closed
  await assert.rejects(
    executeSecretExec(
      { description: 'Test', command: 'echo ok', refs: ['TOK'] },
      { credentials, shell: sandboxedShell },
    ),
    /sandboxPolicy|fail-closed/i,
  )
  assert.equal(ran, false)

  // Escalation denied fails closed without running command
  const policy = {
    resolve({ mode } = {}) {
      return { mode: mode ?? 'workspace-write', workspaceRoot: '/tmp' }
    },
  }
  const denyApproval = {
    async request() {
      return 'rejected'
    },
  }
  await assert.rejects(
    executeSecretExec(
      {
        description: 'Need full access',
        command: 'echo ok',
        refs: ['TOK'],
        sandbox_permissions: 'danger-full-access',
        justification: 'Write /etc/xray/config.json',
      },
      { credentials, shell: sandboxedShell, sandboxPolicy: policy, approval: denyApproval, agent: { id: 'a1' } },
    ),
    /rejected|denied/i,
  )
  assert.equal(ran, false)

  // Escalation approved succeeds and must pass toolName (not tool) and reject non-canonical 'allow'
  let capturedApprovalReq = null
  const allowApproval = {
    async request(req) {
      capturedApprovalReq = req
      return 'allowed-once'
    },
  }
  const res = await executeSecretExec(
    {
      description: 'Need full access',
      command: 'echo ok',
      refs: ['TOK'],
      sandbox_permissions: 'danger-full-access',
      justification: 'Write /etc/xray/config.json',
    },
    { credentials, shell: sandboxedShell, sandboxPolicy: policy, approval: allowApproval, agent: { id: 'a1' } },
  )
  assert.equal(capturedApprovalReq?.toolName, 'secret_exec')
  assert.equal('tool' in capturedApprovalReq, false)
  assert.equal(ran, true)
  assert.equal(res.exitCode, 0)

  await assert.rejects(
    executeSecretExec(
      {
        description: 'Non-canonical allow',
        command: 'echo ok',
        refs: ['TOK'],
        sandbox_permissions: 'danger-full-access',
        justification: 'Must reject non-canonical outcome',
      },
      { credentials, shell: sandboxedShell, sandboxPolicy: policy, approval: { async request() { return 'allow' } }, agent: { id: 'a1' } },
    ),
    /denied|escalation/i,
  )
})

test('executeSecretExec resolves cwd via workingDirectory.ensure when available', async () => {
  const credentials = {
    async resolve() {
      return { value: 'secret-value-1234', source: 'file' }
    },
  }
  let ensureCalled = false
  const workingDirectory = {
    async ensure(agent) {
      ensureCalled = true
      assert.equal(agent.id, 'agent-1')
      return '/srv/workspace/ensured'
    },
    get() {
      return '/srv/workspace/fallback'
    },
  }
  let capturedSpec = null
  const shell = {
    resolve(req) {
      return { ...req, workdir: req.workdir ?? '/fallback', timeoutMs: 5000 }
    },
    async execute(spec) {
      capturedSpec = spec
      return {
        async result() {
          return {
            exitCode: 0,
            signal: null,
            timedOut: false,
            aborted: false,
            timeoutMs: 5000,
            stdout: { text: 'ok', truncated: false },
            stderr: { text: '', truncated: false },
          }
        },
      }
    },
  }

  const res = await executeSecretExec(
    { description: 'Check cwd', command: 'pwd', refs: ['TOK'] },
    { credentials, shell, workingDirectory, agent: { id: 'agent-1', session: { id: 's1' } }, session: { id: 's1' } },
  )
  assert.equal(ensureCalled, true)
  assert.equal(capturedSpec.workdir, '/srv/workspace/ensured')
  assert.equal(res.cwd, '/srv/workspace/ensured')
})

test('executeSecretExec supports run_in_background with streaming cross-chunk redaction, spill hiding/cleanup, and timeout semantics', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-secret-bg-'))
  const outSpill = path.join(tmpDir, 'bg-stdout.spill')
  const errSpill = path.join(tmpDir, 'bg-stderr.spill')
  const secretVal = 'HAINA_LIVE_KEY_998877'
  await fs.writeFile(outSpill, `raw ${secretVal}`, 'utf8')
  await fs.writeFile(errSpill, `err ${secretVal}`, 'utf8')

  try {
    const credentials = {
      async resolve(ref) {
        return ref === 'HAINA_KEY' ? { value: secretVal, source: 'file' } : undefined
      },
    }

    // Missing jobs service fails cleanly
    await assert.rejects(
      executeSecretExec(
        { description: 'Bg without jobs', command: 'sleep 1', refs: ['HAINA_KEY'], run_in_background: true },
        { credentials, shell: { resolve: (r) => r, async execute() { return {} } } },
      ),
      /BACKGROUND_UNAVAILABLE/,
    )

    // Invalid boolean rejected
    await assert.rejects(
      executeSecretExec(
        { description: 'Bad bg flag', command: 'echo hi', refs: ['HAINA_KEY'], run_in_background: 'yes' },
        { credentials, shell: { resolve: (r) => r, async execute() { return {} } }, jobs: { start() { return 'j1' } } },
      ),
      /run_in_background must be a boolean/i,
    )

    // Simulated incremental process streams with secret split across chunks
    const stdoutChunks = ['fetching... token=HAINA_LIVE_', 'KEY_998877\ndone\n']
    const stderrChunks = ['warn: HAINA_', 'LIVE_KEY_998877']
    let stdoutIdx = 0
    let stderrIdx = 0
    let resolveProcDone
    let killed = false
    let capturedSpecs = []

    const makeObserved = (chunks, getIdx, incIdx, spillPath) => ({
      readFrom(fromByte) {
        const idx = getIdx()
        if (idx >= chunks.length) {
          return { text: '', nextOffset: fromByte, lossy: false, spillPath }
        }
        const text = chunks[idx]
        incIdx()
        return {
          text,
          nextOffset: fromByte + Buffer.byteLength(text, 'utf8'),
          lossy: false,
          spillPath,
        }
      },
    })

    const shell = {
      resolve(req) {
        return {
          ...req,
          workdir: req.workdir ?? tmpDir,
          timeoutMs: req.timeoutMs ?? 120_000,
          onExpiry: req.onExpiry ?? 'kill',
        }
      },
      async execute(spec) {
        capturedSpecs.push(spec)
        const proc = {
          status: 'running',
          exitCode: null,
          signal: null,
          observed: {
            stdout: makeObserved(stdoutChunks, () => stdoutIdx, () => { stdoutIdx += 1 }, outSpill),
            stderr: makeObserved(stderrChunks, () => stderrIdx, () => { stderrIdx += 1 }, errSpill),
          },
          done: new Promise((resolve) => {
            resolveProcDone = () => {
              proc.status = killed ? 'killed' : 'completed'
              proc.exitCode = killed ? null : 0
              resolve()
            }
          }),
          kill() {
            killed = true
            proc.status = 'killed'
            return true
          },
        }
        return proc
      },
    }

    let startedSpec = null
    let hooks = null
    const jobs = {
      start(spec) {
        startedSpec = spec
        hooks = spec.run({ id: 'secret-exec-abc123', append() {}, updateProgress() {} })
        return 'secret-exec-abc123'
      },
    }

    const bgRes = await executeSecretExec(
      {
        description: `Collect prices with ${secretVal}`,
        command: 'python3 collect.py',
        refs: ['HAINA_KEY'],
        run_in_background: true,
        timeoutMs: 600_000,
      },
      {
        credentials,
        shell,
        jobs,
        agent: { id: 'agent-bg', session: { id: 's-bg' } },
        session: { id: 's-bg' },
        callId: 'call-bg-1',
        exec: { callId: 'call-bg-1', rootCallId: 'root-1', agent: { id: 'agent-bg' } },
      },
    )

    assert.equal(bgRes.kind, 'background')
    assert.equal(bgRes.jobId, 'secret-exec-abc123')
    assert.equal(bgRes.cwd, tmpDir)
    assert.equal(bgRes.timeoutMs, 600_000)

    const rendered = renderSecretExecText(bgRes)
    assert.match(rendered, /secret-exec-abc123/)
    assert.match(rendered, /job_output/)
    assert.match(rendered, /job_kill/)
    assert.equal(rendered.includes(tmpDir), true)
    assert.equal(rendered.includes(secretVal), false)

    // Explicit timeoutMs on background job uses onExpiry: 'kill'
    assert.equal(capturedSpecs[0].onExpiry, 'kill')
    assert.equal(capturedSpecs[0].timeoutMs, 600_000)

    // Metadata passed to ctx.jobs must be redacted and properly owned
    assert.equal(startedSpec.kind, 'secret-exec')
    assert.equal(startedSpec.owner, 'agent-bg')
    assert.equal(startedSpec.label.includes(secretVal), false)
    assert.equal(startedSpec.description.includes(secretVal), false)
    assert.deepEqual(startedSpec.toolCall, { callId: 'call-bg-1', rootCallId: 'root-1' })

    // Pump output chunks before settlement — secret split across chunks must NEVER leak, spillPath must NEVER be exposed
    const [outSource, errSource] = startedSpec.output
    let outCursor = 0
    let errCursor = 0
    let collectedOut = ''
    let collectedErr = ''

    const r1 = outSource.read(outCursor)
    outCursor = r1.nextOffset
    assert.equal('spillPath' in r1, false)
    assert.equal(r1.text.includes('HAINA_LIVE_'), false)
    collectedOut += r1.text

    const r2 = outSource.read(outCursor)
    outCursor = r2.nextOffset
    assert.equal('spillPath' in r2, false)
    collectedOut += r2.text

    const e1 = errSource.read(errCursor)
    errCursor = e1.nextOffset
    assert.equal('spillPath' in e1, false)
    assert.equal(e1.text.includes('HAINA_'), false)
    collectedErr += e1.text

    const e2 = errSource.read(errCursor)
    errCursor = e2.nextOffset
    assert.equal('spillPath' in e2, false)
    collectedErr += e2.text

    // Settle process and run final drain (like startPump does after producerDone)
    resolveProcDone()
    const outcome = await hooks.done
    assert.equal(outcome.status, 'completed')
    assert.equal(outcome.exitCode, 0)

    const rFinal = outSource.read(outCursor)
    collectedOut += rFinal.text
    const eFinal = errSource.read(errCursor)
    collectedErr += eFinal.text

    assert.equal(collectedOut, 'fetching... token=[REDACTED]\ndone\n')
    assert.equal(collectedErr, 'warn: [REDACTED]')
    assert.equal(collectedOut.includes(secretVal), false)
    assert.equal(collectedErr.includes(secretVal), false)

    // Spill files must have been unlinked after settlement
    await assert.rejects(fs.stat(outSpill), { code: 'ENOENT' })
    await assert.rejects(fs.stat(errSpill), { code: 'ENOENT' })

    // Omitting timeoutMs on background job uses onExpiry: 'none'
    const bgNoTimeout = await executeSecretExec(
      {
        description: 'Run indefinitely',
        command: 'python3 worker.py',
        refs: ['HAINA_KEY'],
        run_in_background: true,
      },
      { credentials, shell, jobs, agent: { id: 'agent-bg' } },
    )
    assert.equal(bgNoTimeout.kind, 'background')
    assert.equal('timeoutMs' in bgNoTimeout, false)
    assert.equal(capturedSpecs[1].onExpiry, 'none')
    hooks.cancel('test cleanup')
    resolveProcDone()
    await hooks.done

    // Spawn error in background job must redact secret from outcome.detail
    const failingShell = {
      resolve(req) {
        return { ...req, workdir: tmpDir, timeoutMs: 5000 }
      },
      async execute() {
        throw new Error(`spawn error leaking ${secretVal}`)
      },
    }
    await executeSecretExec(
      { description: 'Fail bg', command: 'bad', refs: ['HAINA_KEY'], run_in_background: true },
      { credentials, shell: failingShell, jobs, agent: { id: 'agent-bg' } },
    )
    const failOutcome = await hooks.done
    assert.equal(failOutcome.status, 'failed')
    assert.equal(failOutcome.detail.includes(secretVal), false)
    assert.equal(failOutcome.detail.includes('[REDACTED]'), true)

    // Background timeout must be clearly distinguished from manual cancellation in outcome.detail
    const timeoutShell = {
      resolve(req) {
        return { ...req, workdir: tmpDir, timeoutMs: req.timeoutMs ?? 1800 }
      },
      async execute(spec) {
        const proc = {
          status: 'running',
          exitCode: null,
          signal: null,
          observed: {
            stdout: makeObserved([], () => 0, () => {}, undefined),
            stderr: makeObserved([], () => 0, () => {}, undefined),
          },
          done: Promise.resolve().then(() => {
            proc.status = 'killed'
            proc.signal = 'SIGTERM'
          }),
          async result() {
            return {
              exitCode: null,
              signal: 'SIGTERM',
              timedOut: true,
              aborted: false,
              timeoutMs: spec.timeoutMs,
              stdout: { text: '', truncated: false },
              stderr: { text: '', truncated: false },
            }
          },
          kill() {
            proc.status = 'killed'
            return true
          },
        }
        return proc
      },
    }
    await executeSecretExec(
      { description: 'Timed out bg', command: 'sleep 10', refs: ['HAINA_KEY'], run_in_background: true, timeoutMs: 1800 },
      { credentials, shell: timeoutShell, jobs, agent: { id: 'agent-bg' } },
    )
    const timedOutcome = await hooks.done
    assert.equal(timedOutcome.status, 'killed')
    assert.equal(timedOutcome.detail, 'timed out after 1800ms (signal: SIGTERM)')
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true })
  }
})
