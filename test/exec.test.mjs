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
