import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

import {
  parseTemplate,
  writeFileAtomicSecret,
  executeSecretRender,
} from '../src/host/render.js'

test('parseTemplate expands placeholders in a single pass, supports escaping, and rejects malformed refs', () => {
  const parsed = parseTemplate(
    'uuid=${credential:XRAY_UUID}\nescaped=$${credential:XRAY_UUID}\nsecond=${credential:OTHER_KEY}\n',
  )
  assert.deepEqual(parsed.refs, ['XRAY_UUID', 'OTHER_KEY'])

  // Review Focus: secret value containing ${credential:OTHER_KEY} must NOT be recursively expanded
  const rendered = parsed.render(
    new Map([
      ['XRAY_UUID', 'val-with-${credential:OTHER_KEY}-inside'],
      ['OTHER_KEY', 'REAL_OTHER_SECRET'],
    ]),
  )
  assert.equal(
    rendered,
    'uuid=val-with-${credential:OTHER_KEY}-inside\nescaped=${credential:XRAY_UUID}\nsecond=REAL_OTHER_SECRET\n',
  )

  assert.throws(() => parseTemplate('bad=${credential:bad-name}'), /invalid.*credential/i)
  assert.throws(() => parseTemplate('bad=${credential:}'), /invalid.*credential/i)
})

test('executeSecretRender writes 0600 file atomically, rejects missing refs before touching disk, and enforces overwrite:false', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-secret-render-'))
  try {
    const store = new Map([['XRAY_UUID', '11111111-2222-3333-4444-555555555555']])
    const credentials = {
      async resolve(ref) {
        return store.has(ref) ? { value: store.get(ref), source: 'file' } : undefined
      },
    }
    const sandboxPolicy = {
      resolve() {
        return { mode: 'workspace-write', workspaceRoot: tmpDir }
      },
    }

    const missingOut = path.join(tmpDir, 'should-not-exist.json')
    await assert.rejects(
      executeSecretRender(
        {
          template: '{"id":"${credential:XRAY_UUID}","key":"${credential:MISSING_KEY}"}',
          outputPath: missingOut,
        },
        { credentials, sandboxPolicy },
      ),
      /MISSING_KEY/,
    )
    await assert.rejects(fs.stat(missingOut), { code: 'ENOENT' })

    const okOut = path.join(tmpDir, 'xray', 'config.json')
    const res = await executeSecretRender(
      {
        template: '{"id":"${credential:XRAY_UUID}"}\n',
        outputPath: okOut,
      },
      { credentials, sandboxPolicy },
    )
    assert.equal(res.ok, true)
    assert.equal(res.mode, '0600')
    assert.deepEqual(res.refsUsed, ['XRAY_UUID'])
    assert.equal(JSON.stringify(res).includes('11111111'), false)

    const content = await fs.readFile(okOut, 'utf8')
    assert.equal(content, '{"id":"11111111-2222-3333-4444-555555555555"}\n')
    const st = await fs.stat(okOut)
    assert.equal(st.mode & 0o777, 0o600)

    // overwrite: false must reject and preserve existing file
    await assert.rejects(
      executeSecretRender(
        {
          template: '{"id":"other"}\n',
          outputPath: okOut,
          overwrite: false,
        },
        { credentials, sandboxPolicy },
      ),
      /exists|EEXIST/i,
    )
    assert.equal(await fs.readFile(okOut, 'utf8'), '{"id":"11111111-2222-3333-4444-555555555555"}\n')

    // templatePath mode
    const tplPath = path.join(tmpDir, 'tpl.conf')
    await fs.writeFile(tplPath, 'UUID=${credential:XRAY_UUID}\n', 'utf8')
    const out2 = path.join(tmpDir, 'out.conf')
    const res2 = await executeSecretRender(
      {
        templatePath: tplPath,
        outputPath: out2,
        mode: '0400',
      },
      { credentials, sandboxPolicy },
    )
    assert.equal(res2.mode, '0400')
    assert.equal((await fs.stat(out2)).mode & 0o777, 0o400)
    await fs.chmod(out2, 0o600)
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true })
  }
})

test('executeSecretRender enforces sandbox boundaries, blocks symlink escape, fails closed, and supports approval escalation', async () => {
  const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-secret-sandbox-'))
  const wsDir = path.join(baseDir, 'ws')
  const outsideDir = path.join(baseDir, 'outside')
  await fs.mkdir(wsDir)
  await fs.mkdir(outsideDir)

  try {
    const credentials = {
      async resolve(ref) {
        return ref === 'TOK' ? { value: 'super-secret-token', source: 'file' } : undefined
      },
    }

    // Symlink inside workspace pointing outside workspace MUST be rejected under workspace-write
    const escapeLink = path.join(wsDir, 'escape')
    await fs.symlink(outsideDir, escapeLink)

    const wsPolicy = {
      resolve({ mode } = {}) {
        return { mode: mode ?? 'workspace-write', workspaceRoot: wsDir }
      },
    }

    await assert.rejects(
      executeSecretRender(
        { template: '${credential:TOK}', outputPath: path.join(escapeLink, 'leak.txt') },
        { credentials, sandboxPolicy: wsPolicy },
      ),
      /\[sandbox: file access denied under workspace-write mode\]/,
    )
    await assert.rejects(fs.stat(path.join(outsideDir, 'leak.txt')), { code: 'ENOENT' })

    // read-only denies with escalation hint
    const roPolicy = {
      resolve({ mode } = {}) {
        return { mode: mode ?? 'read-only', workspaceRoot: wsDir }
      },
    }
    await assert.rejects(
      executeSecretRender(
        { template: '${credential:TOK}', outputPath: path.join(wsDir, 'ro.txt') },
        { credentials, sandboxPolicy: roPolicy },
      ),
      /\[sandbox: file access denied under read-only mode\]/,
    )

    // fsSandboxMode without sandboxPolicy fails closed
    await assert.rejects(
      executeSecretRender(
        { template: '${credential:TOK}', outputPath: path.join(wsDir, 'fc.txt') },
        { credentials, fs: { sandboxMode: 'workspace-write' } },
      ),
      /sandboxPolicy|fail-closed|unavailable/i,
    )

    // Escalation via approval allows writing outside workspace when approved (must pass toolName and accept only allowed-once)
    let capturedApprovalReq = null
    const approval = {
      async request(req) {
        capturedApprovalReq = req
        return 'allowed-once'
      },
    }
    const escalatedOut = path.join(outsideDir, 'approved.txt')
    const escRes = await executeSecretRender(
      {
        template: 'TOKEN=${credential:TOK}\n',
        outputPath: escalatedOut,
        sandbox_permissions: 'danger-full-access',
        justification: 'Write Xray config outside workspace',
      },
      { credentials, sandboxPolicy: wsPolicy, approval, agent: { id: 'a1' }, callId: 'c1' },
    )
    assert.equal(capturedApprovalReq?.toolName, 'secret_render')
    assert.equal('tool' in capturedApprovalReq, false)
    assert.equal(escRes.ok, true)
    assert.equal(await fs.readFile(escalatedOut, 'utf8'), 'TOKEN=super-secret-token\n')

    // Non-canonical approval outcomes ('allow', 'allowed') must fail closed
    await assert.rejects(
      executeSecretRender(
        {
          template: 'TOKEN=${credential:TOK}\n',
          outputPath: path.join(outsideDir, 'must-not-write.txt'),
          sandbox_permissions: 'danger-full-access',
          justification: 'Non-canonical outcome test',
        },
        { credentials, sandboxPolicy: wsPolicy, approval: { async request() { return 'allow' } }, agent: { id: 'a1' }, callId: 'c2' },
      ),
      /denied|escalation/i,
    )
  } finally {
    await fs.rm(baseDir, { recursive: true, force: true })
  }
})

test('writeFileAtomicSecret rejects invalid modes', async () => {
  await assert.rejects(
    writeFileAtomicSecret('/tmp/unused', 'abc', { mode: 0o644, overwrite: true }),
    /mode/i,
  )
})
