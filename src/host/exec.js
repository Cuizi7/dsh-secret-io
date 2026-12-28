import fs from 'node:fs/promises'
import path from 'node:path'

import { DEFAULTS } from '../shared/protocol.js'
import { createRedactor } from './redactor.js'
import { isPlainObject, validateRefList } from './validation.js'

const ESCALATION_RANK = {
  'read-only': 0,
  'workspace-write': 1,
  'danger-full-access': 2,
}

const VALID_ESCALATION_TARGETS = new Set(['workspace-write', 'danger-full-access'])

function resolveSessionCwd(workingDirectory, session) {
  if (workingDirectory && session && typeof workingDirectory.get === 'function') {
    const dir = workingDirectory.get(session)
    if (typeof dir === 'string' && dir.length > 0) return dir
  }
  if (typeof session?.cwd === 'string' && session.cwd.length > 0) return session.cwd
  return undefined
}

async function resolveExecSandboxPolicy({
  shell,
  sandboxPolicy,
  approval,
  agent,
  session,
  callId,
  parentToken,
  requestedMode,
  justification,
  signal,
}) {
  const confines = shell?.sandboxMode !== undefined
  if (confines && !sandboxPolicy) {
    throw new Error('sandboxPolicy service is required when shell executor sandboxes commands (fail-closed)')
  }

  if (!confines) {
    if (requestedMode !== undefined || (typeof justification === 'string' && justification.trim().length > 0)) {
      throw new TypeError(
        'invalid arguments: sandbox_permissions and justification are not available in this composition (no sandboxing executor to escalate)',
      )
    }
    return undefined
  }

  const basePolicy = sandboxPolicy.resolve({ session, parent: parentToken })
  if (requestedMode === undefined) {
    if (typeof justification === 'string' && justification.trim().length > 0) {
      throw new TypeError('invalid arguments: justification requires sandbox_permissions')
    }
    return basePolicy
  }

  if (!VALID_ESCALATION_TARGETS.has(requestedMode)) {
    throw new TypeError(`invalid arguments: unsupported sandbox_permissions "${requestedMode}"`)
  }

  const baseRank = ESCALATION_RANK[basePolicy.mode] ?? 0
  const reqRank = ESCALATION_RANK[requestedMode] ?? 0
  if (reqRank <= baseRank) {
    return basePolicy
  }

  if (typeof justification !== 'string' || justification.trim().length === 0) {
    throw new TypeError('invalid arguments: widening sandbox_permissions requires a non-empty justification')
  }
  if (!approval || !agent) {
    throw new Error('sandbox escalation unavailable: approval service or active agent is missing')
  }

  const decision = await approval.request({
    agent,
    tool: 'secret_exec',
    callId,
    reason: `escalate secret_exec sandbox to ${requestedMode}: ${justification.trim()}`,
    displayReason: {
      en: `Allow running secret_exec with ${requestedMode} permissions: ${justification.trim()}`,
      zh: `允许以 ${requestedMode} 权限执行带密钥环境变量的命令：${justification.trim()}`,
    },
    signal,
  })
  const outcome = typeof decision === 'string' ? decision : decision?.outcome
  if (outcome !== 'allowed-once' && outcome !== 'allow' && outcome !== 'allowed') {
    throw new Error(`sandbox escalation ${outcome ?? 'rejected'}: command denied`)
  }

  return sandboxPolicy.resolve({ session, mode: requestedMode, parent: parentToken })
}

async function unlinkSpill(spillPath) {
  if (typeof spillPath !== 'string' || spillPath.length === 0) return
  try {
    await fs.unlink(spillPath)
  } catch {
    // Best-effort cleanup
  }
}

export async function executeSecretExec(
  args,
  {
    credentials,
    shell,
    sandboxPolicy,
    approval,
    shellEnv,
    workingDirectory,
    agent,
    session,
    callId,
    parentToken,
    signal,
    maxExecRefs = DEFAULTS.maxExecRefs,
  },
) {
  if (!shell) {
    throw new Error('SHELL_UNAVAILABLE: no shell executor service is mounted in this DSH profile')
  }
  if (!isPlainObject(args)) {
    throw new TypeError('invalid arguments: expected a JSON object')
  }
  if (typeof args.command !== 'string' || args.command.trim().length === 0) {
    throw new TypeError('invalid arguments: command must be a non-empty string')
  }
  if (args.description !== undefined && (typeof args.description !== 'string' || args.description.trim().length === 0)) {
    throw new TypeError('invalid arguments: description must be a non-empty string')
  }
  if (args.timeoutMs !== undefined && (typeof args.timeoutMs !== 'number' || !Number.isFinite(args.timeoutMs) || args.timeoutMs <= 0)) {
    throw new TypeError('invalid arguments: timeoutMs must be a positive number')
  }

  const refs = validateRefList(args.refs, { max: maxExecRefs, allowEmpty: false, checkExecDenylist: true })

  const resolvedEntries = []
  const env = {}
  const missing = []
  for (const ref of refs) {
    const hit = await credentials.resolve(ref)
    if (!hit || typeof hit.value !== 'string' || hit.value.length === 0) {
      missing.push(ref)
    } else {
      env[ref] = hit.value
      resolvedEntries.push({ ref, value: hit.value })
    }
  }
  if (missing.length > 0) {
    missing.sort()
    throw new Error(
      `Missing required credential(s): ${missing.join(', ')}. Use secret_request to ask the user to provide them.`,
    )
  }

  const effectivePolicy = await resolveExecSandboxPolicy({
    shell,
    sandboxPolicy,
    approval,
    agent,
    session,
    callId,
    parentToken,
    requestedMode: args.sandbox_permissions,
    justification: args.justification,
    signal,
  })

  const sessionCwd = resolveSessionCwd(workingDirectory, session)
  let workdir = sessionCwd
  if (typeof args.workdir === 'string' && args.workdir.trim().length > 0) {
    workdir = sessionCwd ? path.resolve(sessionCwd, args.workdir) : path.resolve(args.workdir)
  }

  const dshEnv =
    shellEnv && typeof shellEnv.collect === 'function'
      ? shellEnv.collect({ agent, session })
      : undefined

  const redactor = createRedactor(resolvedEntries)

  let rawResult
  try {
    const spec = shell.resolve({
      command: args.command,
      ...(workdir ? { workdir } : {}),
      ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
      ...(signal ? { signal } : {}),
      env,
      ...(dshEnv ? { dshEnv } : {}),
      ...(effectivePolicy ? { sandboxPolicy: effectivePolicy } : {}),
    })
    const handle = await shell.execute(spec)
    rawResult = await handle.result()
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err)
    const scrubbed = redactor.redact(rawMsg).text
    const wrapped = new Error(scrubbed)
    if (err && typeof err.code === 'string') wrapped.code = err.code
    if (err && typeof err.name === 'string') wrapped.name = err.name
    throw wrapped
  } finally {
    if (rawResult) {
      await Promise.all([
        unlinkSpill(rawResult.stdout?.spillPath),
        unlinkSpill(rawResult.stderr?.spillPath),
      ])
    }
  }

  const outRedacted = redactor.redact(rawResult.stdout?.text ?? '')
  const errRedacted = redactor.redact(rawResult.stderr?.text ?? '')

  return {
    exitCode: rawResult.exitCode ?? null,
    signal: rawResult.signal ?? null,
    timedOut: Boolean(rawResult.timedOut),
    aborted: Boolean(rawResult.aborted),
    timeoutMs: rawResult.timeoutMs ?? args.timeoutMs ?? 0,
    stdout: outRedacted.text,
    stderr: errRedacted.text,
    stdoutTruncated: Boolean(rawResult.stdout?.truncated),
    stderrTruncated: Boolean(rawResult.stderr?.truncated),
    redactedCount: outRedacted.count + errRedacted.count,
    ...(redactor.shortRefs.length > 0 ? { shortRefs: redactor.shortRefs } : {}),
    ...(rawResult.sandbox
      ? {
          sandbox: {
            mode: rawResult.sandbox.mode,
            denied: Boolean(rawResult.sandbox.denied),
            ...(rawResult.sandbox.runnerFailed ? { runnerFailed: true } : {}),
          },
        }
      : {}),
    canEscalate: Boolean(shell?.sandboxMode !== undefined && approval),
  }
}

export function renderSecretExecText(res) {
  const lines = []
  const outBlock = res.stdoutTruncated
    ? (res.stdout ? `${res.stdout}\n` : '') + '[output truncated; spill file discarded to protect secrets]'
    : res.stdout
  const errBlock = res.stderrTruncated
    ? (res.stderr ? `${res.stderr}\n` : '') + '[output truncated; spill file discarded to protect secrets]'
    : res.stderr

  if (!outBlock && !errBlock) {
    lines.push('(no output)')
  } else {
    if (outBlock) lines.push(outBlock)
    if (errBlock) lines.push(`[stderr]\n${errBlock}`)
  }

  if (res.redactedCount > 0) {
    lines.push(`[secret-io: redacted ${res.redactedCount} secret occurrence(s)]`)
  }
  if (Array.isArray(res.shortRefs) && res.shortRefs.length > 0) {
    lines.push(
      `[secret-io: note — ${res.shortRefs.join(', ')} shorter than 4 chars and skipped from substring redaction; avoid printing them]`,
    )
  }

  if (res.sandbox?.runnerFailed) {
    lines.push(
      `[sandbox: the sandbox runner itself failed under ${res.sandbox.mode} mode — the command did not run; this is a sandbox problem, not a command failure]`,
    )
  } else if (res.sandbox?.denied) {
    lines.push(`[sandbox: file access denied under ${res.sandbox.mode} mode]`)
    if (res.canEscalate) {
      lines.push(
        '[sandbox: escalation available — retry this exact command once with sandbox_permissions (the narrowest wider mode that suffices) + justification; the approval prompt asks the user]',
      )
    }
  }

  if (res.timedOut) {
    lines.push(`[timed out after ${res.timeoutMs}ms]`)
  }
  if (res.aborted) {
    lines.push('[aborted]')
  }
  if (res.signal) {
    lines.push(`[killed by signal: ${res.signal}]`)
  }
  lines.push(`[exit code: ${res.exitCode}]`)

  return lines.join('\n')
}
