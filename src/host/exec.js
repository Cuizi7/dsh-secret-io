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

async function resolveSessionCwd(workingDirectory, agent, session, signal) {
  if (workingDirectory && agent && typeof workingDirectory.ensure === 'function') {
    const dir = await workingDirectory.ensure(agent, signal)
    if (typeof dir === 'string' && dir.length > 0) return dir
  }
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
    toolName: 'secret_exec',
    callId,
    reason: `escalate secret_exec sandbox to ${requestedMode}: ${justification.trim()}`,
    displayReason: {
      en: `Allow running secret_exec with ${requestedMode} permissions: ${justification.trim()}`,
      zh: `允许以 ${requestedMode} 权限执行带密钥环境变量的命令：${justification.trim()}`,
    },
    signal,
  })
  const outcome = typeof decision === 'string' ? decision : decision?.outcome
  if (outcome !== 'allowed-once') {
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

function buildBackgroundOutcome(proc, canEscalate, { timedOut = false, timeoutMs } = {}) {
  let base
  if (timedOut) {
    const msPart = typeof timeoutMs === 'number' && timeoutMs > 0 ? ` after ${timeoutMs}ms` : ''
    const sigPart = proc.signal !== null && proc.signal !== undefined ? ` (signal: ${proc.signal})` : ''
    base = {
      status: 'killed',
      detail: `timed out${msPart}${sigPart}`,
    }
  } else if (proc.status === 'killed') {
    base = {
      status: 'killed',
      detail: proc.signal !== null && proc.signal !== undefined ? `signal: ${proc.signal}` : 'killed before exit',
    }
  } else {
    base = {
      status: 'completed',
      detail: `exit code: ${proc.exitCode ?? 0}`,
      exitCode: proc.exitCode ?? 0,
    }
  }

  const notes = []
  if (proc.sandbox?.runnerFailed) {
    notes.push(
      `[sandbox: the sandbox runner itself failed under ${proc.sandbox.mode} mode — the command did not run; this is a sandbox problem, not a command failure]`,
    )
  } else if (proc.sandbox?.denied) {
    notes.push(`[sandbox: file access denied under ${proc.sandbox.mode} mode]`)
    if (canEscalate) {
      notes.push(
        '[sandbox: escalation available — retry this exact command once with sandbox_permissions (the narrowest wider mode that suffices) + justification; the approval prompt asks the user]',
      )
    }
  }
  return notes.length === 0 ? base : { ...base, detail: `${base.detail}; ${notes.join(' ')}` }
}

function createRedactingJobSource(channel, { getProc, isSettled, redactor, spillPaths, onFinalFlush }) {
  let rawOffset = 0
  let virtualOffset = 0
  let stream = redactor.createStream()
  let flushed = false

  return {
    channel,
    read() {
      const proc = getProc()
      if (!proc || !proc.observed?.[channel]) {
        if (isSettled() && !flushed) {
          flushed = true
          const tail = stream ? stream.flush() : ''
          stream = null
          onFinalFlush()
          if (tail.length > 0) {
            virtualOffset += Buffer.byteLength(tail, 'utf8')
          }
          return { text: tail, nextOffset: virtualOffset, lossy: false }
        }
        return { text: '', nextOffset: virtualOffset, lossy: false }
      }

      const raw = proc.observed[channel].readFrom(rawOffset)
      rawOffset = raw.nextOffset
      if (typeof raw.spillPath === 'string' && raw.spillPath.length > 0) {
        spillPaths.add(raw.spillPath)
      }

      let outText = ''
      if (stream) {
        if (raw.lossy) {
          outText += stream.flush()
        }
        if (raw.text.length > 0) {
          outText += stream.push(raw.text)
        }
        if (isSettled() && !flushed) {
          flushed = true
          outText += stream.flush()
          stream = null
          onFinalFlush()
        }
      }

      if (outText.length > 0) {
        virtualOffset += Buffer.byteLength(outText, 'utf8')
      }
      // Never expose spillPath to ctx.jobs (spill files contain unredacted raw output).
      return { text: outText, nextOffset: virtualOffset, lossy: Boolean(raw.lossy) }
    },
  }
}

function startBackgroundSecretExec({
  args,
  shell,
  jobs,
  workdir,
  dshEnv,
  effectivePolicy,
  env,
  redactor,
  canEscalate,
  agent,
  callId,
  exec,
  registerBackgroundCancel,
}) {
  const hasExplicitTimeout = args.timeoutMs !== undefined
  const baseRequest = {
    command: args.command,
    ...(workdir ? { workdir } : {}),
    ...(hasExplicitTimeout ? { timeoutMs: args.timeoutMs, onExpiry: 'kill' } : { onExpiry: 'none' }),
    env,
    ...(dshEnv ? { dshEnv } : {}),
    ...(effectivePolicy ? { sandboxPolicy: effectivePolicy } : {}),
  }

  // Resolve upfront to validate timeout/workdir and capture canonical cwd.
  const previewSpec = shell.resolve(baseRequest)
  const resolvedCwd = previewSpec.workdir ?? workdir

  const safeLabel = redactor.redact(args.description?.trim() || args.command).text
  const safeDescription = args.description !== undefined ? redactor.redact(args.description.trim()).text : undefined

  const controller = new AbortController()
  let proc = undefined
  let settled = false
  let flushedStreams = 0
  let activeRedactor = redactor
  const spillPaths = new Set()

  const cleanupSpills = async () => {
    if (proc?.observed) {
      for (const ch of ['stdout', 'stderr']) {
        try {
          const snap = proc.observed[ch]?.readFrom?.(0)
          if (typeof snap?.spillPath === 'string' && snap.spillPath.length > 0) {
            spillPaths.add(snap.spillPath)
          }
        } catch {
          // Best-effort spill discovery
        }
      }
    }
    const targets = [...spillPaths]
    spillPaths.clear()
    await Promise.all(targets.map((p) => unlinkSpill(p)))
  }

  const onFinalFlush = () => {
    flushedStreams += 1
    if (flushedStreams >= 2) {
      activeRedactor = null
    }
  }

  const cancelJob = (reason) => {
    if (controller.signal.aborted) return
    controller.abort(reason)
    proc?.kill?.()
  }

  const toolCall =
    callId || exec?.callId
      ? {
          callId: callId ?? exec.callId,
          ...(exec?.rootCallId ? { rootCallId: exec.rootCallId } : {}),
        }
      : undefined

  const jobId = jobs.start({
    kind: 'secret-exec',
    label: safeLabel,
    ...(safeDescription ? { description: safeDescription } : {}),
    ...(toolCall ? { toolCall } : {}),
    ...(agent?.id ? { owner: agent.id } : {}),
    output: [
      createRedactingJobSource('stdout', {
        getProc: () => proc,
        isSettled: () => settled,
        redactor,
        spillPaths,
        onFinalFlush,
      }),
      createRedactingJobSource('stderr', {
        getProc: () => proc,
        isSettled: () => settled,
        redactor,
        spillPaths,
        onFinalFlush,
      }),
    ],
    run() {
      const unregisterCancel = typeof registerBackgroundCancel === 'function' ? registerBackgroundCancel(cancelJob) : null
      return {
        cancel: cancelJob,
        done: (async () => {
          try {
            const spec = shell.resolve({ ...baseRequest, signal: controller.signal })
            proc = await shell.execute(spec)
            try {
              if (controller.signal.aborted) proc.kill?.()
            } finally {
              await proc.done
            }
            settled = true
            let settledResult = null
            if (typeof proc.result === 'function') {
              try {
                settledResult = await proc.result()
              } catch {
                // Provider failure is already represented on proc
              }
            }
            const timedOut = !controller.signal.aborted && Boolean(settledResult?.timedOut || proc.timedOut)
            const effectiveTimeoutMs = settledResult?.timeoutMs ?? (hasExplicitTimeout ? previewSpec.timeoutMs : undefined)
            await cleanupSpills()
            return buildBackgroundOutcome(proc, canEscalate, { timedOut, timeoutMs: effectiveTimeoutMs })
          } catch (err) {
            settled = true
            await cleanupSpills()
            const killed = controller.signal.aborted && proc === undefined
            const rawMsg = err instanceof Error ? err.message : String(err)
            const detail = activeRedactor ? activeRedactor.redact(rawMsg).text : rawMsg
            return {
              status: killed ? 'killed' : 'failed',
              detail,
            }
          } finally {
            unregisterCancel?.()
          }
        })(),
      }
    },
  })

  return {
    kind: 'background',
    jobId,
    ...(typeof resolvedCwd === 'string' && resolvedCwd.length > 0 ? { cwd: resolvedCwd } : {}),
    ...(hasExplicitTimeout ? { timeoutMs: previewSpec.timeoutMs } : {}),
    ...(redactor.shortRefs.length > 0 ? { shortRefs: redactor.shortRefs } : {}),
  }
}

export async function executeSecretExec(
  args,
  {
    credentials,
    shell,
    jobs,
    sandboxPolicy,
    approval,
    shellEnv,
    workingDirectory,
    agent,
    session,
    callId,
    parentToken,
    signal,
    exec,
    registerBackgroundCancel,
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
  if (args.run_in_background !== undefined && typeof args.run_in_background !== 'boolean') {
    throw new TypeError('invalid arguments: run_in_background must be a boolean')
  }
  if (args.run_in_background === true && !jobs) {
    throw new Error('BACKGROUND_UNAVAILABLE: background jobs require @deepseek-ai/dsh-jobs and @deepseek-ai/dsh-tool-jobs')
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

  const sessionCwd = await resolveSessionCwd(workingDirectory, agent, session, signal)
  let workdir = sessionCwd
  if (typeof args.workdir === 'string' && args.workdir.trim().length > 0) {
    workdir = sessionCwd ? path.resolve(sessionCwd, args.workdir) : path.resolve(args.workdir)
  }

  const dshEnv =
    shellEnv && typeof shellEnv.collect === 'function'
      ? shellEnv.collect(exec ?? { agent, session })
      : undefined

  const redactor = createRedactor(resolvedEntries)
  const canEscalate = Boolean(shell?.sandboxMode !== undefined && approval)

  if (args.run_in_background === true) {
    return startBackgroundSecretExec({
      args,
      shell,
      jobs,
      workdir,
      dshEnv,
      effectivePolicy,
      env,
      redactor,
      canEscalate,
      agent,
      callId,
      exec,
      registerBackgroundCancel,
    })
  }

  let rawResult
  let resolvedCwd = workdir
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
    if (typeof spec?.workdir === 'string' && spec.workdir.length > 0) {
      resolvedCwd = spec.workdir
    }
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
    kind: 'foreground',
    ...(typeof resolvedCwd === 'string' && resolvedCwd.length > 0 ? { cwd: resolvedCwd } : {}),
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
    canEscalate,
  }
}

export function renderSecretExecText(res) {
  if (res.kind === 'background') {
    const lines = [
      `Started background job ${res.jobId}. Use job_output to read redacted output and job_kill to stop it.`,
    ]
    if (typeof res.cwd === 'string' && res.cwd.length > 0) {
      lines.push(`[cwd: ${res.cwd}]`)
    }
    if (typeof res.timeoutMs === 'number' && res.timeoutMs > 0) {
      lines.push(`[timeout: ${res.timeoutMs}ms]`)
    }
    if (Array.isArray(res.shortRefs) && res.shortRefs.length > 0) {
      lines.push(
        `[secret-io: note — ${res.shortRefs.join(', ')} shorter than 4 chars and skipped from substring redaction; avoid printing them]`,
      )
    }
    return lines.join('\n')
  }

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

  if (typeof res.cwd === 'string' && res.cwd.length > 0) {
    lines.push(`[cwd: ${res.cwd}]`)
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
