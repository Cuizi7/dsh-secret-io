import { randomBytes } from 'node:crypto'
import { constants as fsConstants } from 'node:fs'
import fs from 'node:fs/promises'
import path from 'node:path'

import { ALLOWED_FILE_MODES } from '../shared/protocol.js'
import { isPlainObject, isValidRefName } from './validation.js'

const ESCALATION_RANK = {
  'read-only': 0,
  'workspace-write': 1,
  'danger-full-access': 2,
}

const VALID_ESCALATION_TARGETS = new Set(['workspace-write', 'danger-full-access'])

const PLACEHOLDER_RE = /(\$\$?)\{credential:([^}]*)\}/g

export function parseTemplate(source) {
  if (typeof source !== 'string') {
    throw new TypeError('template must be a string')
  }

  const parts = []
  const refs = []
  const seen = new Set()
  let lastIndex = 0

  PLACEHOLDER_RE.lastIndex = 0
  let match
  while ((match = PLACEHOLDER_RE.exec(source)) !== null) {
    if (match.index > lastIndex) {
      parts.push({ kind: 'literal', text: source.slice(lastIndex, match.index) })
    }
    const prefix = match[1]
    const rawRef = match[2]
    if (prefix === '$$') {
      parts.push({ kind: 'literal', text: `\${credential:${rawRef}}` })
    } else {
      if (!isValidRefName(rawRef)) {
        throw new TypeError(
          `Invalid credential placeholder "\${credential:${rawRef}}": reference must be a valid POSIX identifier`,
        )
      }
      if (!seen.has(rawRef)) {
        seen.add(rawRef)
        refs.push(rawRef)
      }
      parts.push({ kind: 'ref', ref: rawRef })
    }
    lastIndex = match.index + match[0].length
  }

  if (lastIndex < source.length) {
    parts.push({ kind: 'literal', text: source.slice(lastIndex) })
  }

  return {
    refs,
    render(values) {
      let out = ''
      for (const part of parts) {
        if (part.kind === 'literal') {
          out += part.text
        } else {
          if (!values.has(part.ref)) {
            throw new Error(`Missing resolved value for credential "${part.ref}"`)
          }
          out += values.get(part.ref)
        }
      }
      return out
    },
  }
}

async function resolveCanonicalPath(targetPath) {
  const abs = path.resolve(targetPath)
  const suffix = []
  let current = abs

  while (true) {
    try {
      const real = await fs.realpath(current)
      return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        const parent = path.dirname(current)
        if (parent === current) return abs
        suffix.push(path.basename(current))
        current = parent
        continue
      }
      throw err
    }
  }
}

function isUnderRoot(target, root) {
  const caseSensitive = process.platform !== 'win32'
  const normTarget = caseSensitive ? target : target.toLowerCase()
  const normRoot = caseSensitive ? root : root.toLowerCase()
  if (normTarget === normRoot) return true
  const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep
  return normTarget.startsWith(prefix)
}

function sandboxDenialError(mode, canEscalate) {
  const lines = [`[sandbox: file access denied under ${mode} mode]`]
  if (canEscalate) {
    lines.push(
      '[sandbox: escalation available — retry this exact call once with sandbox_permissions (the narrowest wider mode that suffices) + justification; the approval prompt asks the user]',
    )
  }
  const err = new Error(lines.join('\n'))
  err.code = 'FS_SANDBOX_DENIED'
  return err
}

export async function assertPathWritableInSandbox(targetPath, policy, canEscalate = true) {
  if (!policy || policy.mode === 'danger-full-access') return
  if (policy.mode === 'read-only') {
    throw sandboxDenialError('read-only', canEscalate)
  }

  const canonicalTarget = await resolveCanonicalPath(targetPath)
  const roots = [policy.workspaceRoot, ...(policy.additionalWritableRoots ?? [])].filter(
    (r) => typeof r === 'string' && r.length > 0,
  )

  for (const root of roots) {
    let canonicalRoot
    try {
      canonicalRoot = await fs.realpath(root)
    } catch {
      canonicalRoot = path.resolve(root)
    }
    if (isUnderRoot(canonicalTarget, canonicalRoot)) {
      return
    }
  }

  throw sandboxDenialError(policy.mode, canEscalate)
}

export async function resolveSandboxForRender({
  sandboxPolicy,
  fsSandboxMode,
  session,
  parentToken,
  requestedMode,
  justification,
  approval,
  agent,
  callId,
  signal,
}) {
  if (fsSandboxMode !== undefined && !sandboxPolicy) {
    throw new Error('sandboxPolicy service is required when filesystem sandbox is enabled (fail-closed)')
  }

  if (!sandboxPolicy) {
    if (requestedMode !== undefined || (typeof justification === 'string' && justification.trim().length > 0)) {
      throw new TypeError('invalid arguments: sandbox_permissions and justification are not available without a sandbox policy')
    }
    return { enforced: false, policy: undefined }
  }

  const basePolicy = sandboxPolicy.resolve({ session, parent: parentToken })
  if (requestedMode === undefined) {
    if (typeof justification === 'string' && justification.trim().length > 0) {
      throw new TypeError('invalid arguments: justification requires sandbox_permissions')
    }
    return { enforced: true, policy: basePolicy }
  }

  if (!VALID_ESCALATION_TARGETS.has(requestedMode)) {
    throw new TypeError(`invalid arguments: unsupported sandbox_permissions "${requestedMode}"`)
  }

  const baseRank = ESCALATION_RANK[basePolicy.mode] ?? 0
  const reqRank = ESCALATION_RANK[requestedMode] ?? 0
  if (reqRank <= baseRank) {
    return { enforced: true, policy: basePolicy }
  }

  if (typeof justification !== 'string' || justification.trim().length === 0) {
    throw new TypeError('invalid arguments: widening sandbox_permissions requires a non-empty justification')
  }
  if (!approval || !agent) {
    throw new Error('sandbox escalation unavailable: approval service or active agent is missing')
  }

  const decision = await approval.request({
    agent,
    tool: 'secret_render',
    callId,
    reason: `escalate secret_render sandbox to ${requestedMode}: ${justification.trim()}`,
    displayReason: {
      en: `Allow writing rendered secret file with ${requestedMode} permissions: ${justification.trim()}`,
      zh: `允许以 ${requestedMode} 权限写入渲染后的密钥文件：${justification.trim()}`,
    },
    signal,
  })
  const outcome = typeof decision === 'string' ? decision : decision?.outcome
  if (outcome !== 'allowed-once' && outcome !== 'allow' && outcome !== 'allowed') {
    throw new Error(`sandbox escalation ${outcome ?? 'rejected'}: write denied`)
  }

  return {
    enforced: true,
    policy: sandboxPolicy.resolve({ session, mode: requestedMode, parent: parentToken }),
  }
}

const ALLOWED_OCTAL_MODES = new Set([0o600, 0o640, 0o400])

export async function writeFileAtomicSecret(targetPath, content, { mode = 0o600, overwrite = true } = {}) {
  if (!ALLOWED_OCTAL_MODES.has(mode)) {
    throw new RangeError('Invalid file mode: allowed secret file modes are 0600, 0640, and 0400')
  }

  const resolvedTarget = path.resolve(targetPath)
  const parentDir = path.dirname(resolvedTarget)
  await fs.mkdir(parentDir, { recursive: true })

  const data = Buffer.from(content, 'utf8')
  const isPosix = process.platform !== 'win32'

  if (!overwrite) {
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
    const handle = await fs.open(resolvedTarget, flags, mode)
    try {
      await handle.writeFile(data)
      if (isPosix) {
        await handle.chmod(mode)
      }
    } catch (err) {
      await handle.close().catch(() => {})
      await fs.unlink(resolvedTarget).catch(() => {})
      throw err
    }
    await handle.close()
    return { bytesWritten: data.length, modeApplied: isPosix }
  }

  const tmpName = `.${path.basename(resolvedTarget)}.tmp-${randomBytes(8).toString('hex')}`
  const tmpPath = path.join(parentDir, tmpName)
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
  const handle = await fs.open(tmpPath, flags, mode)
  try {
    await handle.writeFile(data)
    if (isPosix) {
      await handle.chmod(mode)
    }
    await handle.close()
    await fs.rename(tmpPath, resolvedTarget)
  } catch (err) {
    await handle.close().catch(() => {})
    await fs.unlink(tmpPath).catch(() => {})
    throw err
  }

  return { bytesWritten: data.length, modeApplied: isPosix }
}

function resolveSessionCwd(workingDirectory, session) {
  if (workingDirectory && session && typeof workingDirectory.get === 'function') {
    const dir = workingDirectory.get(session)
    if (typeof dir === 'string' && dir.length > 0) return dir
  }
  if (typeof session?.cwd === 'string' && session.cwd.length > 0) return session.cwd
  return process.cwd()
}

export async function executeSecretRender(
  args,
  { credentials, sandboxPolicy, fs: fsService, approval, workingDirectory, agent, session, callId, parentToken, signal },
) {
  if (!isPlainObject(args)) {
    throw new TypeError('invalid arguments: expected a JSON object')
  }

  const hasTemplatePath = typeof args.templatePath === 'string' && args.templatePath.trim().length > 0
  const hasInlineTemplate = typeof args.template === 'string'
  if (hasTemplatePath === hasInlineTemplate) {
    throw new TypeError('invalid arguments: provide exactly one of templatePath or template')
  }
  if (typeof args.outputPath !== 'string' || args.outputPath.trim().length === 0) {
    throw new TypeError('invalid arguments: outputPath must be a non-empty string')
  }

  const modeStr = args.mode ?? '0600'
  if (!ALLOWED_FILE_MODES.has(modeStr)) {
    throw new TypeError('invalid arguments: mode must be one of "0600", "0640", or "0400"')
  }
  const modeNum = Number.parseInt(modeStr, 8)
  const overwrite = args.overwrite === undefined ? true : Boolean(args.overwrite)

  const baseCwd = resolveSessionCwd(workingDirectory, session)
  const resolvedOutput = path.resolve(baseCwd, args.outputPath)

  const { enforced, policy } = await resolveSandboxForRender({
    sandboxPolicy,
    fsSandboxMode: fsService?.sandboxMode,
    session,
    parentToken,
    requestedMode: args.sandbox_permissions,
    justification: args.justification,
    approval,
    agent,
    callId,
    signal,
  })

  if (enforced) {
    await assertPathWritableInSandbox(resolvedOutput, policy, Boolean(approval))
  }

  let templateSource
  if (hasTemplatePath) {
    const resolvedTpl = path.resolve(baseCwd, args.templatePath)
    templateSource = await fs.readFile(resolvedTpl, 'utf8')
  } else {
    templateSource = args.template
  }

  const parsed = parseTemplate(templateSource)
  const values = new Map()
  const missing = []
  for (const ref of parsed.refs) {
    const hit = await credentials.resolve(ref)
    if (!hit || typeof hit.value !== 'string' || hit.value.length === 0) {
      missing.push(ref)
    } else {
      values.set(ref, hit.value)
    }
  }
  if (missing.length > 0) {
    missing.sort()
    throw new Error(
      `Missing required credential(s): ${missing.join(', ')}. Use secret_request to ask the user to provide them.`,
    )
  }

  if (signal?.aborted) {
    const err = new Error('secret_render aborted')
    err.name = 'AbortError'
    err.code = 'ABORTED'
    throw err
  }

  const rendered = parsed.render(values)
  const { bytesWritten, modeApplied } = await writeFileAtomicSecret(resolvedOutput, rendered, {
    mode: modeNum,
    overwrite,
  })

  return {
    ok: true,
    outputPath: resolvedOutput,
    bytesWritten,
    mode: modeApplied ? modeStr : 'platform-default',
    refsUsed: parsed.refs,
  }
}
