import { DEFAULTS } from '../shared/protocol.js'

const REF_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/

const EXEC_FORBIDDEN_EXACT = new Set([
  'PATH',
  'HOME',
  'SHELL',
  'USER',
  'NODE_OPTIONS',
  'BASH_ENV',
  'ENV',
  'IFS',
])

const EXEC_FORBIDDEN_PREFIXES = ['DSH_', 'LD_', 'DYLD_']

export function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function isValidRefName(value) {
  return typeof value === 'string' && REF_NAME_RE.test(value)
}

export function assertValidRefName(value, label = 'ref') {
  if (!isValidRefName(value)) {
    throw new TypeError(
      `Invalid ${label}: expected a POSIX environment identifier matching /^[A-Za-z_][A-Za-z0-9_]{0,127}$/`,
    )
  }
  return value
}

export function assertExecSafeEnvName(ref) {
  assertValidRefName(ref, 'ref')
  if (EXEC_FORBIDDEN_EXACT.has(ref)) {
    throw new TypeError(`Reserved environment variable "${ref}" is not allowed in secret_exec`)
  }
  for (const prefix of EXEC_FORBIDDEN_PREFIXES) {
    if (ref.startsWith(prefix)) {
      throw new TypeError(`Reserved environment variable "${ref}" (${prefix}*) is not allowed in secret_exec`)
    }
  }
}

export function validateRefList(refs, { max = DEFAULTS.maxExecRefs, allowEmpty = false, checkExecDenylist = false } = {}) {
  if (!Array.isArray(refs)) {
    throw new TypeError('refs must be an array of credential reference names')
  }
  if (!allowEmpty && refs.length === 0) {
    throw new TypeError('refs must be a non-empty array')
  }
  const seen = new Set()
  const result = []
  for (const raw of refs) {
    const ref = assertValidRefName(raw, 'ref')
    if (checkExecDenylist) assertExecSafeEnvName(ref)
    if (!seen.has(ref)) {
      seen.add(ref)
      result.push(ref)
    }
  }
  if (result.length > max) {
    throw new RangeError(`refs may contain at most ${max} unique entries`)
  }
  return result
}

export function validateRequestArgs(args, maxFields = DEFAULTS.maxFieldsPerRequest) {
  if (!isPlainObject(args)) {
    throw new TypeError('secret_request arguments must be a JSON object')
  }
  if (typeof args.reason !== 'string' || args.reason.trim().length === 0) {
    throw new TypeError('reason must be a non-empty string')
  }
  if (args.reason.length > 1000) {
    throw new RangeError('reason may be at most 1000 characters')
  }
  if (!Array.isArray(args.fields) || args.fields.length === 0) {
    throw new TypeError('fields must be a non-empty array')
  }
  if (args.fields.length > maxFields) {
    throw new RangeError(`fields may contain at most ${maxFields} entries`)
  }

  const seen = new Set()
  const fields = []
  for (const item of args.fields) {
    if (!isPlainObject(item)) {
      throw new TypeError('each field entry must be an object')
    }
    const ref = assertValidRefName(item.ref, 'field.ref')
    if (seen.has(ref)) {
      throw new TypeError(`duplicate credential reference "${ref}" in fields`)
    }
    seen.add(ref)

    const label =
      typeof item.label === 'string' && item.label.trim().length > 0 ? item.label.trim().slice(0, 120) : ref
    const description =
      typeof item.description === 'string' ? item.description.trim().slice(0, 500) : ''
    const multiline = item.multiline === undefined ? false : Boolean(item.multiline)
    const required = item.required === undefined ? true : Boolean(item.required)

    fields.push({ ref, label, description, multiline, required })
  }

  return {
    reason: args.reason.trim(),
    fields,
  }
}

export function validateSubmitPayload(payload, activeRequest, maxSecretBytes = DEFAULTS.maxSecretBytes) {
  if (!isPlainObject(payload)) {
    throw new TypeError('submit payload must be a JSON object')
  }
  if (!Array.isArray(payload.entries)) {
    throw new TypeError('submit payload must include an entries array')
  }

  const fieldMap = new Map(activeRequest.fields.map((f) => [f.ref, f]))
  const provided = new Map()

  for (const entry of payload.entries) {
    if (!isPlainObject(entry)) {
      throw new TypeError('each submit entry must be an object')
    }
    const ref = assertValidRefName(entry.ref, 'entry.ref')
    const field = fieldMap.get(ref)
    if (!field) {
      throw new TypeError(`unknown field reference "${ref}"`)
    }
    if (provided.has(ref)) {
      throw new TypeError(`duplicate submit entry for "${ref}"`)
    }
    const { action } = entry
    if (action !== 'set' && action !== 'keep' && action !== 'skip') {
      throw new TypeError(`invalid submit action for "${ref}"`)
    }

    if (action === 'set') {
      if (field.existing?.writable === false) {
        throw new Error(`credential "${ref}" is not writable in the active credential store`)
      }
      if (typeof entry.value !== 'string' || entry.value.length === 0) {
        throw new TypeError(`secret value for "${ref}" must be a non-empty string`)
      }
      const byteLen = Buffer.byteLength(entry.value, 'utf8')
      if (byteLen > maxSecretBytes) {
        throw new RangeError(`secret value for "${ref}" exceeds maximum size limit of ${maxSecretBytes} bytes`)
      }
      provided.set(ref, { ref, action: 'set', value: entry.value })
    } else if (action === 'keep') {
      if (!field.existing?.configured) {
        throw new Error(`cannot keep "${ref}" because it is not currently configured`)
      }
      provided.set(ref, { ref, action: 'keep' })
    } else {
      if (field.required) {
        throw new Error(`cannot skip required credential "${ref}"`)
      }
      provided.set(ref, { ref, action: 'skip' })
    }
  }

  const ordered = []
  for (const field of activeRequest.fields) {
    const entry = provided.get(field.ref)
    if (!entry) {
      throw new TypeError(`missing submit entry for "${field.ref}"`)
    }
    ordered.push(entry)
  }
  return ordered
}

function validateIntOption(value, fallback, name, min, max) {
  if (value === undefined) return fallback
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`dsh-secret-io: ${name} must be an integer between ${min} and ${max}`)
  }
  return value
}

export function validateConfig(config = {}) {
  if (config !== undefined && !isPlainObject(config)) {
    throw new TypeError('dsh-secret-io: config must be an object')
  }
  const c = config ?? {}
  return {
    watchHoldMs: validateIntOption(c.watchHoldMs, DEFAULTS.watchHoldMs, 'watchHoldMs', 1000, 120_000),
    maxFieldsPerRequest: validateIntOption(
      c.maxFieldsPerRequest,
      DEFAULTS.maxFieldsPerRequest,
      'maxFieldsPerRequest',
      1,
      20,
    ),
    maxExecRefs: validateIntOption(c.maxExecRefs, DEFAULTS.maxExecRefs, 'maxExecRefs', 1, 64),
    maxSecretBytes: validateIntOption(
      c.maxSecretBytes,
      DEFAULTS.maxSecretBytes,
      'maxSecretBytes',
      1024,
      1_048_576,
    ),
  }
}
