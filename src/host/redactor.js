export const REDACTED_MARKER = '[REDACTED]'

const MIN_SECRET_LENGTH = 4
const MIN_MULTILINE_BODY_LENGTH = 12
const PEM_BOUNDARY_RE = /^-----+(?:BEGIN|END)\b.*-----+$/

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function addToken(set, candidate, minLen = MIN_SECRET_LENGTH) {
  if (typeof candidate !== 'string' || candidate.length < minLen) return
  if (candidate === REDACTED_MARKER) return
  set.add(candidate)
}

function collectVariants(set, value) {
  const candidates = new Set([value])
  const trimmed = value.trim()
  if (trimmed.length >= MIN_SECRET_LENGTH) {
    candidates.add(trimmed)
  }
  if (value.includes('\n')) {
    candidates.add(value.replace(/\r?\n/g, '\r\n'))
    candidates.add(value.replace(/\r\n/g, '\n'))
  }

  for (const base of candidates) {
    addToken(set, base)
    const buf = Buffer.from(base, 'utf8')
    addToken(set, buf.toString('base64'))
    addToken(set, buf.toString('base64url'))
    try {
      addToken(set, encodeURIComponent(base))
    } catch {
      // Ignore unpaired surrogates
    }
    try {
      const jsonEscaped = JSON.stringify(base).slice(1, -1)
      addToken(set, jsonEscaped)
    } catch {
      // Ignore serialization failure
    }
  }

  if (value.includes('\n') || value.includes('\r')) {
    for (const rawLine of value.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (line.length < MIN_MULTILINE_BODY_LENGTH) continue
      if (PEM_BOUNDARY_RE.test(line)) continue
      addToken(set, rawLine, MIN_MULTILINE_BODY_LENGTH)
      addToken(set, line, MIN_MULTILINE_BODY_LENGTH)
    }
  }
}

export function createRedactor(entries) {
  const tokens = new Set()
  const shortRefs = []

  for (const entry of entries) {
    if (!entry || typeof entry.value !== 'string') continue
    if (entry.value.length < MIN_SECRET_LENGTH) {
      if (typeof entry.ref === 'string') shortRefs.push(entry.ref)
      continue
    }
    collectVariants(tokens, entry.value)
  }

  const ordered = [...tokens].sort((a, b) => b.length - a.length)
  const pattern = ordered.length > 0 ? new RegExp(ordered.map(escapeRegex).join('|'), 'g') : null

  return {
    shortRefs,
    redact(input) {
      const str = typeof input === 'string' ? input : String(input ?? '')
      if (!pattern || str.length === 0) {
        return { text: str, count: 0 }
      }
      let count = 0
      const text = str.replace(pattern, () => {
        count += 1
        return REDACTED_MARKER
      })
      return { text, count }
    },
  }
}
