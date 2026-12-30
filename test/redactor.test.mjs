import test from 'node:test'
import assert from 'node:assert/strict'

import { createRedactor, REDACTED_MARKER } from '../src/host/redactor.js'

test('redacts raw, trimmed, base64, base64url, URI-encoded, and JSON-escaped variants', () => {
  const secret = 'tok/with+special="chars"&more\n'
  const redactor = createRedactor([{ ref: 'MY_SECRET', value: secret }])
  assert.deepEqual(redactor.shortRefs, [])

  const trimmed = secret.trim()
  const b64 = Buffer.from(secret, 'utf8').toString('base64')
  const b64Trimmed = Buffer.from(trimmed, 'utf8').toString('base64')
  const b64Url = Buffer.from(trimmed, 'utf8').toString('base64url')
  const uri = encodeURIComponent(trimmed)
  const jsonEscaped = JSON.stringify(secret).slice(1, -1)

  const sample = [
    `raw=${secret}`,
    `trimmed=${trimmed}`,
    `b64=${b64}`,
    `b64t=${b64Trimmed}`,
    `b64url=${b64Url}`,
    `uri=${uri}`,
    `json="${jsonEscaped}"`,
  ].join('\n')

  const out = redactor.redact(sample)
  assert.equal(out.count >= 7, true)
  for (const needle of [secret, trimmed, b64, b64Trimmed, b64Url, uri, jsonEscaped]) {
    assert.equal(out.text.includes(needle), false, `expected ${needle} to be redacted`)
  }
  assert.equal(out.text.includes(REDACTED_MARKER), true)
})

test('redacts multi-line PEM private keys (LF and CRLF) without blanking generic PEM headers', () => {
  const pem = [
    '-----BEGIN PRIVATE KEY-----',
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC1234567890',
    'abcdefGHIJKLMNOpqrstuvwxyz0123456789+/==SECRETBODYLINE2',
    '-----END PRIVATE KEY-----',
  ].join('\n')

  const redactor = createRedactor([{ ref: 'TLS_KEY', value: pem }])

  const lfOut = redactor.redact(`full:\n${pem}\npartial: MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC1234567890`)
  assert.equal(lfOut.text.includes('MIIEvQIBADAN'), false)
  assert.equal(lfOut.text.includes('SECRETBODYLINE2'), false)

  const crlfOut = redactor.redact(pem.replace(/\n/g, '\r\n'))
  assert.equal(crlfOut.text.includes('MIIEvQIBADAN'), false)
  assert.equal(crlfOut.text.includes('SECRETBODYLINE2'), false)

  const headerOnly = redactor.redact('Using -----BEGIN PRIVATE KEY----- format')
  assert.equal(headerOnly.text, 'Using -----BEGIN PRIVATE KEY----- format')
  assert.equal(headerOnly.count, 0)
})

test('handles regex metacharacters, dollar replacement tokens, and overlapping secrets longest-first', () => {
  const metaSecret = 'a$1b$&c.*+?()[]^\\'
  const shortOverlap = 'secret123'
  const longOverlap = 'secret123456'
  const redactor = createRedactor([
    { ref: 'META', value: metaSecret },
    { ref: 'SHORT', value: shortOverlap },
    { ref: 'LONG', value: longOverlap },
  ])

  const input = `meta=${metaSecret} long=${longOverlap} short=${shortOverlap}`
  const out = redactor.redact(input)
  assert.equal(out.text, 'meta=[REDACTED] long=[REDACTED] short=[REDACTED]')
  assert.equal(out.count, 3)
})

test('skips secrets shorter than 4 chars and reports them in shortRefs', () => {
  const redactor = createRedactor([
    { ref: 'TINY', value: '123' },
    { ref: 'OK', value: 'abcd' },
  ])
  assert.deepEqual(redactor.shortRefs, ['TINY'])
  const out = redactor.redact('code 123 and token abcd')
  assert.equal(out.text, 'code 123 and token [REDACTED]')
  assert.equal(out.count, 1)
})

test('streaming redactor catches secrets split across chunk boundaries and overlapping prefixes', () => {
  const redactor = createRedactor([
    { ref: 'SHORT', value: 'secret' },
    { ref: 'LONG', value: 'secret123456' },
  ])

  // Split overlapping secret across two chunks so naive per-chunk redaction would leak "123456"
  const s1 = redactor.createStream()
  let out1 = ''
  out1 += s1.push('hello secret123')
  out1 += s1.push('456 world')
  out1 += s1.flush()
  assert.equal(out1, 'hello [REDACTED] world')

  // Extreme 1-char-at-a-time streaming must still redact completely
  const s2 = redactor.createStream()
  const input = 'prefix=secret123456;short=secret;tail'
  let out2 = ''
  for (const ch of input) {
    out2 += s2.push(ch)
  }
  out2 += s2.flush()
  assert.equal(out2, 'prefix=[REDACTED];short=[REDACTED];tail')

  // Single-line secrets flush complete lines on newline without waiting for buffer fill
  const s3 = redactor.createStream()
  const line = s3.push('progress 1/100\n')
  assert.equal(line, 'progress 1/100\n')
  const line2 = s3.push('key=secret123456\n')
  assert.equal(line2, 'key=[REDACTED]\n')
  assert.equal(s3.flush(), '')
})

test('streaming redactor handles multi-line PEM secrets across chunk boundaries', () => {
  const pem = [
    '-----BEGIN PRIVATE KEY-----',
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC1234567890',
    'abcdefGHIJKLMNOpqrstuvwxyz0123456789+/==SECRETBODYLINE2',
    '-----END PRIVATE KEY-----',
  ].join('\n')
  const redactor = createRedactor([{ ref: 'TLS_KEY', value: pem }])
  const stream = redactor.createStream()

  const payload = `before\n${pem}\nafter\n`
  let out = ''
  for (let i = 0; i < payload.length; i += 17) {
    out += stream.push(payload.slice(i, i + 17))
  }
  out += stream.flush()
  assert.equal(out.includes('MIIEvQIBADAN'), false)
  assert.equal(out.includes('SECRETBODYLINE2'), false)
  assert.equal(out.includes(REDACTED_MARKER), true)
  assert.equal(out.startsWith('before\n'), true)
  assert.equal(out.endsWith('\nafter\n'), true)
})
