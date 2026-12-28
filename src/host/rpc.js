import { DEFAULTS, RPC_CHANNEL, RPC_ENDPOINTS } from '../shared/protocol.js'
import { isPlainObject } from './validation.js'
import { PendingSecretError } from './pending.js'

const SMALL_BODY_CAP_BYTES = 4096

function fail(code, message) {
  return {
    ok: false,
    error: { code, message, details: {} },
  }
}

function securityHeaders() {
  return {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  }
}

function statusErrorResponse(status, code, message) {
  return new Response(
    JSON.stringify({
      type: 'server-response',
      rpcId: 'invalid-request',
      result: fail(code, message),
    }),
    { status, headers: securityHeaders() },
  )
}

function jsonRpcResponse(rpcId, result) {
  return new Response(
    JSON.stringify({
      type: 'server-response',
      rpcId: typeof rpcId === 'string' && rpcId.length > 0 ? rpcId : 'invalid-request',
      result,
    }),
    {
      status: 200,
      headers: securityHeaders(),
    },
  )
}

function maxBodyBytesFor(endpoint, config) {
  if (endpoint === RPC_ENDPOINTS.SUBMIT) {
    const fields = config?.maxFieldsPerRequest ?? DEFAULTS.maxFieldsPerRequest
    const perSecret = config?.maxSecretBytes ?? DEFAULTS.maxSecretBytes
    return fields * perSecret * 2 + 65_536
  }
  return SMALL_BODY_CAP_BYTES
}

async function readBoundedJson(request, maxBytes) {
  const ct = (request.headers.get('content-type') || '').split(';', 1)[0].trim().toLowerCase()
  if (ct !== 'application/json') {
    return { errorResponse: statusErrorResponse(415, 'dsh-secret-io/unsupported-media-type', 'Content-Type must be application/json') }
  }

  const contentLengthHeader = request.headers.get('content-length')
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10)
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { errorResponse: statusErrorResponse(413, 'dsh-secret-io/payload-too-large', 'Request payload exceeds maximum allowed size') }
    }
  }

  let buf
  try {
    buf = await request.arrayBuffer()
  } catch {
    return { errorResponse: jsonRpcResponse('invalid-request', fail('dsh-secret-io/bad-request', 'Failed to read request body')) }
  }

  if (buf.byteLength > maxBytes) {
    return { errorResponse: statusErrorResponse(413, 'dsh-secret-io/payload-too-large', 'Request payload exceeds maximum allowed size') }
  }

  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(buf)
    return { envelope: JSON.parse(text) }
  } catch {
    return { errorResponse: jsonRpcResponse('invalid-request', fail('dsh-secret-io/bad-request', 'Invalid JSON request envelope')) }
  }
}

export function registerSecretRpc(ctx, store, { credentials, config }) {
  async function dispatch(endpoint, payload, signal) {
    try {
      if (endpoint === RPC_ENDPOINTS.WATCH) {
        const sinceVersion =
          isPlainObject(payload) && typeof payload.sinceVersion === 'number' && Number.isInteger(payload.sinceVersion)
            ? payload.sinceVersion
            : undefined
        const snapshot = await store.waitForChange(sinceVersion, config.watchHoldMs, signal)
        return { ok: true, value: snapshot }
      }

      if (endpoint === RPC_ENDPOINTS.SUBMIT) {
        if (!isPlainObject(payload) || typeof payload.requestId !== 'string') {
          return fail('dsh-secret-io/bad-request', 'requestId is required')
        }
        const result = await store.submit(
          payload.requestId,
          payload.entries,
          (ref, value) => credentials.set(ref, value),
          (ref) => credentials.describe(ref),
          config.maxSecretBytes,
        )
        return { ok: true, value: result }
      }

      if (endpoint === RPC_ENDPOINTS.CANCEL) {
        if (!isPlainObject(payload) || typeof payload.requestId !== 'string') {
          return fail('dsh-secret-io/bad-request', 'requestId is required')
        }
        const cancelled = store.cancel(payload.requestId)
        if (!cancelled) {
          return fail('dsh-secret-io/not-found', 'Pending secret request not found or already settled')
        }
        return { ok: true, value: { cancelled: true } }
      }

      return fail('dsh-secret-io/not-found', `Unknown secret I/O endpoint "${endpoint}"`)
    } catch (err) {
      if (err instanceof PendingSecretError) {
        return fail(err.code, err.message)
      }
      if (err && (err.name === 'AbortError' || err.code === 'ABORTED')) {
        return fail('dsh-secret-io/cancelled', 'Operation cancelled')
      }
      return fail('dsh-secret-io/internal', 'Secret I/O operation failed')
    }
  }

  const endpoints = [RPC_ENDPOINTS.WATCH, RPC_ENDPOINTS.SUBMIT, RPC_ENDPOINTS.CANCEL]
  const disposers = endpoints.map((endpoint) =>
    ctx.connection.fetch.register({
      path: `${RPC_CHANNEL}/${endpoint}`,
      methods: ['POST'],
      requestBody: 'buffered',
      async fetch(request) {
        const { envelope, errorResponse } = await readBoundedJson(request, maxBodyBytesFor(endpoint, config))
        if (errorResponse) return errorResponse
        if (
          !isPlainObject(envelope) ||
          envelope.type !== 'client-request' ||
          typeof envelope.rpcId !== 'string' ||
          envelope.method !== endpoint
        ) {
          return jsonRpcResponse(
            envelope?.rpcId,
            fail('dsh-secret-io/bad-request', 'Malformed Connection RPC request envelope'),
          )
        }
        const result = await dispatch(endpoint, envelope.payload, request.signal)
        return jsonRpcResponse(envelope.rpcId, result)
      },
    }),
  )

  return async () => {
    await Promise.all(disposers.map((d) => Promise.resolve(d())))
  }
}
