import { RPC_CHANNEL, RPC_ENDPOINTS, RPC_PREFIX } from '../shared/protocol.js'
import { isPlainObject } from './validation.js'
import { PendingSecretError } from './pending.js'

function fail(code, message) {
  return {
    ok: false,
    error: { code, message, details: {} },
  }
}

export function registerSecretRpc(ctx, store, { credentials, config }) {
  const dispose = ctx.connection.rpc.intercept(
    RPC_CHANNEL,
    (endpoint) => typeof endpoint === 'string' && endpoint.startsWith(RPC_PREFIX),
    async (endpoint, payload, signal, peer) => {
      if (peer?.principal?.kind !== 'owner') {
        return fail('dsh-secret-io/forbidden', 'Owner access is required for secret I/O operations')
      }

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
    },
  )

  return dispose
}
