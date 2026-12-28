import { randomUUID } from 'node:crypto'
import { DEFAULTS } from '../shared/protocol.js'
import { validateSubmitPayload } from './validation.js'

function createAbortError(message = 'Secret request was aborted') {
  const err = new Error(message)
  err.name = 'AbortError'
  err.code = 'ABORTED'
  return err
}

export class PendingSecretError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'PendingSecretError'
    this.code = code
  }
}

export class PendingSecretStore {
  #version = 1
  #disposed = false
  /** @type {Map<string, Array<object>>} sessionId -> FIFO queue of records */
  #queues = new Map()
  /** @type {Map<string, object>} requestId -> record */
  #byId = new Map()
  /** @type {Set<() => void>} */
  #waiters = new Set()

  get version() {
    return this.#version
  }

  #notify() {
    this.#version += 1
    const list = [...this.#waiters]
    this.#waiters.clear()
    for (const wake of list) wake()
  }

  #publicView(record) {
    return {
      requestId: record.requestId,
      sessionId: record.sessionId,
      callId: record.callId,
      reason: record.reason,
      createdAt: record.createdAt,
      fields: record.fields.map((f) => ({
        ref: f.ref,
        label: f.label,
        description: f.description,
        multiline: f.multiline,
        required: f.required,
        existing: {
          configured: Boolean(f.existing?.configured),
          writable: f.existing?.writable !== false,
          ...(typeof f.existing?.source === 'string' ? { source: f.existing.source } : {}),
          ...(typeof f.existing?.masked === 'string' ? { masked: f.existing.masked } : {}),
        },
      })),
    }
  }

  listActiveHeads() {
    const out = []
    for (const queue of this.#queues.values()) {
      if (queue.length > 0) {
        out.push(this.#publicView(queue[0]))
      }
    }
    return out
  }

  #removeRecord(record) {
    if (!this.#byId.has(record.requestId)) return false
    this.#byId.delete(record.requestId)
    record.cleanupSignal?.()
    const queue = this.#queues.get(record.sessionId)
    if (queue) {
      const idx = queue.indexOf(record)
      if (idx !== -1) queue.splice(idx, 1)
      if (queue.length === 0) this.#queues.delete(record.sessionId)
    }
    return true
  }

  open({ sessionId, callId, reason, fields }, signal) {
    if (this.#disposed) {
      return Promise.reject(createAbortError('Secret store has been disposed'))
    }
    if (signal?.aborted) {
      return Promise.reject(createAbortError('Secret request was aborted before dispatch'))
    }

    const requestId = randomUUID()
    return new Promise((resolve, reject) => {
      const record = {
        requestId,
        sessionId,
        callId: callId ?? '',
        reason,
        fields,
        createdAt: Date.now(),
        inFlight: false,
        settled: false,
        resolve,
        reject,
        cleanupSignal: null,
      }

      if (signal) {
        const onAbort = () => {
          if (record.settled) return
          record.settled = true
          const queue = this.#queues.get(record.sessionId)
          const wasHead = queue?.[0] === record
          this.#removeRecord(record)
          if (wasHead) this.#notify()
          record.reject(createAbortError('Secret request was aborted'))
        }
        signal.addEventListener('abort', onAbort, { once: true })
        record.cleanupSignal = () => signal.removeEventListener('abort', onAbort)
      }

      this.#byId.set(requestId, record)
      let queue = this.#queues.get(sessionId)
      if (!queue) {
        queue = []
        this.#queues.set(sessionId, queue)
      }
      queue.push(record)
      if (queue.length === 1) {
        this.#notify()
      }
    })
  }

  waitForChange(sinceVersion, holdMs = DEFAULTS.watchHoldMs, signal) {
    const snapshot = () => ({
      version: this.#version,
      requests: this.listActiveHeads(),
    })

    if (this.#disposed || sinceVersion === undefined || sinceVersion !== this.#version) {
      return Promise.resolve(snapshot())
    }
    if (signal?.aborted) {
      return Promise.reject(createAbortError('Watch cancelled'))
    }

    return new Promise((resolve, reject) => {
      let done = false
      const finish = (fn) => {
        if (done) return
        done = true
        clearTimeout(timer)
        this.#waiters.delete(onWake)
        signal?.removeEventListener('abort', onAbort)
        fn()
      }
      const onWake = () => finish(() => resolve(snapshot()))
      const onAbort = () => finish(() => reject(createAbortError('Watch cancelled')))
      const timer = setTimeout(() => finish(() => resolve(snapshot())), holdMs)

      this.#waiters.add(onWake)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  async submit(
    requestId,
    entries,
    saveCredential,
    describeCredential,
    maxSecretBytes = DEFAULTS.maxSecretBytes,
  ) {
    if (typeof requestId !== 'string' || requestId.length === 0) {
      throw new PendingSecretError('dsh-secret-io/bad-request', 'requestId is required')
    }
    const record = this.#byId.get(requestId)
    if (!record || record.settled) {
      throw new PendingSecretError('dsh-secret-io/not-found', 'Pending secret request not found or already settled')
    }
    const queue = this.#queues.get(record.sessionId)
    if (!queue || queue[0] !== record) {
      throw new PendingSecretError('dsh-secret-io/not-active', 'Secret request is not the active head for its session')
    }
    if (record.inFlight) {
      throw new PendingSecretError('dsh-secret-io/conflict', 'Submission already in progress for this request')
    }

    let normalized
    try {
      normalized = validateSubmitPayload({ requestId, entries }, record, maxSecretBytes)
    } catch (err) {
      throw new PendingSecretError('dsh-secret-io/bad-request', err instanceof Error ? err.message : 'Invalid submit payload')
    }

    record.inFlight = true
    try {
      const results = []
      for (const item of normalized) {
        if (record.settled) {
          throw new PendingSecretError('dsh-secret-io/cancelled', 'Request was cancelled while saving')
        }
        if (item.action === 'set') {
          try {
            await saveCredential(item.ref, item.value)
          } catch {
            throw new PendingSecretError(
              'dsh-secret-io/save-failed',
              `Failed to save credential "${item.ref}" to the credential store`,
            )
          }
          if (record.settled) {
            throw new PendingSecretError('dsh-secret-io/cancelled', 'Request was cancelled while saving')
          }
          const info = await describeCredential(item.ref)
          results.push({
            ref: item.ref,
            outcome: 'saved',
            configured: Boolean(info?.configured),
          })
        } else if (item.action === 'keep') {
          const info = await describeCredential(item.ref)
          results.push({
            ref: item.ref,
            outcome: 'kept',
            configured: Boolean(info?.configured),
          })
        } else {
          const info = await describeCredential(item.ref)
          results.push({
            ref: item.ref,
            outcome: 'skipped',
            configured: Boolean(info?.configured),
          })
        }
      }

      if (record.settled) {
        throw new PendingSecretError('dsh-secret-io/not-found', 'Request was cancelled while saving')
      }

      const outcome = { status: 'submitted', results }
      record.settled = true
      this.#removeRecord(record)
      this.#notify()
      record.resolve(outcome)
      return outcome
    } finally {
      record.inFlight = false
    }
  }

  cancel(requestId) {
    if (typeof requestId !== 'string' || requestId.length === 0) return false
    const record = this.#byId.get(requestId)
    if (!record || record.settled) return false

    const queue = this.#queues.get(record.sessionId)
    const wasHead = queue?.[0] === record
    const outcome = {
      status: 'cancelled',
      results: record.fields.map((f) => ({
        ref: f.ref,
        outcome: 'cancelled',
        configured: Boolean(f.existing?.configured),
      })),
    }
    record.settled = true
    this.#removeRecord(record)
    if (wasHead) this.#notify()
    record.resolve(outcome)
    return true
  }

  dispose() {
    if (this.#disposed) return
    this.#disposed = true
    const remaining = [...this.#byId.values()]
    this.#queues.clear()
    this.#byId.clear()
    for (const record of remaining) {
      if (record.settled) continue
      record.settled = true
      record.cleanupSignal?.()
      record.reject(createAbortError('Secret store was disposed'))
    }
    this.#notify()
  }
}
