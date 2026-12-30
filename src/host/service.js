import { PendingSecretStore } from './pending.js'
import { executeSecretExec } from './exec.js'
import { executeSecretRender } from './render.js'
import { validateRefList, validateRequestArgs } from './validation.js'

export class SecretIoService {
  #ctx
  #config
  #pending
  #activeBgCancels

  constructor(ctx, config) {
    this.#ctx = ctx
    this.#config = config
    this.#pending = new PendingSecretStore()
    this.#activeBgCancels = new Set()
  }

  get pending() {
    return this.#pending
  }

  get config() {
    return this.#config
  }

  hasInteractiveUi() {
    return Boolean(this.#ctx.get('connection'))
  }

  async checkSecrets(args) {
    const refs = validateRefList(args?.refs, { max: this.#config.maxExecRefs, allowEmpty: false })
    const results = []
    for (const ref of refs) {
      const info = await this.#ctx.credentials.describe(ref)
      results.push({
        ref,
        configured: Boolean(info?.configured),
        ...(typeof info?.source === 'string' ? { source: info.source } : {}),
        writable: Boolean(info?.writable),
      })
    }
    return { results }
  }

  async requestSecrets(args, exec) {
    if (!this.hasInteractiveUi()) {
      throw new Error(
        'SECRET_UI_UNAVAILABLE: no interactive client connection is available to collect secrets. Do not ask the user to paste secrets in chat.',
      )
    }

    const agent = exec?.agent
    const session = agent?.session
    const origin = session?.origin ?? session?.header?.origin
    if (origin === 'subagent') {
      throw new Error(
        'Subagent sessions cannot request secrets directly from the user. Return the missing credential reference names to the parent session instead.',
      )
    }

    const sessionId = session?.id ?? agent?.id
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      throw new Error('SECRET_SESSION_REQUIRED: secret_request requires an active interactive session')
    }

    const { reason, fields } = validateRequestArgs(args, this.#config.maxFieldsPerRequest)
    const enrichedFields = []
    for (const field of fields) {
      const info = await this.#ctx.credentials.describe(field.ref)
      enrichedFields.push({
        ...field,
        existing: {
          configured: Boolean(info?.configured),
          writable: info?.writable !== false,
          ...(typeof info?.source === 'string' ? { source: info.source } : {}),
          ...(typeof info?.masked === 'string' ? { masked: info.masked } : {}),
        },
      })
    }

    return await this.#pending.open(
      {
        sessionId,
        callId: exec?.callId ?? '',
        reason,
        fields: enrichedFields,
      },
      exec?.signal,
    )
  }

  async renderTemplate(args, exec) {
    const agent = exec?.agent
    const session = agent?.session
    return await executeSecretRender(args, {
      credentials: this.#ctx.credentials,
      sandboxPolicy: this.#ctx.get('sandboxPolicy'),
      fs: this.#ctx.get('fs'),
      approval: this.#ctx.get('approval'),
      workingDirectory: this.#ctx.get('workingDirectory'),
      agent,
      session,
      callId: exec?.callId,
      parentToken: exec?.parent?.token,
      signal: exec?.signal,
    })
  }

  async execWithSecrets(args, exec) {
    const agent = exec?.agent
    const session = agent?.session
    const registerBackgroundCancel = (cancelFn) => {
      this.#activeBgCancels.add(cancelFn)
      return () => {
        this.#activeBgCancels.delete(cancelFn)
      }
    }
    return await executeSecretExec(args, {
      credentials: this.#ctx.credentials,
      shell: this.#ctx.get('shell'),
      jobs: this.#ctx.get('jobs'),
      sandboxPolicy: this.#ctx.get('sandboxPolicy'),
      approval: this.#ctx.get('approval'),
      shellEnv: this.#ctx.get('shellEnv'),
      workingDirectory: this.#ctx.get('workingDirectory'),
      agent,
      session,
      callId: exec?.callId,
      parentToken: exec?.parent?.token,
      signal: exec?.signal,
      exec,
      registerBackgroundCancel,
      maxExecRefs: this.#config.maxExecRefs,
    })
  }

  dispose() {
    for (const cancelFn of [...this.#activeBgCancels]) {
      try {
        cancelFn('dsh-secret-io plugin disposed')
      } catch {
        // Best-effort job cancellation
      }
    }
    this.#activeBgCancels.clear()
    this.#pending.dispose()
  }
}
