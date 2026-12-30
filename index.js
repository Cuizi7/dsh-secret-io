import { PLUGIN_ID } from './src/shared/protocol.js'
import { registerSecretRpc } from './src/host/rpc.js'
import { SecretIoService } from './src/host/service.js'
import {
  createSecretCheckTool,
  createSecretExecTool,
  createSecretRenderTool,
  createSecretRequestTool,
} from './src/host/tools.js'
import { validateConfig } from './src/host/validation.js'

export const name = PLUGIN_ID
export const inject = ['tools', 'credentials']

export function apply(ctx, rawConfig = {}) {
  const config = validateConfig(rawConfig)
  const service = new SecretIoService(ctx, config)

  ctx.effect(() => () => {
    service.dispose()
  }, 'dsh-secret-io: service')

  let disposeRender = null
  let lastRenderEscalation = null

  function syncRenderTool() {
    const allowRenderEscalation = Boolean(ctx.get('sandboxPolicy') || ctx.get('fs')?.sandboxMode !== undefined)
    if (disposeRender && lastRenderEscalation === allowRenderEscalation) return
    if (disposeRender) {
      disposeRender()
      disposeRender = null
    }
    lastRenderEscalation = allowRenderEscalation
    disposeRender = ctx.tools.register(
      createSecretRenderTool(service, { allowEscalation: allowRenderEscalation }),
    )
  }

  ctx.effect(() => {
    const disposeCheck = ctx.tools.register(createSecretCheckTool(service))
    const disposeRequest = ctx.tools.register(createSecretRequestTool(service))
    syncRenderTool()
    return () => {
      disposeCheck()
      disposeRequest()
      if (disposeRender) {
        disposeRender()
        disposeRender = null
      }
      lastRenderEscalation = null
    }
  }, 'dsh-secret-io: base-tools')

  ctx.inject(['sandboxPolicy'], (c) => {
    syncRenderTool()
    c.effect(() => () => syncRenderTool(), 'dsh-secret-io: render-sandbox-sync')
  })

  ctx.inject(['fs'], (c) => {
    syncRenderTool()
    c.effect(() => () => syncRenderTool(), 'dsh-secret-io: render-fs-sync')
  })

  ctx.inject(['connection'], (c) => {
    const disposeRpc = registerSecretRpc(c, service.pending, {
      credentials: c.credentials,
      config,
    })
    c.effect(() => disposeRpc, 'dsh-secret-io: rpc')
  })

  let disposeExec = null
  let lastExecKey = null

  function syncExecTool() {
    const shell = ctx.get('shell')
    if (!shell) {
      if (disposeExec) {
        disposeExec()
        disposeExec = null
      }
      lastExecKey = null
      return
    }
    const allowEscalation = shell.sandboxMode !== undefined
    const allowBackground = Boolean(ctx.get('jobs'))
    const nextKey = `${allowEscalation ? 1 : 0}:${allowBackground ? 1 : 0}`
    if (disposeExec && lastExecKey === nextKey) return
    if (disposeExec) {
      disposeExec()
      disposeExec = null
    }
    lastExecKey = nextKey
    disposeExec = ctx.tools.register(
      createSecretExecTool(service, { allowEscalation, allowBackground }),
    )
  }

  ctx.effect(() => () => {
    if (disposeExec) {
      disposeExec()
      disposeExec = null
    }
    lastExecKey = null
  }, 'dsh-secret-io: exec-tool-cleanup')

  ctx.inject(['shell'], (c) => {
    syncExecTool()
    c.effect(() => () => syncExecTool(), 'dsh-secret-io: exec-shell-sync')
  })

  ctx.inject(['jobs'], (c) => {
    syncExecTool()
    c.effect(() => () => syncExecTool(), 'dsh-secret-io: exec-jobs-sync')
  })
}
