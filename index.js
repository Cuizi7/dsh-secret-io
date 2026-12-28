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

  ctx.inject(['shell'], (c) => {
    const allowExecEscalation = c.shell?.sandboxMode !== undefined
    const disposeExec = c.tools.register(
      createSecretExecTool(service, { allowEscalation: allowExecEscalation }),
    )
    c.effect(() => disposeExec, 'dsh-secret-io: exec-tool')
  })
}
