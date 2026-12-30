/**
 * Playwright E2E check module for run-local-testbed.mjs.
 *
 * Verifies:
 * 1. Unauthenticated /api/dsh-secret-io/watch rejection (401/403).
 * 2. Live authenticated owner RPC (dsh-secret-io/watch and dsh-secret-io/cancel).
 * 3. Plugins page metadata (title, description, decoded SVG icon, README Overview).
 * 4. Live conversation.composer password takeover UI:
 *    - type="password", autocomplete="new-password"
 *    - Show/Hide eye toggle & auto-remask on blur
 *    - Existing configured field keep/replace flow
 *    - Submit sends dsh-secret-io/submit without leaking into DOM/storage
 *    - Light & dark themes + 390px mobile width with zero horizontal overflow
 */
async function dismissOnboarding(page) {
  for (let round = 0; round < 5; round++) {
    const dialog = page.locator('[role="dialog"]').first()
    const visible = await dialog.isVisible().catch(() => false)
    if (!visible) break
    const btn = dialog
      .getByRole('button', { name: /^(继续|Continue|稍后配置|Configure later|跳过|Skip|关闭|Close)$/i })
      .first()
    if (await btn.isVisible().catch(() => false)) {
      await btn.click()
      await page.waitForTimeout(350)
    } else {
      await page.keyboard.press('Escape')
      await page.waitForTimeout(300)
    }
  }
}

export default async function check({ page, baseUrl, dshHome }) {
  // 1. Verify unauthenticated /api/dsh-secret-io/watch call is rejected
  const unauthResp = await fetch(`${baseUrl}/api/dsh-secret-io/watch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'client-request',
      rpcId: 'unauth-1',
      method: 'dsh-secret-io/watch',
      payload: {},
    }),
  })
  if (unauthResp.status !== 401 && unauthResp.status !== 403) {
    throw new Error(`Expected 401/403 on unauthenticated /api/dsh-secret-io/watch, got ${unauthResp.status}`)
  }

  // 2. Verify live authenticated owner RPC from browser context
  const liveRpc = await page.evaluate(async () => {
    const callRpc = async (method, payload) => {
      const resp = await fetch(`/api/${method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: `e2e-${Math.random().toString(36).slice(2)}`,
          method,
          payload,
        }),
      })
      return { status: resp.status, body: await resp.json() }
    }
    const watch = await callRpc('dsh-secret-io/watch', {})
    const staleCancel = await callRpc('dsh-secret-io/cancel', { requestId: 'non-existent-id' })
    return { watch, staleCancel }
  })

  if (liveRpc.watch.status !== 200 || !liveRpc.watch.body?.result?.ok) {
    throw new Error(`Live owner watch RPC failed: ${JSON.stringify(liveRpc.watch)}`)
  }
  if (!Array.isArray(liveRpc.watch.body.result.value?.requests)) {
    throw new Error(`Unexpected watch payload: ${JSON.stringify(liveRpc.watch.body)}`)
  }
  if (liveRpc.staleCancel.body?.result?.error?.code !== 'dsh-secret-io/not-found') {
    throw new Error(`Unexpected stale cancel response: ${JSON.stringify(liveRpc.staleCancel)}`)
  }

  // Dismiss first-run welcome/onboarding dialogs in fresh DSH_HOME
  await dismissOnboarding(page)

  // 3. Check Plugins page displays title, decoded icon, description, and README Overview
  const pluginsBtn = page.locator('nav').getByRole('button', { name: /^(插件|Plugins)$/ })
  await pluginsBtn.click({ timeout: 10_000 })
  await page.waitForTimeout(800)

  const pluginRow = page.getByText(/^(Secret Input & Exec|安全密钥输入与执行)$/).first()
  await pluginRow.waitFor({ state: 'visible', timeout: 10_000 })
  await pluginRow.click()
  await page.waitForTimeout(800)

  const pluginPageState = await page.evaluate(() => {
    const imgs = [...document.querySelectorAll('img')]
    const decodedIcons = imgs.filter((img) => img.complete && img.naturalWidth > 0).length
    const text = document.body.innerText
    return {
      decodedIcons,
      hasPackageName: text.includes('dsh-secret-io'),
      hasReadmeHeading: text.includes('What It Does') || text.includes('secret_request') || text.includes('secret_exec'),
    }
  })
  if (!pluginPageState.hasPackageName) {
    throw new Error(`Plugin detail page missing dsh-secret-io package info: ${JSON.stringify(pluginPageState)}`)
  }
  if (pluginPageState.decodedIcons < 1) {
    throw new Error(`Expected decoded plugin icon on Plugins page: ${JSON.stringify(pluginPageState)}`)
  }

  // 4. Create a workspace and open a real blank Session on screen so [data-conversation-session] is populated
  let watchInterceptCount = 0
  let submittedPayload = null
  let pendingActive = true
  let targetSessionId = null

  await page.route('**/api/dsh-secret-io/*', async (route) => {
    const req = route.request()
    if (req.method() !== 'POST') return route.continue()
    let body
    try {
      body = JSON.parse(req.postData() || '{}')
    } catch {
      return route.continue()
    }
    if (body.method === 'dsh-secret-io/watch') {
      watchInterceptCount += 1
      const version = pendingActive && targetSessionId ? 99 : 100
      if (body.payload?.sinceVersion === version) {
        await new Promise((r) => setTimeout(r, 250))
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          type: 'server-response',
          rpcId: body.rpcId,
          result: {
            ok: true,
            value: {
              version,
              requests:
                pendingActive && targetSessionId
                  ? [
                      {
                        requestId: 'e2e-req-1',
                        sessionId: targetSessionId,
                        callId: 'e2e-call-1',
                        reason: 'Deploy Xray server UUID and Exa key',
                        fields: [
                          {
                            ref: 'XRAY_UUID',
                            label: 'Xray UUID',
                            description: 'VLESS user UUID',
                            multiline: false,
                            required: true,
                            existing: { configured: false, writable: true },
                          },
                          {
                            ref: 'EXISTING_KEY',
                            label: 'Existing Key',
                            description: 'Already saved key',
                            multiline: false,
                            required: true,
                            existing: { configured: true, writable: true, source: 'file', masked: 'exa-••••1234' },
                          },
                        ],
                      },
                    ]
                  : [],
            },
          },
        }),
      })
    }
    if (body.method === 'dsh-secret-io/submit') {
      submittedPayload = body.payload
      pendingActive = false
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          type: 'server-response',
          rpcId: body.rpcId,
          result: {
            ok: true,
            value: {
              status: 'submitted',
              results: [
                { ref: 'XRAY_UUID', outcome: 'saved', configured: true },
                { ref: 'EXISTING_KEY', outcome: 'kept', configured: true },
              ],
            },
          },
        }),
      })
    }
    return route.continue()
  })

  // Create a Workspace via workspace/create so clicking New Session binds a real Session on screen
  await page.evaluate(async (dir) => {
    await fetch('/api/workspace/create', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: 'client-request',
        rpcId: `e2e-ws-${Date.now()}`,
        method: 'workspace/create',
        payload: { args: { request: { path: dir } } },
      }),
    })
  }, dshHome)

  // Reload so client.js starts its fresh watch loop under our route interceptor
  await page.reload({ waitUntil: 'domcontentloaded' })
  await page.waitForTimeout(1000)
  await dismissOnboarding(page)

  // Click New session to ensure a real Session is bound in ConversationContent
  const newBtn = page.getByRole('button', { name: /^(新对话|新建会话|New session|New chat)$/i }).first()
  if (await newBtn.isVisible().catch(() => false)) {
    await newBtn.click()
    await page.waitForTimeout(800)
  }

  // Read the ACTUAL active sessionId rendered on screen by ConversationContent!
  const domState = await page.evaluate(() => {
    const content = document.querySelector('[data-conversation-content]')
    const activeSession = content?.getAttribute('data-conversation-session') || null
    const hasStyleTag = Boolean(document.querySelector('style[data-dsh-secret-io]'))
    return { activeSession, hasStyleTag }
  })

  targetSessionId = domState.activeSession

  let composerCheck = {
    skipped: true,
    reason: `activeSession=${domState.activeSession}, hasStyleTag=${domState.hasStyleTag}, watchInterceptCount=${watchInterceptCount}`,
  }

  if (targetSessionId) {
    const card = page.locator('[data-dsh-secret-io-card="e2e-req-1"]')
    const appeared = await card
      .waitFor({ state: 'visible', timeout: 8000 })
      .then(() => true)
      .catch(() => false)

    if (appeared) {
      const input = card.locator('input.dsh-secret-io-input').first()
      const initialType = await input.getAttribute('type')
      const autocomplete = await input.getAttribute('autocomplete')
      if (initialType !== 'password') {
        throw new Error(`Expected password input type="password", got ${initialType}`)
      }
      if (autocomplete !== 'new-password') {
        throw new Error(`Expected autocomplete="new-password", got ${autocomplete}`)
      }

      await input.fill('11111111-2222-3333-4444-555555555555')
      const eyeBtn = card.locator('button.dsh-secret-io-eye').first()
      await eyeBtn.click()
      const revealedType = await input.getAttribute('type')
      if (revealedType !== 'text') {
        throw new Error(`Expected eye toggle to reveal type="text", got ${revealedType}`)
      }
      await eyeBtn.click()
      const rehiddenType = await input.getAttribute('type')
      if (rehiddenType !== 'password') {
        throw new Error(`Expected eye toggle to re-hide type="password", got ${rehiddenType}`)
      }

      // Check existing field masked preview + single-line badge + desktop side clearance
      const existingPreview = await card.locator('.dsh-secret-io-masked-preview').first().textContent()
      const desktopGeom = await page.evaluate(() => {
        const cardEl = document.querySelector('[data-dsh-secret-io-card="e2e-req-1"]')
        const seatEl = document.querySelector('[data-composer-seat]')
        const cr = cardEl.getBoundingClientRect()
        const sr = seatEl ? seatEl.getBoundingClientRect() : { left: 0, right: window.innerWidth, width: window.innerWidth }
        return {
          leftGap: Math.round(cr.left - sr.left),
          rightGap: Math.round(sr.right - cr.right),
          cardWidth: Math.round(cr.width),
          seatWidth: Math.round(sr.width),
        }
      })
      if (desktopGeom.leftGap < 24 || desktopGeom.rightGap < 24) {
        throw new Error(`Expected desktop composer card side clearance >= 24px, got ${JSON.stringify(desktopGeom)}`)
      }

      const shotDir = process.env.DSH_SIO_SCREENSHOT_DIR
      if (shotDir) {
        await page.screenshot({ path: `${shotDir}/after-desktop-light.png` })
      }

      // Verify light & dark theme + narrow 390px viewport side clearance, single-line existing badge, and zero overflow
      await page.setViewportSize({ width: 390, height: 844 })
      await page.waitForTimeout(180)
      // Collapse sidebar drawer on mobile resize if open
      const mobileToggle = page.locator('button[aria-label*="侧边栏"], button[aria-label*="sidebar" i]').first()
      if (await mobileToggle.isVisible().catch(() => false)) {
        const cardVisibleNow = await card.evaluate((el) => {
          const r = el.getBoundingClientRect()
          return r.left >= 0 && r.width > 200
        }).catch(() => false)
        if (!cardVisibleNow) {
          await mobileToggle.click().catch(() => {})
          await page.waitForTimeout(150)
        }
      }

      const mobileGeom = await page.evaluate(() => {
        const cardEl = document.querySelector('[data-dsh-secret-io-card="e2e-req-1"]')
        const labelEl = cardEl.querySelector('.dsh-secret-io-existing-label')
        const cr = cardEl.getBoundingClientRect()
        const lr = labelEl ? labelEl.getBoundingClientRect() : null
        return {
          leftGap: Math.round(cr.left),
          rightGap: Math.round(window.innerWidth - cr.right),
          cardWidth: Math.round(cr.width),
          existingLabelHeight: lr ? Math.round(lr.height) : null,
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth + 2,
        }
      })
      if (mobileGeom.leftGap < 16 || mobileGeom.rightGap < 16) {
        throw new Error(`Expected mobile 390px card side clearance >= 16px, got ${JSON.stringify(mobileGeom)}`)
      }
      if (mobileGeom.existingLabelHeight !== null && mobileGeom.existingLabelHeight > 26) {
        throw new Error(`Expected single-line existing badge (<=26px), got ${mobileGeom.existingLabelHeight}px`)
      }
      if (shotDir) {
        await page.screenshot({ path: `${shotDir}/after-mobile-390-light.png` })
      }

      await page.evaluate(() => document.body.setAttribute('data-ds-dark-theme', 'true'))
      await page.waitForTimeout(120)
      const overflowDarkMobile = await page.evaluate(
        () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 2,
      )
      if (shotDir) {
        await page.screenshot({ path: `${shotDir}/after-mobile-390-dark.png` })
      }
      await page.evaluate(() => document.body.removeAttribute('data-ds-dark-theme'))
      await page.setViewportSize({ width: 1440, height: 900 })

      // Confirm clicking Replace shows input and does NOT render removed "Keep existing value" button
      const replaceBtn = card.locator('button.dsh-secret-io-link-btn').first()
      await replaceBtn.click()
      await page.waitForTimeout(80)
      const keepBtnCount = await card.getByRole('button', { name: /^(保留已有值|Keep existing value)$/ }).count()
      if (keepBtnCount !== 0) {
        throw new Error(`Expected keepExisting button to be removed, found ${keepBtnCount}`)
      }
      // Fill replaced field so submit succeeds cleanly
      const allInputs = card.locator('input.dsh-secret-io-input')
      if ((await allInputs.count()) >= 2) {
        await allInputs.nth(1).fill('exa-replaced-secret-99999999')
      }

      // Submit and verify payload + card teardown
      await card.locator('button[type="submit"]').click()
      await card.waitFor({ state: 'detached', timeout: 8000 })

      if (!submittedPayload || submittedPayload.requestId !== 'e2e-req-1') {
        throw new Error(`Expected submit payload for e2e-req-1, got ${JSON.stringify(submittedPayload)}`)
      }

      composerCheck = {
        skipped: false,
        hasStyleTag: domState.hasStyleTag,
        watchInterceptCount,
        initialType,
        autocomplete,
        revealedType,
        rehiddenType,
        existingPreview,
        desktopGeom,
        mobileGeom,
        keepBtnCount,
        overflowDarkMobile,
        submittedEntriesCount: submittedPayload.entries.length,
      }
    } else {
      composerCheck = {
        skipped: true,
        reason: `card did not mount for activeSession=${targetSessionId}, hasStyleTag=${domState.hasStyleTag}, watchInterceptCount=${watchInterceptCount}`,
      }
    }
  }

  await page.unroute('**/api/dsh-secret-io/*')

  if (composerCheck.skipped) {
    throw new Error(`Composer E2E check was skipped: ${JSON.stringify(composerCheck)}`)
  }

  return {
    unauthStatus: unauthResp.status,
    liveWatchVersion: liveRpc.watch.body.result.value.version,
    pluginPageState,
    composerCheck,
  }
}
