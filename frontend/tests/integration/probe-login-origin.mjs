// Diagnose the actual running dashboard without credentials or login DB writes.
import { chromium } from '@playwright/test'
import { mkdir, writeFile } from 'node:fs/promises'
const port = Number(process.env.SOC_LOGIN_PORT || 5173)
if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 5432) throw Error('Explicit local frontend port required')
const browser = await chromium.launch({ channel: 'chrome', headless: true })
const report = []
try {
  for (const hostname of ['127.0.0.1', 'localhost']) {
    const context = await browser.newContext()
    const page = await context.newPage()
    try {
      const base = `http://${hostname}:${port}`
      await page.goto(base + '/ai-operations')
      await page.getByLabel('Analyst username').waitFor()
      const pending = page.waitForRequest(request => request.method() === 'POST' && new URL(request.url()).pathname === '/api/agent/session')
      const result = await page.evaluate(async () => {
        // Empty password is rejected before the persistent login-attempt table.
        const response = await fetch('/api/agent/session', { method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-Agent-Client': 'dashboard' },
          body: JSON.stringify({ username: 'origin-diagnostic', password: '' }) })
        const body = await response.json()
        return { status: response.status, code: body.error?.code, message: body.error?.message }
      })
      const request = await pending
      report.push({ page: base, browserOrigin: (await request.allHeaders()).origin, apiDestination: request.url(), ...result })
    } finally { await context.close() }
  }
} finally { await browser.close() }
await mkdir('../logs', { recursive: true })
await writeFile(`../logs/login-origin-${process.env.SOC_LOGIN_PHASE || 'probe'}.json`, JSON.stringify(report, null, 2))
console.log(JSON.stringify(report, null, 2))
