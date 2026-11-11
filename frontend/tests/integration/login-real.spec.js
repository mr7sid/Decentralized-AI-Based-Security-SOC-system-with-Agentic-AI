// Real browser, managed Vite proxy, Flask sessions and isolated PostgreSQL.
import { test, expect } from '@playwright/test'
const port = Number(process.env.SOC_FRONTEND_PORT)

for (const hostname of ['127.0.0.1', 'localhost']) {
  test(`actual dashboard login, session and CSRF through ${hostname}`, async ({ page }) => {
    const base = `http://${hostname}:${port}`
    await page.goto(base + '/ai-operations')
    await page.getByLabel('Analyst username').fill('integration-analyst')
    await page.getByLabel('Password', { exact: true }).fill(process.env.SOC_AGENT_TEST_PASSWORD)
    const pendingRequest = page.waitForRequest(req => req.method() === 'POST' && new URL(req.url()).pathname === '/api/agent/session')
    const pendingResponse = page.waitForResponse(res => res.request().method() === 'POST' && new URL(res.url()).pathname === '/api/agent/session')
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    const request = await pendingRequest, response = await pendingResponse
    expect((await request.allHeaders()).origin).toBe(base)
    expect(request.url()).toBe(base + '/api/agent/session')
    expect(response.status()).toBe(200)
    await expect(page.getByRole('heading', { name: 'Agent investigations', exact: true })).toBeVisible()
    const session = await page.evaluate(async () => (await (await fetch('/api/agent/session')).json()).data)
    expect(session.authenticated).toBe(true)
    // Browser cookies are present, but omission of CSRF must still deny mutation.
    const denied = await page.evaluate(async () => {
      const r = await fetch('/api/agent/session', { method: 'DELETE', headers: { 'X-Agent-Client': 'dashboard' } })
      return { status: r.status, code: (await r.json()).error.code }
    })
    expect(denied).toEqual({ status: 403, code: 'CSRF_DENIED' })
    expect((await page.request.get(base + '/api/agent/session', { headers: { Origin: `http://${hostname}:${port + 1}` } })).status()).toBe(403)
    expect((await page.request.get(base + '/api/agent/session', { headers: { Origin: 'http://evil.example:5173' } })).status()).toBe(403)
    await page.screenshot({ path: `block-integration-results/login-${hostname === 'localhost' ? 'localhost' : '127'}.png`, fullPage: true })
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Agent investigations', exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect(page.getByLabel('Analyst username')).toBeVisible()
    expect((await (await page.request.get(base + '/api/agent/session')).json()).data.authenticated).toBe(false)
  })
}
