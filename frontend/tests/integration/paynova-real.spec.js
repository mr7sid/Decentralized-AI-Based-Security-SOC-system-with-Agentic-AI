import { test, expect } from '@playwright/test'
import http from 'node:http'
import AxeBuilder from '@axe-core/playwright'

const port = Number(process.env.SOC_PAYNOVA_PORT)
if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 5432) throw Error('Explicit local PayNova port required')
function access(source = '127.0.0.2', headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/login', localAddress: source, headers, timeout: 10000 }, response => { response.resume(); response.on('end', () => resolve(response.statusCode)) })
    req.on('error', reject); req.on('timeout', () => req.destroy(Error('PayNova access timeout')))
  })
}
async function login(page, user = 'integration-analyst') {
  await page.goto('/blocks'); await page.getByLabel('Analyst username').fill(user)
  await page.getByLabel('Password', { exact: true }).fill(process.env.SOC_AGENT_TEST_PASSWORD)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'IP block register' })).toBeVisible()
}

test('apply actual PayNova block after real Groq investigation', async ({ page }) => {
  test.setTimeout(120000)
  // A harmless access check after investigation must not invalidate security authorization.
  await page.setViewportSize({ width: 1440, height: 1100 }); await login(page)
  await page.goto(`/ai-operations/${process.env.SOC_BLOCK_JOB_ID}`)
  await expect(page.getByText('Recommended REQUEST_BLOCK', { exact: true })).toBeVisible()
  await expect(page.getByText('Policy result REQUEST_BLOCK', { exact: true })).toBeVisible()
  await page.getByRole('link', { name: 'Reinvestigate current evidence', exact: true }).click()
  await expect(page.getByLabel('Investigation asset', { exact: true })).toHaveValue('paynova')
  await expect(page.getByLabel('Stored incident ID', { exact: true })).toHaveValue(process.env.SOC_BLOCK_INCIDENT_ID)
  await page.goto('/approvals')
  const prefix = new RegExp(process.env.SOC_BLOCK_APPROVAL_ID.slice(0, 8))
  await page.getByRole('button', { name: prefix }).click()
  await page.setViewportSize({ width:390,height:844 })
  await page.getByRole('button', { name:'Review and Approve',exact:true }).click()
  await page.getByLabel('Analyst reason').fill('Approved controlled PayNova attack; verified dedicated local test client.')
  await page.getByRole('dialog').getByRole('checkbox').check()
  await page.getByRole('button', { name: 'Approve Request' }).click()
  await expect(page.getByText(/Approval saved successfully/)).toBeVisible()
  const approvalSession = (await (await page.request.get('/api/agent/session')).json()).data
  const duplicateApproval = await page.request.post(`/api/agent/approvals/${process.env.SOC_BLOCK_APPROVAL_ID}/approve`,{ headers:{ 'X-CSRF-Token':approvalSession.csrf_token },data:{ reason:'Approved controlled PayNova attack; verified dedicated local test client.' } })
  expect(duplicateApproval.status()).toBe(200)
  expect((await duplicateApproval.json()).data.status).toBe('APPROVED')
  expect((await page.request.get('/api/agent/response-requests?asset_id=local-soc')).status()).toBe(403)
  await page.screenshot({ path:'block-integration-results/response-workflow/real-approved-390.png',fullPage:true })
  await page.getByRole('combobox', { name: 'Response status', exact: true }).selectOption('APPROVED')
  await page.getByRole('button', { name: prefix }).click()
  expect(await access()).toBe(200)
  await expect(page.locator('.response-selected .response-next').getByText('The request was approved, but the IP is not blocked yet.', { exact:true })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('button', { name:'Apply Approved Block',exact:true })).toBeVisible()
  await page.getByRole('button',{ name:'Sign out',exact:true }).click()
  await page.getByLabel('Analyst username').fill('integration-analyst')
  await page.getByLabel('Password',{ exact:true }).fill(process.env.SOC_AGENT_TEST_PASSWORD)
  await page.getByRole('button',{ name:'Sign in',exact:true }).click()
  await expect(page.getByRole('button', { name:'Apply Approved Block',exact:true })).toBeVisible()
  await page.getByRole('button', { name:'Apply Approved Block',exact:true }).click()
  await page.getByRole('dialog').getByRole('checkbox').check()
  await page.getByRole('button', { name:'Confirm Apply Block',exact:true }).click()
  await expect(page.getByText(/Block successfully applied|Simulation saved successfully/)).toBeVisible()
  const executionSession = (await (await page.request.get('/api/agent/session')).json()).data
  const storedResponse = (await (await page.request.get(`/api/agent/response-requests/${process.env.SOC_BLOCK_APPROVAL_ID}`)).json()).data
  const duplicateExecution = await page.request.post(`/api/agent/approvals/${process.env.SOC_BLOCK_APPROVAL_ID}/execute`,{ headers:{ 'X-CSRF-Token':executionSession.csrf_token },data:{} })
  expect(duplicateExecution.status()).toBe(200)
  expect((await duplicateExecution.json()).data.id).toBe(storedResponse.execution.id)
  await page.screenshot({ path:'block-integration-results/response-workflow/real-executed-390.png',fullPage:true })
  expect(await access()).toBe(403)
  expect(await access('127.0.0.2', { 'X-Forwarded-For': '127.0.0.1' })).toBe(403)
  expect(await access('127.0.0.1')).toBe(200)
  expect(await access('127.0.0.3')).toBe(200)
  await page.goto('/blocks'); await page.getByRole('link', { name: '127.0.0.2', exact: true }).click()
  await expect(page.getByText('BLOCK_APPLIED', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('button', { name: 'Unblock', exact: true })).toBeEnabled()
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
  await page.setViewportSize({ width:1440,height:1100 })
  await page.screenshot({ path: 'block-integration-results/paynova-block-applied.png', fullPage: true })
})

test('remove actual PayNova block from dashboard after service restart', async ({ page }) => {
  test.setTimeout(120000)
  expect(await access()).toBe(403)
  await login(page); const id = process.env.SOC_PAYNOVA_EXECUTION_ID; await page.goto(`/blocks/${id}`)
  await expect(page.getByText('BLOCK_APPLIED', { exact: true }).first()).toBeVisible()
  const viewer = await page.context().browser().newContext({ baseURL: new URL(page.url()).origin })
  try {
    const readonly = await viewer.newPage(); await login(readonly, 'paynova-viewer'); await readonly.goto(`/blocks/${id}`)
    await expect(readonly.getByRole('button', { name: 'Unblock', exact: true })).toBeDisabled()
    const session = (await (await viewer.request.get('/api/agent/session')).json()).data
    expect((await viewer.request.post(`/api/agent/block-management/${id}/unblock`, { headers: { 'X-CSRF-Token': session.csrf_token }, data: { reason: 'Unauthorized.', confirmed: true } })).status()).toBe(403)
  } finally { await viewer.close() }
  await page.getByRole('button', { name: 'Unblock', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Confirm application unblock' })
  await expect(dialog.getByRole('button', { name: 'Confirm Unblock' })).toBeDisabled()
  await dialog.getByLabel('Unblock reason').fill('Controlled PayNova demonstration completed; restore test client access.')
  await dialog.getByLabel('I confirm this IP and target asset.').check()
  await dialog.getByRole('button', { name: 'Confirm Unblock' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText('UNBLOCKED', { exact: true }).first()).toBeVisible()
  expect(await access()).toBe(200); expect(await access('127.0.0.3')).toBe(200)
  const session = (await (await page.request.get('/api/agent/session')).json()).data
  const repeat = await page.request.post(`/api/agent/block-management/${id}/unblock`, { headers: { 'X-CSRF-Token': session.csrf_token }, data: { reason: 'Repeated.', confirmed: true } })
  expect(repeat.status()).toBe(200); expect((await repeat.json()).data.duplicate).toBe(true)
  const history = (await (await page.request.get(`/api/agent/block-management/${id}/history?page_size=100`)).json()).data.items
  expect(history.filter(row => row.event === 'UNBLOCK_VERIFIED')).toHaveLength(1)
  expect(history.some(row => row.event === 'BLOCK_APPLIED')).toBe(true)
  for (const [name, width, height] of [['desktop', 1440, 1100], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
    await page.setViewportSize({ width, height }); expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
    await page.screenshot({ path: `block-integration-results/paynova-unblocked-${name}.png`, fullPage: true })
  }
})


test('guards retain rejected, expired, stale and failed requests through actual HTTP and UI', async ({ page }) => {
  test.setTimeout(120000)
  const cases = JSON.parse(process.env.SOC_RESPONSE_GUARD_IDS_JSON)
  await login(page)
  for (const name of ['rejected','expired','stale','failure']) {
    await page.goto(`/approvals?request=${cases[name]}&status=`)
    await expect(page.locator('.response-selected-identity')).toBeVisible()
    if (name === 'rejected') {
      await expect(page.locator('.response-selected .response-next')).toContainText('Request rejected')
      await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toHaveCount(0)
    } else if (name === 'expired') {
      await expect(page.locator('.response-selected .response-next')).toContainText('expired')
      await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toHaveCount(0)
    } else if (name === 'stale') {
      await expect(page.locator('.response-selected .response-next')).toContainText('new investigation')
      await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toBeDisabled()
    } else {
      await expect(page.locator('.response-selected .response-next')).toContainText('No successful block was recorded')
      await expect(page.getByRole('button',{ name:'Retry approved block',exact:true })).toBeEnabled()
      expect(await access()).toBe(200)
    }
    for (const width of [1440,390]) {
      await page.setViewportSize({ width,height:width === 390 ? 844 : 1100 })
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
      expect((await new AxeBuilder({ page }).withTags(['wcag2a','wcag2aa','wcag21aa']).analyze()).violations).toEqual([])
      await page.screenshot({ path:`block-integration-results/response-workflow/real-${name}-${width}.png`,fullPage:true })
    }
  }
})
