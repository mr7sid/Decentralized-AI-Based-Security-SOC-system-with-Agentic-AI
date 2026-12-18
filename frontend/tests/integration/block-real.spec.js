// Actual React, Flask sessions, SQL state and adapter calls. No HTTP interception.
import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

async function login(page, username = 'integration-analyst') {
  await page.goto('/blocks')
  await page.getByLabel('Analyst username').fill(username)
  await page.getByLabel('Password', { exact: true }).fill(process.env.SOC_AGENT_TEST_PASSWORD)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'IP block register' })).toBeVisible()
}

test('complete simulated lifecycle through the actual dashboard', async ({ page }) => {
  test.setTimeout(120000)
  const approval = process.env.SOC_BLOCK_APPROVAL_ID, incident = process.env.SOC_BLOCK_INCIDENT_ID
  await page.setViewportSize({ width: 1440, height: 1100 })
  await login(page)
  await page.goto(`/ai-operations/${process.env.SOC_BLOCK_JOB_ID}`)
  await expect(page.getByText('Recommended REQUEST_BLOCK', { exact: true })).toBeVisible()
  await expect(page.getByText('Policy result REQUEST_BLOCK', { exact: true })).toBeVisible()
  await page.goto('/approvals')
  await page.getByRole('button', { name: new RegExp(approval.slice(0, 8)) }).click()
  await page.getByRole('button', { name:'Review and Approve',exact:true }).click()
  await page.getByLabel('Analyst reason').fill('Dashboard-approved synthetic simulation.')
  await page.getByRole('dialog').getByRole('checkbox').check()
  await page.getByRole('button', { name: 'Approve Request' }).click()
  await expect(page.getByText(/Approval saved successfully/)).toBeVisible()
  await page.getByRole('combobox', { name: 'Response status', exact: true }).selectOption('APPROVED')
  await page.getByRole('button', { name: new RegExp(approval.slice(0, 8)) }).click()
  await page.getByRole('button', { name:'Apply approved simulation',exact:true }).click()
  await page.getByRole('dialog').getByRole('checkbox').check()
  await page.getByRole('button', { name:'Confirm Apply Block',exact:true }).click()
  await expect(page.getByText(/Block successfully applied|Simulation saved successfully/)).toBeVisible()
  await page.locator('.desktop-sidebar a[href="/blocks"]').click()
  await page.getByRole('link', { name: '8.8.8.8', exact: true }).click()
  const lifecycle = new URL(page.url()).pathname.split('/').at(-1)
  await expect(page.getByText('BLOCK_SIMULATED', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('Approval reason: Dashboard-approved synthetic simulation.', { exact: true })).toBeVisible()
  await expect(page.getByRole('link', { name: `Open incident INC-${incident}`, exact: true })).toBeVisible()

  // A viewer sees the real record but cannot operate its Unblock control.
  const viewer = await page.context().browser().newContext({ baseURL: new URL(page.url()).origin })
  try {
    const readonly = await viewer.newPage(); await login(readonly, 'block-viewer'); await readonly.goto(`/blocks/${lifecycle}`)
    await expect(readonly.getByRole('button', { name: 'Unblock', exact: true })).toBeDisabled()
    const session = (await (await viewer.request.get('/api/agent/session')).json()).data
    const denied = await viewer.request.post(`/api/agent/block-management/${lifecycle}/unblock`, { headers: { 'X-CSRF-Token': session.csrf_token }, data: { confirmed: true, reason: 'Unauthorized attempt.' } })
    expect(denied.status()).toBe(403)
  } finally { await viewer.close() }

  await page.getByRole('button', { name: 'Unblock', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Confirm simulated unblock' })
  await expect(dialog.getByRole('button', { name: 'Confirm Unblock' })).toBeDisabled()
  await dialog.getByLabel('Unblock reason').fill('Dashboard demonstration completed safely.')
  await expect(dialog.getByRole('button', { name: 'Confirm Unblock' })).toBeDisabled()
  await dialog.getByLabel('I confirm this IP and target asset.').check()
  expect((await new AxeBuilder({ page }).include('[role="dialog"]').withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
  await dialog.getByRole('button', { name: 'Confirm Unblock' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText('UNBLOCKED', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('Unblock reason: Dashboard demonstration completed safely.', { exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'UNBLOCK_SIMULATED', exact: true })).toBeVisible()
  const session = (await (await page.request.get('/api/agent/session')).json()).data
  const repeated = await page.request.post(`/api/agent/block-management/${lifecycle}/unblock`, { headers: { 'X-CSRF-Token': session.csrf_token }, data: { confirmed: true, reason: 'Repeated delivery.' } })
  expect(repeated.status()).toBe(200); expect((await repeated.json()).data.duplicate).toBe(true)
  const history = (await (await page.request.get(`/api/agent/block-management/${lifecycle}/history?page_size=100`)).json()).data.items
  expect(history.filter(row => row.event === 'UNBLOCK_SIMULATED')).toHaveLength(1)
  expect(history.some(row => row.event === 'BLOCK_SIMULATED')).toBe(true)
  for (const [label, width, height] of [['desktop', 1440, 1100], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
    await page.setViewportSize({ width, height }); await page.evaluate(() => document.fonts.ready)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
    await page.screenshot({ path: `block-integration-results/lifecycle-${label}.png`, fullPage: true })
  }
  await page.goto('/blocks')
  await page.getByLabel('Search blocks', { exact: true }).fill('8.8.8.8')
  await page.getByRole('button', { name: 'Search', exact: true }).click()
  await expect(page.getByRole('cell', { name: 'UNBLOCKED', exact: true })).toBeVisible()
  await page.getByRole('combobox', { name: 'Block status' }).selectOption('ACTIVE')
  await expect(page.getByText('No matching block records', { exact: true })).toBeVisible()
})

test('failed removal leaves the block active and records the failure in the actual dashboard', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1100 }); await login(page)
  await page.getByRole('link', { name: '9.9.9.9', exact: true }).click()
  await page.getByRole('button', { name: 'Unblock', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Confirm simulated unblock' })
  await dialog.getByLabel('Unblock reason').fill('Controlled database permission failure.')
  await dialog.getByLabel('I confirm this IP and target asset.').check()
  await dialog.getByRole('button', { name: 'Confirm Unblock' }).click()
  await expect(dialog.getByRole('alert')).toContainText('Enforcement state is unchanged')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(page.getByText('ACTIVE', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('cell', { name: 'UNBLOCK_FAILED', exact: true })).toBeVisible()
  await page.screenshot({ path: 'block-integration-results/failed-unblock-desktop.png', fullPage: true })
})

test('persisted lifecycle remains visible after server restart', async ({ page }) => {
  await login(page)
  await page.getByRole('link', { name: '8.8.8.8', exact: true }).click()
  await expect(page.getByText('UNBLOCKED', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('Unblock reason: Dashboard demonstration completed safely.', { exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'BLOCK_SIMULATED', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'UNBLOCK_SIMULATED', exact: true })).toBeVisible()
  await page.screenshot({ path: 'block-integration-results/server-restart-history.png', fullPage: true })
})
