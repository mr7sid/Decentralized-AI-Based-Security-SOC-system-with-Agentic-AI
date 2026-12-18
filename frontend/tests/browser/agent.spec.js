import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installFixtures } from './command-fixtures'
import { installAgentFixtures, jobId } from './agent-fixtures'
test.beforeEach(async ({ page }) => { await installFixtures(page) })

test('analyst login gates investigations and mutations carry CSRF authorization', async ({ page }) => {
  const fixture = await installAgentFixtures(page, { signedIn: false })
  await page.goto('/ai-operations')
  await expect(page.getByRole('heading', { name: 'Analyst sign in' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Queue investigation' })).toHaveCount(0)
  await page.getByLabel('Analyst username').fill('fixture-analyst')
  await page.getByLabel('Password', { exact: true }).fill('fixture-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Agent investigations', exact: true })).toBeVisible()
  await page.getByLabel('Stored incident ID').fill('6')
  await page.getByRole('button', { name: 'Queue investigation' }).click()
  await expect.poll(() => fixture.requests.filter(item => item.path === '/investigations' && item.method === 'POST').length).toBe(1)
  const request = fixture.requests.find(item => item.path === '/investigations' && item.method === 'POST')
  expect(request.body).toEqual({ incident_id: 6, asset_id: 'simulation-site' })
  expect(request.headers['x-csrf-token']).toBe('fixture-csrf')
})

test('investigation displays stored reasoning, policy, evidence, uncertainty and real audit fields', async ({ page }) => {
  await installAgentFixtures(page)
  await page.goto(`/ai-operations/${jobId}`)
  await expect(page.getByText('Synthetic evidence summary for visual testing.', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('Reported assessment confidence:', { exact: false })).toContainText('0.8 / 1')
  await expect(page.getByRole('heading', { name: 'Scoped evidence snapshot' })).toBeVisible()
  await expect(page.getByRole('cell',{ name:'APPROVAL_REQUESTED',exact:true })).toBeVisible()
  await expect(page.locator('.desktop-sidebar .nav-link.active')).toHaveCount(1)
  await expect(page.locator('.agent-page')).not.toContainText('IP blocked successfully')
})

test('approval persists and execution remains separate from simulated enforcement', async ({ page }) => {
  const fixture = await installAgentFixtures(page)
  await page.goto('/approvals')
  await page.getByRole('button', { name: /00000000.*INC-6/ }).click()
  await page.getByRole('button', { name:'Review and Approve',exact:true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Analyst reason').fill('Reviewed synthetic evidence and asset scope.')
  await dialog.getByRole('checkbox').check()
  await dialog.getByRole('button', { name:'Approve Request',exact:true }).click()
  await expect(page.getByRole('combobox', { name:'Response status',exact:true })).toHaveValue('APPROVED')
  await expect(page.locator('.response-selected .response-next').getByText('The request was approved, but the IP is not blocked yet.', { exact:true })).toBeVisible()
  await page.getByRole('button', { name:'Apply approved simulation',exact:true }).click()
  await page.getByRole('dialog').getByRole('checkbox').check()
  await page.getByRole('button', { name:'Confirm Apply Block',exact:true }).click()
  await expect.poll(() => fixture.requests.filter(item => item.path.endsWith('/execute')).length).toBe(1)
  await expect(page.getByText('Simulation saved successfully. No real block was applied.', { exact:true })).toBeVisible()
  await page.getByRole('combobox', { name:'Agent response records' }).selectOption('executions')
  await expect(page.getByText(/Simulation only.*no real enforcement/, { exact:true })).toBeVisible()
  await expect(page.locator('tbody .badge').filter({ hasText:/^SIMULATED$/ })).toBeVisible()
})

test('agent empty, backend failure and offline recovery states do not invent results', async ({ page, context }) => {
  await installAgentFixtures(page, { empty: true })
  await page.goto('/ai-operations')
  await expect(page.getByText('No stored investigations', { exact: true })).toBeVisible()
  await context.setOffline(true)
  await expect(page.getByRole('heading', { name: 'Browser is offline' })).toBeVisible()
  await context.setOffline(false)
  await expect(page.getByText('No stored investigations', { exact: true })).toBeVisible()
  await page.route('**/api/agent/investigations?*', route => route.fulfill({ status: 503, json: { error: { message: 'Agent storage unavailable.' } } }))
  await page.getByRole('button', { name: 'Refresh investigations' }).click()
  await expect(page.getByText('Agent storage unavailable.', { exact: true }).first()).toBeVisible()
})

test('asset evidence attribution requires an explicit operator attestation', async ({ page }) => {
  const fixture = await installAgentFixtures(page)
  await page.goto('/ai-operations')
  await page.getByLabel('Detection IDs · comma separated').fill('301,302')
  await page.getByRole('button', { name: 'Attest evidence scope' }).click()
  expect(fixture.requests.filter(item => item.path.startsWith('/assets/'))).toHaveLength(0)
  await page.getByLabel(/I confirm these records came from/).check()
  await page.getByRole('button', { name: 'Attest evidence scope' }).click()
  await expect.poll(() => fixture.requests.filter(item => item.path.startsWith('/assets/')).length).toBe(1)
})

test('polling preserves the selected approval, typed reason and DOM during an in-flight refresh', async ({ page }) => {
  await installAgentFixtures(page)
  await page.goto('/approvals')
  await page.getByRole('button', { name: /00000000.*INC-6/ }).click()
  await page.getByRole('button', { name:'Review and Approve',exact:true }).click()
  const reason = page.getByLabel('Analyst reason')
  await reason.fill('Review remains in progress.')
  await reason.evaluate(element => { window.savedReasonElement = element })
  let release, entered = false
  const gate = new Promise(resolve => { release = resolve })
  await page.route('**/api/agent/response-requests?*', async route => { entered = true; await gate; await route.fallback() })
  await expect.poll(() => entered, { timeout:10000 }).toBe(true)
  await expect(reason).toHaveValue('Review remains in progress.')
  expect(await reason.evaluate(element => element === window.savedReasonElement)).toBe(true)
  release()
  await expect(reason).toHaveValue('Review remains in progress.')
})

for (const [label, width, height] of [['desktop', 1440, 1100], ['laptop', 1024, 900], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
  test(`authenticated agent pages ${label}: accessible responsive evidence screenshots`, async ({ page }) => {
    test.setTimeout(60000)
    await page.setViewportSize({ width, height }); await installAgentFixtures(page)
    for (const [path, name] of [['/ai-operations', 'investigations'], [`/ai-operations/${jobId}`, 'detail'], ['/approvals', 'approvals']]) {
      await page.goto(path)
      await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
      if (name === 'detail') await expect(page.getByText('Synthetic evidence summary for visual testing.', { exact: true }).first()).toBeVisible()
      else if (name === 'approvals') await expect(page.getByRole('button', { name: /00000000.*INC-6/ })).toBeVisible()
      else await expect(page.getByRole('button', { name: 'Queue investigation' })).toBeVisible()
      await page.evaluate(() => document.fonts.ready)
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(results.violations.map(item => ({ id: item.id, targets: item.nodes.map(node => node.target) }))).toEqual([])
      await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0) })
      await page.screenshot({ path: `test-results/screenshots/agent-${name}-${label}.png`, fullPage: true })
    }
  })
}

// Multiple authorized assets must never silently choose the first environment.
test('incident investigation resolves scope instead of defaulting to local-soc', async ({ page }) => {
  const fixture = await installAgentFixtures(page)
  await page.route('**/api/agent/session', route => route.fulfill({ json: { data: {
    authenticated: true, username: 'fixture-analyst', roles: ['admin'], csrf_token: 'fixture-csrf',
    assets: [{ id: 'local-soc', adapter: 'simulation', authorized: true }, { id: 'paynova', adapter: 'paynova', authorized: true }],
  }, meta: {} } }))
  await page.goto('/ai-operations?incident_id=6')
  await expect(page.getByLabel('Investigation asset', { exact: true })).toHaveValue('')
  await page.getByRole('button', { name: 'Queue investigation', exact: true }).click()
  await expect.poll(() => fixture.requests.filter(item => item.path === '/investigations' && item.method === 'POST').length).toBe(1)
  expect(fixture.requests.find(item => item.path === '/investigations' && item.method === 'POST').body).toEqual({ incident_id: 6 })
  await page.goto('/ai-operations?incident_id=6&asset_id=paynova')
  await expect(page.getByLabel('Investigation asset', { exact: true })).toHaveValue('paynova')
  await page.getByRole('button', { name: 'Queue investigation', exact: true }).click()
  await expect.poll(() => fixture.requests.filter(item => item.path === '/investigations' && item.method === 'POST').length).toBe(2)
  expect(fixture.requests.filter(item => item.path === '/investigations' && item.method === 'POST')[1].body).toEqual({ incident_id: 6, asset_id: 'paynova' })
})

test('manual reinvestigation link retains the recorded asset and incident', async ({ page }) => {
  await installAgentFixtures(page)
  await page.goto(`/ai-operations/${jobId}`)
  await expect(page.getByRole('link', { name: 'Reinvestigate current evidence', exact: true })).toHaveAttribute('href', '/ai-operations?incident_id=6&asset_id=simulation-site')
})
