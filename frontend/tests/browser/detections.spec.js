import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installDetectionFixtures, detectionRecords } from './detection-fixtures'
import { installFixtures } from './command-fixtures'

test.beforeEach(async ({ page }) => { await installFixtures(page) })

test('rule previews tolerate repeated IDs and malformed legacy entries without exposing raw objects', async ({ page }) => {
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
  await page.route('**/api/dashboard/detections?*', route => route.fulfill({ json: {
    data: { items: [{ ...detectionRecords()[0], triggered_rules: [{ sensitive_raw_value: 'must-not-render' }, 'A1_BRUTE_FORCE', 'A1_BRUTE_FORCE', null] }] },
    meta: { pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 } },
  } }))
  await page.goto('/detections')
  await expect(page.locator('.detection-rule-preview')).toContainText('4 recorded')
  await expect(page.locator('.detection-rule-preview code')).toHaveCount(2)
  await expect(page.locator('body')).not.toContainText('must-not-render')
  expect(errors).toEqual([])
})

test('server pagination and sorting work; detail navigation preserves the explorer view', async ({ page }) => {
  await installDetectionFixtures(page)
  const requests = []
  page.on('request', request => { if (/\/api\/dashboard\/detections\?/.test(request.url())) requests.push(new URL(request.url())) })
  await page.goto('/detections')
  await expect(page.getByText('37 matching records')).toBeVisible()
  await expect(page.locator('.detection-register tbody tr')).toHaveCount(25)
  await page.getByRole('button', { name: 'Next page' }).click()
  await expect(page.getByText('Page 2 of 2')).toBeVisible()
  await expect(page.locator('.detection-register tbody tr')).toHaveCount(12)
  await page.getByRole('button', { name: 'Sort by Stored risk' }).click()
  await expect.poll(() => requests.at(-1).searchParams.get('sort')).toBe('risk_score')
  await expect(page.getByRole('button', { name: 'Refresh detections' })).toBeEnabled()
  await page.locator('.detection-record-link').first().click()
  await expect(page.getByRole('heading', { name: 'Detection details', exact: true })).toBeVisible()
  await expect(page.locator('.detection-overview')).toBeVisible()
  await page.getByRole('link', { name: 'Back to detections' }).click()
  await expect(page).toHaveURL(/sort=risk_score/)
  await expect(page.getByText('37 matching records')).toBeVisible()
})

test('supported search, node, zero prediction, risk bounds, exact fields and UTC dates reach the server', async ({ page }) => {
  await installDetectionFixtures(page)
  let last
  page.on('request', request => { if (/\/api\/dashboard\/detections\?/.test(request.url())) last = new URL(request.url()) })
  await page.goto('/detections')
  await expect(page.getByText('37 matching records')).toBeVisible()
  await page.getByRole('searchbox', { name: 'Search detections' }).fill('192.0.2.30')
  await page.getByRole('combobox', { name: 'Detection node', exact: true }).selectOption('authentication_node')
  await page.getByRole('combobox', { name: 'Stored prediction' }).selectOption('0')
  await page.getByText('Evidence filters', { exact: true }).click()
  await page.getByRole('spinbutton', { name: 'Minimum stored risk' }).fill('0')
  await page.getByRole('spinbutton', { name: 'Maximum stored risk' }).fill('1')
  await page.getByLabel('Exact source IP', { exact: true }).fill('192.0.2.30')
  await page.getByLabel('Exact stored attack type').fill('Authentication observation')
  await page.getByRole('combobox', { name: 'Time range' }).selectOption('custom')
  await page.getByLabel('From PKT').fill('2020-01-01T05:00')
  await page.getByLabel('To PKT').fill('2099-01-01T05:00')
  await page.getByRole('button', { name: 'Apply filters' }).click()
  await expect(page.getByText('1 matching record', { exact: true })).toBeVisible()
  for (const [key, value] of Object.entries({ q: '192.0.2.30', node: 'authentication_node', prediction: '0', risk_min: '0', risk_max: '1', source_ip: '192.0.2.30', attack_type: 'Authentication observation', from: '2020-01-01T00:00:00.000Z' })) expect(last.searchParams.get(key)).toBe(value)
  expect(last.searchParams.has('severity')).toBe(false)
  await page.getByRole('button', { name: 'Reset', exact: true }).click()
  await expect(page.getByRole('searchbox')).toHaveValue('')
  await expect(page.getByText('37 matching records')).toBeVisible()
})

test('list refresh retains data in flight, then hides failed or offline records', async ({ page, context }) => {
  await installDetectionFixtures(page)
  await page.goto('/detections')
  await expect(page.getByText('37 matching records')).toBeVisible()
  await context.setOffline(true)
  await expect(page.getByRole('heading', { name: 'Browser is offline' })).toBeVisible()
  await expect(page.locator('.detection-record-link')).toHaveCount(0)
  await context.setOffline(false)
  await expect(page.getByText('37 matching records')).toBeVisible()
  await page.route('**/api/dashboard/detections?*', async route => { await new Promise(resolve => setTimeout(resolve, 300)); await route.fulfill({ status: 503, json: { error: { message: 'Detection history unavailable.' } } }) })
  await page.getByRole('button', { name: 'Refresh detections' }).click()
  await expect(page.getByRole('status', { name: 'Loading data' })).toHaveCount(0)
  await expect(page.getByRole('alert')).toContainText('Detection history unavailable.')
  await expect(page.locator('.detection-record-link')).toHaveCount(0)
  await page.unrouteAll({ behavior: 'wait' })
  await installDetectionFixtures(page, { empty: true })
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByText('No matching detections', { exact: true })).toBeVisible()
})

test('legacy details preserve zero model outputs, no UUID and no fabricated snapshot', async ({ page }) => {
  await installDetectionFixtures(page)
  await page.goto('/detections/301')
  await expect(page.locator('.detection-overview')).toContainText('Stored prediction 0')
  await expect(page.getByText('Not supplied (legacy-compatible record)', { exact: true })).toBeVisible()
  await expect(page.getByText('No saved correlation snapshot', { exact: true })).toBeVisible()
  await expect(page.locator('.detection-details-grid .detection-metadata').last()).toContainText('0')
  await expect(page.getByText('No triggered rules recorded', { exact: true })).toBeVisible()
  await expect(page.locator('.detection-snapshot .badge-critical')).toHaveCount(0)
})

test('saved correlation is structured and historical; no unsupported incident relationship or private JSON appears', async ({ page }) => {
  await installDetectionFixtures(page)
  const requests = []
  page.on('request', request => { if (request.url().includes('/api/dashboard/')) requests.push(request.url()) })
  await page.goto('/detections/302')
  await expect(page.locator('.detection-overview')).toBeVisible()
  await expect(page.locator('.detection-snapshot')).toContainText('Historical context saved during ingestion')
  await expect(page.locator('.snapshot-node-summaries')).toHaveCount(1)
  await expect(page.locator('.snapshot-node-summaries section')).toHaveCount(3)
  await expect(page.locator('.detection-snapshot')).toContainText('HIGH')
  await expect(page.locator('main')).not.toContainText('TEST_SECRET_MUST_NOT_RENDER')
  await expect(page.locator('main a[href^="/incidents/"]')).toHaveCount(0)
  expect(requests.every(url => !url.includes('/incidents'))).toBe(true)
  await page.locator('.snapshot-node-summaries').getByRole('link', { name: 'DET-301', exact: true }).click()
  await expect(page.locator('.detection-overview')).toContainText('DET-301')
})

test('invalid and missing IDs, detail failures and recovery remain explicit', async ({ page }) => {
  await installDetectionFixtures(page)
  const requests = []
  page.on('request', request => { if (request.url().includes('/api/dashboard/detections')) requests.push(request.url()) })
  await page.goto('/detections/invalid')
  await expect(page.getByText('Invalid detection ID', { exact: true })).toBeVisible()
  expect(requests).toHaveLength(0)
  await page.goto('/detections/999999')
  await expect(page.getByText('Detection not found', { exact: true })).toBeVisible()
  await page.goto('/detections/302')
  await expect(page.locator('.detection-overview')).toBeVisible()
  await page.route('**/api/dashboard/detections/302', route => route.fulfill({ status: 503, json: { error: { message: 'Detection unavailable.' } } }))
  await page.getByRole('button', { name: 'Refresh detection', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Detection unavailable.')
  await expect(page.locator('.detection-overview')).toHaveCount(0)
  await page.unroute('**/api/dashboard/detections/302')
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.locator('.detection-overview')).toBeVisible()
})

test('new filters cancel pending reads and late responses cannot replace the selected node', async ({ page }) => {
  await installDetectionFixtures(page)
  let release, aborted = 0
  const gate = new Promise(resolve => { release = resolve })
  await page.route('**/api/dashboard/detections?*', async route => {
    if (!new URL(route.request().url()).searchParams.has('node')) await gate
    await route.fallback()
  })
  page.on('requestfailed', request => { if (request.url().includes('/api/dashboard/detections')) aborted++ })
  await page.goto('/detections')
  await expect(page.getByRole('status', { name: 'Loading data' })).toBeVisible()
  await page.getByRole('combobox', { name: 'Detection node', exact: true }).selectOption('network_node')
  await page.getByRole('button', { name: 'Apply filters' }).click()
  await expect(page.getByText('12 matching records', { exact: true })).toBeVisible()
  await expect.poll(() => aborted).toBeGreaterThan(0)
  release()
  await expect(page.getByText('12 matching records', { exact: true })).toBeVisible()
  await expect(page.locator('.detection-register tbody')).not.toContainText('Authentication observation')
})

test('automatic refresh stops on navigation and detail requests are cancelled', async ({ page }) => {
  await page.clock.install()
  await installDetectionFixtures(page)
  let calls = 0
  page.on('request', request => { if (/\/api\/dashboard\/detections\?/.test(request.url())) calls++ })
  await page.goto('/detections')
  await expect(page.getByText('37 matching records')).toBeVisible()
  await page.getByRole('combobox', { name: 'Detection refresh interval' }).selectOption('60000')
  await expect(page.getByRole('button', { name: 'Refresh detections' })).toBeEnabled()
  const before = calls
  await page.clock.fastForward(60001)
  await expect.poll(() => calls).toBe(before + 1)
  await expect(page.getByRole('button', { name: 'Refresh detections' })).toBeEnabled()
  await page.locator('.desktop-sidebar .nav-link[href="/nodes"]').click()
  await expect(page.getByRole('heading', { name: 'Node Monitoring', exact: true })).toBeVisible()
  const stopped = calls
  await page.clock.fastForward(180000)
  expect(calls).toBe(stopped)
})

for (const [label, width, height] of [['desktop', 1440, 1100], ['laptop', 1024, 900], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
  test(`detection list and details ${label}: accessible responsive fixture screenshots`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await installDetectionFixtures(page)
    for (const [path, name] of [['/detections?page_size=10', 'explorer'], ['/detections/302', 'details']]) {
      await page.goto(path)
      if (name === 'explorer') await expect(page.locator('.detection-record-link')).toHaveCount(10)
      else await expect(page.locator('.snapshot-node-summaries section')).toHaveCount(3)
      await page.evaluate(() => document.fonts.ready)
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(results.violations.map(item => ({ id: item.id, nodes: item.nodes.map(node => node.target) }))).toEqual([])
      await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0) })
      await page.screenshot({ path: `test-results/screenshots/detections-${name}-${label}.png`, fullPage: true })
    }
  })
}
