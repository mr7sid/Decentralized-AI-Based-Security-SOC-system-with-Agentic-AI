// Real HTTP through the isolated Vite proxy to Flask + disposable PostgreSQL.
// No request interception, fabricated frontend responses or production access.
import { test, expect } from '@playwright/test'

test('health and all nine dashboard capabilities return actual isolated database records', async ({ request }) => {
  expect((await (await request.get('/health')).json()).database).toBe('connected')
  expect((await (await request.get('/ready')).json()).schema).toBe('ready')
  const paths = ['/overview', '/incidents', '/incidents/1', '/incidents/1/detections', '/detections', '/detections/1', '/nodes', '/analytics/severity', '/analytics/trends']
  for (const path of paths) {
    const response = await request.get('/api/dashboard' + path)
    expect(response.status(), path).toBe(200)
    const body = await response.json()
    expect(body.data, path).toBeTruthy()
  }
  const nodes = (await (await request.get('/api/dashboard/nodes')).json()).data.items
  expect(nodes.map(item => item.health.status)).toEqual(['healthy', 'healthy', 'healthy'])
  expect(nodes.map(item => item.stored_activity.detection_count)).toEqual([10, 11, 11])
  const invalid = await request.get('/api/dashboard/detections?sort=private')
  expect(invalid.status()).toBe(400)
  expect((await invalid.json()).error.code).toBe('INVALID_QUERY')
  expect((await request.get('/api/dashboard/detections/999999')).status()).toBe(404)
})

test('Command Center and node monitoring display stored counts and real service probes', async ({ page }) => {
  await page.goto('/command-center')
  await expect(page.getByText('Dashboard APIs responding', { exact: false })).toBeVisible()
  await expect(page.locator('.metric').first().locator('.metric-value')).toHaveText('32')
  await expect(page.locator('.cc-incidents')).toContainText('Integration-only cross-node observation')
  await page.goto('/nodes')
  await expect(page.locator('.monitoring-card')).toHaveCount(3)
  await expect(page.getByText('Healthy', { exact: true })).toHaveCount(3)
  await expect(page.locator('.monitoring-count').first()).toHaveText('10 detections in range')
  await page.getByRole('combobox', { name: 'Node activity window' }).selectOption('7d')
  await expect(page.locator('.monitoring-count').first()).toHaveText('11 detections in range')
  await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0) })
  await page.screenshot({ path: 'integration-results/screenshots/real-isolated-nodes.png', fullPage: true })
})

test('real incident pagination, filtering, linked evidence and stored history limitation', async ({ page }) => {
  await page.goto('/incidents?range=all')
  await expect(page.getByText('2 matching records', { exact: true })).toBeVisible()
  await page.getByRole('combobox', { name: 'Severity', exact: true }).selectOption('HIGH')
  await page.getByRole('button', { name: 'Apply filters' }).click()
  await expect(page.getByText('1 matching record', { exact: true })).toBeVisible()
  await page.locator('.incident-record-link').first().click()
  await expect(page.locator('.incident-overview')).toContainText('Integration-only cross-node observation')
  await expect(page.locator('.detection-evidence')).toHaveCount(3)
  await page.locator('.detection-evidence summary').first().click()
  await expect(page.locator('.incident-history-note')).toContainText('Incident change history is not stored')
  await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0) })
  await page.screenshot({ path: 'integration-results/screenshots/real-isolated-investigation.png', fullPage: true })
})

test('real detection pagination, node filtering, sorting and legacy/UUID details', async ({ page }) => {
  await page.goto('/detections?range=all&page_size=10')
  await expect(page.getByText('33 matching records', { exact: true })).toBeVisible()
  await expect(page.locator('.detection-record-link')).toHaveCount(10)
  await page.getByRole('button', { name: 'Next page' }).click()
  await expect(page.getByText('Page 2 of 4', { exact: true })).toBeVisible()
  await page.getByRole('combobox', { name: 'Detection node', exact: true }).selectOption('network_node')
  await page.getByRole('button', { name: 'Apply filters' }).click()
  await expect(page.getByText('11 matching records', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Sort by Stored risk' }).click()
  await expect(page.locator('th[aria-sort="descending"]')).toContainText('Stored risk')
  await page.locator('.detection-record-link').first().click()
  await expect(page.locator('.detection-overview')).toContainText('Network')
  await page.goto('/detections/1')
  await expect(page.getByText('Not supplied (legacy-compatible record)', { exact: true })).toBeVisible()
  await page.goto('/detections/2')
  await expect(page.locator('.detection-overview')).toContainText('Network')
  await expect(page.locator('.detection-page')).toContainText('00000000-0000-4000-8000-000000000002')
})

test('all connected and reserved routes have no browser runtime or console errors', async ({ page }) => {
  const errors = [], writes = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
  page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/') && request.method() !== 'GET') writes.push(request.url()) })
  for (const path of ['/command-center', '/incidents', '/incidents/1', '/detections', '/detections/2', '/nodes', '/ai-operations', '/approvals']) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    if (path === '/command-center') await expect(page.getByText('Dashboard APIs responding', { exact: false })).toBeVisible()
    else if (path === '/nodes') await expect(page.getByText('Monitoring response received')).toBeVisible()
    else if (!['/ai-operations', '/approvals'].includes(path)) await expect(page.getByText('Stored records loaded', { exact: false })).toBeVisible()
  }
  expect(errors).toEqual([])
  expect(writes).toEqual([])
})
