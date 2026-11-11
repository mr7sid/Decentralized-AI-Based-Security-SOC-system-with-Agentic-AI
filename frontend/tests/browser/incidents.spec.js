import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installIncidentFixtures } from './incident-fixtures'
import { installDetectionFixtures } from './detection-fixtures'
import { installFixtures } from './command-fixtures'

test.beforeEach(async ({ page }) => { await installFixtures(page); await installDetectionFixtures(page) })

test('list reads records, filters on the server, sorts, paginates and navigates back to its view', async ({ page }) => {
  await installIncidentFixtures(page)
  const requests = []
  page.on('request', request => { if (request.url().includes('/api/dashboard/incidents')) requests.push(new URL(request.url())) })
  await page.goto('/incidents')
  await expect(page.getByText('31 matching records')).toBeVisible()
  await expect(page.locator('.incident-register tbody tr')).toHaveCount(25)
  await page.getByRole('button', { name: 'Next page' }).click()
  await expect(page.getByText('Page 2 of 2')).toBeVisible()
  await expect(page.locator('.incident-register tbody tr')).toHaveCount(6)
  await page.getByRole('combobox', { name: 'Severity', exact: true }).selectOption('HIGH')
  await page.getByRole('button', { name: 'Apply filters', exact: true }).click()
  await expect(page.getByText('8 matching records')).toBeVisible()
  expect(requests.at(-1).searchParams.get('severity')).toBe('HIGH')
  expect(requests.at(-1).searchParams.get('page')).toBe('1')
  await page.getByRole('button', { name: 'Sort by Threat score' }).click()
  await expect.poll(() => requests.at(-1).searchParams.get('sort')).toBe('correlation_risk_score')
  await expect(page.getByRole('button', { name: 'Refresh incidents' })).toBeEnabled()
  await page.locator('.incident-register tbody a').first().click()
  await expect(page.locator('.incident-overview')).toBeVisible()
  await page.getByRole('link', { name: 'Back to incidents' }).click()
  await expect(page.getByRole('combobox', { name: 'Severity', exact: true })).toHaveValue('HIGH')
  await expect(page.getByText('8 matching records')).toBeVisible()
})

test('list search, status, node, custom UTC dates and page size use supported query fields', async ({ page }) => {
  await installIncidentFixtures(page)
  let last
  page.on('request', request => { if (/\/incidents\?/.test(request.url())) last = new URL(request.url()) })
  await page.goto('/incidents')
  await expect(page.getByText('31 matching records')).toBeVisible()
  await page.getByRole('searchbox', { name: 'Search incidents' }).fill('192.0.2.21')
  await page.getByRole('combobox', { name: 'Incident status', exact: true }).selectOption('RESOLVED')
  await page.getByRole('combobox', { name: 'Contributing node' }).selectOption('web_node')
  await page.getByRole('combobox', { name: 'Time range' }).selectOption('custom')
  await page.getByLabel('From PKT', { exact: true }).fill('2020-01-01T05:00')
  await page.getByLabel('To PKT', { exact: true }).fill('2099-01-01T05:00')
  await page.getByRole('button', { name: 'Apply filters' }).click()
  await expect(page.getByText('1 matching record', { exact: true })).toBeVisible()
  expect(last.searchParams.get('q')).toBe('192.0.2.21')
  expect(last.searchParams.get('status')).toBe('RESOLVED')
  expect(last.searchParams.get('node')).toBe('web_node')
  expect(last.searchParams.get('from')).toBe('2020-01-01T00:00:00.000Z')
  await page.getByRole('combobox', { name: 'Incidents per page' }).selectOption('10')
  await expect.poll(() => last.searchParams.get('page_size')).toBe('10')
})

test('list refresh avoids skeleton flashes while errors and offline still hide records', async ({ page, context }) => {
  await installIncidentFixtures(page)
  await page.goto('/incidents')
  await expect(page.getByText('31 matching records')).toBeVisible()
  await context.setOffline(true)
  await expect(page.getByRole('heading', { name: 'Browser is offline' })).toBeVisible()
  await expect(page.locator('.incident-record-link')).toHaveCount(0)
  await context.setOffline(false)
  await expect(page.getByText('31 matching records')).toBeVisible()
  await page.route('**/api/dashboard/incidents?*', async route => {
    await new Promise(resolve => setTimeout(resolve, 350))
    await route.fulfill({ status: 503, json: { error: { code: 'DATABASE_UNAVAILABLE', message: 'Stored records unavailable.' } } })
  })
  await page.getByRole('button', { name: 'Refresh incidents' }).click()
  await expect(page.getByRole('status', { name: 'Loading data' })).toHaveCount(0)
  await expect(page.getByRole('alert')).toContainText('Stored records unavailable.')
  await expect(page.locator('.incident-record-link')).toHaveCount(0)
  await page.unrouteAll({ behavior: 'wait' })
  await installIncidentFixtures(page, { empty: true })
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByText('No matching incidents', { exact: true })).toBeVisible()
})

test('investigation shows stored details, missing references, expandable legacy evidence and paginated node filters', async ({ page }) => {
  await installIncidentFixtures(page)
  await page.goto('/incidents/1042')
  await expect(page.locator('.incident-overview')).toContainText('92')
  await expect(page.locator('.incident-overview')).toContainText('RESOLVED')
  await expect(page.getByText('Incident change history is not stored', { exact: false })).toBeVisible()
  await expect(page.locator('.incident-missing-note')).toContainText('1 linked detection')
  await expect(page.locator('.detection-evidence')).toHaveCount(13)
  await page.locator('.detection-evidence summary').first().click()
  await expect(page.getByText('Not supplied (legacy record)', { exact: true })).toBeVisible()
  await expect(page.locator('.detection-evidence[open]').getByText('0.875', { exact: true })).toBeVisible()
  await page.getByRole('combobox', { name: 'Detections per page' }).selectOption('10')
  await expect(page.locator('.detection-evidence')).toHaveCount(10)
  await page.getByRole('button', { name: 'Next page' }).click()
  await expect(page.locator('.detection-evidence')).toHaveCount(3)
  await page.getByRole('combobox', { name: 'Evidence node' }).selectOption('network_node')
  await page.getByRole('button', { name: 'Apply filters' }).click()
  await expect(page.locator('.detection-evidence')).toHaveCount(4)
  await expect(page.locator('.evidence-ledger')).not.toContainText('Web request anomaly')
})

test('missing, invalid and nonexistent incident IDs never invent evidence', async ({ page }) => {
  await installIncidentFixtures(page)
  const requests = []
  page.on('request', request => { if (request.url().includes('/api/dashboard/incidents')) requests.push(request.url()) })
  await page.goto('/investigation')
  await expect(page.getByText('Select an incident to investigate')).toBeVisible()
  expect(requests).toHaveLength(0)
  await page.goto('/incidents/invalid')
  await expect(page.getByText('Invalid incident ID', { exact: true })).toBeVisible()
  expect(requests).toHaveLength(0)
  await page.goto('/incidents/999999')
  await expect(page.getByText('Incident not found', { exact: true })).toBeVisible()
  await expect(page.locator('.evidence-ledger')).toHaveCount(0)
  expect(requests.every(url => !url.includes('/detections'))).toBe(true)
})

test('investigation detail and evidence failures remain separate and retry safely', async ({ page }) => {
  await installIncidentFixtures(page)
  await page.route('**/api/dashboard/incidents/1042/detections?*', route => route.fulfill({ status: 503, json: { error: { message: 'Evidence temporarily unavailable.' } } }))
  await page.goto('/incidents/1042')
  await expect(page.locator('.incident-overview')).toBeVisible()
  await expect(page.getByRole('alert')).toContainText('Evidence temporarily unavailable.')
  await page.route('**/api/dashboard/incidents/1042', route => route.fulfill({ status: 500, json: { error: { message: 'Incident temporarily unavailable.' } } }))
  await page.getByRole('button', { name: 'Refresh incident', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Incident temporarily unavailable.')
  await expect(page.locator('.incident-overview')).toHaveCount(0)
})

test('navigation cancels pending incident reads and no timers remain on other pages', async ({ page }) => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  await page.route('**/api/dashboard/incidents?*', async route => { await gate; await route.fulfill({ status: 503, json: { error: { message: 'Late reply' } } }).catch(() => {}) })
  let aborted = 0
  page.on('requestfailed', request => { if (request.url().includes('/api/dashboard/incidents')) aborted++ })
  await page.goto('/incidents')
  await expect(page.getByRole('status', { name: 'Loading data' })).toBeVisible()
  await page.locator('.desktop-sidebar .nav-link[href="/detections"]').click()
  await expect.poll(() => aborted).toBeGreaterThan(0)
  release()
  await expect(page.getByRole('heading', { name: 'Detections' })).toBeVisible()
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('incident automatic refresh is completion-based and cleaned up on navigation', async ({ page }) => {
  await page.clock.install()
  await installIncidentFixtures(page)
  let calls = 0
  page.on('request', request => { if (/\/incidents\?/.test(request.url())) calls++ })
  await page.goto('/incidents')
  await expect(page.getByText('31 matching records')).toBeVisible()
  await page.getByRole('combobox', { name: 'Incident refresh interval' }).selectOption('60000')
  await expect(page.getByRole('button', { name: 'Refresh incidents' })).toBeEnabled()
  const before = calls
  await page.clock.fastForward(60001)
  await expect.poll(() => calls).toBe(before + 1)
  await expect(page.getByRole('button', { name: 'Refresh incidents' })).toBeEnabled()
  await page.locator('.desktop-sidebar .nav-link[href="/detections"]').click()
  await expect(page.getByRole('heading', { name: 'Detections' })).toBeVisible()
  const stopped = calls
  await page.clock.fastForward(180000)
  expect(calls).toBe(stopped)
})

for (const [label, width, height] of [['desktop', 1440, 1100], ['laptop', 1024, 900], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
  test(`incidents and investigation ${label}: responsive, accessible, populated screenshots`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await installIncidentFixtures(page)
    for (const [path, name] of [['/incidents?page_size=10', 'management'], ['/incidents/1042', 'investigation']]) {
      await page.goto(path)
      if (name === 'management') await expect(page.locator('.incident-record-link')).toHaveCount(10)
      else { await expect(page.locator('.detection-evidence')).toHaveCount(13); await page.locator('.detection-evidence summary').first().click() }
      await page.evaluate(() => document.fonts.ready)
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
      const paginationFits = await page.locator('.incident-pagination').evaluate(element => {
        const outer = element.getBoundingClientRect(), next = element.querySelector('[aria-label="Next page"]').getBoundingClientRect()
        return next.right <= outer.right && next.left >= outer.left
      })
      expect(paginationFits).toBe(true)
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(results.violations.map(item => ({ id: item.id, nodes: item.nodes.map(node => node.target) }))).toEqual([])
      await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0) })
      await page.screenshot({ path: `test-results/screenshots/incidents-${name}-${label}.png`, fullPage: true })
    }
  })
}
