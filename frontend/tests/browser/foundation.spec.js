import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installFixtures } from './command-fixtures'
import { installIncidentFixtures } from './incident-fixtures'
import { installDetectionFixtures } from './detection-fixtures'
import { mkdir, writeFile, unlink } from 'node:fs/promises'
import { randomUUID } from 'node:crypto'

test.beforeEach(async ({ page }) => { await installFixtures(page); await installIncidentFixtures(page); await installDetectionFixtures(page) })

test('generated HTML reports never reload the running dashboard', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
  await mkdir('block-integration-results', { recursive: true })
  const path = `block-integration-results/watcher-${randomUUID()}.html`
  const reloaded = page.waitForEvent('framenavigated', { predicate: frame => frame === page.mainFrame(), timeout: 1500 })
    .then(() => true, error => { if (error.name === 'TimeoutError') return false; throw error })
  try {
    await writeFile(path, '<!doctype html><html><body>Generated test snapshot only.</body></html>')
    expect(await reloaded).toBe(false)
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
  } finally { await unlink(path) }
})

const routes = [
  ['/command-center', 'Overview'], ['/incidents', 'Incidents'],
  ['/detections', 'Detections'],
  ['/nodes', 'Node Monitoring'], ['/ai-operations', 'AI Investigations'], ['/approvals', 'Response Requests'],
]

test('desktop navigation, sidebar collapse, deep links, and dashboard-only requests', async ({ page }) => {
  const requests = [], errors = []
  page.on('request', request => { if (/\/(api|health|ready)(\/|$)/.test(new URL(request.url()).pathname)) requests.push(request.url()) })
  page.on('pageerror', error => errors.push(error.message))
  await page.setViewportSize({ width: 1440, height: 1000 })
  await page.goto('/')
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  for (const [path, title] of routes) {
    await page.locator(`.desktop-sidebar .nav-link[href="${path}"]`).click()
    await expect(page.getByRole('heading', { level: 1, name: title, exact: true })).toBeVisible()
    await expect(page).toHaveTitle('Decentralized AI SOC')
    await expect(page.locator('body')).not.toContainText(/AEGIS/i)
    await expect(page.locator('.desktop-sidebar .brand')).toHaveAccessibleName('SOC Dashboard')
    await expect(page.locator('.desktop-sidebar .nav-link.active')).toHaveCount(1)
  }
  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  await expect(page.locator('.app-layout')).toHaveClass(/sidebar-collapsed/)
  await page.getByRole('button', { name: 'Expand sidebar' }).click()
  await page.goto('/incidents/123')
  await expect(page.getByText('Incident not found', { exact: true })).toBeVisible()
  await expect(page.locator('.desktop-sidebar .nav-link.active')).toHaveCount(1)
  await page.goto('/does-not-exist')
  await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible()
  expect(requests.every(url => new URL(url).pathname.startsWith('/api/dashboard/') || ['/api/agent/status', '/api/agent/session', '/health', '/ready'].includes(new URL(url).pathname))).toBe(true)
  expect(errors).toEqual([])
})

for (const [label, width, height] of [['desktop', 1440, 1000], ['laptop', 1024, 900], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
  test(`${label}: all pages fit the viewport and meet automated accessibility checks`, async ({ page }) => {
    // Seven full-page accessibility scans and screenshots share this test.
    test.setTimeout(60000)
    await page.setViewportSize({ width, height })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
    for (const [path, title] of routes) {
      await page.goto(path)
      await expect(page.getByRole('heading', { level: 1, name: title, exact: true })).toBeVisible()
      await page.evaluate(() => document.fonts.ready)
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(results.violations.map(item => ({ id: item.id, nodes: item.nodes.map(node => node.target) }))).toEqual([])
      await page.screenshot({ path: `test-results/screenshots/${label}-${path.slice(1)}.png`, fullPage: true })
    }
    expect(errors).toEqual([])
  })
}

test('mobile navigation and workspace dialog trap focus and close with Escape', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/')
  const open = page.getByRole('button', { name: 'Open navigation' })
  await open.click()
  await expect(page.getByRole('dialog', { name: 'Navigation' })).toBeVisible()
  await page.keyboard.press('Shift+Tab')
  expect(await page.evaluate(() => !!document.activeElement.closest('[role="dialog"]'))).toBe(true)
  await page.getByRole('link', { name: 'Node Monitoring', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Node Monitoring', exact: true })).toBeVisible()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await page.getByRole('button', { name: 'Workspace information' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByRole('dialog')).toContainText('Decentralized AI SOC System with Agentic AI')
  await expect(page.getByRole('dialog')).not.toContainText(/AEGIS/i)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Workspace information' })).toBeFocused()
})

test('incident filters reset to real server-side results', async ({ page }) => {
  await page.goto('/incidents')
  await page.getByRole('searchbox', { name: 'Search incidents' }).fill('192.0.2.1')
  await page.getByRole('combobox', { name: 'Severity' }).selectOption('HIGH')
  await page.getByRole('button', { name: 'Reset', exact: true }).click()
  await expect(page.getByRole('searchbox')).toHaveValue('')
  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('')
  await expect(page.getByText('31 matching records')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Next page' })).toBeEnabled()
})

test('Command Center reports API availability and safe failure states', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByText('Dashboard APIs responding', { exact: false })).toBeVisible()
  await page.route('**/api/dashboard/**', route => route.fulfill({ status: 503, json: { error: { message: 'Schema is not ready.' } } }))
  await page.getByRole('button', { name: 'Refresh data' }).click()
  await expect(page.getByText('Dashboard data is unavailable', { exact: false })).toBeVisible()
  await expect(page.locator('.cc-page')).toContainText('Schema is not ready.')
})
