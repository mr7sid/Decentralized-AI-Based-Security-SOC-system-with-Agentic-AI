import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installFixtures, responseFor } from './command-fixtures'

test('populated dashboard uses API counts, chart series, incidents, and node statuses', async ({ page }) => {
  await installFixtures(page)
  await page.goto('/')
  await expect(page.locator('.cc-metrics .metric-value').first()).toHaveText('900')
  await expect(page.getByRole('link', { name: /Potential Multi-Stage Intrusion/ })).toBeVisible()
  await expect(page.locator('.cc-node')).toHaveCount(3)
  await expect(page.locator('.cc-node').last()).toContainText('Unreachable')
  await expect(page.getByText('Dashboard connected', { exact: true })).toBeVisible()
  await expect(page.locator('.recharts-area')).toHaveCount(3)
  await page.getByRole('link', { name: /Potential Multi-Stage Intrusion/ }).click()
  await expect(page).toHaveURL(/incidents\/1042$/)
})

test('empty data is shown as actual zeroes with honest empty states', async ({ page }) => {
  await installFixtures(page, { empty: true })
  await page.goto('/')
  await expect(page.locator('.cc-metrics .metric-value').first()).toHaveText('0')
  await expect(page.locator('.cc-metrics .metric').filter({ hasText: 'Critical threats' }).locator('.metric-value')).toHaveText('0')
  await expect(page.getByText('No detection activity', { exact: true })).toBeVisible()
  await expect(page.getByText('No incidents in this range', { exact: true })).toHaveCount(2)
  await expect(page.locator('.recharts-area')).toHaveCount(0)
})

test('a pending refresh keeps populated charts and KPI elements mounted without a skeleton flash', async ({ page }) => {
  await installFixtures(page)
  await page.goto('/')
  const metric = page.locator('.cc-metrics .metric-value').first()
  await expect(metric).toHaveText('900')
  await metric.evaluate(element => { window.savedMetricElement = element })
  let release, entered = false
  const gate = new Promise(resolve => { release = resolve })
  await page.route('**/api/dashboard/**', async route => { entered = true; await gate; await route.fallback() })
  await page.getByRole('button', { name: 'Refresh data' }).click()
  await expect.poll(() => entered).toBe(true)
  await expect(metric).toHaveText('900')
  expect(await metric.evaluate(element => element === window.savedMetricElement)).toBe(true)
  await expect(page.getByRole('status', { name: 'Loading data' })).toHaveCount(0)
  release()
  await expect(metric).toHaveText('900')
})

test('pending requests show skeletons and disable manual refresh', async ({ page }) => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  await page.route('**/api/dashboard/**', async route => {
    await gate
    const url = new URL(route.request().url())
    await route.fulfill({ json: responseFor(url.pathname, url.searchParams) })
  })
  await page.goto('/')
  await expect(page.getByRole('button', { name: 'Refreshing…' })).toBeDisabled()
  await expect(page.getByRole('status', { name: 'Loading data' }).first()).toBeVisible()
  await expect(page.locator('.cc-metrics .has-value')).toHaveCount(0)
  release()
  await expect(page.getByRole('button', { name: 'Refresh data' })).toBeEnabled()
})

test('failed refresh removes previous values; partial errors preserve only successful panels', async ({ page }) => {
  await installFixtures(page)
  await page.goto('/')
  await expect(page.locator('.cc-metrics .has-value')).toHaveCount(4)
  await page.route('**/api/dashboard/overview?*', route => route.fulfill({ status: 503, json: { error: { message: 'Overview unavailable.' } } }))
  await page.getByRole('button', { name: 'Refresh data' }).click()
  await expect(page.getByText('Partial data', { exact: true })).toBeVisible()
  await expect(page.locator('.cc-metrics .has-value')).toHaveCount(1)
  await expect(page.locator('.cc-incidents')).toContainText('Potential Multi-Stage Intrusion')
  await page.route('**/api/dashboard/**', route => route.abort('connectionrefused'))
  await page.getByRole('button', { name: 'Refresh data' }).click()
  await expect(page.getByText('Data unavailable', { exact: true })).toBeVisible()
  await expect(page.locator('.cc-incidents')).not.toContainText('Potential Multi-Stage Intrusion')
  await expect(page.locator('.cc-node')).toHaveCount(0)
})

test('offline clears stored values and reconnect retries', async ({ page, context }) => {
  await installFixtures(page)
  await page.goto('/')
  await expect(page.locator('.cc-metrics .has-value')).toHaveCount(4)
  await context.setOffline(true)
  await expect(page.getByText('Browser offline', { exact: true })).toBeVisible()
  await expect(page.locator('.cc-metrics .has-value')).toHaveCount(0)
  await context.setOffline(false)
  await expect(page.locator('.cc-metrics .has-value')).toHaveCount(4)
})

test('time-range selector uses identical range on every query and cancels superseded requests', async ({ page }) => {
  await installFixtures(page)
  const urls = []
  page.on('request', request => { if (request.url().includes('/api/dashboard/')) urls.push(new URL(request.url())) })
  await page.goto('/')
  await expect(page.getByText('Dashboard connected', { exact: true })).toBeVisible()
  urls.length = 0
  await page.getByRole('combobox', { name: 'Dashboard time range' }).selectOption('7d')
  await expect(page.getByText('Dashboard connected', { exact: true })).toBeVisible()
  await expect.poll(() => urls.length).toBe(6)
  const from = urls[0].searchParams.get('from'), to = urls[0].searchParams.get('to')
  expect(Date.parse(to) - Date.parse(from)).toBe(7 * 86400000)
  expect(urls.every(url => url.searchParams.get('from') === from && url.searchParams.get('to') === to)).toBe(true)
  expect(urls.find(url => url.pathname.endsWith('/trends')).searchParams.get('interval')).toBe('day')
})

test('refresh runs after completion without overlap and stops after navigation', async ({ page }) => {
  await page.clock.install()
  await installFixtures(page)
  let calls = 0
  page.on('request', request => { if (request.url().includes('/api/dashboard/overview?')) calls++ })
  await page.goto('/')
  await expect(page.getByText('Dashboard connected', { exact: true })).toBeVisible()
  const initial = calls
  await page.clock.fastForward(60001)
  await expect.poll(() => calls).toBe(initial + 1)
  await expect(page.getByRole('button', { name: 'Refresh data' })).toBeEnabled()
  await page.getByRole('combobox', { name: 'Auto-refresh interval' }).selectOption('0')
  await expect(page.getByRole('button', { name: 'Refresh data' })).toBeEnabled()
  const paused = calls
  await page.clock.fastForward(120000)
  expect(calls).toBe(paused)
  await page.locator('.desktop-sidebar .nav-link[href="/incidents"]').click()
  await page.clock.fastForward(300000)
  expect(calls).toBe(paused)
})

test('changing range cancels pending requests and late responses cannot replace the new range', async ({ page }) => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  let aborted = 0
  page.on('requestfailed', request => { if (request.url().includes('/api/dashboard/')) aborted++ })
  await page.route('**/api/dashboard/**', async route => {
    const url = new URL(route.request().url())
    if (Date.parse(url.searchParams.get('to')) - Date.parse(url.searchParams.get('from')) === 86400000) await gate
    await route.fulfill({ json: responseFor(url.pathname, url.searchParams) }).catch(() => {})
  })
  await page.goto('/')
  await expect(page.getByRole('button', { name: 'Refreshing…' })).toBeDisabled()
  await page.getByRole('combobox', { name: 'Dashboard time range' }).selectOption('7d')
  await expect(page.getByText('Dashboard connected', { exact: true })).toBeVisible()
  const current = await page.locator('.cc-metrics .metric-value').first().textContent()
  await expect.poll(() => aborted).toBeGreaterThanOrEqual(5)
  release()
  await expect(page.locator('.cc-metrics .metric-value').first()).toHaveText(current)
  await expect(page.getByRole('combobox', { name: 'Dashboard time range' })).toHaveValue('7d')
})

for (const [label, width, height] of [['desktop', 1440, 1100], ['laptop', 1024, 900], ['tablet', 820, 1180], ['mobile', 390, 844], ['small-mobile', 320, 740]]) {
  test(`Command Center ${label}: representative fixture, accessibility, and responsive screenshot`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await installFixtures(page)
    await page.goto('/')
    await expect(page.getByText('Dashboard connected', { exact: true })).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
    expect(results.violations.map(item => ({ id: item.id, nodes: item.nodes.map(node => node.target) }))).toEqual([])
    await page.screenshot({ path: `test-results/screenshots/command-center-${label}-populated.png`, fullPage: true })
  })
}
