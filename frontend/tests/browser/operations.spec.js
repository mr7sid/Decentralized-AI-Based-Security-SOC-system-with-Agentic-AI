import { test, expect } from '@playwright/test'
import { installFixtures, responseFor } from './command-fixtures'

test('node health is independent from activity and links use actual supported node filters', async ({ page }) => {
  await installFixtures(page)
  await page.route('**/api/dashboard/nodes?*', route => {
    const body = responseFor('/nodes', new URL(route.request().url()).searchParams)
    body.data.items[0].stored_activity = { detection_count: 0, latest_event_timestamp: null }
    body.data.items[1].health = { ...body.data.items[1].health, status: 'invalid_response', http_status: 503 }
    return route.fulfill({ json: body })
  })
  await page.goto('/nodes')
  await expect(page.locator('.monitoring-card')).toHaveCount(3)
  const cards = page.locator('.monitoring-card')
  await expect(cards.nth(0)).toContainText('Healthy')
  await expect(cards.nth(0)).toContainText('0 detections in range')
  await expect(cards.nth(0)).toContainText('No stored events in this range')
  await expect(cards.nth(1)).toContainText('Unexpected response')
  await expect(cards.nth(1)).toContainText('503')
  await expect(cards.nth(2)).toContainText('Unreachable')
  await expect(cards.nth(2).locator('.monitoring-count')).not.toHaveText(/^0 /)
  await expect(cards.nth(2).getByRole('link')).toHaveAttribute('href', '/detections?node=web_node&range=24h')
  await expect(page.locator('.monitoring-page')).not.toContainText(/99%|CPU usage|packets\/sec/)
})

test('activity window filters the server query without changing the health scope', async ({ page }) => {
  await installFixtures(page)
  const queries = []
  page.on('request', request => { if (request.url().includes('/api/dashboard/nodes?')) queries.push(new URL(request.url()).searchParams) })
  await page.goto('/nodes')
  await expect(page.getByText('Monitoring response received')).toBeVisible()
  await page.getByRole('combobox', { name: 'Node activity window' }).selectOption('7d')
  await expect(page.getByText('Monitoring response received')).toBeVisible()
  expect(Date.parse(queries.at(-1).get('to')) - Date.parse(queries.at(-1).get('from'))).toBe(7 * 86400000)
  expect([...queries.at(-1).keys()].sort()).toEqual(['from', 'to'])
  await expect(page.locator('.monitoring-card').first().getByRole('link')).toHaveAttribute('href', '/detections?node=authentication_node&range=7d')
})

test('loading, database failure, retry, offline and online recovery hide stale health', async ({ page, context }) => {
  await installFixtures(page)
  let release
  const gate = new Promise(resolve => { release = resolve })
  await page.route('**/api/dashboard/nodes?*', async route => { await gate; await route.fulfill({ status: 503, json: { error: { message: 'Database unavailable.' } } }) })
  await page.goto('/nodes')
  await expect(page.getByRole('status', { name: 'Loading data' })).toBeVisible()
  release()
  await expect(page.getByText('Database unavailable.', { exact: true })).toBeVisible()
  await expect(page.locator('.monitoring-card')).toHaveCount(0)
  await page.unroute('**/api/dashboard/nodes?*')
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.locator('.monitoring-card')).toHaveCount(3)
  await context.setOffline(true)
  await expect(page.getByRole('heading', { name: 'Browser is offline' })).toBeVisible()
  await expect(page.locator('.monitoring-card')).toHaveCount(0)
  await context.setOffline(false)
  await expect(page.locator('.monitoring-card')).toHaveCount(3)
})

test('no stored events and unconfigured probes are explained without inventing telemetry', async ({ page }) => {
  await installFixtures(page, { empty: true })
  await page.route('**/api/dashboard/nodes?*', route => {
    const body = responseFor('/nodes')
    body.data.items.forEach(item => { item.health.status = 'not_configured'; item.health.http_status = null; item.stored_activity = { detection_count: 0, latest_event_timestamp: null } })
    return route.fulfill({ json: body })
  })
  await page.goto('/nodes')
  await expect(page.getByText('Not configured', { exact: true })).toHaveCount(3)
  await expect(page.getByText('No stored events in this range', { exact: true })).toHaveCount(3)
})

test('refresh has no overlapping cycles and stops after leaving monitoring', async ({ page }) => {
  await page.clock.install()
  await installFixtures(page)
  let calls = 0
  page.on('request', request => { if (request.url().includes('/api/dashboard/nodes?')) calls++ })
  await page.goto('/nodes')
  await expect(page.getByText('Monitoring response received')).toBeVisible()
  const before = calls
  await page.clock.fastForward(60001)
  await expect.poll(() => calls).toBe(before + 1)
  await expect(page.getByRole('button', { name: 'Refresh nodes' })).toBeEnabled()
  await page.locator('.desktop-sidebar .nav-link[href="/ai-operations"]').click()
  await expect(page.getByRole('heading', { name: 'AI Investigations', exact: true })).toBeVisible()
  const stopped = calls
  await page.clock.fastForward(180000)
  expect(calls).toBe(stopped)
})

test('unconfigured agent workspaces remain unavailable with no privileged actions', async ({ page }) => {
  await installFixtures(page)
  const requests = [], errors = []
  page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/')) requests.push(request.url()) })
  page.on('pageerror', error => errors.push(error.message))
  for (const path of ['/ai-operations', '/approvals']) {
    await page.goto(path)
    await expect(page.getByText('Agent backend unavailable', { exact: true })).toBeVisible()
    await expect(page.getByRole('button', { name: /^(Approve|Reject|Block|Run agent)$/i })).toHaveCount(0)
  }
  expect(requests.length).toBeGreaterThan(0)
  expect(requests.every(url => ['/api/dashboard/nodes', '/api/agent/status'].includes(new URL(url).pathname))).toBe(true)
  expect(errors).toEqual([])
})
