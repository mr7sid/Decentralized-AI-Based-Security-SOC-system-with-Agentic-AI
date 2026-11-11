import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installFixtures } from './command-fixtures'
import { installAgentFixtures, jobId, executionId } from './agent-fixtures'
import { installBlockFixtures } from './block-fixtures'

async function fixtures(page) { await installFixtures(page); await installAgentFixtures(page); return installBlockFixtures(page) }
test('operational dashboard precedes analytics and uses scoped response API counts', async ({ page }) => {
  await fixtures(page); await page.goto('/command-center')
  await expect(page.locator('.cc-metrics .metric')).toHaveCount(6)
  await expect(page.locator('.metric').filter({ hasText: 'Pending approvals' }).locator('.metric-value')).toHaveText('1')
  await expect(page.locator('.metric').filter({ hasText: 'Active IP blocks' }).locator('.metric-value')).toHaveText('1')
  const positions = await page.locator('.action-required,.cc-incidents,.cc-analytics-grid').evaluateAll(elements => elements.map(x => x.getBoundingClientRect().top))
  expect(positions[0]).toBeLessThanOrEqual(positions[1] + 2); expect(positions[1]).toBeLessThan(positions[2])
  await page.locator('.desktop-sidebar a[href="/approvals?records=audit"]').click()
  await expect(page.getByRole('combobox', { name: 'Agent response records' })).toHaveValue('audit')
  await expect(page.locator('.desktop-sidebar .nav-link.active')).toHaveCount(1)
})
for (const simulated of [false, true]) test(`reasoned confirmed unblock preserves ${simulated ? 'simulation' : 'PayNova'} semantics and CSRF`, async ({ page }) => {
  await installFixtures(page); await installAgentFixtures(page); const fixture = await installBlockFixtures(page, { simulated })
  await page.goto(`/blocks/${executionId}`)
  await expect(page.getByText(simulated ? 'BLOCK_SIMULATED' : 'BLOCK_APPLIED', { exact: true }).first()).toBeVisible()
  await expect(page.locator('.block-lifecycle')).toContainText(/\d{2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2} [AP]M PKT/)
  await page.getByRole('button', { name: 'Unblock', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('button', { name: 'Confirm Unblock' })).toBeDisabled()
  await dialog.getByLabel('Unblock reason').fill('Reviewed fixture record; test complete.')
  await expect(dialog.getByRole('button', { name: 'Confirm Unblock' })).toBeDisabled()
  await dialog.getByLabel('I confirm this IP and target asset.').check()
  await dialog.getByRole('button', { name: 'Confirm Unblock' }).click()
  await expect(page.getByText('UNBLOCKED', { exact: true }).first()).toBeVisible()
  expect(fixture.calls).toHaveLength(1); expect(fixture.calls[0].headers['x-csrf-token']).toBe('fixture-csrf')
  expect(fixture.calls[0].body.confirmed).toBe(true); expect(fixture.calls[0].body.reason).toBe('Reviewed fixture record; test complete.')
  await expect(page.getByRole('cell', { name: simulated ? 'BLOCK_SIMULATED' : 'BLOCK_APPLIED', exact: true })).toBeVisible()
})
test('failed verification keeps the active record and visible audit failure', async ({ page }) => {
  await installFixtures(page); await installAgentFixtures(page); await installBlockFixtures(page, { failed: true })
  await page.goto(`/blocks/${executionId}`); await page.getByRole('button', { name: 'Unblock', exact: true }).click()
  await page.getByLabel('Unblock reason').fill('Failure fixture.'); await page.getByLabel('I confirm this IP and target asset.').check()
  await page.getByRole('button', { name: 'Confirm Unblock' }).click()
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('unchanged')
  await page.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(page.getByText('ACTIVE', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('cell', { name: 'UNBLOCK_FAILED', exact: true })).toBeVisible()
})
for (const width of [1440, 1024, 820, 390, 320]) test(`Sentinel key workflows at ${width}px: screenshots, accessibility, no overflow or console errors`, async ({ page }) => {
  test.setTimeout(120000); await page.setViewportSize({ width, height: width < 640 ? 844 : 1000 })
  await fixtures(page); const errors = []
  page.on('pageerror', error => errors.push(error.message)); page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
  for (const [path, name] of [['/command-center', 'command'], [`/ai-operations/${jobId}`, 'investigation'], ['/approvals', 'approval'], [`/blocks/${executionId}`, 'block']]) {
    await page.goto(path); await expect(page.locator('main h1')).toBeVisible({ timeout: 15000 }); await page.evaluate(() => document.fonts.ready)
    await expect(page.getByRole('status', { name: 'Loading data' })).toHaveCount(0, { timeout: 15000 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
    expect(result.violations.map(item => ({ id: item.id, targets: item.nodes.map(x => x.target) }))).toEqual([])
    await page.screenshot({ path: `test-results/screenshots/sentinel-${name}-${width}.png`, fullPage: true })
  }
  await page.getByRole('button', { name: 'Unblock', exact: true }).click()
  await expect(page.getByRole('dialog')).toBeVisible(); await page.keyboard.press('Tab')
  expect(await page.evaluate(() => Boolean(document.activeElement.closest('[role="dialog"]')))).toBe(true)
  await page.keyboard.press('Escape'); expect(errors).toEqual([])
})
