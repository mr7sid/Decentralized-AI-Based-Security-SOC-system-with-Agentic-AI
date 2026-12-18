import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installFixtures } from './command-fixtures'
import { installIncidentFixtures } from './incident-fixtures'
import { installDetectionFixtures } from './detection-fixtures'
import { installAgentFixtures, jobId, executionId } from './agent-fixtures'
import { installBlockFixtures } from './block-fixtures'

const stage = process.env.SOC_DESIGN_CAPTURE || 'after'
const widths = stage === 'before' ? [1440, 390] : [1440, 1024, 820, 390, 320]
const routes = [['/command-center', 'overview'], ['/incidents', 'incidents'], ['/incidents/1042', 'incident'], ['/detections', 'detections'], ['/detections/302', 'detection'], ['/nodes', 'nodes'], ['/ai-operations', 'ai-list'], [`/ai-operations/${jobId}`, 'ai-detail'], ['/approvals', 'approvals'], ['/blocks', 'blocks'], [`/blocks/${executionId}`, 'block-detail'], ['/approvals?records=audit', 'audit']]
for (const width of widths) test(`visual comparison ${stage} at ${width}px`, async ({ page }) => {
  test.setTimeout(240000)
  await page.setViewportSize({ width, height: width < 640 ? 844 : 1000 })
  await installFixtures(page); await installAgentFixtures(page); await installBlockFixtures(page)
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
  for (const [route, name] of routes) {
    // Each fixture collection models a different test dataset. Install record
    // fixtures only after the overview capture, avoiding contradictory totals.
    if (name === 'incidents') { await installIncidentFixtures(page); await installDetectionFixtures(page) }
    await page.goto(route)
    await expect(page.locator('main h1')).toBeVisible()
    await expect(page.getByRole('status', { name: 'Loading data' })).toHaveCount(0)
    await page.evaluate(() => document.fonts.ready)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    if (stage === 'after') {
      if (width < 640) {
        // A legacy 600px scroll cap must never clip the responsive record cards.
        for (const table of await page.locator('.table-scroll').all()) {
          expect(await table.evaluate(el => el.scrollHeight <= el.clientHeight + 2)).toBe(true)
        }
      }
      await expect(page.locator('body')).not.toContainText(/Sentinel SOC|Sentinel Command Center|AEGIS/)
      const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(result.violations.map(v => ({ id: v.id, targets: v.nodes.map(n => n.target) }))).toEqual([])
    }
    await page.screenshot({ path: `block-integration-results/final-redesign/${stage}/${name}-${width}.png`, fullPage: true })
    if (stage === 'after' && name === 'approvals') {
      await page.getByRole('button', { name: /00000000.*INC-6/ }).click()
      await page.getByRole('button', { name:'Review and Approve',exact:true }).click()
      await expect(page.getByLabel('Analyst reason')).toBeVisible()
      await expect(page.getByRole('button', { name: 'Approve Request' })).toBeDisabled()
      await page.screenshot({ path: `block-integration-results/final-redesign/after/approval-selected-${width}.png`, fullPage: true })
      const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(result.violations.map(v => v.id)).toEqual([])
    }
  }
  expect(errors).toEqual([])
})
