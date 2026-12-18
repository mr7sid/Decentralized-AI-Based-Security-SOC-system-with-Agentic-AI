import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { installFixtures } from './command-fixtures'
import { installIncidentFixtures } from './incident-fixtures'
import { installAgentFixtures, jobId, executionId } from './agent-fixtures'
import { installBlockFixtures } from './block-fixtures'

const stage = process.env.SOC_GRAPHITE_CAPTURE || 'after'
const palette = { '--canvas': '#161616', '--sidebar-surface': '#202020', '--surface': '#262626', '--border': '#393939', '--accent': '#78A9FF', '--text-primary': '#F4F4F4', '--text-secondary': '#A8A8A8', '--success': '#42BE65', '--warning': '#F1C21B', '--critical': '#FA4D56' }
const views = [['/command-center', 'overview'], ['/incidents', 'incidents'], [`/ai-operations/${jobId}`, 'investigation'], ['/approvals', 'approvals'], [`/blocks/${executionId}`, 'blocks'], ['/nodes', 'nodes'], ['/approvals?records=audit', 'audit']]
for (const width of [1440, 390]) test(`graphite color-only verification at ${width}px`, async ({ page }) => {
  test.setTimeout(180000)
  await page.setViewportSize({ width, height: width < 640 ? 844 : 1000 })
  await page.clock.setFixedTime(new Date('2026-11-11T12:00:00Z'))
  await installFixtures(page); await installAgentFixtures(page); await installBlockFixtures(page)
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
  const directory = 'block-integration-results/graphite-theme'
  await mkdir(`${directory}/${stage}`, { recursive: true })
  for (const [path, name] of views) {
    if (name === 'incidents') await installIncidentFixtures(page)
    await page.goto(path); await expect(page.locator('main h1')).toBeVisible()
    await expect(page.getByRole('status', { name: 'Loading data' })).toHaveCount(0)
    await page.evaluate(() => document.fonts.ready)
    if (name === 'approvals') {
      await page.getByRole('button', { name: /00000000.*INC-6/ }).click()
      await page.getByRole('button', { name:'Review and Approve',exact:true }).click()
      await expect(page.getByLabel('Analyst reason')).toBeVisible()
    }
    if (name === 'approvals') await page.getByRole('button', { name:'Cancel',exact:true }).click()
    const geometry = await page.locator('.sidebar, main, main h1, main .panel, main .button, main .metric, main table, main th, main td, .sidebar-health').evaluateAll(elements => elements.map(el => {
      const box = el.getBoundingClientRect(), style = getComputedStyle(el)
      return { tag: el.tagName, className: el.className, x: box.x, y: box.y, width: box.width, height: box.height, font: style.font, padding: style.padding, gap: style.gap }
    }))
    const file = `${directory}/before/${name}-${width}.json`
    if (stage === 'before') await writeFile(file, JSON.stringify(geometry))
    else {
      // The old-theme geometry is private local review evidence, not a fixture
      // required by a fresh Git checkout. Opt in after capturing it explicitly.
      if (process.env.SOC_GRAPHITE_COMPARE_GEOMETRY === '1') {
        const previous = JSON.parse(await readFile(file, 'utf8'))
        expect(geometry).toHaveLength(previous.length)
        geometry.forEach((box, index) => {
          const { x, y, width, height, ...styles } = box
          const { x: oldX, y: oldY, width: oldWidth, height: oldHeight, ...oldStyles } = previous[index]
          expect(styles).toEqual(oldStyles)
          // Receipt fixtures use real creation times. Proportional digits can
          // redistribute intrinsic table columns; compare their row geometry and
          // exact font/padding, and compare full bounding boxes for the table and
          // all other elements. CSS declarations are checked separately as well.
          const pairs = ['TH', 'TD'].includes(box.tag) ? [[y, oldY], [height, oldHeight]] : [[x, oldX], [y, oldY], [width, oldWidth], [height, oldHeight]]
          for (const [current, old] of pairs) expect(Math.abs(current - old)).toBeLessThanOrEqual(1)
        })
      }
      const tokens = await page.evaluate(keys => Object.fromEntries(keys.map(key => [key, getComputedStyle(document.documentElement).getPropertyValue(key).trim().toUpperCase()])), Object.keys(palette))
      expect(tokens).toEqual(palette)
      expect(await page.locator('.desktop-sidebar .sidebar').evaluate(el => getComputedStyle(el).backgroundColor)).toBe('rgb(32, 32, 32)')
      expect(await page.locator('main .panel').first().evaluate(el => getComputedStyle(el).backgroundColor)).toBe('rgb(38, 38, 38)')
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect(results.violations.map(v => ({ id: v.id, targets: v.nodes.map(n => n.target) }))).toEqual([])
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    await page.screenshot({ path: `${directory}/${stage}/${name}-${width}.png`, fullPage: true })
  }
  expect(errors).toEqual([])
})
