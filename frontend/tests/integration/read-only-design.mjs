// Read-only visual verification of the existing approved local clone profile.
import { chromium } from '@playwright/test'
import { readFile, mkdir, writeFile } from 'node:fs/promises'
const state = JSON.parse(await readFile('../logs/managed-soc/default/processes.json', 'utf8'))
const port = state.ports?.frontend
if (state.database !== 'fyp_soc_phase6c_20261025_173838_02034dc7' || !state.ready || !Number.isInteger(port) || port < 1024 || port > 65535 || port === 5432) throw Error('Approved ready clone profile required')
const browser = await chromium.launch({ channel: 'chrome', headless: true })
const report = { database: state.database, readOnly: true, syntheticFixtures: false, pages: [] }
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } })
  await page.route('**/api/**', route => ['GET', 'HEAD', 'OPTIONS'].includes(route.request().method()) ? route.continue() : route.abort())
  await mkdir('block-integration-results', { recursive: true })
  for (const [path, name] of [['/command-center', 'command'], ['/incidents?range=all', 'incidents'], ['/detections?range=all', 'detections'], ['/nodes', 'nodes']]) {
    await page.goto(`http://127.0.0.1:${port}${path}`)
    await page.locator('main h1').waitFor()
    await page.getByRole('status', { name: 'Loading data' }).waitFor({ state: 'hidden' }).catch(async () => {
      await page.waitForFunction(() => !document.querySelector('main [aria-label="Loading data"]'))
    })
    await page.evaluate(() => document.fonts.ready)
    const screenshot = `block-integration-results/sentinel-real-${name}.png`
    await page.screenshot({ path: screenshot, fullPage: true })
    report.pages.push({ path, title: await page.locator('main h1').textContent(), screenshot, noPageOverflow: await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth) })
  }
} finally { await browser.close() }
await writeFile('../logs/sentinel-real-readonly.json', JSON.stringify(report, null, 2))
console.log(JSON.stringify(report, null, 2))
