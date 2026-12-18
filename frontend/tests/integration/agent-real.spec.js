// Actual Flask sessions, PostgreSQL jobs and persisted mock-Groq decisions.
// No browser interception, real external model calls or production connections.
import { test, expect } from '@playwright/test'
const signIn = async page => {
  await page.goto('/ai-operations')
  await page.getByLabel('Analyst username').fill('e2e-analyst')
  await page.getByLabel('Password', { exact: true }).fill(process.env.SOC_AGENT_TEST_PASSWORD)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Agent investigations', exact: true })).toBeVisible()
}
test('real authenticated UI reads persisted graph result, evidence and audit records', async ({ page }) => {
  await signIn(page)
  await expect(page.getByRole('link', { name: 'INC-900001', exact: false })).toBeVisible()
  await page.getByRole('link', { name: 'INC-900001', exact: false }).click()
  await expect(page.getByRole('heading', { name: 'AI Assessment', exact:true })).toBeVisible()
  await expect(page.getByText('Two authorized node observations support analyst review.', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('cell',{ name:'EXECUTION_SIMULATED',exact:true })).toBeVisible()
  await page.screenshot({ path: 'agent-integration-results/real-agent-investigation.png', fullPage: true })
})
test('real approval UI distinguishes completed simulation from an actual block', async ({ page }) => {
  await signIn(page)
  await page.locator('.desktop-sidebar .nav-link[href="/approvals"]').click()
  await page.getByRole('combobox', { name: 'Agent response records' }).selectOption('executions')
  await expect(page.getByText('Simulation only · no real enforcement', { exact: true })).toBeVisible()
  await expect(page.locator('tbody .badge').filter({ hasText: /^SIMULATED$/ })).toBeVisible()
  await page.screenshot({ path: 'agent-integration-results/real-simulation-receipt.png', fullPage: true })
  await page.getByRole('combobox', { name: 'Agent response records' }).selectOption('blocks')
  await expect(page.locator('tbody .badge').filter({ hasText: /^BLOCK_SIMULATED$/ })).toBeVisible()
})
