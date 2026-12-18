import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { installFixtures } from './command-fixtures'
import { installAgentFixtures, jobId, approvalId, executionId } from './agent-fixtures'
import { installBlockFixtures } from './block-fixtures'
const selectedUrl = `/approvals?request=${approvalId}`
async function review(page, action = 'Review and Approve') {
  await page.getByRole('button',{ name:action,exact:true }).click()
  return page.getByRole('dialog')
}
async function approve(page) {
  const dialog = await review(page)
  await dialog.getByLabel('Analyst reason').fill('Reviewed controlled evidence and authorized asset.')
  await dialog.getByRole('checkbox').check()
  await dialog.getByRole('button',{ name:'Approve Request',exact:true }).click()
  await expect(dialog).toHaveCount(0)
}
test.beforeEach(async ({ page }) => { await installFixtures(page) })

test('investigation separates assessment, policy, current enforcement and every technical section', async ({ page }) => {
  await installAgentFixtures(page,{ real:true })
  await page.goto(`/ai-operations/${jobId}`)
  await expect(page.getByRole('heading',{ name:'INC-6 - Controlled cross-node incident',exact:true })).toBeVisible()
  await expect(page.getByText('A block is recommended and requires analyst approval.',{ exact:true })).toBeVisible()
  await expect(page.getByRole('heading',{ name:'AI Assessment',exact:true })).toBeVisible()
  await expect(page.getByRole('heading',{ name:'Deterministic Policy Validation',exact:true })).toBeVisible()
  await expect(page.getByText('Not blocked',{ exact:true }).first()).toBeVisible()
  await expect(page.locator('.workflow-stages > li')).toHaveCount(9)
  for (const name of ['Supporting Evidence','Investigation Workflow','Scoped evidence snapshot','Historical Context','Enforcement Status','Audit History']) await expect(page.getByRole('heading',{ name,exact:true,level:2 })).toBeVisible()
  await page.getByText('Complete persisted investigation checkpoint',{ exact:false }).click()
  await expect(page.locator('#investigation-history')).toContainText('prior')
  await page.locator('#investigation-snapshot').getByText('Detection 301 fields',{ exact:false }).click()
  await expect(page.locator('#investigation-snapshot')).toContainText('ml confidence')
})

test('approval is confirmed once, stays selected, changes filter, survives refresh and is not enforcement', async ({ page }) => {
  const fixture = await installAgentFixtures(page,{ real:true })
  await page.goto(selectedUrl)
  const dialog = await review(page)
  const approveButton = dialog.getByRole('button',{ name:'Approve Request',exact:true })
  await expect(approveButton).toBeDisabled()
  await dialog.getByLabel('Analyst reason').fill('Reviewed controlled evidence and authorized asset.')
  await dialog.getByRole('checkbox').check()
  await approveButton.evaluate(button => { button.click(); button.click() })
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText(/Approval saved successfully/)).toBeVisible()
  await expect(page.getByRole('combobox',{ name:'Response status',exact:true })).toHaveValue('APPROVED')
  await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toBeVisible()
  await expect(page.locator('.response-selected .response-next').getByText('The request was approved, but the IP is not blocked yet.',{ exact:true })).toBeVisible()
  expect(fixture.requests.filter(item => item.path.endsWith('/approve'))).toHaveLength(1)
  expect(fixture.requests.filter(item => item.path.endsWith('/execute'))).toHaveLength(0)
  await expect(page.getByRole('heading',{ name:'Selected response request',exact:true })).toBeFocused()
  await page.reload()
  await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toBeVisible()
  await expect(page.getByRole('button',{ name:'Review and Approve',exact:true })).toHaveCount(0)
  await page.getByRole('combobox',{ name:'Response status',exact:true }).selectOption('PENDING')
  await expect(page.getByText(/This selected request is outside/)).toBeVisible()
  await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toBeVisible()
})

test('execution requires confirmation and displays verified HTTP 403 and one receipt', async ({ page }) => {
  const fixture = await installAgentFixtures(page,{ real:true,initialStatus:'APPROVED' })
  await page.goto(selectedUrl)
  const dialog = await review(page,'Apply Approved Block')
  await expect(dialog.getByRole('button',{ name:'Confirm Apply Block',exact:true })).toBeDisabled()
  await dialog.getByRole('checkbox').check()
  await dialog.getByRole('button',{ name:'Confirm Apply Block',exact:true }).evaluate(button => { button.click(); button.click() })
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText('Block successfully applied.',{ exact:true })).toBeVisible()
  await expect(page.getByText('HTTP 403',{ exact:true }).first()).toBeVisible()
  await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toHaveCount(0)
  await expect(page.getByRole('link',{ name:'View Block Record',exact:true }).first()).toHaveAttribute('href',`/blocks/${executionId}`)
  expect(fixture.requests.filter(item => item.path.endsWith('/execute'))).toHaveLength(1)
  await page.reload(); await expect(page.locator('.response-selected .response-next').getByText('The approved block has been applied.',{ exact:true })).toBeVisible()
})

test('rejection requires reason and confirmation and preserves the selected record', async ({ page }) => {
  const fixture = await installAgentFixtures(page)
  await page.goto(selectedUrl)
  const dialog = await review(page,'Reject Request')
  await dialog.getByLabel('Analyst reason').fill('Evidence does not warrant this response.')
  await dialog.getByRole('checkbox').check()
  await dialog.getByRole('button',{ name:'Confirm Rejection',exact:true }).click()
  await expect(dialog).toHaveCount(0)
  await expect(page.locator('.response-selected .response-next').getByText('Request rejected. No block is authorized by this request.',{ exact:true })).toBeVisible()
  await expect(page.getByRole('button',{ name:'Review and Approve',exact:true })).toHaveCount(0)
  await expect(page.getByRole('combobox',{ name:'Response status',exact:true })).toHaveValue('REJECTED')
  expect(fixture.requests.filter(item => item.path.endsWith('/reject'))).toHaveLength(1)
})

for (const [name,error,text] of [
  ['stale',{ status:409,code:'CONFLICT',message:'Approval is stale: security evidence changed; reinvestigate the current evidence.' },'New security evidence was received after this request was created.'],
  ['expired',{ status:409,code:'CONFLICT',message:'Approval is expired.' },'This approval expired and cannot be applied.'],
  ['session',{ status:403,code:'CSRF_DENIED',message:'Valid CSRF token required.' },'Your secure session expired.'],
  ['unauthorized',{ status:403,code:'ASSET_DENIED',message:'Asset scope is not authorized.' },'You are not authorized to manage responses'],
]) test(`${name} error is readable and preserves technical details`, async ({ page }) => {
  const fixture = await installAgentFixtures(page,{ real:true,initialStatus:'APPROVED' })
  await page.goto(selectedUrl)
  const dialog = await review(page,'Apply Approved Block')
  fixture.failNext(error)
  await dialog.getByRole('checkbox').check(); await dialog.getByRole('button',{ name:'Confirm Apply Block',exact:true }).click()
  await expect(dialog.getByText(text,{ exact:false })).toBeVisible()
  await dialog.getByText('Technical error details',{ exact:false }).click()
  await expect(dialog).toContainText(error.message)
  if (name === 'stale') await expect(dialog.getByRole('link',{ name:'Reinvestigate current evidence',exact:true })).toHaveAttribute('href','/ai-operations?incident_id=6&asset_id=paynova')
})

test('failed enforcement never claims success and offers guarded retry', async ({ page }) => {
  await installAgentFixtures(page,{ real:true,initialStatus:'APPROVED',executionFailed:true })
  await page.goto(selectedUrl)
  await expect(page.locator('.response-selected .response-next').getByText('Approval was saved, but the application could not confirm enforcement. No successful block was recorded.',{ exact:true })).toBeVisible()
  const dialog = await review(page,'Retry approved block')
  await dialog.getByRole('checkbox').check(); await dialog.getByRole('button',{ name:'Confirm Apply Block',exact:true }).click()
  await expect(dialog.getByText(/application did not confirm/)).toBeVisible()
  await expect(page.getByText('Block successfully applied.',{ exact:true })).toHaveCount(0)
  await dialog.getByRole('button',{ name:'Cancel',exact:true }).click()
  await expect(page.getByRole('button',{ name:'Retry approved block',exact:true })).toBeEnabled()
})

test('pre-mutation polling cannot restore pending state after approval; reasons survive refresh', async ({ page }) => {
  const fixture = await installAgentFixtures(page,{ real:true })
  await page.goto(selectedUrl)
  await expect(page.getByRole('button',{ name:'Review and Approve',exact:true })).toBeEnabled()
  let release, entered = false
  const gate = new Promise(resolve => { release = resolve })
  const old = structuredClone(fixture.response())
  await page.route('**/api/agent/response-requests?*', async route => {
    if (new URL(route.request().url()).searchParams.get('status') !== 'PENDING') return route.fallback()
    entered = true; await gate
    await route.fulfill({ json:{ data:{ items:[old] },meta:{ pagination:{ page:1,page_size:25,total_items:1 } } } }).catch(() => {})
  })
  await page.getByRole('button',{ name:'Refresh response records',exact:true }).click()
  await expect.poll(() => entered).toBe(true)
  const dialog = await review(page)
  await dialog.getByLabel('Analyst reason').fill('Keep this typed reasoning while polling.')
  await page.waitForTimeout(1000)
  await expect(dialog.getByLabel('Analyst reason')).toHaveValue('Keep this typed reasoning while polling.')
  await dialog.getByRole('checkbox').check(); await dialog.getByRole('button',{ name:'Approve Request',exact:true }).click()
  release(); await expect(dialog).toHaveCount(0)
  await expect(page.getByRole('button',{ name:'Apply Approved Block',exact:true })).toBeVisible()
  await expect(page.getByRole('combobox',{ name:'Response status',exact:true })).toHaveValue('APPROVED')
})

test('keyboard dialog cancellation restores focus and keeps analyst text', async ({ page }) => {
  await installAgentFixtures(page)
  await page.goto(selectedUrl)
  await page.getByRole('button',{ name:'Review and Approve',exact:true }).focus()
  await page.keyboard.press('Enter')
  await page.getByLabel('Analyst reason').fill('Retain draft.')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button',{ name:'Review and Approve',exact:true })).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('Analyst reason')).toHaveValue('Retain draft.')
})

for (const width of [1440,820,390,320]) test(`workflow states accessible at ${width}px`, async ({ page }) => {
  test.setTimeout(180000)
  await page.setViewportSize({ width,height:width < 640 ? 844 : 1100 })
  const errors = []; page.on('pageerror',error => errors.push(error.message)); page.on('console',message => { if (message.type() === 'error') errors.push(message.text()) })
  await installAgentFixtures(page,{ real:true })
  for (const state of ['investigation','pending','approved','blocked','rejected','expired','failure','unblocked']) {
    if (state === 'investigation') await page.goto(`/ai-operations/${jobId}`)
    else if (['blocked','unblocked'].includes(state)) {
      const fixture = await installBlockFixtures(page)
      fixture.row.verification = { http_status:403 }
      if (state === 'unblocked') Object.assign(fixture.row,{ status:'UNBLOCKED',enforcement_status:'UNBLOCK_VERIFIED',can_unblock:false,enforced:false,unblock_result:{ verification:{ http_status:200 } },unblocked_by:'fixture-analyst',unblock_reason:'Controlled fixture removal.',unblocked_at:new Date().toISOString() })
      await page.goto(`/blocks/${executionId}`)
    } else {
      await installAgentFixtures(page,{ real:true,initialStatus:state === 'approved' || state === 'failure' ? 'APPROVED' : state === 'rejected' ? 'REJECTED' : state === 'expired' ? 'EXPIRED' : 'PENDING',expired:state === 'expired',executionFailed:state === 'failure' })
      await page.goto(`${selectedUrl}&status=${state === 'approved' || state === 'failure' ? 'APPROVED' : state === 'rejected' ? 'REJECTED' : state === 'expired' ? 'EXPIRED' : 'PENDING'}`)
    }
    await expect(page.locator('main h1')).toBeVisible()
    await expect(page.getByRole('status',{ name:'Loading data' })).toHaveCount(0)
    if (state === 'investigation') await expect(page.getByRole('heading',{ name:'AI Assessment',exact:true })).toBeVisible()
    else if (!['blocked','unblocked'].includes(state)) await expect(page.locator('.response-selected-identity')).toBeVisible()
    else await expect(page.getByRole('heading',{ name:'Block lifecycle: 127.0.0.2',exact:true })).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
    if (width < 640 && !['investigation','blocked','unblocked'].includes(state)) {
      expect(await page.locator('.response-register td[data-label="Created / expires - PKT"] .response-table-stack > span').evaluateAll(items => items.every(el => el.scrollWidth <= el.clientWidth + 1))).toBe(true)
    }
    const result = await new AxeBuilder({ page }).withTags(['wcag2a','wcag2aa','wcag21aa']).analyze()
    expect(result.violations.map(item => ({ id:item.id,targets:item.nodes.map(node => node.target) }))).toEqual([])
    if (width === 1440 || width === 390) await page.screenshot({ path:`block-integration-results/response-workflow/${state}-${width}.png`,fullPage:true })
    if (state === 'pending' && (width === 1440 || width === 390)) {
      await review(page)
      await page.screenshot({ path:`block-integration-results/response-workflow/approval-confirmation-${width}.png`,fullPage:true })
      const confirmation = await new AxeBuilder({ page }).withTags(['wcag2a','wcag2aa','wcag21aa']).analyze()
      expect(confirmation.violations).toEqual([])
      await page.getByRole('button',{ name:'Cancel',exact:true }).click()
    }
  }
  expect(errors).toEqual([])
})

test('another request blocking the target does not enable approval or mark this request applied', async ({ page }) => {
  const fixture = await installAgentFixtures(page,{ real:true })
  fixture.setEnforcement({ enforced:true,status:'BLOCK_APPLIED',execution:{ id:executionId,approval_id:'00000000-0000-4000-8000-000000000099',adapter:'paynova',status:'EXECUTED' } })
  await page.goto(selectedUrl)
  await expect(page.locator('.response-selected .response-next')).toContainText('already blocked by another response')
  await expect(page.getByRole('button',{ name:'Review and Approve',exact:true })).toBeDisabled()
  await expect(page.locator('.response-progress li').last()).not.toHaveClass(/complete/)
  expect(fixture.requests.filter(item => item.method === 'POST')).toHaveLength(0)
})
