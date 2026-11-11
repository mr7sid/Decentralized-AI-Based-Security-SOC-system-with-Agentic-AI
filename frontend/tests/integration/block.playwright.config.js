import { defineConfig } from '@playwright/test'
const port = Number(process.env.SOC_FRONTEND_PORT)
if (!Number.isInteger(port) || port < 1025 || port > 65535 || [5000, 5173, 5432].includes(port)) throw new Error('Isolated managed frontend port required')
export default defineConfig({ testDir: '.', testMatch: 'block-real.spec.js', workers: 1, fullyParallel: false,
  outputDir: `../../block-integration-results/artifacts-${(process.env.SOC_BLOCK_PHASE || 'all').replace(/[^a-zA-Z0-9-]/g, '')}`, reporter: [['list']],
  use: { baseURL: `http://127.0.0.1:${port}`, channel: 'chrome', headless: true, trace: 'retain-on-failure' },
})
