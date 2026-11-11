import { defineConfig } from '@playwright/test'
const port = Number(process.env.SOC_FRONTEND_PORT)
if (!Number.isInteger(port) || port <= 1024 || [5000, 5173, 5432].includes(port)) throw new Error('Isolated frontend port required')
export default defineConfig({
  testDir: '.', testMatch: 'dashboard.spec.js', workers: 1, fullyParallel: false,
  outputDir: '../../integration-results', reporter: [['list']],
  use: { baseURL: `http://127.0.0.1:${port}`, channel: 'chrome', headless: true, trace: 'retain-on-failure' },
  webServer: { command: 'npm run dev -- --config tests/integration/vite.config.js', url: `http://127.0.0.1:${port}`, reuseExistingServer: false, timeout: 60000 },
})
