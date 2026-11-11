import { defineConfig } from '@playwright/test'
const port = Number(process.env.SOC_FRONTEND_FIXTURE_PORT || 5173)
if (!Number.isInteger(port) || port < 1025 || port > 65535 || [5000, 5002, 5003, 5004, 5432].includes(port)) throw new Error('Choose an unused local frontend test port')

export default defineConfig({
  expect: { timeout: 15000 },
  testDir: './tests/browser', fullyParallel: false, workers: 1,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: { baseURL: `http://127.0.0.1:${port}`, channel: 'chrome', headless: true, trace: 'retain-on-failure' },
  webServer: { command: `npm run dev -- --port ${port}`, url: `http://127.0.0.1:${port}`, reuseExistingServer: false, timeout: 60000 },
})
