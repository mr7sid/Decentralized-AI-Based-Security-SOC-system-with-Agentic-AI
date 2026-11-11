import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// Only the port is configurable for an isolated managed run. Host is fixed.
const backendPort = Number(process.env.VITE_SOC_BACKEND_PORT || 5000)
if (!Number.isInteger(backendPort) || backendPort < 1024 || backendPort > 65535 || backendPort === 5432) throw new Error('Invalid local SOC backend port')
const backendTarget = `http://127.0.0.1:${backendPort}`
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1', port: 5173, strictPort: true,
    allowedHosts: ['localhost', '127.0.0.1'],
    // Playwright traces contain HTML snapshots. They are artifacts, not app
    // entrypoints: watching them can reload both tests and the open dashboard.
    watch: { ignored: ['**/test-results/**', '**/playwright-report/**', '**/block-integration-results/**'] },
    proxy: {
      '/api/dashboard': { target: backendTarget, changeOrigin: true },
      '/api/agent': { target: backendTarget, changeOrigin: true },
      '/health': { target: backendTarget, changeOrigin: true },
      '/ready': { target: backendTarget, changeOrigin: true },
    },
  },
  preview: { host: '127.0.0.1', port: 4173, strictPort: true },
})
