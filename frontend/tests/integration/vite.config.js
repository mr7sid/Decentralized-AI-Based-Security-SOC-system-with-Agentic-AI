import { defineConfig, mergeConfig } from 'vite'
import base from '../../vite.config.js'
const central = Number(process.env.SOC_FRONTEND_CENTRAL_PORT)
const frontend = Number(process.env.SOC_FRONTEND_PORT)
if (![central, frontend].every(port => Number.isInteger(port) && port > 1024 && port <= 65535 && ![5000, 5173, 5432].includes(port))) throw new Error('Isolated integration ports required')
export default mergeConfig(base, defineConfig({ server: { port: frontend, proxy: Object.fromEntries(['/api/dashboard', '/api/agent', '/health', '/ready'].map(path => [path, { target: `http://127.0.0.1:${central}`, changeOrigin: true }])) } }))
