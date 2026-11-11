import base from './playwright.config.js'
import { defineConfig } from '@playwright/test'
export default defineConfig({ ...base, testMatch: 'agent-real.spec.js', outputDir: '../../agent-integration-results' })
