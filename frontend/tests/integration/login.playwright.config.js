import config from './block.playwright.config.js'
export default { ...config, testMatch: 'login-real.spec.js', outputDir: '../../block-integration-results/login-artifacts' }
