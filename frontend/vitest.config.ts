import { defineConfig } from 'vitest/config'

// Kept separate from vite.config.ts so the test runner never pulls in the build's
// dev-server/proxy/react-plugin config. The chat-text helpers under test are pure
// (no React/DOM), so the default node environment is all they need.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
})
