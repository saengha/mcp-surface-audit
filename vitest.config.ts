import { defineConfig } from 'vitest/config';

export default defineConfig({
  // The sandbox has no /etc/hosts entry for localhost, so bind everything to
  // 127.0.0.1 explicitly. This also keeps the test runner off any external
  // interface.
  server: { host: '127.0.0.1' },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 30_000,
    hookTimeout: 30_000,
    api: false,
  },
});
