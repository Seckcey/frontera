import { defineConfig } from '@playwright/test';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// The operator page temporarily holds one-use invitation links.
process.env.PLAYWRIGHT_NO_COPY_PROMPT = '1';

export default defineConfig({
  testDir: './tests',
  outputDir: mkdtempSync(join(tmpdir(), 'frontera-web-artifacts-')),
  preserveOutput: 'always',
  reporter: 'list',
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 20_000 },
  use: {
    browserName: 'chromium',
    headless: true,
    launchOptions: process.env.FRONTERA_TEST_LOOPBACK === '1'
      ? { args: ['--allow-loopback-in-peer-connection'] } : undefined,
    viewport: { width: 1320, height: 980 },
    actionTimeout: 10_000,
    navigationTimeout: 10_000,
  },
});
