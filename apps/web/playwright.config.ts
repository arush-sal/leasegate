import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e', workers: 1, fullyParallel: false, retries: 0,
  timeout: 90_000, reporter: 'list', outputDir: 'test-results',
  use: { baseURL: process.env.E2E_BASE_URL, browserName: 'chromium', headless: true, screenshot: 'only-on-failure' },
  projects: [
    { name: 'embedded', use: { baseURL: process.env.E2E_BASE_URL } },
    ...(process.env.E2E_VITE_BASE_URL ? [{ name: 'vite', use: { baseURL: process.env.E2E_VITE_BASE_URL }, testMatch: /(login|request)\.spec/ }] : []),
  ],
});
