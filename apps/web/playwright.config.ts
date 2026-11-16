import { defineConfig } from '@playwright/test';

// make test-kind: Chromium maps the test hosts to the kind port (E2E_HOST_RESOLVER_RULES) and trusts the test CA through
// the NSS db under E2E_BROWSER_HOME. TLS is verified, never ignored, so the __Host- Secure cookies are really exercised.
const launchOptions = {
  args: process.env.E2E_HOST_RESOLVER_RULES ? [`--host-resolver-rules=${process.env.E2E_HOST_RESOLVER_RULES}`] : [],
  ...(process.env.E2E_BROWSER_HOME ? { env: { ...process.env, HOME: process.env.E2E_BROWSER_HOME } as Record<string, string> } : {}),
};

export default defineConfig({
  testDir: './e2e', workers: 1, fullyParallel: false, retries: 0,
  timeout: 90_000, reporter: 'list', outputDir: 'test-results',
  use: { baseURL: process.env.E2E_BASE_URL, browserName: 'chromium', headless: true, screenshot: 'only-on-failure', launchOptions },
  projects: [
    { name: 'embedded', use: { baseURL: process.env.E2E_BASE_URL } },
    ...(process.env.E2E_VITE_BASE_URL ? [{ name: 'vite', use: { baseURL: process.env.E2E_VITE_BASE_URL }, testMatch: /(login|request)\.spec/ }] : []),
  ],
});
