import { test, expect, type Page } from '@playwright/test';
import { approve, loginAs, newRequest } from './helpers';

// Screenshot set for design review. Opt-in: runs only when E2E_SHOTS_DIR is set, e.g.
//   scripts/test-e2e.sh env E2E_SKIP_VITE=1 E2E_SHOTS_DIR=/tmp/shots npm --prefix apps/web exec -- playwright test e2e/shots.spec.ts
const dir = process.env.E2E_SHOTS_DIR;
test.skip(!dir, 'E2E_SHOTS_DIR not set');

async function shoot(page: Page, name: string) {
  await expect(page.getByText(/^Loading/)).toHaveCount(0);
  for (const theme of ['light', 'dark'] as const) {
    await page.evaluate(dark => document.documentElement.classList.toggle('dark', dark), theme === 'dark');
    await page.waitForTimeout(150);
    await page.screenshot({ path: `${dir}/${name}-${theme}.png`, fullPage: true });
  }
}

test('capture screenshot set in light and dark', async ({ page, browser, baseURL }) => {
  test.setTimeout(180_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/login');
  await expect(page.getByRole('link', { name: 'Sign in with SSO' })).toBeVisible();
  await shoot(page, '01-login');

  // bob requests twice: one stays pending (approval detail), one is approved (grant detail).
  await loginAs(page, 'bob');
  const pending = await newRequest(page, 3600);
  const granted = await newRequest(page, 3600);
  await page.goto('/');
  await shoot(page, '02-dashboard');
  await page.goto('/requests/new?provider=mock');
  await expect(page.getByRole('radio', { name: /dev-readers/ })).toBeVisible();
  await shoot(page, '03-request-wizard');

  const context = await browser.newContext({ baseURL, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });
  try {
    const alice = await context.newPage();
    await loginAs(alice, 'alice');
    await approve(alice, granted);
    await alice.goto(`/approvals/${pending}`);
    await expect(alice.getByRole('button', { name: 'Approve', exact: true })).toBeVisible();
    await shoot(alice, '04-approval-detail');
    let grantId = '';
    await expect.poll(async () => {
      const r = await (await alice.request.get(`/api/v1/requests/${granted}`)).json() as { grant_id?: string };
      grantId = r.grant_id ?? '';
      if (!grantId) return '';
      return ((await (await alice.request.get(`/api/v1/grants/${grantId}`)).json()) as { state: string }).state;
    }, { timeout: 60_000 }).toBe('ACTIVE');
    await alice.goto(`/grants/${grantId}`);
    await expect(alice.getByRole('heading', { level: 1 })).toBeVisible();
    await shoot(alice, '05-grant-detail');
    await alice.goto('/audit');
    await expect(alice.getByRole('heading', { level: 1, name: 'Audit' })).toBeVisible();
    await shoot(alice, '06-audit');
    await alice.goto('/admin');
    await expect(alice.getByRole('heading', { level: 1, name: 'Admin' })).toBeVisible();
    await shoot(alice, '07-admin');
    await alice.setViewportSize({ width: 390, height: 844 });
    await alice.goto('/');
    await shoot(alice, '08-dashboard-mobile');
  } finally { await context.close(); }
});
