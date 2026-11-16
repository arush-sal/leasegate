import { test, expect, type Page } from '@playwright/test';
import { checkA11y } from './a11y';
import { loginAs, nav, newRequest, openRequest } from './helpers';

const sections = ['Dashboard', 'My requests', 'Grants', 'Approvals', 'Audit', 'Admin', 'Settings', 'Notifications'];
async function theme(page: Page, name: 'Light' | 'Dark') {
  await page.getByRole('radio', { name: `${name} theme` }).check({ force: true });
  await expect(page.locator('html')).toHaveClass(name === 'Dark' ? /dark/ : /^(?!.*dark)/);
}

test('login, request pages, and portal sections have no serious accessibility violations in both themes', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByRole('link', { name: 'Sign in with SSO' })).toBeVisible();
  await checkA11y(page);
  await theme(page, 'Dark');
  await checkA11y(page);
  await theme(page, 'Light');
  await loginAs(page, 'alice');
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible();
  await checkA11y(page);
  await page.getByRole('link', { name: 'Request access' }).click();
  await page.getByRole('link', { name: 'Mock', exact: true }).click();
  await expect(page.getByRole('radio', { name: /dev-readers/ })).toBeVisible();
  await checkA11y(page);
  const id = await newRequest(page);
  await openRequest(page, id);
  await expect(page.getByRole('heading', { name: new RegExp(id) })).toBeVisible();
  await checkA11y(page);
  await page.getByRole('button', { name: 'Cancel request' }).click();
  await expect(page.getByRole('status')).toContainText('Cancellation submitted');
  for (const mode of ['Light', 'Dark'] as const) {
    await theme(page, mode);
    for (const section of sections) {
      await nav(page, section).click();
      await expect(page.getByRole('heading', { level: 1, name: section, exact: true })).toBeVisible();
      await expect(page.getByText(/^Loading/)).toHaveCount(0);
      await checkA11y(page);
    }
  }
  // The choice persists across reloads.
  await page.reload();
  await expect(page.locator('html')).toHaveClass(/dark/);
});
