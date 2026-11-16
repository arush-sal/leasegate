import { test, expect } from '@playwright/test';
import { checkA11y } from './a11y';
import { loginAs, nav, newRequest } from './helpers';

test('theme choice persists across reloads and sign-in, and both themes pass axe', async ({ page }) => {
  await page.goto('/login');
  for (const name of ['Dark', 'Light', 'Dark'] as const) {
    await page.getByRole('radio', { name: `${name} theme` }).check({ force: true });
    await expect(page.locator('html')).toHaveClass(name === 'Dark' ? /dark/ : /^(?!.*dark)/);
    await checkA11y(page);
  }
  await page.reload();
  await expect(page.locator('html')).toHaveClass(/dark/);
  await expect(page.getByRole('radio', { name: 'Dark theme' })).toBeChecked();
  await loginAs(page, 'bob');
  await expect(page.locator('html')).toHaveClass(/dark/);
  await checkA11y(page);
  await page.getByRole('radio', { name: 'System theme' }).check({ force: true });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await expect(page.locator('html')).toHaveClass(/^(?!.*dark)/);
});

test('deep link to /requests/:id survives a reload on the embedded server', async ({ page }) => {
  await loginAs(page, 'bob');
  const id = await newRequest(page);
  // The browser's own reload (not Playwright's Node-side client) so it also works over make test-kind's DNS mapping.
  const res = await page.reload();
  expect(res?.status()).toBe(200);
  expect(res?.headers()['content-type']).toContain('text/html');
  await expect(page).toHaveURL(new RegExp(`/requests/${id}$`));
  await expect(page.getByRole('region', { name: 'Request detail' })).toContainText(id);
});

test('mobile navigation at 390px opens the sheet, navigates and closes', async ({ page }) => {
  await loginAs(page, 'alice');
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('complementary', { name: 'Sidebar' })).toBeHidden();
  for (const section of ['Grants', 'Audit', 'Approvals', 'Settings']) {
    await page.getByRole('button', { name: 'Open navigation' }).click();
    const sheet = page.getByRole('dialog');
    await expect(sheet).toBeVisible();
    await nav(page, section).click();
    await expect(sheet).toBeHidden();
    await expect(page.getByRole('heading', { level: 1, name: section, exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  }
  await page.getByRole('button', { name: 'Open navigation' }).click();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toBeHidden();
  await checkA11y(page);
});
