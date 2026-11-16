import { test, expect } from '@playwright/test';
import { checkA11y } from './a11y';
import { loginAs, newRequest, openRequest } from './helpers';

test('login, request pages, and portal sections have no serious accessibility violations', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByRole('link', { name: 'Sign in with SSO' })).toBeVisible();
  await checkA11y(page);
  await loginAs(page, 'alice');
  await expect(page.getByRole('heading', { name: 'Requests', exact: true })).toBeVisible();
  await checkA11y(page);
  await page.getByRole('button', { name: 'New mock request', exact: true }).click();
  await expect(page.getByRole('radio', { name: /dev-readers/ })).toBeVisible();
  await checkA11y(page);
  const id = await newRequest(page);
  await openRequest(page, id);
  await expect(page.getByRole('heading', { name: new RegExp(id) })).toBeVisible();
  await checkA11y(page);
  await page.getByRole('button', { name: 'Cancel request' }).click();
  await expect(page.getByRole('status')).toContainText('Cancellation submitted');
  for (const section of ['Catalog', 'Grants', 'Approvals', 'Audit', 'Settings', 'Notifications']) {
    await page.getByRole('button', { name: section, exact: true }).click();
    await expect(page.getByRole('heading', { name: section, exact: true })).toBeVisible();
    await expect(page.getByText(/^Loading/)).toHaveCount(0);
    await checkA11y(page);
  }
});
