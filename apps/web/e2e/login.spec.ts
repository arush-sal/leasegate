import { test, expect } from '@playwright/test';
import { email, loginAs, type User } from './helpers';
import { checkA11y } from './a11y';

for (const [user, roles] of [['alice', ['admin', 'approver']], ['bob', ['requester']], ['carol', ['auditor']]] as [User, string[]][]) {
  test(`${user} signs in with their roles and logs out`, async ({ page }) => {
    await loginAs(page, user);
    const account = page.getByRole('region', { name: 'Account' });
    await expect(account).toContainText(email(user));
    for (const role of roles) await expect(account).toContainText(new RegExp(role, 'i'));
    await checkA11y(page);
    await page.getByRole('button', { name: 'Log out', exact: true }).click();
    await expect(page.getByRole('link', { name: 'Sign in with SSO' })).toBeVisible();
    expect((await page.request.get('/api/v1/me')).status()).toBe(401);
  });
}
test('replayed callback expires in a fresh context', async ({ page, browser, baseURL }) => {
  let callback = '';
  page.on('request', request => {
    const url = new URL(request.url());
    if (url.pathname === '/auth/callback' && url.searchParams.has('code') && url.searchParams.has('state')) callback = url.href;
  });
  await loginAs(page, 'alice');
  expect(callback).toBeTruthy();
  const context = await browser.newContext({ baseURL });
  try {
    const replay = await context.newPage();
    await replay.goto(callback);
    await expect(replay).toHaveURL(/\/login\?error=login_expired/);
    await expect(replay.getByRole('alert')).toHaveText('Your sign-in attempt expired or was already used. Please sign in again.');
  } finally { await context.close(); }
});
test('login hides arbitrary error input and displays development hints', async ({ page }) => {
  await page.goto('/login?error=%3Cscript%3E');
  await expect(page.getByRole('heading', { name: 'Sign in to LeaseGate' })).toBeVisible();
  await expect(page.locator('body')).not.toContainText('<script>');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByRole('complementary', { name: 'Development accounts' })).toContainText('password');
  await checkA11y(page);
});
