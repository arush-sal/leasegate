import { test, expect } from '@playwright/test';
import { apiGet, email, loginAs, type User } from './helpers';
import { checkA11y } from './a11y';

for (const [user, roles] of [['alice', ['admin', 'approver']], ['bob', ['requester']], ['carol', ['auditor']]] as [User, string[]][]) {
  test(`${user} signs in with their roles and logs out`, async ({ page, baseURL }) => {
    await loginAs(page, user);
    const account = page.getByRole('region', { name: 'Account' });
    await expect(account).toContainText(email(user));
    if (baseURL?.startsWith('https:')) { // make test-kind: the session cookie is a real __Host- Secure cookie
      const session = (await page.context().cookies()).filter(c => c.name.startsWith('__Host-'));
      expect(session.length).toBeGreaterThan(0);
      for (const c of session) expect([c.secure, c.httpOnly, c.path, c.domain]).toEqual([true, true, '/', new URL(baseURL).hostname]);
    }
    for (const role of roles) await expect(account).toContainText(new RegExp(role, 'i'));
    await checkA11y(page);
    await page.getByRole('button', { name: 'Log out', exact: true }).click();
    await expect(page.getByRole('link', { name: 'Sign in with SSO' })).toBeVisible();
    expect((await apiGet(page, '/api/v1/me')).status).toBe(401);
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
  // Development hints only in dev; staging (make test-kind) is production-shaped and shows none.
  if (process.env.E2E_ENV === 'staging') await expect(page.getByRole('complementary', { name: 'Development accounts' })).toHaveCount(0);
  else await expect(page.getByRole('complementary', { name: 'Development accounts' })).toContainText('password');
  await checkA11y(page);
});

test('an approval deep link and query survive SSO', async ({ page, browser, baseURL }) => {
  const { newRequest } = await import('./helpers');
  await loginAs(page, 'bob');
  const id = await newRequest(page);
  const context = await browser.newContext({ baseURL });
  try {
    const alice = await context.newPage();
    const path = `/approvals/${id}?review=exact`;
    await loginAs(alice, 'alice', path);
    await expect(alice).toHaveURL(new RegExp(`/approvals/${id}\\?review=exact$`));
    await expect(alice.getByRole('region', { name: 'Request detail' })).toContainText(id);
    await alice.getByLabel('Rejection reason', { exact: true }).fill('e2e deep link cleanup');
    await alice.getByRole('button', { name: 'Reject', exact: true }).click();
    await expect(alice.getByRole('status')).toContainText('Rejection submitted');
  } finally { await context.close(); }
});
