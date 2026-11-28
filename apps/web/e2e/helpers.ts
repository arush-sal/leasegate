import { expect, type Page } from '@playwright/test';

export type User = 'alice' | 'bob' | 'carol';
export function email(user: User) {
  const users = (process.env.E2E_USERS ?? '').split(/[\s,]+/);
  return users.find(value => value.startsWith(`${user}@`)) ?? `${user}@example.com`;
}
export async function loginAs(page: Page, user: User, path = '/') {
  await page.goto(path);
  await page.getByRole('link', { name: 'Sign in with SSO' }).click();
  // Dex can render a connector chooser or skip directly to its local form.
  const login = page.locator('input[name="login"]');
  const connector = page.getByRole('link', { name: /email|password|local/i }).first();
  await expect(login.or(connector).first()).toBeVisible();
  if (!await login.isVisible()) await connector.click();
  await login.fill(email(user));
  await page.locator('input[name="password"]').fill(process.env.E2E_PASSWORD ?? 'password');
  await page.locator('button[type="submit"], input[type="submit"]').first().click();
  const account = page.getByRole('region', { name: 'Account' }).filter({ hasText: email(user) });
  const grant = page.getByRole('button', { name: /^(grant access|approve|accept)$/i });
  await expect(account.or(grant).first()).toBeVisible();
  // Only Dex's consent screen: a deep link to /approvals/:id lands on a page with its own "Approve" button.
  const onDex = process.env.E2E_DEX_ISSUER && new URL(page.url()).origin === new URL(process.env.E2E_DEX_ISSUER).origin;
  if (onDex && await grant.isVisible()) await grant.click();
  await expect(account).toContainText(email(user));
}
// GET from inside the page (browser cookies, DNS mapping and CA trust), not Playwright's Node-side request client.
export async function apiGet<T = unknown>(page: Page, path: string): Promise<{ status: number; body: T }> {
  return page.evaluate(async p => {
    const r = await fetch(p, { headers: { Accept: 'application/json' } });
    return { status: r.status, body: r.headers.get('content-type')?.includes('json') ? await r.json() : null };
  }, path) as Promise<{ status: number; body: T }>;
}
// Sidebar navigation (desktop viewport). Names may carry a pending-count suffix ("Approvals, 3 pending").
export const nav = (page: Page, name: string) => page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: new RegExp(`^${name}`) });
export const uniqueReason = () => `e2e-${crypto.randomUUID().slice(0, 8)}`;
export async function newRequest(page: Page, duration = 120) {
  await page.goto('/requests/new?provider=mock');
  await page.getByRole('radio', { name: /dev-readers/ }).click();
  await page.getByLabel('Duration unit', { exact: true }).selectOption('minutes');
  await page.getByLabel('Duration', { exact: true }).fill(String(duration / 60));
  await page.getByLabel('Reason', { exact: true }).fill(uniqueReason());
  await page.getByRole('button', { name: 'Submit request', exact: true }).click();
  // A successful submission opens the new request's detail page.
  await page.waitForURL(/\/requests\/(?!new)[^/?#]+$/);
  return new URL(page.url()).pathname.split('/').pop()!;
}
// Deep link (also exercises the server's SPA fallback for /requests/:id and /approvals/:id).
export async function openRequest(page: Page, id: string, approvals = false) {
  await page.goto(`/${approvals ? 'approvals' : 'requests'}/${id}`);
  await expect(page.getByRole('region', { name: 'Request detail' })).toContainText(id);
}
export async function approve(page: Page, id: string) {
  await openRequest(page, id, true);
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('Approval submitted');
}
export async function requestState(page: Page, id: string, state: string) {
  if (state === 'verified active' || state === 'edge revoked; existing sessions may persist') {
    const request = (await apiGet<{ grant_id?: string }>(page, `/api/v1/requests/${id}`)).body;
    expect(request.grant_id).toBeTruthy();
    await nav(page, 'Grants').click();
    const row = page.getByRole('listitem', { name: `Grant ${request.grant_id}`, exact: true });
    await expect.poll(async () => {
      await page.getByRole('button', { name: 'Refresh grants' }).click();
      return await row.count() ? row.innerText() : '';
    }, { timeout: 60_000, intervals: [500, 1000, 2000] }).toContain(state);
    return;
  }
  await openRequest(page, id);
  await expect.poll(async () => {
    await page.getByRole('button', { name: 'Refresh request', exact: true }).click();
    return page.getByRole('region', { name: 'Request detail' }).innerText();
  }, { timeout: 60_000, intervals: [500, 1000, 2000] }).toContain(state);
}
