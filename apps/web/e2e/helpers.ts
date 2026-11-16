import { expect, type Page } from '@playwright/test';

export type User = 'alice' | 'bob' | 'carol';
export function email(user: User) {
  const users = (process.env.E2E_USERS ?? '').split(/[\s,]+/);
  return users.find(value => value.startsWith(`${user}@`)) ?? `${user}@example.com`;
}
export async function loginAs(page: Page, user: User) {
  await page.goto('/');
  await page.getByRole('link', { name: 'Sign in with SSO' }).click();
  // Dex can render a connector chooser or skip directly to its local form.
  const login = page.locator('input[name="login"]');
  const connector = page.getByRole('link', { name: /email|password|local/i }).first();
  await expect(login.or(connector).first()).toBeVisible();
  if (!await login.isVisible()) await connector.click();
  await login.fill(email(user));
  await page.locator('input[name="password"]').fill(process.env.E2E_PASSWORD ?? 'password');
  await page.locator('button[type="submit"], input[type="submit"]').first().click();
  const header = page.getByRole('banner').filter({ hasText: email(user) });
  const grant = page.getByRole('button', { name: /^(grant access|approve|accept)$/i });
  await expect(header.or(grant).first()).toBeVisible();
  if (await grant.isVisible()) await grant.click();
  await expect(header).toContainText(email(user));
}
// GET from inside the page (browser cookies, DNS mapping and CA trust), not Playwright's Node-side request client.
export async function apiGet<T = unknown>(page: Page, path: string): Promise<{ status: number; body: T }> {
  return page.evaluate(async p => {
    const r = await fetch(p, { headers: { Accept: 'application/json' } });
    return { status: r.status, body: r.headers.get('content-type')?.includes('json') ? await r.json() : null };
  }, path) as Promise<{ status: number; body: T }>;
}
export const uniqueReason = () => `e2e-${crypto.randomUUID().slice(0, 8)}`;
export async function newRequest(page: Page, duration = 120) {
  await page.getByRole('button', { name: 'Requests', exact: true }).click();
  await page.getByRole('button', { name: 'New mock request', exact: true }).click();
  await page.getByRole('radio', { name: /dev-readers/ }).click();
  await page.getByLabel('Duration (seconds)', { exact: true }).fill(String(duration));
  await page.getByLabel('Reason', { exact: true }).fill(uniqueReason());
  await page.getByRole('button', { name: 'Submit request', exact: true }).click();
  const open = page.getByRole('button', { name: /^Open request / });
  await expect(open).toBeVisible();
  return (await open.innerText()).replace('Open request ', '').trim();
}
export async function openRequest(page: Page, id: string, approvals = false) {
  await page.getByRole('button', { name: approvals ? 'Approvals' : 'Requests', exact: true }).click();
  const back = page.getByRole('button', { name: 'Back', exact: true });
  if (await back.isVisible()) await back.click();
  // Walk pages when a shared database contains more than one page of requests.
  for (let count = 0; count < 100; count++) {
    const button = page.getByRole('button', { name: id, exact: true });
    if (await button.count()) { await button.click(); return; }
    const next = page.getByRole('button', { name: 'Next page', exact: true });
    if (await next.count() && await next.isEnabled()) await next.click();
    else { await expect(button).toBeVisible(); await button.click(); return; }
    await expect(page.getByRole('status').filter({ hasText: 'Loading...' })).toHaveCount(0);
  }
  throw new Error(`Request ${id} not found`);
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
    await page.getByRole('button', { name: 'Grants', exact: true }).click();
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
