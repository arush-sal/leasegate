import { test, expect } from '@playwright/test';
import { loginAs, uniqueReason } from './helpers';

test('carol can audit but cannot request or manage access', async ({ page }) => {
  await loginAs(page, 'carol');
  await expect(page.getByRole('button', { name: /^New .* request$/ })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Grants', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Grants', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Surrender', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Extend', exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Audit', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Audit', exact: true })).toBeVisible();
  const status = await page.evaluate(async reason => {
    const me = await (await fetch('/api/v1/me')).json();
    return (await fetch('/api/v1/requests', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': me.csrf_token, 'Idempotency-Key': crypto.randomUUID() }, body: JSON.stringify({ provider: 'mock', edge_key: 'mock:edge/bob-dev:dev-readers', entitlement: { kind: 'mock_edge', permission: 'read' }, reason }) })).status;
  }, uniqueReason());
  expect(status).toBe(403);
});
