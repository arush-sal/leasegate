import { test, expect } from '@playwright/test';
import { loginAs, nav, uniqueReason } from './helpers';

test('carol can audit but cannot request or manage access', async ({ page }) => {
  await loginAs(page, 'carol');
  await expect(page.getByRole('link', { name: 'Request access' })).toHaveCount(0);
  await expect(nav(page, 'Approvals')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
  await nav(page, 'Grants').click();
  await expect(page.getByRole('heading', { name: 'Grants', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Surrender', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Extend', exact: true })).toHaveCount(0);
  await nav(page, 'Audit').click();
  await expect(page.getByRole('heading', { name: 'Audit', exact: true })).toBeVisible();
  const status = await page.evaluate(async reason => {
    const me = await (await fetch('/api/v1/me')).json();
    return (await fetch('/api/v1/requests', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': me.csrf_token, 'Idempotency-Key': crypto.randomUUID() }, body: JSON.stringify({ provider: 'mock', edge_key: 'mock:edge/bob-dev:dev-readers', entitlement: { kind: 'mock_edge', permission: 'read' }, reason }) })).status;
  }, uniqueReason());
  expect(status).toBe(403);
});

test('group D screens are accessible and fit mobile and desktop in both themes', async ({ page }) => {
  const { checkA11y } = await import('./a11y');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const occurred = '2026-11-16T12:00:00Z';
  const responses: Record<string, unknown> = {
    '/api/v1/me': { identity_id: 'u', email: 'admin@example.com', roles: ['admin'], csrf_token: 'test', linkable: { github: true, slack: true } },
    '/api/v1/meta': { env: 'dev', providers_mode: 'mock' },
    '/api/v1/audit': { items: [{ id: 'a', actor_id: 'actor-1234567890', action: 'request.approved', occurred_at: occurred, reason: 'Investigating access to production logs' }] },
    '/api/v1/admin/protected-resources': { items: [{ resource_id: 'p', key: 'aws/111122223333/iam/role/production-reader', source: 'tag', tag_protected: true, stale: true, observed_at: occurred, evidence_digest: 'evidence-1234567890', selection_reason: 'Managed by Terraform' }] },
    '/api/v1/admin/config': { policy_digest: 'digest', default_request_seconds: 21600, channels: { slack: true, email: false } },
    '/api/v1/channels/slack/link': { linked: false },
    '/api/v1/channels/slack/link/start': { code: 'abc', command: '/leasegate link abc', expires_at: occurred },
    '/api/v1/github/link': { linked: true, login: 'alice', github_user_id: 42 },
    '/api/v1/notifications': { items: ['DELIVERED', 'FAILED', 'PENDING'].map((state, i) => ({ id: String(i), topic: 'request.decided', state, status: 'Completed', created_at: occurred, request_id: 'request-1234567890', grant_id: 'grant-1234567890' })) },
  };
  await page.route('**/api/v1/**', route => route.fulfill({ json: responses[new URL(route.request().url()).pathname] ?? { items: [] } }));
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 1000 });
    for (const dark of [false, true]) {
      for (const path of ['/audit', '/admin', '/admin/config', '/admin/scopes', '/admin/eks', '/admin/github', '/admin/drift', '/admin/selection', '/admin/mappings', '/settings', '/notifications']) {
        await page.goto(path);
        await expect(page.locator('h1')).toHaveCount(1);
        await expect(page.getByText(/^Loading/)).toHaveCount(0);
        await page.evaluate(dark => document.documentElement.classList.toggle('dark', dark), dark);
        if (path === '/settings') {
          await page.getByRole('button', { name: 'Link Slack account' }).click();
          await expect(page.getByRole('status')).toContainText('/leasegate link abc');
        }
        await checkA11y(page);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      }
    }
  }
  await page.goto('/audit');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export CSV' }).click();
  expect((await download).suggestedFilename()).toBe('audit.csv');
});
