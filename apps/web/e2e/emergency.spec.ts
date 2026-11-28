import { test, expect } from '@playwright/test';
import { email, loginAs, nav, uniqueReason } from './helpers';

// The dev seed has mock edges, while catalog templates require IAM mappings.
// Stub only the emergency API surface to exercise this UI without an AWS account.
test('admin emergency form validates and sends the selected beneficiary and template', async ({ page }) => {
  await loginAs(page, 'alice');
  const beneficiary = '11111111-1111-4111-8111-111111111111';
  const template = { id: 'break-glass', title: 'Incident reader', provider: 'aws', emergency: true, request_edge_key: 'aws/111122223333/iam/group-member/readers/bob', entitlement: { kind: 'iam_group_member', permission: 'member' } };
  await page.route('**/api/v1/admin/identities?*', route => route.fulfill({ json: { items: [{ id: beneficiary, email: email('bob'), status: 'active' }] } }));
  await page.route('**/api/v1/catalog?*', route => {
    expect(new URL(route.request().url()).searchParams.get('beneficiary_id')).toBe(beneficiary);
    return route.fulfill({ json: { items: [template, { ...template, id: 'standard', title: 'Standard reader', emergency: false }] } });
  });
  await page.route('**/api/v1/admin/emergency-grants', route => route.fulfill({ status: 202, json: { operation_id: 'operation', request_id: 'request', grant_id: 'grant', status: 'APPROVED', status_url: '/api/v1/operations/operation' } }));
  await nav(page, 'Admin').click();
  await page.getByRole('link', { name: 'Emergency grants', exact: true }).click();
  await page.getByLabel('Beneficiary email', { exact: true }).fill(email('bob'));
  await page.getByRole('button', { name: 'Find beneficiary' }).click();
  await expect(page.getByRole('option', { name: email('bob'), exact: true })).toHaveCount(1);
  await page.getByLabel('Beneficiary', { exact: true }).selectOption(beneficiary);
  await expect(page.getByRole('option', { name: 'Incident reader', exact: true })).toHaveCount(1);
  await expect(page.getByRole('option', { name: 'Standard reader', exact: true })).toHaveCount(0);
  await page.getByLabel('Emergency template', { exact: true }).selectOption(template.id);
  const submit = page.getByRole('button', { name: 'Create emergency grant', exact: true });
  await expect(submit).toBeDisabled();
  const reason = uniqueReason();
  await page.getByLabel('Emergency reason', { exact: true }).fill(reason);
  await page.getByLabel('Duration', { exact: true }).fill('2');
  await expect(submit).toBeDisabled();
  await page.getByLabel('Duration unit', { exact: true }).selectOption('minutes');
  await page.getByLabel('Duration', { exact: true }).fill('30');
  const posted = page.waitForRequest(r => r.url().endsWith('/api/v1/admin/emergency-grants') && r.method() === 'POST');
  await submit.click();
  const request = await posted;
  expect(request.postDataJSON()).toEqual({ provider: template.provider, edge_key: template.request_edge_key, entitlement: template.entitlement, duration_seconds: 1800, reason, beneficiary_id: beneficiary, template_id: template.id });
  expect(request.headers()['x-csrf-token']).toBeTruthy();
  expect(request.headers()['idempotency-key']).toBeTruthy();
  await expect(page.getByRole('status')).toContainText('Emergency grant submitted');
});

test('requesters cannot see emergency or admin revoke controls', async ({ page }) => {
  await loginAs(page, 'bob');
  await expect(nav(page, 'Admin')).toHaveCount(0);
  await page.goto('/admin/emergency');
  await expect(page.getByRole('button', { name: 'Create emergency grant', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Admin revoke', exact: true })).toHaveCount(0);
});
