import { test, expect, type Page } from '@playwright/test';
import { approve, loginAs, newRequest, openRequest, requestState, uniqueReason } from './helpers';

// A second context gives alice an independent cookie jar from bob.
async function grantRow(page: Page, id: string) {
  await page.getByRole('button', { name: 'Grants', exact: true }).click();
  // Read the request's grant id to isolate the row from older grants for this edge.
  const response = await page.request.get(`/api/v1/requests/${id}`);
  const request = await response.json() as { grant_id?: string };
  expect(request.grant_id).toBeTruthy();
  const row = page.getByRole('listitem', { name: `Grant ${request.grant_id}`, exact: true });
  await expect.poll(async () => {
    await page.getByRole('button', { name: 'Refresh grants' }).click();
    return await row.count() ? row.innerText() : '';
  }, { timeout: 60_000 }).toContain('verified active');
  return row;
}

test('bob request becomes active then expires and is verified revoked', async ({ page, browser, baseURL }) => {
  await loginAs(page, 'bob');
  const id = await newRequest(page, 8);
  const context = await browser.newContext({ baseURL });
  try {
    const alice = await context.newPage();
    await loginAs(alice, 'alice');
    await approve(alice, id);
    // ACTIVE lasts ~8s, so assert persisted activation evidence rather than observing the live label.
    const request = await (await page.request.get(`/api/v1/requests/${id}`)).json() as { grant_id?: string };
    expect(request.grant_id).toBeTruthy();
    await expect.poll(async () => {
      const grant = await (await page.request.get(`/api/v1/grants/${request.grant_id}`)).json() as { state: string; activated_at?: string };
      return `${grant.state} ${grant.activated_at ? 'activated' : 'never-activated'}`;
    }, { timeout: 60_000, intervals: [500, 1000, 2000] }).toBe('REVOKED activated');
    await requestState(page, id, 'edge revoked; existing sessions may persist');
  } finally { await context.close(); }
});
test('alice cannot approve her own request', async ({ page }) => {
  await loginAs(page, 'alice');
  const id = await newRequest(page);
  await openRequest(page, id);
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  // Leave the shared mock edge free for subsequent tests.
  await page.getByRole('button', { name: 'Cancel request' }).click();
  await expect(page.getByRole('status')).toContainText('Cancellation submitted');
});
test('protected prod-admins is blocked without creating a request', async ({ page }) => {
  await loginAs(page, 'bob');
  await page.getByRole('button', { name: 'New mock request', exact: true }).click();
  await page.getByRole('radio', { name: /prod-admins/ }).click();
  await page.getByLabel('Reason', { exact: true }).fill(uniqueReason());
  const submission = page.waitForResponse(r => r.url().endsWith('/api/v1/requests') && r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Submit request', exact: true }).click();
  const response = await submission;
  expect(response.status()).toBe(403);
  expect(await response.json()).not.toHaveProperty('request_id');
  await expect(page.getByRole('alert')).toContainText(/protected/i);
  await expect(page.getByRole('button', { name: /^Open request / })).toHaveCount(0);
});
test('alice rejects and bob sees the rejection reason', async ({ page, browser, baseURL }) => {
  await loginAs(page, 'bob');
  const id = await newRequest(page);
  const context = await browser.newContext({ baseURL });
  try {
    const alice = await context.newPage();
    await loginAs(alice, 'alice');
    await openRequest(alice, id, true);
    const reason = uniqueReason();
    await alice.getByLabel('Rejection reason').fill(reason);
    await alice.getByRole('button', { name: 'Reject', exact: true }).click();
    await expect(alice.getByRole('status')).toContainText('Rejection submitted');
    await requestState(page, id, `Rejected: ${reason}`);
  } finally { await context.close(); }
});
for (const action of ['surrender', 'extend'] as const) {
  test(`bob can ${action} an active grant`, async ({ page, browser, baseURL }) => {
    await loginAs(page, 'bob');
    const id = await newRequest(page, 120);
    const context = await browser.newContext({ baseURL });
    try {
      const alice = await context.newPage();
      await loginAs(alice, 'alice');
      await approve(alice, id);
      await requestState(page, id, 'verified active');
      const row = await grantRow(page, id);
      if (action === 'extend') {
        const reason = uniqueReason();
        await row.getByLabel('Extension duration (seconds)').fill('120');
        await row.getByLabel('Extension reason').fill(reason);
        const posted = page.waitForResponse(r => /\/grants\/[^/]+\/extend$/.test(r.url()) && r.request().method() === 'POST');
        await row.getByRole('button', { name: 'Extend', exact: true }).click();
        const extension = await (await posted).json() as { request_id: string };
        await expect(row.getByRole('status')).toHaveText('Extension submitted; needs approval.');
        expect(extension.request_id).toBeTruthy();
        await openRequest(alice, extension.request_id, true);
        await expect(alice.getByRole('region', { name: 'Request detail' })).toContainText(reason);
        // Reject the extension before surrendering the original grant.
        await alice.getByLabel('Rejection reason').fill('e2e cleanup');
        await alice.getByRole('button', { name: 'Reject', exact: true }).click();
        await expect(alice.getByRole('status')).toContainText('Rejection submitted');
      }
      await row.getByRole('button', { name: 'Surrender', exact: true }).click();
      await expect(row.getByRole('status')).toContainText('Surrender submitted');
      await expect.poll(async () => {
        await page.getByRole('button', { name: 'Refresh grants' }).click();
        return row.innerText();
      }, { timeout: 60_000 }).toContain('edge revoked; existing sessions may persist');
    } finally { await context.close(); }
  });
}
