import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { test, expect, type Browser, type Page } from '@playwright/test';
import { apiGet, loginAs, openRequest, requestState, uniqueReason } from './helpers';

// make dev's fake providers (LG_DEV_PROVIDERS=fake, internal/devfakes): in-memory AWS IAM, EKS and GitHub seeded with
// alice/bob mappings, plus signed Slack and Jira intake through scripts/dev-slack.sh and scripts/dev-jira.sh.
// make test-kind (staging, mock only) skips this file.
test.skip(process.env.E2E_PROVIDERS !== 'fake', 'needs LG_DEV_PROVIDERS=fake (make test-e2e)');

const scripts = resolve(process.cwd(), '../../scripts');
// The scripts sign with scripts/dev.sh's dev-only secrets and target 127.0.0.1:$LG_DEV_APP_PORT (exported by test-e2e.sh).
const run = (script: string, ...args: string[]) => execFileSync(resolve(scripts, script), args, { encoding: 'utf8' });

async function submit(page: Page) {
  // DurationInput takes minutes or hours; 10 seconds keeps the grant short enough to watch it expire.
  await page.getByLabel('Duration unit', { exact: true }).selectOption('minutes');
  await page.getByLabel('Duration', { exact: true }).fill(String(10 / 60));
  await page.getByLabel('Reason', { exact: true }).fill(uniqueReason());
  await page.getByRole('button', { name: 'Submit request', exact: true }).click();
  await page.waitForURL(/\/requests\/(?!new)[^/?#]+$/);
  return new URL(page.url()).pathname.split('/').pop()!;
}

// alice approves (acknowledging a broader-scope review when one is shown), then the grant must have been verified
// ACTIVE (activated_at persisted; it lasts ~10s) and end REVOKED, which bob sees in the UI.
async function approveToRevoked(browser: Browser, baseURL: string | undefined, page: Page, id: string) {
  const context = await browser.newContext({ baseURL });
  try {
    const alice = await context.newPage();
    await loginAs(alice, 'alice');
    await openRequest(alice, id, true);
    const ack = alice.getByRole('checkbox', { name: /accept this broader scope/ });
    if (await ack.count()) await ack.check();
    await alice.getByRole('button', { name: 'Approve', exact: true }).click();
    await expect(alice.getByRole('status')).toContainText('Approval submitted');
  } finally { await context.close(); }
  const request = (await apiGet<{ grant_id?: string }>(page, `/api/v1/requests/${id}`)).body;
  expect(request.grant_id).toBeTruthy();
  await expect.poll(async () => {
    const grant = (await apiGet<{ state: string; activated_at?: string }>(page, `/api/v1/grants/${request.grant_id}`)).body;
    return `${grant.state} ${grant.activated_at ? 'activated' : 'never-activated'}`;
  }, { timeout: 60_000, intervals: [500, 1000, 2000] }).toBe('REVOKED activated');
  await requestState(page, id, 'edge revoked; existing sessions may persist');
}

test('AWS IAM group membership via the wizard is verified active then revoked', async ({ page, browser, baseURL }) => {
  await loginAs(page, 'bob');
  await page.goto('/requests/new?provider=aws');
  await page.getByRole('tab', { name: 'Existing group' }).click();
  await page.getByRole('radio', { name: /Oncall/ }).click();
  await approveToRevoked(browser, baseURL, page, await submit(page));
});

test('EKS namespace access via the wizard is verified active then revoked', async ({ page, browser, baseURL }) => {
  await loginAs(page, 'bob');
  await page.goto('/requests/new?provider=eks');
  await page.getByLabel('Cluster').selectOption({ label: 'dev-cluster (us-east-1)' });
  await page.getByLabel('Access policy').selectOption({ label: 'AmazonEKSViewPolicy' });
  await page.getByRole('checkbox', { name: 'team-a' }).check();
  await approveToRevoked(browser, baseURL, page, await submit(page));
});

test('GitHub collaborator via the wizard (pre-linked) is verified active then revoked', async ({ page, browser, baseURL }) => {
  await loginAs(page, 'bob');
  await page.goto('/requests/new?provider=github');
  await expect(page.getByText('GitHub linked')).toBeVisible();
  await page.getByLabel('Organization').selectOption({ label: 'acme-dev' });
  await page.getByLabel('Repository').selectOption({ label: 'acme-dev/api' });
  await page.getByLabel('Permission').selectOption('read');
  await approveToRevoked(browser, baseURL, page, await submit(page));
});

test('Slack slash command creates a request pending approval', async ({ page }) => {
  const out = JSON.parse(run('dev-slack.sh', 'request', 'dev-oncall', '2m', uniqueReason())) as { text: string };
  const [status, id] = out.text.split(' ');
  expect(status).toBe('PENDING_APPROVAL');
  expect(JSON.parse(run('dev-slack.sh', 'status', id)).text).toContain('PENDING_APPROVAL');
  await loginAs(page, 'bob');
  await requestState(page, id, 'Pending approval');
  // The approver notification went to Mailpit (never a real relay).
  await expect.poll(async () => {
    const r = await fetch(`${process.env.E2E_MAILPIT_URL}/api/v1/search?query=${encodeURIComponent('to:alice@example.com')}`);
    return ((await r.json()) as { messages_count: number }).messages_count;
  }, { timeout: 30_000 }).toBeGreaterThan(0);
  // Clean up: the approver's Slack button approves it (the grant expires in 2 minutes on its own). A group with a policy attached would need the portal (IAM review acknowledgement).
  expect(JSON.parse(run('dev-slack.sh', 'approve', id)).text).toBe('APPROVED');
});

test('Jira issue-created webhook creates a request pending approval', async ({ page }) => {
  const out = JSON.parse(run('dev-jira.sh', 'dev-readonly', '1h', uniqueReason())) as { status: string; request_id: string };
  expect(out.status).toBe('PENDING_APPROVAL');
  await loginAs(page, 'bob');
  await requestState(page, out.request_id, 'Pending approval');
  const request = (await apiGet<{ source_channel?: string; status: string }>(page, `/api/v1/requests/${out.request_id}`)).body;
  expect(request.status).toBe('PENDING_APPROVAL');
});
