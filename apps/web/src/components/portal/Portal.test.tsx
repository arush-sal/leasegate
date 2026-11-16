import { Catalog } from '../requests/Catalog';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import { json, posted, stub } from '@/testkit';
import { Audit, ProtectedResources, Config, Notifications, Settings } from './Portal';
import App from '@/App';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, '', '/'); });
const item = { id: 't1', title: 'Read logs', description: 'Logs', provider: 'mock', request_edge_key: 'mock/logs', entitlement: { kind: 'read', permission: 'read' } };
const request = { id: 'r1', version: 2, provider: 'mock', status: 'PENDING_APPROVAL', duration_seconds: 21600, reason: 'debug', edge_key: 'mock/logs', entitlement: item.entitlement };
async function accessible(container: HTMLElement) {
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
}
it('catalog requires reason, defaults to six hours and sends the selected edge', async () => {
  const f = stub({ 'GET /api/v1/catalog': json(200, { items: [item] }), 'POST /api/v1/requests': json(202, {}) });
  const { container } = render(<Catalog csrf="c" admin={false} readOnly={false} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Read logs' }));
  expect(screen.getByLabelText('Duration (seconds)')).toHaveValue(21600);
  expect(screen.getByRole('button', { name: 'Submit request' })).toBeDisabled();
  await accessible(container);
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'debug' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  expect(await screen.findByRole('status')).toHaveTextContent('needs approval');
  expect(posted(f, 'POST /api/v1/requests')!.body).toEqual({ provider: 'mock', edge_key: 'mock/logs', entitlement: item.entitlement, duration_seconds: 21600, reason: 'debug' });
});
it('admin emergency tab only lists emergency templates and caps duration', async () => {
  const f = stub({ 'GET /api/v1/catalog': json(200, { items: [item, { ...item, id: 'e1', title: 'Emergency logs', emergency: true }] }), 'POST /api/v1/requests': json(202, {}) });
  render(<Catalog csrf="c" admin readOnly={false} />);
  fireEvent.click(screen.getByRole('button', { name: 'Emergency' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Emergency logs' }));
  expect(screen.queryByRole('button', { name: 'Read logs' })).not.toBeInTheDocument();
  expect(screen.getByLabelText('Duration (seconds)')).toHaveAttribute('max', '3600');
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'incident' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  await screen.findByRole('status');
  expect(posted(f, 'POST /api/v1/requests')!.body).toMatchObject({ template_id: 'e1', duration_seconds: 3600 });
});
it('audit filters fetched pages and follows the contract before cursor', async () => {
  const f = stub({ 'GET /api/v1/audit': json(200, { items: [{ id: 'a', actor_id: 'alice', action: 'approved', occurred_at: '2026-11-01T00:00:00Z', reason: 'ok' }], next_cursor: 'next' }) });
  const { container } = render(<Audit />);
  await screen.findByText(/approved/);
  await accessible(container);
  fireEvent.change(screen.getByLabelText('Actor ID'), { target: { value: 'bob' } });
  expect(screen.queryByText(/approved/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  await waitFor(() => expect(f.mock.calls.some(([u]) => u.includes('before=next'))).toBe(true));
});
it.each([
  ['protected', '/api/v1/admin/protected-resources', { items: [{ resource_id: 'p', key: 'protected-key', source: 'tag', tag_protected: true, observed_at: '2026-11-01', evidence_digest: 'd' }] }, /protected-key/],
  ['config', '/api/v1/admin/config', { policy_digest: 'digest', default_request_seconds: 21600, channels: { slack: false } }, /^digest$/],
  ['notifications', '/api/v1/notifications', { items: [{ id: 'n', topic: 'request.decided', state: 'DELIVERED', created_at: '2026-11-01' }] }, /request.decided/],
])('%s view is accessible', async (view, path, data, text) => {
  stub({ [`GET ${path}`]: json(200, data) });
  const { container } = render(view === 'protected' ? <ProtectedResources /> : view === 'config' ? <Config /> : <Notifications />);
  await screen.findByText(text);
  await accessible(container);
});
it('settings shows Slack status and a linking command with expiry', async () => {
  stub({ 'GET /api/v1/channels/slack/link': json(200, { linked: false }), 'GET /api/v1/channels/slack/link/start': json(200, { code: 'abc', command: '/leasegate link abc', expires_at: '2026-11-16T12:00:00Z' }), 'GET /api/v1/github/link': json(200, { linked: true, login: 'alice', github_user_id: 42 }) });
  const { container } = render(<Settings csrf="c" />);
  fireEvent.click(await screen.findByRole('button', { name: 'Link Slack account' }));
  expect(await screen.findByText('/leasegate link abc')).toBeInTheDocument();
  expect(screen.getByText(/Expires: 2026/)).toBeInTheDocument();
  await accessible(container);
});
it.each(['config', 'settings'])('%s stub errors explain the code', async view => {
  stub({ 'GET /api/v1/admin/config': json(503, { code: 'UNAVAILABLE' }), 'GET /api/v1/channels/slack/link': json(200, { linked: false }), 'GET /api/v1/channels/slack/link/start': json(503, { code: 'UNAVAILABLE' }), 'GET /api/v1/github/link': json(200, { linked: false }), 'GET /api/v1/grants': json(200, { items: [{ id: 'g1', state: 'ACTIVE' }] }), 'POST /api/v1/grants/g1/extend': json(503, { code: 'UNAVAILABLE' }) });
  render(view === 'config' ? <Config /> : <Settings csrf="c" />);
  if (view === 'settings') fireEvent.click(await screen.findByRole('button', { name: 'Link Slack account' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(/UNAVAILABLE.*temporarily unavailable/i);
});
it('auditor shell exposes read views without provisioning controls', async () => {
  stub({ 'GET /api/v1/me': json(200, { sub: 'u', email: 'audit@example.com', roles: ['auditor', 'approver'], csrf_token: 'c' }), 'GET /api/v1/requests': json(200, { items: [request] }), 'GET /api/v1/requests/r1': json(200, request), 'GET /api/v1/grants': json(200, { items: [{ id: 'g', state: 'ACTIVE' }] }), 'GET /api/v1/admin/protected-resources': json(200, { items: [] }) });
  const { container } = render(<App />);
  fireEvent.click(await screen.findByRole('link', { name: 'r1' }));
  await screen.findByRole('region', { name: 'Request detail' });
  expect(screen.queryByRole('button', { name: /^(Approve|Reject|Cancel request)$/ })).not.toBeInTheDocument();
  expect(screen.queryByRole('link', { name: /^(Request access|Approvals)/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('link', { name: 'Grants' }));
  await screen.findByText('verified active');
  expect(screen.queryByRole('button', { name: /Extend|Surrender/ })).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveAttribute('href', '#content');
  expect(screen.getByRole('navigation', { name: 'Main' })).toBeInTheDocument();
  await accessible(container);
});
it('non-admin catalog hides emergency templates and tab', async () => {
  stub({ 'GET /api/v1/catalog': json(200, { items: [{ ...item, emergency: true }] }) });
  render(<Catalog csrf="c" admin={false} readOnly={false} />);
  await waitFor(() => expect(screen.queryByText('Loading catalog...')).not.toBeInTheDocument());
  expect(screen.queryByRole('button', { name: 'Emergency' })).not.toBeInTheDocument();
  expect(screen.queryByText('Read logs')).not.toBeInTheDocument();
});
it('auditors see protected evidence without admin configuration controls', async () => {
  const f = stub({ 'GET /api/v1/me': json(200, { identity_id: 'u', email: 'audit@example.com', roles: ['auditor', 'admin'], csrf_token: 'c' }), 'GET /api/v1/requests': json(200, { items: [] }), 'GET /api/v1/admin/protected-resources': json(200, { items: [] }) });
  render(<App />);
  fireEvent.click(await screen.findByRole('link', { name: 'Admin' }));
  await screen.findByText('No protected resources.');
  expect(screen.queryByRole('region', { name: 'Scopes' })).not.toBeInTheDocument();
  expect(f.mock.calls.some(([url]) => url === '/api/v1/admin/config')).toBe(false);
});
it('request owner can cancel from the shell using the session identity ID', async () => {
  stub({ 'GET /api/v1/me': json(200, { identity_id: 'owner', email: 'owner@example.com', roles: ['requester'], csrf_token: 'c' }), 'GET /api/v1/requests': json(200, { items: [{ ...request, requester_id: 'owner' }] }), 'GET /api/v1/requests/r1': json(200, { ...request, requester_id: 'owner' }) });
  render(<App />);
  fireEvent.click(await screen.findByRole('link', { name: 'r1' }));
  expect(await screen.findByRole('button', { name: 'Cancel request' })).toBeInTheDocument();
});
