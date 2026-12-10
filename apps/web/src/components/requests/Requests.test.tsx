import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import App from '@/App';
import { cluster } from '@/components/eks/fixtures';
import { org, repo } from '@/components/github/fixtures';
import { json, stub } from '@/testkit';
const me = { identity_id: 'viewer', email: 'viewer@example.com', roles: ['requester'], csrf_token: 'csrf', identity_mappings: [{ provider: 'aws', principal_key: 'aws/123/iam/user/viewer', status: 'active' }] };
const request = { id: 'request-123456789', provider: 'mock', edge_key: 'mock/dev', reason: 'Investigate', duration_seconds: 300, status: 'PENDING_APPROVAL', created_at: '2026-11-16T12:00:00Z', entitlement: { kind: 'mock_edge', permission: 'read' } };
function setup(path: string, extra: Record<string, unknown> = {}) {
  window.history.replaceState(null, '', path);
  return stub({ 'GET /api/v1/me': json(200, me), 'GET /api/v1/meta': json(200, { env: 'dev', providers_mode: 'mock' }), 'GET /api/v1/requests': json(200, { items: [request] }), 'GET /api/v1/grants': json(200, { items: [] }), 'GET /api/v1/catalog': json(200, { items: [{ id: 't1', title: 'Read logs', description: 'Temporary access to logs', provider: 'mock', request_edge_key: 'mock/dev', entitlement: request.entitlement }] }), 'GET /api/v1/eks/clusters': json(200, { items: [cluster] }), 'GET /api/v1/github/orgs': json(200, { items: [org] }), 'GET /api/v1/github/link': json(200, { linked: true, login: 'viewer', github_user_id: 42 }), 'GET /api/v1/mock/requestables': json(200, { items: [{ name: 'dev-readers', edge_key: 'mock/dev', state: 'eligible', entitlement: request.entitlement }] }), 'GET /api/v1/requests/request-123456789': json(200, request), ...extra });
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); document.documentElement.classList.remove('dark'); window.history.replaceState(null, '', '/'); });
it('starts with provider cards, sets the deep link and returns to the picker', async () => {
  setup('/requests/new'); render(<App />);
  expect(await screen.findByRole('navigation', { name: 'Request type' })).toBeInTheDocument();
  expect(screen.queryByLabelText('Reason')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('link', { name: 'Mock' }));
  expect(await screen.findByLabelText('Duration')).toHaveValue(5);
  expect(window.location.search).toBe('?provider=mock');
  fireEvent.click(screen.getByRole('link', { name: 'Change provider' }));
  expect(await screen.findByRole('navigation', { name: 'Request type' })).toBeInTheDocument();
});
it('offers only the providers the deployment serves, and Catalog only with entries', async () => {
  setup('/requests/new', { 'GET /api/v1/me': json(200, { ...me, enabled_providers: ['aws', 'github'], catalog_available: false }) }); render(<App />);
  const nav = await screen.findByRole('navigation', { name: 'Request type' });
  expect(within(nav).getAllByRole('link').map(l => l.getAttribute('aria-label'))).toEqual(['AWS IAM', 'GitHub']);
  cleanup();
  setup('/requests/new', { 'GET /api/v1/me': json(200, { ...me, enabled_providers: ['mock', 'aws'], catalog_available: true }) }); render(<App />);
  const nav2 = await screen.findByRole('navigation', { name: 'Request type' });
  expect(within(nav2).getAllByRole('link').map(l => l.getAttribute('aria-label'))).toEqual(['Mock', 'AWS IAM', 'Catalog']);
});
it('filters status and edge keys, and keeps the full ID available for navigation and copying', async () => {
  setup('/requests', { 'GET /api/v1/requests': json(200, { items: [request, { ...request, id: 'other', edge_key: 'github/team', status: 'REVOKED' }] }) }); render(<App />);
  expect(await screen.findByRole('link', { name: request.id })).toHaveAttribute('href', `/requests/${request.id}`);
  expect(screen.getByRole('button', { name: `Copy request ${request.id}` })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'Closed' } });
  expect(screen.queryByRole('link', { name: request.id })).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Search requests'), { target: { value: 'GITHUB' } });
  expect(screen.getByRole('link', { name: 'other' })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Search requests'), { target: { value: 'absent' } });
  expect(screen.getByText('No matching requests.')).toBeInTheDocument();
});
it('shows only the latest five requests and real grant totals', async () => {
  const requests = Array.from({ length: 6 }, (_, i) => ({ ...request, id: `r${i}`, created_at: new Date(Date.now() - i * 1000).toISOString() }));
  setup('/', { 'GET /api/v1/requests': json(200, { items: requests }), 'GET /api/v1/grants': json(200, { items: [{ state: 'ACTIVE', expires_at: new Date(Date.now() + 600_000).toISOString() }, { state: 'REVOKE_OVERDUE' }] }) }); render(<App />);
  const recent = await screen.findByRole('table', { name: 'Requests' });
  expect(within(recent).getAllByRole('row')).toHaveLength(6);
  expect(screen.queryByRole('link', { name: 'r5' })).not.toBeInTheDocument();
  const overview = screen.getByLabelText('Access overview');
  await waitFor(() => expect(within(overview).getAllByText('1')).toHaveLength(3));
  expect(within(overview).getByText('6')).toBeInTheDocument();
});
it('shows failed totals as unavailable, then retries without inventing zero', async () => {
  let attempt = 0;
  setup('/', { 'GET /api/v1/grants': () => ++attempt === 1 ? json(503, { code: 'UNAVAILABLE' }) : json(200, { items: [] }) }); render(<App />);
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not load grant totals.');
  expect(screen.getAllByText('Unavailable')).toHaveLength(3);
  fireEvent.click(screen.getByRole('button', { name: 'Retry grant totals' }));
  await waitFor(() => expect(screen.queryByText('Unavailable')).not.toBeInTheDocument());
  expect(screen.getAllByText('0')).toHaveLength(3);
});
it('wraps the existing detail region with a single page heading and breadcrumb', async () => {
  setup(`/requests/${request.id}`); render(<App />);
  expect(await screen.findByRole('region', { name: 'Request detail' })).toHaveTextContent(request.id);
  expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  expect(screen.getByRole('navigation', { name: 'Breadcrumb' })).toHaveTextContent('My requests');
});
const paths = ['/', '/requests', '/requests/new', '/requests/new?provider=mock', '/requests/new?provider=aws', '/requests/new?provider=eks', '/requests/new?provider=github', '/requests/new?provider=catalog'];
it.each(['light', 'dark'].flatMap(theme => paths.map(path => ({ theme, path }))))('$path has no axe violations or inline styles in $theme', async ({ theme, path }) => {
  setup(path); document.documentElement.classList.toggle('dark', theme === 'dark');
  const { container } = render(<App />);
  await screen.findByRole('heading', { level: 1 });
  if (path.includes('provider=mock')) fireEvent.click(await screen.findByRole('radio', { name: /dev-readers/ }));
  if (path.includes('provider=aws')) fireEvent.click(await screen.findByRole('tab', { name: 'Custom policy' }));
  if (path.includes('provider=eks')) {
    fireEvent.change(await screen.findByLabelText('Cluster'), { target: { value: cluster.cluster_key } });
    fireEvent.change(screen.getByLabelText('Access policy'), { target: { value: cluster.allowlist.allowed_policy_arns[0] } });
    fireEvent.click(screen.getByRole('checkbox', { name: 'dev' }));
  }
  if (path.includes('provider=github')) {
    fireEvent.change(await screen.findByLabelText('Organization'), { target: { value: org.org_key } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: repo.repo_key } });
    fireEvent.change(screen.getByLabelText('Permission'), { target: { value: 'read' } });
  }
  if (path.includes('provider=catalog')) fireEvent.click(await screen.findByRole('button', { name: 'Read logs' }));
  if (path.includes('provider=')) fireEvent.change(await screen.findByLabelText('Reason'), { target: { value: 'Investigate incident' } });
  if (path === '/' || path === '/requests') await screen.findByRole('table', { name: 'Requests' });
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
  expect(container.querySelector('[style]')).toBeNull();
  expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  expect(screen.queryAllByRole('status').length).toBeLessThanOrEqual(1);
});

it('lists requester email, own requests as You, and a short id fallback', async () => {
  setup('/requests', { 'GET /api/v1/requests': json(200, { items: [
    { ...request, requester_id: 'other', requester_email: 'other@example.com' },
    { ...request, id: 'own', requester_id: 'viewer', requester_email: 'viewer@example.com' },
    { ...request, id: 'fallback', requester_id: '12345678-1234-1234' },
  ] }) });
  render(<App />);
  expect(await screen.findByText('other@example.com')).toBeInTheDocument();
  expect(screen.getByText('You')).toBeInTheDocument();
  expect(screen.getByText('12345678...')).toBeInTheDocument();
});
