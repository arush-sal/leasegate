import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import App from '@/App';
import { json, stub } from '@/testkit';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, '', '/'); });
it.each([{ roles: ['admin'] }, { roles: ['auditor', 'admin'] }])('admin navigation respects roles $roles', async ({ roles }) => {
  window.history.replaceState(null, '', '/admin');
  const f = stub({ 'GET /api/v1/me': json(200, { identity_id: 'u', email: 'user@example.com', roles, csrf_token: 'c' }), 'GET /api/v1/admin/protected-resources': json(200, { items: [] }), 'GET /api/v1/admin/config': json(200, { policy_digest: 'digest' }), 'GET /api/v1/admin/scopes': json(200, { items: [] }) });
  render(<App />);
  await screen.findByText('No protected resources.');
  const nav = screen.getByRole('navigation', { name: 'Admin sections' });
  expect(within(nav).getByRole('link', { name: 'Protected resources' })).toHaveAttribute('aria-current', 'page');
  expect(f.mock.calls.some(([url]) => url === '/api/v1/admin/config')).toBe(false);
  if (roles.includes('auditor')) {
    expect(within(nav).getAllByRole('link')).toHaveLength(1);
    expect(screen.queryByRole('region', { name: 'Scopes' })).not.toBeInTheDocument();
  } else {
    expect(within(nav).getAllByRole('link')).toHaveLength(10);
    expect(within(nav).getByRole('link', { name: 'Identities' })).toHaveAttribute('href', '/admin/identities');
    fireEvent.click(within(nav).getByRole('link', { name: 'Config' }));
    await screen.findByText('digest');
    expect(window.location.pathname).toBe('/admin/config');
    fireEvent.click(within(nav).getByRole('link', { name: 'Scopes' }));
    expect(await screen.findByRole('region', { name: 'Scopes' })).toBeInTheDocument();
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  }
});
it.each(['/admin/unknown', '/admin/config'])('auditors redirect %s to protected resources', async path => {
  window.history.replaceState(null, '', path);
  const f = stub({ 'GET /api/v1/me': json(200, { identity_id: 'u', email: 'audit@example.com', roles: ['auditor'], csrf_token: 'c' }), 'GET /api/v1/admin/protected-resources': json(200, { items: [] }) });
  render(<App />);
  await screen.findByText('No protected resources.', undefined, { timeout: 5000 });
  await waitFor(() => expect(window.location.pathname).toBe('/admin'));
  expect(f.mock.calls.some(([url]) => url === '/api/v1/admin/config')).toBe(false);
});

it('emergency grant route is restricted to admins', async () => {
  window.history.replaceState(null, '', '/admin/emergency');
  stub({ 'GET /api/v1/me': json(200, { identity_id: 'u', email: 'audit@example.com', roles: ['auditor', 'admin'], csrf_token: 'c' }), 'GET /api/v1/admin/protected-resources': json(200, { items: [] }) });
  render(<App />);
  await screen.findByText('No protected resources.');
  expect(screen.queryByRole('link', { name: 'Emergency grants' })).not.toBeInTheDocument();
  expect(screen.queryByRole('region', { name: 'Emergency grant' })).not.toBeInTheDocument();
});
