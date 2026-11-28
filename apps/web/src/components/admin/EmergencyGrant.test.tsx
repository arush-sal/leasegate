import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { json, posted, stub } from '@/testkit';
import { EmergencyGrant } from './EmergencyGrant';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const catalog = { items: [{ id: 'standard', provider: 'aws', title: 'Standard', entitlement: {} }, { id: 'break-glass', provider: 'aws', title: 'Incident access', request_edge_key: 'aws/beneficiary/policy', emergency: true, entitlement: { kind: 'policy', permission: 'attach' } }] };
const identity = { id: 'ben-id', email: 'ben@example.com', status: 'active' };

it('loads beneficiary-specific emergency templates and submits capped duration with write protections', async () => {
  const f = stub({ 'GET /api/v1/admin/identities': json(200, { items: [identity] }), 'GET /api/v1/catalog': json(200, catalog), 'POST /api/v1/admin/emergency-grants': json(202, { grant_id: 'g1' }) });
  render(<EmergencyGrant csrf="csrf" />);
  fireEvent.change(screen.getByLabelText('Beneficiary email'), { target: { value: 'ben@example.com' } });
  fireEvent.click(screen.getByRole('button', { name: 'Find beneficiary' }));
  fireEvent.change(await screen.findByLabelText('Beneficiary'), { target: { value: 'ben-id' } });
  await waitFor(() => expect(f.mock.calls.some(([url]) => url === '/api/v1/catalog?beneficiary_id=ben-id')).toBe(true));
  expect(screen.queryByRole('option', { name: 'Standard' })).not.toBeInTheDocument();
  await screen.findByRole('option', { name: 'Incident access' });
  fireEvent.change(screen.getByLabelText('Emergency template'), { target: { value: 'break-glass' } });
  const submit = screen.getByRole('button', { name: 'Create emergency grant' });
  expect(submit).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Emergency reason'), { target: { value: ' incident response ' } });
  fireEvent.click(submit);
  expect(await screen.findByRole('status')).toHaveTextContent('Emergency grant submitted');
  const request = posted(f, 'POST /api/v1/admin/emergency-grants')!;
  expect(request.body).toEqual({ provider: 'aws', edge_key: 'aws/beneficiary/policy', entitlement: { kind: 'policy', permission: 'attach' }, template_id: 'break-glass', beneficiary_id: 'ben-id', duration_seconds: 3600, reason: 'incident response' });
  expect(request.headers.headers['X-CSRF-Token']).toBe('csrf');
  expect(request.headers.headers['Idempotency-Key']).toBeTruthy();
});

it('rejects over-cap duration and reports errors', async () => {
  stub({ 'GET /api/v1/admin/identities': json(200, { items: [identity] }), 'GET /api/v1/catalog': json(200, catalog), 'POST /api/v1/admin/emergency-grants': json(403, { code: 'FORBIDDEN', message: 'Not eligible' }) });
  render(<EmergencyGrant csrf="c" />);
  fireEvent.click(screen.getByRole('button', { name: 'Find beneficiary' }));
  fireEvent.change(await screen.findByLabelText('Beneficiary'), { target: { value: 'ben-id' } });
  await screen.findByRole('option', { name: 'Incident access' });
  fireEvent.change(screen.getByLabelText('Emergency template'), { target: { value: 'break-glass' } });
  fireEvent.change(screen.getByLabelText('Emergency reason'), { target: { value: 'incident' } });
  fireEvent.change(screen.getByLabelText('Duration'), { target: { value: '2' } });
  expect(screen.getByRole('button', { name: 'Create emergency grant' })).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Duration'), { target: { value: '1' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create emergency grant' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('FORBIDDEN');
});
