import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { json, posted, stub } from '@/testkit';
import { MockRequestForm } from './MockRequestForm';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const item = { name: 'dev-readers', state: 'eligible', edge_key: 'mock:edge/bob-dev:dev-readers', entitlement: { kind: 'mock_edge', permission: 'read' } };
it('posts the server edge and entitlement with CSRF and idempotency, and announces the id', async () => {
  const f = stub({ 'GET /api/v1/mock/requestables': json(200, { items: [item] }), 'POST /api/v1/requests': json(202, { request_id: 'r9' }) });
  const done = vi.fn();
  render(<MockRequestForm csrf="tok" onDone={done} />);
  fireEvent.click(await screen.findByRole('radio', { name: /dev-readers/ }));
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'need access' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  await waitFor(() => expect(done).toHaveBeenCalledWith('r9'));
  expect(await screen.findByRole('status')).toHaveTextContent('Request submitted: r9');
  const p = posted(f, 'POST /api/v1/requests')!;
  expect(p.body).toEqual({ provider: 'mock', edge_key: item.edge_key, entitlement: item.entitlement, reason: 'need access', duration_seconds: 300 });
  expect(p.headers.headers['X-CSRF-Token']).toBe('tok');
  expect(p.headers.headers['Idempotency-Key']).toMatch(/^[\da-f-]{36}$/);
});
it.each(['protected', 'unreviewed'])('allows %s selection and explains refusal', async state => {
  stub({ 'GET /api/v1/mock/requestables': json(200, { items: [{ ...item, state }] }), 'POST /api/v1/requests': json(403, { code: state === 'protected' ? 'PROTECTED_TERRAFORM' : 'FORBIDDEN' }) });
  const done = vi.fn();
  render(<MockRequestForm csrf="tok" onDone={done} />);
  fireEvent.click(await screen.findByRole('radio', { name: /dev-readers/ }));
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'test' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(state === 'protected' ? /protected/ : /unreviewed/);
  expect(done).not.toHaveBeenCalled();
});

it('duration presets update the labelled input and the live summary without submitting', async () => {
  const f = stub({ 'GET /api/v1/mock/requestables': json(200, { items: [item] }) });
  render(<MockRequestForm csrf="tok" onDone={() => {}} />);
  fireEvent.click(await screen.findByRole('radio', { name: /dev-readers/ }));
  fireEvent.click(screen.getByRole('button', { name: '15m' }));
  expect(screen.getByLabelText('Duration (seconds)')).toHaveValue(900);
  expect(screen.getByText('Requested access: 15m. Choose the shortest time you need.')).toBeInTheDocument();
  expect(screen.getByText(item.edge_key)).toBeInTheDocument();
  expect(posted(f, 'POST /api/v1/requests')).toBeUndefined();
});
