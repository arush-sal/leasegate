import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import { MemoryRouter } from 'react-router';
import { json, stub } from '@/testkit';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, '', '/'); });
async function accessible(container: HTMLElement) {
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
}
import { Notifications } from './Notifications';
it('notifications view is accessible', async () => {
  stub({ 'GET /api/v1/notifications': json(200, { items: [{ id: 'n', topic: 'request.decided', state: 'DELIVERED', created_at: '2026-11-01' }] }) });
  const { container } = render(<MemoryRouter><Notifications /></MemoryRouter>);
  await screen.findByText(/request decided/i);
  await accessible(container);
});
it('shows delivery tones and links to the related request and grant', async () => {
  stub({ 'GET /api/v1/notifications': json(200, { items: ['DELIVERED', 'FAILED', 'ERROR', 'PENDING', 'OTHER'].map((state, id) => ({ id: String(id), topic: 'request.decided', state, created_at: '2026-11-01', request_id: 'r1', grant_id: 'g1' })) }) });
  render(<MemoryRouter><Notifications /></MemoryRouter>);
  expect(await screen.findByText('DELIVERED')).toHaveClass('text-success');
  expect(screen.getByText('FAILED')).toHaveClass('text-danger');
  expect(screen.getByText('ERROR')).toHaveClass('text-danger');
  expect(screen.getByText('PENDING')).toHaveClass('text-pending');
  expect(screen.getByText('OTHER')).toHaveClass('text-neutral');
  expect(screen.getAllByRole('link', { name: 'Request r1' })[0]).toHaveAttribute('href', '/requests/r1');
  expect(screen.getAllByRole('link', { name: 'Grant g1' })[0]).toHaveAttribute('href', '/grants/g1');
});
