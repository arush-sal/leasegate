import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import { MemoryRouter } from 'react-router';
import { json, stub } from '@/testkit';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, '', '/'); });
async function accessible(container: HTMLElement) {
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
}
import { Config } from './Config';
it('config view is accessible', async () => {
  stub({ 'GET /api/v1/admin/config': json(200, { policy_digest: 'digest', default_request_seconds: 21600, channels: { slack: false } }) });
  const { container } = render(<MemoryRouter><Config /></MemoryRouter>);
  await screen.findByText(/^digest$/);
  await accessible(container);
});
it('config errors explain the code', async () => {
  stub({ 'GET /api/v1/admin/config': json(503, { code: 'UNAVAILABLE' }) });
  render(<Config />);
  expect(await screen.findByRole('alert')).toHaveTextContent(/UNAVAILABLE.*temporarily unavailable/i);
});
