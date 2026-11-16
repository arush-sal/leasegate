import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import { MemoryRouter } from 'react-router';
import { json, stub } from '@/testkit';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, '', '/'); });
async function accessible(container: HTMLElement) {
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
}
import { ProtectedResources } from './ProtectedResources';
it('protected view is accessible', async () => {
  stub({ 'GET /api/v1/admin/protected-resources': json(200, { items: [{ resource_id: 'p', key: 'protected-key', source: 'tag', tag_protected: true, observed_at: '2026-11-01', evidence_digest: 'd' }] }) });
  const { container } = render(<MemoryRouter><ProtectedResources /></MemoryRouter>);
  await screen.findByText(/protected-key/);
  await accessible(container);
});
