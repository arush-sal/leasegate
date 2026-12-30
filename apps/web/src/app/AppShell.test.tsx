import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import App from '@/App';
import { json, stub } from '@/testkit';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, '', '/'); });

it('shows a sidebar item label as a tooltip on focus', async () => {
  window.history.replaceState(null, '', '/settings');
  stub({
    'GET /api/v1/me': json(200, { identity_id: 'i', email: 'a@example.com', roles: ['requester'], csrf_token: 't', linkable: { github: false, slack: false } }),
    'GET /api/v1/meta': json(200, { env: 'dev', providers_mode: 'mock' }),
  });
  render(<App />);
  const link = await screen.findByRole('link', { name: 'Grants' });
  fireEvent.focus(link);
  const tip = await screen.findByRole('tooltip');
  expect(tip).toHaveTextContent('Grants');
  expect(link).toHaveAttribute('aria-describedby', tip.id);
});
