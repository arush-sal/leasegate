import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import App from '@/App';
import { json, stub } from '@/testkit';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, '', '/'); });

it.each([
  [{ github: false, slack: false }],
  [{ github: true, slack: false }],
  [{ github: false, slack: true }],
])('shows only the linkable account cards: %o', async (linkable) => {
  window.history.replaceState(null, '', '/settings');
  stub({
    'GET /api/v1/me': json(200, { identity_id: 'i', email: 'a@example.com', roles: ['requester'], csrf_token: 't', linkable }),
    'GET /api/v1/meta': json(200, { env: 'dev', providers_mode: 'mock' }),
    'GET /api/v1/github/link': json(200, { linked: false }),
    'GET /api/v1/channels/slack/link': json(200, { linked: false }),
  });
  render(<App />);
  await screen.findByRole('heading', { name: 'Appearance' });
  expect(!!screen.queryByRole('heading', { name: 'GitHub account' })).toBe(linkable.github);
  expect(!!screen.queryByRole('heading', { name: 'Slack account' })).toBe(linkable.slack);
});
