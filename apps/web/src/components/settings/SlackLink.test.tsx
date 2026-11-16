import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import { json, stub } from '@/testkit';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, '', '/'); });
async function accessible(container: HTMLElement) {
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
}
import { SlackLink } from './SlackLink';
it('settings shows Slack status and a linking command with expiry', async () => {
  stub({ 'GET /api/v1/channels/slack/link': json(200, { linked: false }), 'GET /api/v1/channels/slack/link/start': json(200, { code: 'abc', command: '/leasegate link abc', expires_at: '2026-11-16T12:00:00Z' }), 'GET /api/v1/github/link': json(200, { linked: true, login: 'alice', github_user_id: 42 }) });
  const { container } = render(<SlackLink />);
  fireEvent.click(await screen.findByRole('button', { name: 'Link Slack account' }));
  expect(await screen.findByText('/leasegate link abc')).toBeInTheDocument();
  expect(screen.getByText(/Expires:/)).toHaveTextContent('2026');
  await accessible(container);
});
it('Slack errors explain the code', async () => {
  stub({ 'GET /api/v1/channels/slack/link': json(200, { linked: false }), 'GET /api/v1/channels/slack/link/start': json(503, { code: 'UNAVAILABLE' }) });
  render(<SlackLink />);
  fireEvent.click(await screen.findByRole('button', { name: 'Link Slack account' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(/UNAVAILABLE.*temporarily unavailable/i);
});
