import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { Login } from './Login';
afterEach(() => { cleanup(); window.history.replaceState(null, '', '/'); });
it.each(['dev', 'staging', 'production', undefined] as const)('limits the dev hint to dev: %s', env => {
  render(<Login meta={env ? { env, providers_mode: 'mock' } : null} />);
  expect(screen.queryByText(/alice/)).toBe(env === 'dev' ? screen.getByText(/alice/) : null);
  expect(screen.getByRole('link', { name: 'Sign in with SSO' })).toHaveAttribute('href', '/auth/login?return_to=%2F');
});
it('never renders malicious login error input', () => {
  window.history.replaceState(null, '', '/login?error=%3Cimg%20onerror%3E');
  render(<Login meta={null} />);
  expect(screen.queryByRole('alert')).toBeNull();
  expect(document.body.textContent).not.toContain('<img');
  window.history.replaceState(null, '', '/');
});

it('carries the current deep link and search through SSO without storage', () => {
  window.history.replaceState(null, '', '/approvals/r1?tab=review&filter=pending');
  render(<Login meta={null} />);
  const href = screen.getByRole('link', { name: 'Sign in with SSO' }).getAttribute('href')!;
  expect(new URL(href, window.location.origin).searchParams.get('return_to')).toBe('/approvals/r1?tab=review&filter=pending');
});
