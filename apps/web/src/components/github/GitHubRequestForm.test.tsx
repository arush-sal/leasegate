import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { json, posted, stub } from '@/testkit';
import { GitHubRequestForm } from './GitHubRequestForm';
import { org, repo } from './fixtures';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it('includes a chosen duration and uses safe API error wording', async () => {
  const f = stub({ 'GET /api/v1/github/orgs': json(200, { items: [org] }), 'POST /api/v1/requests': json(501, { code: 'NOT_IMPLEMENTED', message: 'private backend detail' }) });
  render(<GitHubRequestForm csrf="csrf" onDone={() => {}} />);
  fireEvent.change(await screen.findByLabelText('Organization'), { target: { value: org.org_key } });
  fireEvent.change(screen.getByLabelText('Repository'), { target: { value: repo.repo_key } });
  fireEvent.change(screen.getByLabelText('Permission'), { target: { value: 'read' } });
  fireEvent.click(screen.getByRole('button', { name: '1h' }));
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Investigate' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('NOT_IMPLEMENTED: This feature is not available yet.');
  expect(screen.queryByText(/private backend detail/)).not.toBeInTheDocument();
  expect(posted(f, 'POST /api/v1/requests')!.body.duration_seconds).toBe(3600);
});
