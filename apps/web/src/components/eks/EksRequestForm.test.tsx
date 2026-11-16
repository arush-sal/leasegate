import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { json, posted, stub } from '@/testkit';
import { EksRequestForm } from './EksRequestForm';
import { cluster } from './fixtures';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it('includes a chosen duration and uses safe API error wording', async () => {
  const f = stub({ 'GET /api/v1/eks/clusters': json(200, { items: [cluster] }), 'POST /api/v1/requests': json(403, { code: 'FORBIDDEN', message: 'private backend detail' }) });
  render(<EksRequestForm csrf="csrf" onDone={() => {}} />);
  fireEvent.change(await screen.findByLabelText('Cluster'), { target: { value: cluster.cluster_key } });
  fireEvent.change(screen.getByLabelText('Access policy'), { target: { value: cluster.allowlist.allowed_policy_arns[0] } });
  fireEvent.click(screen.getByRole('checkbox', { name: 'dev' }));
  fireEvent.click(screen.getByRole('button', { name: '15m' }));
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Investigate' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('FORBIDDEN: You do not have permission');
  expect(screen.queryByText(/private backend detail/)).not.toBeInTheDocument();
  expect(posted(f, 'POST /api/v1/requests')!.body.duration_seconds).toBe(900);
});
