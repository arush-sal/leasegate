import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import { json, stub } from '@/testkit';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, '', '/'); });
async function accessible(container: HTMLElement) {
  expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations.map(v => v.id)).toEqual([]);
}
import { Audit } from './Audit';
it('audit filters fetched pages and follows the contract before cursor', async () => {
  const f = stub({ 'GET /api/v1/audit': json(200, { items: [{ id: 'a', actor_id: 'alice', action: 'approved', occurred_at: '2026-11-01T00:00:00Z', reason: 'ok' }], next_cursor: 'next' }) });
  const { container } = render(<Audit />);
  await screen.findByText(/approved/);
  await accessible(container);
  fireEvent.change(screen.getByLabelText('Actor ID'), { target: { value: 'bob' } });
  expect(screen.queryByText(/approved/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  await waitFor(() => expect(f.mock.calls.some(([u]) => u.includes('before=next'))).toBe(true));
});
it.each(['CSV', 'JSON'])('downloads only the filtered page as a %s Blob', async format => {
  stub({ 'GET /api/v1/audit': json(200, { items: [
    { id: 'a', actor_id: 'alice', action: 'approved', occurred_at: '2026-11-01', reason: 'ok' },
    { id: 'b', actor_id: 'bob', action: 'denied', occurred_at: '2026-11-02', reason: '=formula' },
  ] }) });
  const create = vi.fn((blob: Blob) => blob.size ? 'blob:audit' : 'blob:empty'); const revoke = vi.fn();
  vi.stubGlobal('URL', Object.assign(class extends URL {}, { createObjectURL: create, revokeObjectURL: revoke }));
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  render(<Audit />);
  await screen.findByText('approved');
  fireEvent.change(screen.getByLabelText('Actor ID'), { target: { value: 'bob' } });
  fireEvent.click(screen.getByRole('button', { name: `Export ${format}` }));
  expect(create).toHaveBeenCalledOnce();
  const blob = create.mock.calls[0][0] as Blob;
  expect(blob).toBeInstanceOf(Blob);
  expect(blob.type).toBe(format === 'CSV' ? 'text/csv;charset=utf-8' : 'application/json');
  const data = await new Promise<string>(resolve => {
    const reader = new FileReader(); reader.onload = () => resolve(String(reader.result)); reader.readAsText(blob);
  });
  expect(data).toContain('bob'); expect(data).not.toContain('alice');
  expect(click.mock.instances[0]).toHaveAttribute('download', `audit.${format.toLowerCase()}`);
  expect(document.querySelector('a[download]')).toBeNull();
  await waitFor(() => expect(revoke).toHaveBeenCalledWith('blob:audit'));
});
it('announces exactly one loading status', () => {
  stub({ 'GET /api/v1/audit': () => new Promise(() => {}) });
  render(<Audit />);
  expect(screen.getAllByRole('status')).toHaveLength(1);
  expect(screen.getByRole('status')).toHaveTextContent('Loading audit events...');
});

it('shows actor email with short id fallback', async () => {
  stub({ 'GET /api/v1/audit': json(200, { items: [
    { id: 'a', actor_id: 'alice', actor_email: 'alice@example.com', action: 'approved', occurred_at: '2026-11-01' },
    { id: 'b', actor_id: '12345678-1234-1234', action: 'revoked', occurred_at: '2026-11-02' },
  ] }) });
  render(<Audit />);
  expect(await screen.findByText('alice@example.com')).toBeInTheDocument();
  expect(screen.getByText('12345678...')).toBeInTheDocument();
});
