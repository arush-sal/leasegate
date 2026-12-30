import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { badgeHelp } from '@/lib/badges';
import { Badge, StatusBadge } from './badge';

afterEach(cleanup);

it.each([
  ['a term badge', <Badge term="source.ADMIN_SELECTION">Source: ADMIN_SELECTION</Badge>, 'Source: ADMIN_SELECTION', badgeHelp['source.ADMIN_SELECTION']],
  ['a status badge', <StatusBadge status="REVOKE_OVERDUE" />, 'revocation overdue', badgeHelp['status.REVOKE_OVERDUE']],
])('explains %s on keyboard focus', async (_, ui, label, help) => {
  render(ui);
  const badge = screen.getByText(label);
  expect(badge).toHaveAttribute('tabindex', '0');
  fireEvent.focus(badge);
  const tip = await screen.findByRole('tooltip');
  expect(tip).toHaveTextContent(help);
  expect(badge).toHaveAttribute('aria-describedby', tip.id);
});

it('leaves a badge without a known term as plain text', () => {
  render(<Badge term="source.NOPE">NOPE</Badge>);
  expect(screen.getByText('NOPE')).not.toHaveAttribute('tabindex');
});
