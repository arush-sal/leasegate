import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { afterEach, expect, it, vi } from 'vitest';
import { DurationInput } from './duration-input';

afterEach(cleanup);

function Controlled({ initial = 3600, max }: { initial?: number; max?: number }) {
  const [value, setValue] = useState<number | null>(initial);
  return <><DurationInput value={value} onChange={setValue} max={max} presets={[900, 3600]} /><output aria-label="Seconds">{value ?? 'empty'}</output></>;
}

it('converts hours and minutes to seconds and preserves duration when switching units', () => {
  render(<Controlled />);
  expect(screen.getByLabelText('Duration')).toHaveValue(1);
  fireEvent.change(screen.getByLabelText('Duration unit'), { target: { value: 'minutes' } });
  expect(screen.getByLabelText('Duration')).toHaveValue(60);
  expect(screen.getByLabelText('Seconds')).toHaveTextContent('3600');
  fireEvent.change(screen.getByLabelText('Duration'), { target: { value: '15' } });
  expect(screen.getByLabelText('Seconds')).toHaveTextContent('900');
  fireEvent.change(screen.getByLabelText('Duration unit'), { target: { value: 'hours' } });
  fireEvent.change(screen.getByLabelText('Duration'), { target: { value: '2' } });
  expect(screen.getByLabelText('Seconds')).toHaveTextContent('7200');
});

it('shows the maximum in human units and rejects values above it', () => {
  render(<Controlled max={21600} />);
  expect(screen.getByText('Max 6 hours')).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Duration'), { target: { value: '7' } });
  expect(screen.getByLabelText('Duration')).toHaveAttribute('aria-invalid', 'true');
  expect(screen.getByText(/no more than 6 hours/)).toBeInTheDocument();
});

it('clears to null and rejects non-positive or fractional seconds', () => {
  render(<Controlled initial={60} />);
  const input = screen.getByLabelText('Duration');
  fireEvent.change(input, { target: { value: '' } });
  expect(screen.getByLabelText('Seconds')).toHaveTextContent('empty');
  expect(input).toHaveAttribute('aria-invalid', 'true');
  for (const value of ['0', '-1', '0.001']) {
    fireEvent.change(input, { target: { value } });
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText(/whole seconds/)).toBeInTheDocument();
  }
  fireEvent.change(input, { target: { value: '0.5' } });
  expect(input).not.toHaveAttribute('aria-invalid');
  expect(screen.getByLabelText('Seconds')).toHaveTextContent('30');
});

it('presets emit seconds without submitting and respect the maximum', () => {
  const change = vi.fn();
  render(<DurationInput value={900} onChange={change} max={900} presets={[300, 900, 3600]} />);
  expect(screen.queryByRole('button', { name: '1h' })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: '15m' })).toHaveAttribute('type', 'button');
  fireEvent.click(screen.getByRole('button', { name: '5m' }));
  expect(change).toHaveBeenCalledWith(300);
});

it.each([
  ['hours', '1.1', '3960'],
  ['minutes', '4.1', '246'],
])('accepts %s decimals that represent whole seconds', (unit, amount, seconds) => {
  render(<Controlled />);
  fireEvent.change(screen.getByLabelText('Duration unit'), { target: { value: unit } });
  fireEvent.change(screen.getByLabelText('Duration'), { target: { value: amount } });
  expect(screen.getByLabelText('Seconds').textContent).toBe(seconds);
  expect(screen.getByLabelText('Duration')).not.toHaveAttribute('aria-invalid');
});
