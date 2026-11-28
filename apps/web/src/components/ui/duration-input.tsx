import { useState } from 'react';
import { Button } from './button';
import { Field } from './label';
import { Input } from './input';
import { Select } from './select';
import { formatDuration } from '@/lib/time';

function durationWords(seconds: number) {
  if (seconds % 3600 === 0) return `${seconds / 3600} ${seconds === 3600 ? 'hour' : 'hours'}`;
  return `${seconds / 60} ${seconds === 60 ? 'minute' : 'minutes'}`;
}

function inputSeconds(amount: number, factor: number) {
  const seconds = amount * factor;
  const whole = Math.round(seconds);
  // Remove floating point conversion noise while preserving fractional seconds.
  return Math.abs(seconds - whole) <= Number.EPSILON * Math.max(1, Math.abs(seconds)) * 2 ? whole : seconds;
}

export function DurationInput({ value, onChange, max, presets = [], label = 'Duration', hint }: {
  value: number | null;
  onChange: (seconds: number | null) => void;
  max?: number;
  presets?: number[];
  label?: string;
  hint?: string;
}) {
  const [unit, setUnit] = useState(value !== null && value > 0 && value % 3600 === 0 ? 'hours' : 'minutes');
  const factor = unit === 'hours' ? 3600 : 60;
  const invalid = value !== null && (!Number.isInteger(value) || value < 1 || (max !== undefined && value > max));
  const error = value === null ? 'Enter a duration.' : invalid
    ? `Enter whole seconds of at least 1${max === undefined ? '.' : ` and no more than ${durationWords(max)}.`}`
    : undefined;
  return <div className="space-y-2">
    <Field label={label} hint={[max === undefined ? '' : `Max ${durationWords(max)}`, hint].filter(Boolean).join('. ') || undefined} error={error}>
      {ids => <div className="grid grid-cols-2 gap-2">
        <Input {...ids} type="number" step="any" min={1 / factor} max={max === undefined ? undefined : max / factor} required value={value === null || !Number.isFinite(value) ? '' : value / factor} onChange={e => onChange(e.target.value === '' ? null : inputSeconds(Number(e.target.value), factor))} />
        <Select aria-label={`${label} unit`} value={unit} onChange={e => setUnit(e.target.value)}>
          <option value="minutes">Minutes</option><option value="hours">Hours</option>
        </Select>
      </div>}
    </Field>
    {presets.length > 0 && <div className="flex flex-wrap gap-2" aria-label={`${label} presets`}>
      {presets.filter(n => max === undefined || n <= max).map(n => <Button key={n} type="button" size="sm" variant={value === n ? 'secondary' : 'outline'} aria-pressed={value === n} onClick={() => onChange(n)}>{formatDuration(n)}</Button>)}
    </div>}
  </div>;
}
