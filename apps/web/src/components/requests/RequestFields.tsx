import type { ReactNode } from 'react';
import { Clock3, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { formatDuration } from '@/lib/time';

export function DurationField({ value, onChange, max }: { value: number; onChange: (n: number) => void; max?: number }) {
  const hint = value > 0 && Number.isFinite(value)
    ? `Requested access: ${formatDuration(value)}. Choose the shortest time you need.`
    : 'Enter a positive duration in seconds.';
  return (
    <div className="space-y-2">
      <Field label="Duration (seconds)" hint={hint}>
        {ids => <Input {...ids} type="number" min="1" max={max} required value={value} onChange={e => onChange(Number(e.target.value))} />}
      </Field>
      <div className="flex flex-wrap gap-2" aria-label="Duration presets">
        {[300, 900, 3600, 21600].filter(n => !max || n <= max).map(n => (
          <Button key={n} type="button" size="sm" variant={value === n ? 'secondary' : 'outline'} aria-pressed={value === n} onClick={() => onChange(n)}>
            <Clock3 aria-hidden className="size-3.5" />{formatDuration(n)}
          </Button>
        ))}
      </div>
    </div>
  );
}

export function ReasonField({ value, onChange }: { value: string; onChange: (s: string) => void }) {
  return (
    <Field label="Reason" hint="Give your approver context: the task, incident or ticket that needs this access.">
      {ids => <Textarea {...ids} required rows={3} value={value} onChange={e => onChange(e.target.value)} />}
    </Field>
  );
}

export function RequestLayout({ children, summary }: { children: ReactNode; summary: ReactNode }) {
  return (
    <div className="grid min-w-0 items-start gap-8 lg:grid-cols-[minmax(0,1fr)_17rem]">
      <div className="min-w-0 space-y-5">{children}</div>
      <Card className="min-w-0 space-y-4 bg-muted p-5 lg:sticky lg:top-6">
        <div className="flex items-center gap-2">
          <ShieldCheck aria-hidden className="size-4 text-primary" /><h3>Summary</h3>
        </div>
        <div className="space-y-3 break-words text-sm">{summary}</div>
        <p className="border-t border-border pt-4 text-xs leading-relaxed text-muted-foreground">
          Your request needs approval before access is granted. Access is limited to the approved scope and duration.
        </p>
      </Card>
    </div>
  );
}

export function Summary({ target, reason, duration }: { target?: string; reason: string; duration?: number }) {
  return (
    <dl className="space-y-3">
      <div>
        <dt className="text-xs text-muted-foreground">Access</dt>
        <dd className="mt-1 break-all font-mono text-xs">{target || 'Select a resource'}</dd>
      </div>
      <div>
        <dt className="text-xs text-muted-foreground">Duration</dt>
        <dd className="mt-1">{duration === undefined ? '6h (server default)' : duration > 0 ? formatDuration(duration) : 'Choose a duration'}</dd>
      </div>
      <div>
        <dt className="text-xs text-muted-foreground">Business context</dt>
        <dd className="mt-1 whitespace-pre-wrap">{reason.trim() || 'Add a reason for your approver'}</dd>
      </div>
    </dl>
  );
}
