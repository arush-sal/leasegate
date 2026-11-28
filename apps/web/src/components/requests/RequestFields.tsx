import type { ReactNode } from 'react';
import { ShieldCheck } from 'lucide-react';
import { Card } from '@/components/ui/card';
import { Field } from '@/components/ui/label';
import { DurationInput } from '@/components/ui/duration-input';
import { Textarea } from '@/components/ui/textarea';
import { formatDuration } from '@/lib/time';

export function DurationField({ value, onChange, max }: { value: number; onChange: (n: number) => void; max?: number }) {
  const hint = value > 0 && Number.isFinite(value)
    ? `Requested access: ${formatDuration(value)}. Choose the shortest time you need.`
    : 'Choose the shortest time you need.';
  return <DurationInput value={value || null} onChange={n => onChange(n ?? 0)} max={max} hint={hint} presets={[300, 900, 3600, 21600]} />;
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
