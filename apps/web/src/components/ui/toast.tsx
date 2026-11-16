import { CheckCircle2, Info, X, XCircle } from "lucide-react";
import { useSyncExternalStore } from "react";
import { cn } from "@/lib/utils";

// Minimal toast store: no dependency, no injected styles (CSP). toast({ title }) from anywhere; <Toaster /> renders once.
type Tone = "success" | "danger" | "info";
type Item = { id: number; title: string; description?: string; tone: Tone };
let items: Item[] = [];
let seq = 0;
const subs = new Set<() => void>();
const emit = () => subs.forEach((s) => s());

export function dismissToast(id: number) {
  items = items.filter((t) => t.id !== id);
  emit();
}
export function toast({ title, description, tone = "success", duration = 5000 }: { title: string; description?: string; tone?: Tone; duration?: number }) {
  const id = ++seq;
  items = [...items, { id, title, description, tone }].slice(-4);
  emit();
  if (duration > 0) setTimeout(() => dismissToast(id), duration);
  return id;
}

const icons = { success: CheckCircle2, danger: XCircle, info: Info };
const colors = { success: "text-success", danger: "text-danger", info: "text-info" };

export function Toaster() {
  const list = useSyncExternalStore((s) => (subs.add(s), () => void subs.delete(s)), () => items);
  // No role="status" here: pages own their status regions; this region only adds polite announcements.
  return (
    <section aria-label="Toast notifications" aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2">
      {list.map((t) => {
        const Icon = icons[t.tone];
        return (
          <div key={t.id} className="pointer-events-auto flex items-start gap-3 rounded-lg border border-border bg-popover p-3.5 text-sm text-popover-foreground shadow-lg animate-in">
            <Icon aria-hidden className={cn("mt-0.5 size-4 shrink-0", colors[t.tone])} />
            <div className="min-w-0 flex-1">
              <p className="font-medium">{t.title}</p>
              {t.description && <p className="mt-0.5 text-muted-foreground">{t.description}</p>}
            </div>
            <button type="button" aria-label="Dismiss notification" onClick={() => dismissToast(t.id)} className="rounded p-0.5 text-muted-foreground hover:text-foreground">
              <X aria-hidden className="size-4" />
            </button>
          </div>
        );
      })}
    </section>
  );
}
