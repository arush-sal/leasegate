import { Monitor, Moon, Sun } from "lucide-react";
import { useId, useSyncExternalStore } from "react";
import { getTheme, setTheme, subscribeTheme, type ThemePref } from "@/lib/theme";
import { cn } from "@/lib/utils";

const options = [
  ["light", "Light", Sun],
  ["dark", "Dark", Moon],
  ["system", "System", Monitor],
] as const;

// Segmented control over native radios: arrow keys move between options, the group has one tab stop.
export function ThemeToggle({ className }: { className?: string }) {
  const theme = useSyncExternalStore(subscribeTheme, getTheme);
  const name = useId();
  return (
    <fieldset className={cn("inline-flex items-center gap-0.5 rounded-lg border border-border bg-muted-strong p-0.5", className)}>
      <legend className="sr-only">Theme</legend>
      {options.map(([value, label, Icon]) => (
        <label key={value} title={label} className="relative cursor-pointer rounded-md p-1.5 text-muted-foreground transition-colors hover:text-foreground has-[:checked]:bg-card has-[:checked]:text-foreground has-[:checked]:shadow-xs has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-ring">
          <input type="radio" name={name} value={value} checked={theme === value} onChange={() => setTheme(value as ThemePref)} className="sr-only" />
          <Icon aria-hidden className="size-4" />
          <span className="sr-only">{label} theme</span>
        </label>
      ))}
    </fieldset>
  );
}
