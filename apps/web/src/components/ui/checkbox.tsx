import * as React from "react";
import { cn } from "@/lib/utils";

// Native checkbox tinted with the primary token (accent-color).
export function Checkbox({ className, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  return <input type="checkbox" className={cn("size-4 shrink-0 cursor-pointer rounded border-input accent-primary disabled:cursor-not-allowed", className)} {...props} />;
}
