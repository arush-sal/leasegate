// Theme preference: the ONLY browser-storage use in the app (a per-viewer display choice, never a credential).
export type ThemePref = "light" | "dark" | "system";
const KEY = "leasegate.theme";
const listeners = new Set<() => void>();
const media = () => (typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null);

export function readTheme(): ThemePref {
  try {
    const v = window.localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}
export const resolveTheme = (pref: ThemePref, systemDark: boolean) => (pref === "system" ? (systemDark ? "dark" : "light") : pref);
export function applyTheme(pref: ThemePref) {
  const root = document.documentElement;
  // Switch instantly: without this every transition-colors element fades through mixed, low-contrast colours.
  root.classList.add("theme-switching");
  root.classList.toggle("dark", resolveTheme(pref, !!media()?.matches) === "dark");
  setTimeout(() => root.classList.remove("theme-switching"), 50);
}
export function setTheme(pref: ThemePref) {
  try {
    if (pref === "system") window.localStorage.removeItem(KEY);
    else window.localStorage.setItem(KEY, pref);
  } catch {
    /* storage blocked: the choice lasts for this page only */
  }
  current = pref;
  applyTheme(pref);
  listeners.forEach((l) => l());
}
let current: ThemePref = "system";
export const getTheme = () => current;
export function subscribeTheme(l: () => void) {
  listeners.add(l);
  return () => void listeners.delete(l);
}
// Called once before the first render; re-applies when the OS theme changes while on "system".
export function initTheme() {
  current = readTheme();
  applyTheme(current);
  media()?.addEventListener("change", () => current === "system" && applyTheme("system"));
}
