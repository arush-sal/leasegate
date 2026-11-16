import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";

const walk = (d: string): string[] =>
  readdirSync(d, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)],
  );
const theme = join(import.meta.dirname, "lib", "theme.ts");

it("source never touches localStorage or sessionStorage (except the theme preference)", () => {
  const files = walk(import.meta.dirname).filter(
    (f) => /\.(ts|tsx)$/.test(f) && !/\.test\.tsx?$/.test(f) && !f.includes("/generated/") && f !== theme,
  );
  expect(files.length).toBeGreaterThan(0);
  for (const f of files) expect(readFileSync(f, "utf8"), f).not.toMatch(/localStorage|sessionStorage/);
});

it("the theme module stores only its one display-preference key", () => {
  const src = readFileSync(theme, "utf8");
  expect(src).not.toMatch(/sessionStorage/);
  expect([...src.matchAll(/localStorage\.(\w+)\(([^,)]*)/g)].map(([, m, k]) => `${m}(${k})`).sort()).toEqual(["getItem(KEY)", "removeItem(KEY)", "setItem(KEY)"]);
  expect(src).toMatch(/const KEY = "leasegate\.theme";/);
});
