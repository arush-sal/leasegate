import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";

const files = (d: string): string[] =>
  readdirSync(d, { withFileTypes: true, recursive: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name).slice(d.length))
    .sort();

it("embedded and standalone builds are byte-identical", { timeout: 120_000 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "lg-web-"));
  try {
    const out = (mode: string) => {
      const dir = join(tmp, mode);
      execFileSync("npx", ["vite", "build", "--mode", mode, "--outDir", dir], { stdio: "pipe" });
      return dir;
    };
    const a = out("embedded");
    const b = out("standalone");
    const fa = files(a);
    expect(fa.length).toBeGreaterThan(0);
    expect(files(b)).toEqual(fa);
    for (const f of fa) expect(readFileSync(join(b, f)).equals(readFileSync(join(a, f))), f).toBe(true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
