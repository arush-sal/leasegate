import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { expect, type Page } from '@playwright/test';
import type { AxeResults } from 'axe-core';
const require = createRequire(import.meta.url);
export async function checkA11y(page: Page) {
  // evaluate (CDP) is exempt from the page CSP, unlike an injected <script>.
  // Let entrance fades settle first: axe blends opacity into contrast, so a mid-fade frame reads as low contrast.
  await page.evaluate(() => Promise.all(document.getAnimations().map(a => a.finished.catch(() => undefined))));
  await page.evaluate(readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8'));
  const results = await page.evaluate(() => (window as unknown as { axe: { run: () => Promise<AxeResults> } }).axe.run());
  const serious = results.violations.filter(v => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map(v => v.id), `Accessibility violations: ${serious.map(v => `${v.id} at ${v.nodes.map(n => `${n.target.join(' ')} (${n.failureSummary ?? ''})`).join('; ')}`).join(', ')}`).toEqual([]);
}
