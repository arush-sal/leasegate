import { expect, it } from 'vitest';
import { toCsv, toJson } from './export';
const row = { id: 'a', occurred_at: '2026-11-01', actor_id: 'alice', action: 'read', reason: 'a,"b"\nc' };
it('writes RFC4180 columns, quoting commas, quotes and newlines', () => {
  expect(toCsv([row])).toBe('id,occurred_at,actor_id,action,reason\r\na,2026-11-01,alice,read,"a,""b""\nc"');
});
it.each(['=1', '+1', '-1', '@x', '\tx', '\rx'])('guards spreadsheet formulas %j', reason => {
  expect(toCsv([{ ...row, reason }])).toContain("'" + reason);
});
it('exports just the defined columns and preserves JSON values', () => {
  const extra = { ...row, extra: true };
  expect(JSON.parse(toJson([extra]))).toEqual([row]);
  expect(toCsv([])).toBe('id,occurred_at,actor_id,action,reason');
});
