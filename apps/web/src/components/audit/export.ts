const columns = ['id', 'occurred_at', 'actor_id', 'action', 'reason'] as const;
type Row = Partial<Record<typeof columns[number], unknown>>;
function cell(value: unknown): string {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}
export function toCsv(rows: readonly Row[]): string {
  return [columns.join(','), ...rows.map(row => columns.map(key => cell(row[key])).join(','))].join('\r\n');
}
export function toJson(rows: readonly Row[]): string {
  return JSON.stringify(rows.map(row => Object.fromEntries(columns.map(key => [key, row[key] ?? null]))), null, 2);
}
