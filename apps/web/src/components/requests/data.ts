import { api, qs } from '@/api/client';

/** Follow the OpenAPI before cursor so totals and client filters cover the entire visible list. */
export async function allPages<T>(path: string): Promise<T[]> {
  const items: T[] = [];
  const seen = new Set<string>();
  let before: string | undefined;
  do {
    const page = await api<{ items: T[]; next_cursor?: string | null }>('GET', path + qs({ before }));
    items.push(...page.items);
    before = page.next_cursor ?? undefined;
    if (before && seen.has(before)) throw new Error('Repeated pagination cursor');
    if (before) seen.add(before);
  } while (before);
  return items;
}
