import { afterEach, expect, it, vi } from 'vitest';
import { json } from '@/testkit';
import { allPages } from './data';
afterEach(() => vi.unstubAllGlobals());
it('follows the before cursor and includes every visible page', async () => {
  const f = vi.fn(async (url: string) => url.includes('before=next') ? json(200, { items: ['second'], next_cursor: null }) : json(200, { items: ['first'], next_cursor: 'next' }));
  vi.stubGlobal('fetch', f);
  expect(await allPages('/api/v1/grants')).toEqual(['first', 'second']);
  expect(f.mock.calls.map(([url]) => url)).toEqual(['/api/v1/grants', '/api/v1/grants?before=next']);
});
it('refuses repeated cursors rather than silently giving a false total', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => json(200, { items: [], next_cursor: 'same' })));
  await expect(allPages('/api/v1/grants')).rejects.toThrow('Repeated pagination cursor');
});
