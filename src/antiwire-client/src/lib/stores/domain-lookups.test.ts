import { afterEach, describe, expect, test, setSystemTime } from 'bun:test';
import type { SeenSubdomains } from '#lib/models/domain-records.ts';
import { LOOKUP_CACHE_MAX, seenSubdomainLookups } from './domain-lookups.ts';

const answer = (domain: string) => ({ domain }) as unknown as SeenSubdomains;

afterEach(() => {
  setSystemTime();
});

describe('lookup caches', () => {
  test('an expired answer reads as missing and is asked for again', async () => {
    setSystemTime(new Date('2026-01-01T00:00:00Z'));
    let calls = 0;
    const fetch = async () => answer(`v${++calls}.example`);
    await seenSubdomainLookups.lookup('expiry.example', fetch);
    await seenSubdomainLookups.lookup('expiry.example', fetch);
    expect(calls).toBe(1);

    setSystemTime(new Date('2026-01-01T00:02:00Z'));
    expect(seenSubdomainLookups.get('expiry.example')).toBeUndefined();
    await seenSubdomainLookups.lookup('expiry.example', fetch);
    expect(calls).toBe(2);
    expect(seenSubdomainLookups.get('expiry.example')).toMatchObject({
      state: 'done',
      result: { domain: 'v2.example' },
    });
  });

  test('past the cap, the name written longest ago is dropped', async () => {
    await seenSubdomainLookups.lookup('first.example', async () => answer('first.example'));
    await seenSubdomainLookups.lookup('kept.example', async () => answer('kept.example'));
    // Asking again moves a name to the newest end.
    await seenSubdomainLookups.lookup('first.example', async () => answer('first.example'), true);
    for (let i = 0; i < LOOKUP_CACHE_MAX - 1; i++) {
      await seenSubdomainLookups.lookup(`${i}.fill.example`, async () => answer('fill'));
    }
    expect(seenSubdomainLookups.get('kept.example')).toBeUndefined();
    expect(seenSubdomainLookups.get('first.example')?.state).toBe('done');
  });
});
