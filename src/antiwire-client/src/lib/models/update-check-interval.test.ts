import { beforeAll, describe, expect, it } from 'bun:test';
import { loadMessages } from '#lib/i18n/messages.ts';
import { normalizeUpdateCheckInterval, updateCheckIntervalOptions } from './update-check-interval';

beforeAll(async () => {
  await loadMessages('en');
});

describe('update check interval', () => {
  it('offers 1, 2, 4, 12 and 24 hours', () => {
    expect(updateCheckIntervalOptions()).toEqual([
      { value: '1', label: 'Every hour' },
      { value: '2', label: 'Every 2 hours' },
      { value: '4', label: 'Every 4 hours' },
      { value: '12', label: 'Every 12 hours' },
      { value: '24', label: 'Every 24 hours' },
    ]);
  });

  it('keeps a supported interval and defaults anything else to two hours', () => {
    expect(normalizeUpdateCheckInterval(24)).toBe(24);
    for (const hours of [0, 3, 6, Number.NaN]) {
      expect(normalizeUpdateCheckInterval(hours)).toBe(2);
    }
  });
});
