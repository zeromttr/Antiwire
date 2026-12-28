import { beforeAll, describe, expect, it } from 'bun:test';
import { loadMessages } from '#lib/i18n/messages.ts';
import { recordDomainLabel } from './record-domain';

beforeAll(async () => {
  await loadMessages('en');
});

describe('recordDomainLabel', () => {
  it('marks only a name that is inferred', () => {
    expect(recordDomainLabel({ domain: 'a.example', domainInferred: false })).toBe('a.example');
    expect(recordDomainLabel({ domain: 'a.example', domainInferred: true })).toBe(
      'a.example (inferred)',
    );
    expect(recordDomainLabel({ domain: ' ', domainInferred: true })).toBe('');
  });
});
