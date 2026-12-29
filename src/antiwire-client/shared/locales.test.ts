import { describe, expect, it } from 'bun:test';
import { DEFAULT_LOCALE, normalizeLocale } from './locales';

describe('normalizeLocale', () => {
  it('keeps a supported language', () => {
    expect(normalizeLocale('de')).toBe('de');
  });

  it('takes the language of a regional code', () => {
    expect(normalizeLocale('pt-BR')).toBe('pt');
    expect(normalizeLocale('DE-at')).toBe('de');
  });

  it('is English for nothing and for a language there is no catalog for', () => {
    for (const stored of [undefined, null, '', 'ja', 'ja-JP']) {
      expect(normalizeLocale(stored)).toBe(DEFAULT_LOCALE);
    }
  });
});
