import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { THEME_SNAPSHOT_VARS, normalizeThemeSnapshot } from './theme-snapshot';

describe('normalizeThemeSnapshot', () => {
  it('returns null for empty payloads', () => {
    expect(normalizeThemeSnapshot(null)).toBeNull();
    expect(normalizeThemeSnapshot({})).toBeNull();
  });

  it('keeps the theme and only the accent and font properties', () => {
    expect(
      normalizeThemeSnapshot({
        theme: 'light',
        palette: 'navy',
        saturation: '80',
        vars: {
          '--bg': '#1a3f78',
          '--acc-base': '#b026ff',
          '--acc': 'stale',
          '--font-sans': '"Segoe UI", sans-serif',
          ignored: 'nope',
        },
      }),
    ).toEqual({
      theme: 'light',
      vars: { '--acc-base': '#b026ff', '--font-sans': '"Segoe UI", sans-serif' },
    });
  });

  it('matches the variables the boot script restores', () => {
    const boot = readFileSync(path.join(import.meta.dir, '../../../static/theme-boot.js'), 'utf8');
    const allowed = boot.match(/var allowed = \{([^}]*)\}/)?.[1] ?? '';
    const names = [...allowed.matchAll(/'(--[a-z-]+)'/g)].map((match) => match[1]);
    expect(names).toEqual([...THEME_SNAPSHOT_VARS]);
  });
});
