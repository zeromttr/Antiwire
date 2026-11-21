import { describe, expect, it } from 'bun:test';
import {
  drawableFonts,
  fontFamilyValue,
  fontsForRole,
  isInstalledFontChoice,
  normalizeFontChoice,
  normalizeTextScale,
} from './fonts';

describe('fonts', () => {
  it('reads anything invalid as the bundled font', () => {
    expect(normalizeFontChoice(' Segoe UI ')).toBe('Segoe UI');
    expect(normalizeFontChoice('system')).toBe('system');
    expect(normalizeFontChoice('Arial", serif')).toBe('default');
    expect(normalizeFontChoice('')).toBe('default');
    expect(normalizeFontChoice(42)).toBe('default');
  });

  it('tells installed font names apart from the presets', () => {
    expect(isInstalledFontChoice('Segoe UI')).toBe(true);
    expect(isInstalledFontChoice('default')).toBe(false);
    expect(isInstalledFontChoice('system')).toBe(false);
  });

  it('builds a font-family that falls back to the bundled font', () => {
    expect(fontFamilyValue('interface', 'default')).toBeNull();
    expect(fontFamilyValue('interface', 'system')).toStartWith('system-ui,');
    expect(fontFamilyValue('monospace', 'system')).toStartWith('ui-monospace,');
    expect(fontFamilyValue('interface', 'Segoe UI')).toBe('"Segoe UI", var(--font-sans-default)');
    expect(fontFamilyValue('monospace', 'Fira Code')).toBe('"Fira Code", var(--font-mono-default)');
    expect(fontFamilyValue('interface', 'x"; color: red')).toBeNull();
  });

  it('keeps only the offered text sizes', () => {
    expect(normalizeTextScale(125)).toBe(125);
    expect(normalizeTextScale(133)).toBe(100);
    expect(normalizeTextScale('125')).toBe(100);
  });

  it('offers each family under a name the renderer can draw', () => {
    const drawable = new Set(['Segoe UI', 'Sitka Text', 'Consolas']);
    expect(
      drawableFonts(
        [
          { family: 'Sitka', alternatives: ['Sitka Text'], monospace: false },
          { family: 'Segoe UI', alternatives: ['Segoe UI Semibold'], monospace: false },
          { family: 'Consolas', alternatives: [], monospace: true },
          { family: 'Gone', alternatives: ['Gone Light'], monospace: false },
        ],
        (family) => drawable.has(family),
      ),
    ).toEqual([
      { family: 'Consolas', monospace: true },
      { family: 'Segoe UI', monospace: false },
      { family: 'Sitka Text', monospace: false },
    ]);
  });

  it('lists only monospace fonts for figures, and filters by name', () => {
    const fonts = [
      { family: 'Cascadia Mono', monospace: true },
      { family: 'Segoe UI', monospace: false },
    ];
    expect(fontsForRole(fonts, 'interface', '').map((font) => font.family)).toEqual([
      'Cascadia Mono',
      'Segoe UI',
    ]);
    expect(fontsForRole(fonts, 'monospace', '').map((font) => font.family)).toEqual([
      'Cascadia Mono',
    ]);
    expect(fontsForRole(fonts, 'interface', ' segoe ').map((font) => font.family)).toEqual([
      'Segoe UI',
    ]);
  });
});
