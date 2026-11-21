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

  it('offers each family under a name the renderer can draw', async () => {
    const drawable = new Set(['Segoe UI', 'Sitka Text', 'Consolas']);
    expect(
      await drawableFonts(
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

  it('pauses before checking each family', async () => {
    const steps: string[] = [];
    await drawableFonts(
      [
        { family: 'A', alternatives: [], monospace: false },
        { family: 'B', alternatives: [], monospace: false },
      ],
      (family) => {
        steps.push(family);
        return true;
      },
      () => {
        steps.push('pause');
        return undefined;
      },
    );
    expect(steps).toEqual(['pause', 'A', 'pause', 'B']);
  });

  it('lists every font for text and only monospace ones for figures', () => {
    const fonts = [
      { family: 'Cascadia Mono', monospace: true },
      { family: 'Segoe UI', monospace: false },
    ];
    expect(fontsForRole(fonts, 'interface').map((font) => font.family)).toEqual([
      'Cascadia Mono',
      'Segoe UI',
    ]);
    expect(fontsForRole(fonts, 'monospace').map((font) => font.family)).toEqual(['Cascadia Mono']);
  });
});
