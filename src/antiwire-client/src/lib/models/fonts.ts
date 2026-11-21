import {
  DEFAULT_FONT,
  DEFAULT_TEXT_SCALE,
  SYSTEM_FONT,
  isFontChoice,
  isTextScale,
  type TextScale,
} from '#shared/appearance.ts';

/** The two font settings: running text, and figures such as addresses and rates. */
export type FontRole = 'interface' | 'monospace';

/** The CSS variable each role sets on <html>; app.css defines its default. */
export const FONT_VARIABLE: Record<FontRole, '--font-sans' | '--font-mono'> = {
  interface: '--font-sans',
  monospace: '--font-mono',
};

/** The operating system's own fonts, for the `system` choice. */
const SYSTEM_STACK: Record<FontRole, string> = {
  interface:
    "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, Cantarell, 'Noto Sans', sans-serif",
  monospace:
    "ui-monospace, 'Cascadia Mono', 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace",
};

/** Anything stored that is not a valid choice reads as the bundled font. */
export function normalizeFontChoice(value: unknown): string {
  if (typeof value !== 'string') return DEFAULT_FONT;
  const trimmed = value.trim();
  return isFontChoice(trimmed) ? trimmed : DEFAULT_FONT;
}

/** True for the name of an installed font, as opposed to `default` or `system`. */
export function isInstalledFontChoice(choice: string): boolean {
  return choice !== DEFAULT_FONT && choice !== SYSTEM_FONT;
}

/**
 * The `font-family` value for `choice`, or null for the bundled font (app.css
 * already sets it). An installed font falls back to the bundled one, so a name
 * that is not installed still shows readable text.
 */
export function fontFamilyValue(role: FontRole, choice: string): string | null {
  if (choice === DEFAULT_FONT || !isFontChoice(choice)) return null;
  if (choice === SYSTEM_FONT) return SYSTEM_STACK[role];
  // isFontChoice rules out quotes and backslashes, so the name needs no escaping.
  return `"${choice}", var(${FONT_VARIABLE[role]}-default)`;
}

export function normalizeTextScale(value: unknown): TextScale {
  return isTextScale(value) ? value : DEFAULT_TEXT_SCALE;
}
