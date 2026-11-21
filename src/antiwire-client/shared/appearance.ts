/**
 * Appearance values both processes check: the main process when it saves
 * them (client-settings-store.ts), the renderer when it applies them.
 */

/** Text sizes Settings offers, in percent. The window zooms by this factor. */
export const TEXT_SCALES = [80, 90, 100, 110, 125, 150] as const;
export type TextScale = (typeof TEXT_SCALES)[number];
export const DEFAULT_TEXT_SCALE: TextScale = 100;

export function isTextScale(value: unknown): value is TextScale {
  return (TEXT_SCALES as readonly unknown[]).includes(value);
}

/** The bundled font. */
export const DEFAULT_FONT = 'default';
/** The operating system's interface font. */
export const SYSTEM_FONT = 'system';

/**
 * A font choice: `default`, `system`, or the family name of an installed font.
 * Names exclude quotes, commas and the like, so one can be quoted into a CSS
 * `font-family` list without escaping.
 */
export const FONT_CHOICE_PATTERN = /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$/u;

export function isFontChoice(value: unknown): value is string {
  return typeof value === 'string' && FONT_CHOICE_PATTERN.test(value);
}

/** An installed font family, as the main process lists it (`list_system_fonts`). */
export interface SystemFont {
  /** The typographic family name, else the legacy one. */
  family: string;
  /**
   * The family's other names (its WWS and per-file legacy names). Chromium on
   * Windows matches some families only by one of these.
   */
  alternatives: string[];
  /** Some face of the family is fixed-pitch. */
  monospace: boolean;
}
