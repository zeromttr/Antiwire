const SAMPLE = 'mmmmmmmmmmlli1WQ@#';
const GENERIC_FAMILIES = ['monospace', 'serif', 'sans-serif'] as const;

/**
 * Whether text can be set in `family`: an installed font, or one the app
 * bundles. Chromium cannot list installed fonts without a permission the app
 * refuses, so this measures a sample in `family` against each generic
 * fallback; a missing font measures the same as the fallback every time.
 * `family` must already be a valid font choice (no quotes).
 */
export function isFontAvailable(family: string): boolean {
  if (typeof document === 'undefined') return true;
  const context = document.createElement('canvas').getContext('2d');
  if (!context) return true;
  return GENERIC_FAMILIES.some((generic) => {
    context.font = `72px ${generic}`;
    const fallback = context.measureText(SAMPLE).width;
    context.font = `72px "${family}", ${generic}`;
    return context.measureText(SAMPLE).width !== fallback;
  });
}
