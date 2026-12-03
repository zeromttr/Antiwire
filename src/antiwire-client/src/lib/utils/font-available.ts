const SAMPLE = 'mmmmmmmmmmlli1WQ@#';
/** Two generic families whose default fonts differ, so a present font differs from at least one. */
const GENERIC_FAMILIES = ['monospace', 'serif'] as const;

let context: CanvasRenderingContext2D | null | undefined;

/**
 * Whether text can be set in `family`: an installed font, or one the app
 * bundles. Chromium cannot list installed fonts without a permission the app
 * refuses, so this measures a sample in `family` against each generic
 * fallback; a missing font measures the same as the fallback every time.
 * `family` must already be a valid font choice (no quotes).
 */
export function isFontAvailable(family: string): boolean {
  if (typeof document === 'undefined') return true;
  context ??= document.createElement('canvas').getContext('2d');
  const measure = context;
  if (!measure) return true;
  return GENERIC_FAMILIES.some((generic) => {
    measure.font = `72px ${generic}`;
    const fallback = measure.measureText(SAMPLE).width;
    measure.font = `72px "${family}", ${generic}`;
    return measure.measureText(SAMPLE).width !== fallback;
  });
}
