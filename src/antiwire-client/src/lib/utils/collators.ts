/**
 * Collators shared by the sorts that need options. `localeCompare` with options builds
 * a collator on every call: sorting 600 font names that way took 11.8 ms in Electron,
 * against 0.3 ms with one collator.
 */

/** Compares names and labels in the user's locale, ignoring case and accents. */
export const labelCollator = new Intl.Collator(undefined, { sensitivity: 'base' });
