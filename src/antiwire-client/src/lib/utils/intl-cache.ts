const cache = new Map<string, unknown>();

/**
 * One Intl object per call site and locale, built on first use. Building an
 * Intl.DateTimeFormat (which each `toLocale*String` call does too) costs far more than
 * using one, and these format in lists and once-a-second renders. `name` tells call
 * sites with different options apart; the cache holds one entry per site and locale.
 */
export function cachedIntl<T>(name: string, locale: string, create: () => T): T {
  const key = `${name}|${locale}`;
  let value = cache.get(key) as T | undefined;
  if (value === undefined) {
    value = create();
    cache.set(key, value);
  }
  return value;
}
