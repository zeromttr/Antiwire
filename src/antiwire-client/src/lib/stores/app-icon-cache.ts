/**
 * Max decoded icons kept in the in-memory store. Disk cache is not evicted.
 * Kept pages leave their avatars mounted, so this covers several screens of them.
 */
export const APP_ICON_CACHE_MAX = 256;
/** Max missing icon keys kept in the in-memory store to prevent unbounded memory growth. */
export const APP_ICON_MISSING_CACHE_MAX = 256;

/** Least recently used keys first. A Map keeps insertion order, so every operation is O(1). */
export class IconSrcLru {
  #order = new Map<string, true>();

  constructor(private readonly max: number = APP_ICON_CACHE_MAX) {}

  get size(): number {
    return this.#order.size;
  }

  keys(): string[] {
    return [...this.#order.keys()];
  }

  touch(key: string) {
    this.#order.delete(key);
    this.#order.set(key, true);
  }

  remove(key: string) {
    this.#order.delete(key);
  }

  evict(): string[] {
    const evicted: string[] = [];
    for (const key of this.#order.keys()) {
      if (this.#order.size <= this.max) break;
      this.#order.delete(key);
      evicted.push(key);
    }
    return evicted;
  }
}

/** PNG everywhere, and SVG for a Linux application whose icon is drawn as one. */
const ICON_DATA_URL_PREFIXES = ['data:image/png;base64,', 'data:image/svg+xml;base64,'];

/**
 * Whether `value` is what the main process's `get_app_icon` returns for a
 * found icon: a base64 data URL of a PNG or an SVG. Anything else (a file
 * path, another scheme or image type, an empty payload) is treated as no
 * icon, so the webview never loads a URL it did not expect. The icon is only
 * ever the source of an `<img>`, where an SVG cannot run scripts or load
 * anything.
 */
export function isIconDataUrl(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const prefix = ICON_DATA_URL_PREFIXES.find((candidate) => value.startsWith(candidate));
  if (prefix === undefined) return false;
  const payload = value.slice(prefix.length);
  return payload.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(payload);
}
