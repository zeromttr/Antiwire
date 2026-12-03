import { useRef, useSyncExternalStore } from 'react';

/** The notifications of every store that changed since its listeners last heard. */
const pendingNotifications = new Set<() => void>();

/**
 * Tells the listeners of every changed store now instead of in the coming
 * microtask. A text field bound to a store calls it at the end of its change
 * handler.
 *
 * Right after that handler returns, React writes the `value` prop of a
 * controlled input back into the DOM, unless React state changed during the
 * event. A store's microtask comes too late: React would put the old text back
 * and then the new, and each write moves the caret to the end. Telling the
 * listeners inside the event gets the new `value` rendered before React looks.
 */
export function flushChanges(): void {
  for (const notify of [...pendingNotifications]) notify();
}

/**
 * The one reactivity primitive in the renderer. A store is a plain class that
 * extends `Reactive`, mutates its own fields, and calls `changed()` afterwards.
 * Components read it through `useSelector` (re-render only when the selected
 * value changes) or `useReactive` (re-render on any change).
 *
 * Stores must replace arrays and objects rather than mutate them in place, so
 * a selector returning `store.rows` sees a new reference when rows change.
 * Notifications are coalesced into one per microtask, so a burst of field
 * writes costs one render. `flushChanges` delivers them sooner.
 */
export class Reactive {
  #listeners = new Set<() => void>();
  #version = 0;

  readonly #notify = () => {
    if (!pendingNotifications.delete(this.#notify)) return;
    for (const listener of [...this.#listeners]) listener();
  };

  /** Call after mutating fields. Cheap to call repeatedly. */
  protected changed(): void {
    this.#version++;
    if (pendingNotifications.has(this.#notify)) return;
    pendingNotifications.add(this.#notify);
    queueMicrotask(this.#notify);
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  };

  /** Monotonic change counter; differs after every `changed()`. */
  readonly version = (): number => this.#version;
}

export function shallowEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const keysA = Object.keys(a);
  if (keysA.length !== Object.keys(b).length) return false;
  for (const key of keysA) {
    if (!Object.is((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key])) {
      return false;
    }
  }
  return true;
}

/** What `useSelector` computed last, and from what. */
export interface Selection<S, T> {
  store: S;
  select: (store: S) => T;
  version: number;
  value: T;
}

/**
 * The value `select` picks from `store`, reusing `cache` while the store's
 * version, the store, and the selector are all unchanged. A selector that
 * reads a prop (`(s) => s.get(key)`) is a new function when the prop changes,
 * so it runs again even though the store did not move. A recomputed value
 * that `isEqual` matches keeps the old identity.
 */
export function readSelection<S extends Reactive, T>(
  cache: { current: Selection<S, T> | null },
  store: S,
  select: (store: S) => T,
  isEqual: (a: T, b: T) => boolean,
): T {
  const version = store.version();
  const cached = cache.current;
  if (cached && cached.version === version && cached.store === store && cached.select === select) {
    return cached.value;
  }
  const next = select(store);
  const value = cached && isEqual(cached.value, next) ? cached.value : next;
  cache.current = { store, select, version, value };
  return value;
}

/**
 * Subscribes to the part of `store` that `select` returns. The component
 * re-renders only when that value changes under `isEqual` (default
 * `Object.is`; pass `shallowEqual` when the selector builds an object).
 */
export function useSelector<S extends Reactive, T>(
  store: S,
  select: (store: S) => T,
  isEqual: (a: T, b: T) => boolean = Object.is,
): T {
  // A render with a new `select` runs it once; within a render, and between
  // renders while nothing changed, the snapshot stays stable for useSyncExternalStore.
  const cache = useRef<Selection<S, T> | null>(null);
  const getSnapshot = () => readSelection(cache, store, select, isEqual);
  return useSyncExternalStore(store.subscribe, getSnapshot, getSnapshot);
}

/**
 * Re-renders on every change of `store` and returns it. For page-local stores.
 *
 * The store keeps its identity across changes, so React Compiler would keep
 * serving the first render's output. A file that calls this, or that reads a
 * workspace while rendering, must start with `'use no memo'`;
 * `compiler-opt-out.test.ts` enforces it.
 */
export function useReactive<S extends Reactive>(store: S): S {
  useSyncExternalStore(store.subscribe, store.version, store.version);
  return store;
}
