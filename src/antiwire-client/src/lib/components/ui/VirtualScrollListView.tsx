import { defaultRangeExtractor, useVirtualizer, type Range } from '@tanstack/react-virtual';
import clsx from 'clsx';
import { useCallback, useEffect, useRef, type ReactNode } from 'react';
import { resolveVirtualItemKey, type VirtualItemKeyFn } from './virtual-scroll-list';
import styles from './VirtualScrollListView.module.css';

export interface VirtualScrollListProps<T> {
  items: readonly T[];
  /** Fixed row height in pixels (rows are not measured). */
  estimateSize?: number;
  overscan?: number;
  /** Stable row key; falls back to the index (see `resolveVirtualItemKey`). */
  getItemKey?: VirtualItemKeyFn<T>;
  /**
   * Renders one row (was the `row` snippet). Keep it cheap and render a
   * memoized row component from it: it runs for every visible row on scroll.
   */
  row: (args: { item: T; index: number }) => ReactNode;
  /** Shown instead of the list while `items` is empty (was the `empty` snippet). */
  empty?: ReactNode;
  className?: string;
  /**
   * A row to render even while it is scrolled out of view, such as a menu's
   * focused option, so the caller can focus it and scroll it into view.
   */
  pinnedIndex?: number;
}

const SCROLL_IDLE_MS = 100;

export function VirtualScrollListView<T>({
  items,
  estimateSize = 42,
  overscan = 8,
  getItemKey,
  row,
  empty,
  className = '',
  pinnedIndex,
}: VirtualScrollListProps<T>) {
  const scrollEl = useRef<HTMLDivElement | null>(null);
  /** The element marked as scrolling and the timer that ends it; null while idle. */
  const scrolling = useRef<{ el: HTMLDivElement; timer: ReturnType<typeof setTimeout> } | null>(
    null,
  );

  const estimate = useCallback(() => estimateSize, [estimateSize]);
  const itemKey = useCallback(
    (index: number) => resolveVirtualItemKey(index, items, getItemKey),
    [items, getItemKey],
  );
  const rangeExtractor = useCallback(
    (range: Range) => {
      const indexes = defaultRangeExtractor(range);
      if (pinnedIndex === undefined || pinnedIndex < 0 || pinnedIndex >= range.count)
        return indexes;
      if (indexes.includes(pinnedIndex)) return indexes;
      return [...indexes, pinnedIndex].sort((a, b) => a - b);
    },
    [pinnedIndex],
  );
  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Virtual returns mutable instance methods; this component is not compiled by React Compiler.
  const virtualizer = useVirtualizer<HTMLDivElement, HTMLDivElement>({
    count: items.length,
    getScrollElement: () => scrollEl.current,
    estimateSize: estimate,
    overscan,
    getItemKey: itemKey,
    rangeExtractor,
  });

  // Pointer events pause while scrolling so rows do not run hover work under
  // a moving list. A class toggle, not state: scrolling must not re-render.
  function onScroll() {
    const el = scrollEl.current;
    if (!el) return;
    el.classList.add(styles.isScrolling);
    if (scrolling.current) clearTimeout(scrolling.current.timer);
    const timer = setTimeout(() => {
      el.classList.remove(styles.isScrolling);
      scrolling.current = null;
    }, SCROLL_IDLE_MS);
    scrolling.current = { el, timer };
  }

  // A kept page is hidden with its DOM intact: the class must not outlive the timer
  // that would have removed it, or the rows take no clicks when the page is back.
  useEffect(
    () => () => {
      const active = scrolling.current;
      if (!active) return;
      clearTimeout(active.timer);
      active.el.classList.remove(styles.isScrolling);
      scrolling.current = null;
    },
    [],
  );

  return (
    <div className={clsx(styles.virtualScroll, className)} ref={scrollEl} onScroll={onScroll}>
      {items.length === 0 ? (
        empty
      ) : (
        <div className={styles.virtualInner} style={{ height: `${virtualizer.getTotalSize()}px` }}>
          {virtualizer.getVirtualItems().map((vRow) => {
            const item = items[vRow.index];
            if (item === undefined) return null;
            return (
              <div
                key={vRow.key}
                className={styles.virtualRow}
                style={{
                  height: `${vRow.size}px`,
                  transform: `translate3d(0, ${vRow.start}px, 0)`,
                }}
              >
                {row({ item, index: vRow.index })}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default VirtualScrollListView;
