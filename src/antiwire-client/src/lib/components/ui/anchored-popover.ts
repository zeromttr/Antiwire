import { useLayoutEffect, useRef, useState, type CSSProperties, type RefObject } from 'react';
import { playMotion, popoverIn, popoverOut } from '#lib/motion.ts';
import { usePresence } from '#lib/use-presence.ts';

/**
 * Menus, pickers and other popovers that hang from a control. Each one renders
 * into `document.body` with the global `anchored-popover` class and the
 * `style` this hook returns.
 *
 * Left in the page, a popover cannot get out of its ancestors. A settings
 * card is `contain: layout` and so a stacking context of its own: the next
 * card paints over anything inside it, whatever its `z-index`. The page
 * scroller is `contain: paint` and clips whatever reaches past it. Rendered
 * into the body and placed against its anchor, a popover sits above all of
 * that, opens upward when there is more room above, and is never taller than
 * the window has room for.
 */

export type PopoverAlign = 'start' | 'center' | 'end' | 'stretch';
export type PopoverSide = 'below' | 'above';

/** Where a popover goes: `top` when it opens below its anchor, `bottom` when above. */
export interface PopoverPlacement {
  side: PopoverSide;
  top?: number;
  bottom?: number;
  left: number;
  /** Set only for `stretch`, which is as wide as its anchor. */
  width?: number;
  maxHeight: number;
}

interface PlaceOptions {
  align: PopoverAlign;
  /** Space between the anchor and the popover. */
  gap: number;
  /** How far the popover reaches past the anchor's aligned edge (`start` and `end`). */
  overhang: number;
  /** The side it opens on when it fits there. */
  prefer: PopoverSide;
  /** Keeps a side chosen earlier, so a popover does not flip while it follows a scroll. */
  side?: PopoverSide;
}

type Rect = Pick<DOMRect, 'top' | 'bottom' | 'left' | 'right' | 'width'>;
type Size = { width: number; height: number };
/** The window, and where the part a popover may cover starts: below the title bar. */
type Viewport = Size & { top: number };

/** Space kept free between a popover and the edge of the window. */
const EDGE = 8;

/**
 * Places a popover of `size` against `anchor` in `viewport`. It opens on the
 * side it prefers unless it would not fit there and the other side has more
 * room, and it is moved sideways as far as it takes to stay inside the window.
 */
export function placePopover(
  anchor: Rect,
  size: Size,
  viewport: Viewport,
  { align, gap, overhang, prefer, side: keep }: PlaceOptions,
): PopoverPlacement {
  const roomBelow = viewport.height - anchor.bottom - gap - EDGE;
  const roomAbove = anchor.top - gap - viewport.top - EDGE;
  const room = (side: PopoverSide) => (side === 'below' ? roomBelow : roomAbove);
  const other = prefer === 'below' ? 'above' : 'below';
  const side =
    keep ?? (size.height <= room(prefer) || room(prefer) >= room(other) ? prefer : other);
  const width = align === 'stretch' ? anchor.width : size.width;
  const wanted =
    align === 'end'
      ? anchor.right + overhang - width
      : align === 'center'
        ? anchor.left + (anchor.width - width) / 2
        : align === 'start'
          ? anchor.left - overhang
          : anchor.left;
  const left = Math.max(EDGE, Math.min(wanted, viewport.width - EDGE - width));
  return {
    side,
    ...(side === 'below'
      ? { top: anchor.bottom + gap }
      : { bottom: viewport.height - anchor.top + gap }),
    left,
    ...(align === 'stretch' ? { width } : {}),
    maxHeight: Math.max(0, room(side)),
  };
}

function samePlacement(a: PopoverPlacement, b: PopoverPlacement): boolean {
  return (
    a.side === b.side &&
    a.top === b.top &&
    a.bottom === b.bottom &&
    a.left === b.left &&
    a.width === b.width &&
    a.maxHeight === b.maxHeight
  );
}

/**
 * Before it has been measured: at no size limit, so it can be, and see-through
 * until then. Not hidden, which would refuse the focus a menu gives its
 * selected option as it opens. It is placed before the frame is painted.
 */
const UNPLACED: CSSProperties = { top: 0, left: 0, opacity: 0 };

/**
 * Sits above modal dialogs (`201`) and below floating tips (`220`) when a popover
 * is opened from inside a dialog. Also restores `pointer-events: auto`, because
 * Radix modal dialogs set `pointer-events: none` on `document.body`.
 */
const DIALOG_POPOVER_Z_INDEX = 210;

function placementStyle(placement: PopoverPlacement | null, inDialog: boolean): CSSProperties {
  if (!placement) return UNPLACED;
  return {
    top: placement.top,
    bottom: placement.bottom,
    left: placement.left,
    width: placement.width,
    maxHeight: placement.maxHeight,
    ...(inDialog ? { zIndex: DIALOG_POPOVER_Z_INDEX, pointerEvents: 'auto' } : {}),
  };
}

const TABBABLE =
  'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]';

function tabbables(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(TABBABLE)].filter(
    (element) => element.tabIndex >= 0 && element.getClientRects().length > 0,
  );
}

interface OpenPopover {
  popup: HTMLElement;
  anchor: HTMLElement;
}

/**
 * The popovers open now, oldest first. One opened while another is open was
 * opened from inside it (a press anywhere else closes the older one first), so
 * each popover counts every later one as part of itself: picking a date in a
 * picker inside the Records time filter does not close the filter.
 */
const openPopovers: OpenPopover[] = [];

function holds(entry: OpenPopover, target: Node): boolean {
  if (entry.anchor.contains(target)) return true;
  const index = openPopovers.indexOf(entry);
  return openPopovers.slice(Math.max(index, 0)).some(({ popup }) => popup.contains(target));
}

interface Options {
  open: boolean;
  /** What the popover is placed against. A press inside it does not close the popover. */
  anchor: RefObject<HTMLElement | null>;
  /**
   * The control that opens it. Tab on it moves into the popover, and Tab out
   * of the popover's last control comes back to it and on from there, as if
   * the popover still sat right after it in the page.
   */
  trigger: RefObject<HTMLElement | null>;
  align?: PopoverAlign;
  gap?: number;
  overhang?: number;
  /** The side it opens on when there is room; below unless set. */
  prefer?: PopoverSide;
  /** A press outside, Tab out of it, or its anchor scrolling out of sight. */
  onDismiss: () => void;
}

/**
 * Keeps a popover mounted through its exit animation (as `usePresence` does),
 * places it, plays its entrance from the side it opened on, keeps it on its
 * anchor through scrolling and resizing, and asks to close it as `onDismiss`
 * describes. Escape is left to the caller.
 */
export function useAnchoredPopover<T extends HTMLElement>({
  open,
  anchor: anchorRef,
  trigger: triggerRef,
  align = 'start',
  gap = 6,
  overhang = 0,
  prefer = 'below',
  onDismiss,
}: Options): {
  present: boolean;
  /** Attach to the popover. */
  ref: (node: T | null) => void;
  /** The popover while it is mounted. */
  element: RefObject<T | null>;
  style: CSSProperties;
  /** Which side of its anchor it opened on. */
  side: PopoverSide;
} {
  const [placement, setPlacement] = useState<PopoverPlacement | null>(null);
  const [inDialog, setInDialog] = useState(false);
  const [placedFor, setPlacedFor] = useState(open);
  // Each opening is measured afresh, without the last one's size limit.
  if (open !== placedFor) {
    setPlacedFor(open);
    if (open) setPlacement(null);
  }
  const side = placement?.side ?? 'below';
  const { present, ref: popupRef } = usePresence<T>(
    open,
    null,
    popoverOut({ from: side === 'above' ? 'bottom' : 'top' }),
  );
  // A caller may mount the popover a render after it opens; this state runs the
  // placement again when it does.
  const [mounted, setMounted] = useState<T | null>(null);
  const [ref] = useState(() => (node: T | null) => {
    popupRef.current = node;
    setMounted(node);
  });
  const dismiss = useRef(onDismiss);
  useLayoutEffect(() => {
    dismiss.current = onDismiss;
  });

  useLayoutEffect(() => {
    const popup = popupRef.current;
    const target = anchorRef.current;
    if (!open || !popup || !target) return;
    const options = { align, gap, overhang, prefer };
    const size = { width: popup.offsetWidth, height: popup.offsetHeight };
    const viewport = () => ({
      width: window.innerWidth,
      height: window.innerHeight,
      // The window's own controls and navigation stay clear.
      top: document.querySelector('.titlebar')?.getBoundingClientRect().bottom ?? 0,
    });
    const first = placePopover(target.getBoundingClientRect(), size, viewport(), options);
    const insideDialog = target.closest('[role="dialog"], [role="alertdialog"]') !== null;
    setInDialog(insideDialog);
    setPlacement(first);
    const entrance = playMotion(
      popup,
      popoverIn({ from: first.side === 'above' ? 'bottom' : 'top' }),
    );

    const entry: OpenPopover = { popup, anchor: target };
    openPopovers.push(entry);

    let frame = 0;
    const follow = (event: Event) => {
      // Scrolling a list inside it does not move the anchor.
      if (event.target instanceof Node && popup.contains(event.target)) return;
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const rect = target.getBoundingClientRect();
        const area = viewport();
        // Scrolled out of sight, under the title bar or past the window's foot.
        if (rect.bottom < area.top || rect.top > area.height) {
          dismiss.current();
          return;
        }
        const next = placePopover(rect, size, area, { ...options, side: first.side });
        setPlacement((current) => (current && samePlacement(current, next) ? current : next));
      });
    };
    const pressOutside = (event: PointerEvent) => {
      if (!holds(entry, event.target as Node)) dismiss.current();
    };
    const tabOut = (event: KeyboardEvent) => {
      if (event.key !== 'Tab' || event.defaultPrevented) return;
      const items = tabbables(popup);
      const active = document.activeElement;
      const leaving =
        items.length === 0 ||
        (event.shiftKey ? active === items[0] || active === popup : active === items.at(-1));
      if (!leaving) return;
      // Forward, the browser moves on from the trigger; backward, it stops there.
      triggerRef.current?.focus();
      if (event.shiftKey) event.preventDefault();
      dismiss.current();
    };
    const tabIn = (event: KeyboardEvent) => {
      if (event.key !== 'Tab' || event.shiftKey || event.defaultPrevented) return;
      const firstItem = tabbables(popup)[0];
      if (!firstItem) {
        dismiss.current();
        return;
      }
      event.preventDefault();
      firstItem.focus();
    };
    // Radix modal dialogs lock document scrolling via bubble-phase wheel/touchmove
    // listeners on `document`, which otherwise block scrolling inside body-portaled popovers.
    const allowScroll = (event: Event) => {
      event.stopPropagation();
    };
    const button = triggerRef.current;
    window.addEventListener('resize', follow);
    window.addEventListener('scroll', follow, true);
    window.addEventListener('pointerdown', pressOutside, true);
    popup.addEventListener('keydown', tabOut);
    if (insideDialog) {
      popup.addEventListener('wheel', allowScroll, { passive: true });
      popup.addEventListener('touchmove', allowScroll, { passive: true });
    }
    button?.addEventListener('keydown', tabIn);
    return () => {
      entrance?.cancel();
      cancelAnimationFrame(frame);
      const index = openPopovers.indexOf(entry);
      if (index >= 0) openPopovers.splice(index, 1);
      window.removeEventListener('resize', follow);
      window.removeEventListener('scroll', follow, true);
      window.removeEventListener('pointerdown', pressOutside, true);
      popup.removeEventListener('keydown', tabOut);
      if (insideDialog) {
        popup.removeEventListener('wheel', allowScroll);
        popup.removeEventListener('touchmove', allowScroll);
      }
      button?.removeEventListener('keydown', tabIn);
    };
  }, [open, mounted, popupRef, anchorRef, triggerRef, align, gap, overhang, prefer]);

  return {
    present,
    ref,
    element: popupRef,
    style: placementStyle(placement, inDialog),
    side,
  };
}
