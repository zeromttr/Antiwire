import clsx from 'clsx';
import {
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';
import { m } from '#lib/i18n/messages.ts';
import { useAnchoredPopover } from './anchored-popover';
import { clamp01, hexToHsv, hsvToHex, normalizeHex, stepFor, type Hsv } from './color-picker';
import styles from './ColorPicker.module.css';

interface Props {
  /** Current colour as `#rrggbb`. */
  value: string;
  /** Accessible name of the trigger. */
  label: string;
  /** Fires continuously while dragging or stepping; nothing is saved yet. */
  onPreview?: (hex: string) => void;
  /** Fires once a change is settled (pointer released, key released, hex entered). */
  onChange?: (hex: string) => void;
  className?: string;
  style?: CSSProperties;
  /** Trigger content; the trigger itself is a button owned by this component. */
  children?: ReactNode;
}

export function ColorPicker({
  value,
  label,
  onPreview,
  onChange,
  className = '',
  style,
  children,
}: Props) {
  const [open, setOpen] = useState(false);
  const [hsv, setHsv] = useState<Hsv>(() => hexToHsv('#000000'));
  const [hexDraft, setHexDraft] = useState('');
  const triggerEl = useRef<HTMLButtonElement | null>(null);
  const areaEl = useRef<HTMLDivElement | null>(null);
  const hueEl = useRef<HTMLDivElement | null>(null);
  const {
    present: popoverPresent,
    ref: popoverRef,
    style: popoverStyle,
  } = useAnchoredPopover<HTMLDivElement>({
    open,
    anchor: triggerEl,
    trigger: triggerEl,
    align: 'center',
    gap: 8,
    onDismiss: () => setOpen(false),
  });

  /** Latest values for pointer handlers that outlive a render. */
  const latest = useRef({ hsv, onPreview, onChange });
  useLayoutEffect(() => {
    latest.current = { hsv, onPreview, onChange };
  });

  const hex = hsvToHex(hsv);
  const hueColor = hsvToHex({ h: hsv.h, s: 1, v: 1 });

  function syncFromValue() {
    const next = hexToHsv(value);
    // Keep the user's hue when the colour collapses to grey, so the area does
    // not snap back to red as saturation reaches zero.
    setHsv((prev) => (next.s === 0 || next.v === 0 ? { ...next, h: prev.h } : next));
    setHexDraft(normalizeHex(value) ?? value);
  }

  function show() {
    syncFromValue();
    setOpen(true);
  }

  // Focus the area once the popover has mounted.
  useLayoutEffect(() => {
    if (open) areaEl.current?.focus({ preventScroll: true });
  }, [open]);

  function hide(returnFocus = false) {
    setOpen(false);
    if (returnFocus) triggerEl.current?.focus();
  }

  function toggle() {
    if (open) hide();
    else show();
  }

  function preview(next: Hsv) {
    latest.current.hsv = next;
    setHsv(next);
    const nextHex = hsvToHex(next);
    setHexDraft(nextHex);
    latest.current.onPreview?.(nextHex);
  }

  function commit() {
    latest.current.onChange?.(hsvToHex(latest.current.hsv));
  }

  function dragWith(
    el: HTMLElement | null,
    update: (x: number, y: number) => void,
    event: ReactPointerEvent<HTMLElement>,
  ) {
    if (!el || event.button !== 0) return;
    event.preventDefault();
    el.setPointerCapture(event.pointerId);
    // Measured once: the panel does not move during a drag.
    const rect = el.getBoundingClientRect();
    const apply = (e: PointerEvent) =>
      update(
        clamp01((e.clientX - rect.left) / rect.width),
        clamp01((e.clientY - rect.top) / rect.height),
      );
    // Pointer events can outnumber frames; apply the latest once per frame.
    let latestMove: PointerEvent | null = null;
    let frame = 0;
    const flush = () => {
      frame = 0;
      if (latestMove) apply(latestMove);
      latestMove = null;
    };
    const move = (e: PointerEvent) => {
      latestMove = e;
      frame ||= requestAnimationFrame(flush);
    };
    const up = (e: PointerEvent) => {
      el.releasePointerCapture(e.pointerId);
      el.removeEventListener('pointermove', move);
      el.removeEventListener('pointerup', up);
      cancelAnimationFrame(frame);
      flush();
      commit();
    };
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', up);
    apply(event.nativeEvent);
  }

  function onAreaPointer(event: ReactPointerEvent<HTMLDivElement>) {
    dragWith(areaEl.current, (x, y) => preview({ ...latest.current.hsv, s: x, v: 1 - y }), event);
  }

  function onHuePointer(event: ReactPointerEvent<HTMLDivElement>) {
    dragWith(
      hueEl.current,
      (x) => preview({ ...latest.current.hsv, h: Math.min(359.9, x * 360) }),
      event,
    );
  }

  function onAreaKey(event: KeyboardEvent<HTMLDivElement>) {
    const step = stepFor(event);
    const moves: Record<string, Partial<Hsv>> = {
      ArrowLeft: { s: clamp01(hsv.s - step) },
      ArrowRight: { s: clamp01(hsv.s + step) },
      ArrowUp: { v: clamp01(hsv.v + step) },
      ArrowDown: { v: clamp01(hsv.v - step) },
    };
    const move = moves[event.key];
    if (!move) return;
    event.preventDefault();
    preview({ ...hsv, ...move });
  }

  function onHueKey(event: KeyboardEvent<HTMLDivElement>) {
    const step = stepFor(event) * 360;
    const delta = (
      { ArrowLeft: -step, ArrowDown: -step, ArrowRight: step, ArrowUp: step } as Record<
        string,
        number
      >
    )[event.key];
    if (delta === undefined) return;
    event.preventDefault();
    preview({ ...hsv, h: (hsv.h + delta + 360) % 360 });
  }

  function onStepKeyUp(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key.startsWith('Arrow')) commit();
  }

  function applyHexDraft() {
    const next = normalizeHex(hexDraft);
    if (!next) {
      setHexDraft(hex);
      return;
    }
    const nextHsv = hexToHsv(next);
    latest.current.hsv = nextHsv;
    setHsv(nextHsv);
    setHexDraft(next);
    onPreview?.(next);
    onChange?.(next);
  }

  function onHexKey(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === 'Enter') {
      event.preventDefault();
      applyHexDraft();
    }
  }

  function onPopoverKey(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') {
      event.preventDefault();
      hide(true);
    }
  }

  return (
    <>
      <button
        type="button"
        className={clsx(styles.trigger, className)}
        style={style}
        ref={triggerEl}
        aria-label={label}
        title={label}
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={toggle}
      >
        {children}
      </button>

      {popoverPresent &&
        createPortal(
          <div
            className={clsx(styles.popover, 'anchored-popover')}
            role="dialog"
            aria-label={label}
            tabIndex={-1}
            ref={popoverRef}
            style={{ ...popoverStyle, '--hue': hueColor } as CSSProperties}
            onKeyDown={onPopoverKey}
          >
            <div
              className={styles.area}
              ref={areaEl}
              role="slider"
              tabIndex={0}
              aria-label={m.common_color_area_aria()}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={Math.round(hsv.s * 100)}
              aria-valuetext={m.common_color_area_value({
                saturation: Math.round(hsv.s * 100),
                brightness: Math.round(hsv.v * 100),
              })}
              onPointerDown={onAreaPointer}
              onKeyDown={onAreaKey}
              onKeyUp={onStepKeyUp}
            >
              <span
                className={styles.thumb}
                style={{ left: `${hsv.s * 100}%`, top: `${(1 - hsv.v) * 100}%`, background: hex }}
                aria-hidden="true"
              ></span>
            </div>

            <div
              className={styles.hue}
              ref={hueEl}
              role="slider"
              tabIndex={0}
              aria-label={m.common_color_hue_aria()}
              aria-valuemin={0}
              aria-valuemax={360}
              aria-valuenow={Math.round(hsv.h)}
              onPointerDown={onHuePointer}
              onKeyDown={onHueKey}
              onKeyUp={onStepKeyUp}
            >
              <span
                className={clsx(styles.thumb, styles.hueThumb)}
                style={{ left: `${(hsv.h / 360) * 100}%` }}
                aria-hidden="true"
              ></span>
            </div>

            <div className={styles.hexRow}>
              <span
                className={styles.preview}
                style={{ background: hex }}
                aria-hidden="true"
              ></span>
              <label className={styles.hexField}>
                <span className={styles.hexLabel}>{m.common_color_hex_label()}</span>
                <input
                  className={clsx(styles.hexInput, 'mono')}
                  value={hexDraft}
                  onChange={(event) => setHexDraft(event.currentTarget.value)}
                  spellCheck={false}
                  autoComplete="off"
                  maxLength={7}
                  onKeyDown={onHexKey}
                  onBlur={applyHexDraft}
                />
              </label>
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}

export default ColorPicker;
