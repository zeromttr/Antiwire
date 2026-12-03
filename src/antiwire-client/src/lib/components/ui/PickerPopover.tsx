import clsx from 'clsx';
import { ChevronDown } from 'lucide-react';
import {
  useImperativeHandle,
  useRef,
  type ComponentType,
  type KeyboardEvent,
  type ReactNode,
  type Ref,
} from 'react';
import { createPortal } from 'react-dom';
import { useAnchoredPopover } from './anchored-popover';
import styles from './PickerPopover.module.css';

/** Imperative API (was `bind:this` + exported functions). */
export interface PickerPopoverHandle {
  openPanel: () => void;
  closePanel: (returnFocus?: boolean) => void;
}

export type PickerIcon = ComponentType<{
  className?: string;
  size?: number;
  strokeWidth?: number;
  'aria-hidden'?: 'true' | 'false' | boolean;
}>;

interface Props {
  ref?: Ref<PickerPopoverHandle>;
  /** Controlled open state (was `bind:open`). */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  className?: string;
  /** Borderless transparent trigger for embedding inside a joined control group. */
  bare?: boolean;
  icon: PickerIcon;
  panelId: string;
  triggerLabel: string;
  panelLabel: string;
  /** Text shown in the trigger; a change replays the value animation. */
  valueText: string;
  /** Replays the value animation when it changes; defaults to `valueText`. */
  valueKey?: unknown;
  panelWidth: number;
  /** Runs right after the panel opens so the picker can set up its state and focus. */
  onOpen?: () => void;
  /** Keys the shell does not handle itself (it owns Escape). */
  onTriggerKeyDown?: (event: KeyboardEvent<HTMLButtonElement>) => void;
  onPanelKeyDown?: (event: KeyboardEvent<HTMLDivElement>) => void;
  children?: ReactNode;
}

/**
 * The trigger-plus-panel shell shared by DateInput and TimeInput. The panel's content
 * renders only while it is open, so a picker never opened (most, on most screens) does
 * not build its calendar or clock on every render.
 */
export function PickerPopover({
  ref,
  open = false,
  onOpenChange,
  className = '',
  bare = false,
  icon: Icon,
  panelId,
  triggerLabel,
  panelLabel,
  valueText,
  valueKey = valueText,
  panelWidth,
  onOpen,
  onTriggerKeyDown,
  onPanelKeyDown,
  children,
}: Props) {
  const root = useRef<HTMLDivElement | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const {
    present: panelPresent,
    ref: panelRef,
    style: panelStyle,
    side: panelSide,
  } = useAnchoredPopover<HTMLDivElement>({
    open,
    anchor: root,
    trigger,
    gap: 8,
    // A picker opens upward when there is room, clear of what it is picking for.
    prefer: 'above',
    onDismiss: () => onOpenChange?.(false),
  });

  function openPanel() {
    onOpenChange?.(true);
    onOpen?.();
  }

  function closePanel(returnFocus = false) {
    onOpenChange?.(false);
    if (returnFocus) trigger.current?.focus();
  }

  useImperativeHandle(ref, () => ({ openPanel, closePanel }));

  function toggle() {
    if (open) closePanel();
    else openPanel();
  }

  /** Closes on Escape; returns whether the key was consumed. */
  function handleEscape(event: KeyboardEvent): boolean {
    if (event.key !== 'Escape') return false;
    event.preventDefault();
    event.stopPropagation();
    closePanel(true);
    return true;
  }

  function handleTriggerKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (open && handleEscape(event)) return;
    onTriggerKeyDown?.(event);
  }

  function handlePanelKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (handleEscape(event)) return;
    onPanelKeyDown?.(event);
  }

  return (
    <div
      className={clsx(styles.picker, className, open && styles.open, bare && styles.bare)}
      ref={root}
    >
      <button
        type="button"
        className={clsx(styles.field, 'mono')}
        ref={trigger}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={triggerLabel}
        onClick={toggle}
        onKeyDown={handleTriggerKeyDown}
      >
        <Icon className="glyph" size={13} strokeWidth={1.9} aria-hidden="true" />
        <span className={styles.value}>
          {/* Re-keyed so the CSS `valueIn` animation replays on each change. */}
          <span key={String(valueKey)} className={styles.valueText}>
            {valueText}
          </span>
        </span>
        <ChevronDown className="chevron" size={13} strokeWidth={2.2} aria-hidden="true" />
      </button>

      {panelPresent &&
        createPortal(
          <div
            className={clsx(
              styles.panel,
              'panel',
              'anchored-popover',
              panelSide === 'below' && styles.below,
            )}
            style={{ ...panelStyle, width: `${panelWidth}px` }}
            ref={panelRef}
            id={panelId}
            role="dialog"
            tabIndex={-1}
            aria-label={panelLabel}
            onKeyDown={handlePanelKeyDown}
          >
            <div className={styles.content}>{children}</div>
          </div>,
          document.body,
        )}
    </div>
  );
}

export default PickerPopover;
