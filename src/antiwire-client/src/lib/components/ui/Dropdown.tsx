import clsx from 'clsx';
import { Check, ChevronDown } from 'lucide-react';
import {
  memo,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type RefObject,
} from 'react';
import { createPortal } from 'react-dom';
import { m } from '#lib/i18n/messages.ts';
import { fireUiAction } from '#lib/utils/ui-action.ts';
import { useAnchoredPopover } from './anchored-popover';
import { moveActiveIndex } from './listbox-nav';
import VirtualScrollList from './VirtualScrollList.tsx';
import styles from './Dropdown.module.css';

export interface DropdownOption {
  value: string;
  label: string;
  /** Shown dimmed at the end of the option's row, e.g. a count. */
  detail?: string;
  /** A CSS `font-family` to draw the label in, e.g. to preview a font. */
  font?: string;
}

/** Menus longer than this render only the rows in view. */
const VIRTUAL_AFTER = 50;
/** `.menu-item`'s height; the virtual menu positions rows by it. */
const MENU_ITEM_HEIGHT = 30;
/** Frames to wait for a virtual menu to render the row about to take focus. */
const FOCUS_ATTEMPTS = 4;

/**
 * Focuses option `index` and scrolls it into the menu's view. A virtual menu
 * renders the row only once it has measured itself, so a missing row is
 * retried for a few frames.
 */
function focusMenuOption(
  menu: RefObject<HTMLElement | null>,
  index: number,
  attempts = FOCUS_ATTEMPTS,
): void {
  const option = menu.current?.querySelector<HTMLButtonElement>(`[data-index="${index}"]`);
  if (option) {
    option.focus({ preventScroll: true });
    option.scrollIntoView({ block: 'nearest' });
  } else if (attempts > 0) {
    requestAnimationFrame(() => focusMenuOption(menu, index, attempts - 1));
  }
}

interface Props {
  options: DropdownOption[];
  /** Selected value; the parent owns it and updates it from `onChange`. */
  value: string;
  /** Called with the picked value (only when it differs); may be async. */
  onChange?: (value: string) => unknown;
  onError?: (message: string, error: unknown) => void;
  id?: string;
  /** Trigger text while nothing is selected. */
  hint?: string;
  disabled?: boolean;
  menuTitle?: string;
  /**
   * `inline` is a borderless trigger as wide as its text, for use inside another field
   * (see `SearchBox`'s `suffix`); its menu hangs from the trigger's right edge.
   */
  variant?: 'field' | 'inline';
  /** Names the control when no visible label does; read out ahead of the value. */
  ariaLabel?: string;
}

export const Dropdown = memo(function Dropdown({
  options,
  value,
  onChange,
  onError,
  id,
  hint = m.common_select_ellipsis(),
  disabled = false,
  menuTitle,
  variant = 'field',
  ariaLabel,
}: Props) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const rootEl = useRef<HTMLDivElement | null>(null);
  const triggerEl = useRef<HTMLButtonElement | null>(null);
  /** Option to focus once the menu has rendered. */
  const pendingFocus = useRef<number | null>(null);
  const inline = variant === 'inline';
  const {
    present: menuPresent,
    ref: menuRef,
    element: menuEl,
    style: menuStyle,
  } = useAnchoredPopover<HTMLDivElement>({
    open,
    anchor: rootEl,
    trigger: triggerEl,
    // A field's menu is as wide as the field; an inline one hangs from its right edge.
    align: inline ? 'end' : 'stretch',
    gap: inline ? 8 : 6,
    overhang: inline ? 4 : 0,
    onDismiss: () => closeMenu(),
  });

  const selected = options.find((o) => o.value === value);
  const selectedIndex = options.findIndex((o) => o.value === value);
  const displayLabel = selected?.label ?? hint;
  const menuId = `${id ?? 'dropdown'}-menu`;

  useLayoutEffect(() => {
    if (!open || pendingFocus.current === null) return;
    const index = pendingFocus.current;
    pendingFocus.current = null;
    focusMenuOption(menuEl, index);
  }, [open, menuEl]);

  function openMenu(focusIndex?: number) {
    if (disabled) return;
    const index = focusIndex ?? (selectedIndex >= 0 ? selectedIndex : 0);
    setOpen(true);
    setActiveIndex(index);
    pendingFocus.current = index;
  }

  function closeMenu(returnFocus = false) {
    setOpen(false);
    setActiveIndex(-1);
    pendingFocus.current = null;
    if (returnFocus) triggerEl.current?.focus();
  }

  function toggle() {
    if (disabled) return;
    if (open) closeMenu();
    else openMenu();
  }

  function select(index: number) {
    const option = options[index];
    if (!option || disabled) return;
    // DOM focus lives on the option buttons, so only return focus to the
    // trigger when the selection came from keyboard navigation.
    const hadFocus = menuEl.current?.contains(document.activeElement) ?? false;
    closeMenu();
    if (option.value !== value) {
      fireUiAction(() => onChange?.(option.value), { onError });
    }
    if (hadFocus) triggerEl.current?.focus();
  }

  function focusOption(index: number) {
    if (index < 0 || index >= options.length) return;
    setActiveIndex(index);
    focusMenuOption(menuEl, index);
  }

  function onMenuKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    if (!open) return;
    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault();
        focusOption(moveActiveIndex(activeIndex, options.length, 'ArrowDown', 'vertical'));
        break;
      case 'ArrowUp':
        e.preventDefault();
        focusOption(moveActiveIndex(activeIndex, options.length, 'ArrowUp', 'vertical'));
        break;
      case 'Home':
        e.preventDefault();
        focusOption(moveActiveIndex(activeIndex, options.length, 'Home'));
        break;
      case 'End':
        e.preventDefault();
        focusOption(moveActiveIndex(activeIndex, options.length, 'End'));
        break;
      case 'Enter':
      case ' ':
        e.preventDefault();
        select(activeIndex);
        break;
      case 'Escape':
        e.preventDefault();
        closeMenu(true);
        break;
    }
  }

  function onTriggerKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (disabled) return;
    if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown') {
      e.preventDefault();
      openMenu(e.key === 'ArrowDown' ? undefined : selectedIndex >= 0 ? selectedIndex : 0);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      openMenu(options.length - 1);
    } else if (e.key === 'Escape' && open) {
      e.preventDefault();
      closeMenu();
    }
  }

  useEffect(() => {
    if (!open) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        setActiveIndex(-1);
        triggerEl.current?.focus();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  function renderOption(option: DropdownOption, index: number) {
    const isSelected = option.value === value;
    return (
      <button
        type="button"
        role="option"
        id={`${menuId}-option-${index}`}
        data-index={index}
        aria-selected={isSelected}
        className={clsx(
          styles.menuItem,
          isSelected && styles.selected,
          index === activeIndex && styles.active,
        )}
        tabIndex={-1}
        onMouseEnter={() => setActiveIndex(index)}
        onFocus={() => setActiveIndex(index)}
        onClick={() => select(index)}
      >
        <span
          className={styles.itemLabel}
          style={option.font ? { fontFamily: option.font } : undefined}
        >
          {option.label}
        </span>
        {option.detail !== undefined && <span className={styles.itemDetail}>{option.detail}</span>}
        {isSelected && <Check size={14} strokeWidth={2.5} className="check" />}
      </button>
    );
  }

  return (
    <div
      className={clsx(
        styles.dropdown,
        inline && styles.inline,
        open && styles.open,
        disabled && styles.disabled,
      )}
      ref={rootEl}
    >
      <button
        type="button"
        className={styles.trigger}
        ref={triggerEl}
        id={id}
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={menuId}
        aria-label={ariaLabel ? `${ariaLabel}: ${displayLabel}` : undefined}
        onClick={toggle}
        onKeyDown={onTriggerKeyDown}
      >
        <span
          className={clsx(styles.value, !selected && styles.placeholder)}
          style={selected?.font ? { fontFamily: selected.font } : undefined}
        >
          {displayLabel}
        </span>
        <ChevronDown size={15} strokeWidth={2} className={clsx('chevron', open && 'rotated')} />
      </button>

      {menuPresent &&
        createPortal(
          <div
            className={clsx(styles.menu, inline && styles.inlineMenu, 'anchored-popover')}
            ref={menuRef}
            style={menuStyle}
            role="listbox"
            id={menuId}
            aria-labelledby={id}
            tabIndex={-1}
            onKeyDown={onMenuKeyDown}
          >
            {menuTitle && <div className={styles.menuTitle}>{menuTitle}</div>}
            {options.length > VIRTUAL_AFTER ? (
              <VirtualScrollList
                items={options}
                estimateSize={MENU_ITEM_HEIGHT}
                getItemKey={(option) => option.value}
                // Keeps the option under the keyboard rendered, so it can take focus.
                pinnedIndex={activeIndex}
                row={({ item, index }) => renderOption(item, index)}
                className={styles.virtualMenu}
              />
            ) : (
              <ul className={styles.menuList}>
                {options.length === 0 ? (
                  <li className={styles.empty}>{m.common_no_options()}</li>
                ) : (
                  options.map((option, index) => (
                    <li key={option.value} role="presentation">
                      {renderOption(option, index)}
                    </li>
                  ))
                )}
              </ul>
            )}
          </div>,
          document.body,
        )}
    </div>
  );
});

export default Dropdown;
