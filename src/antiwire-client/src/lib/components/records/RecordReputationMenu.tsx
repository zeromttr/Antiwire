import clsx from 'clsx';
import { ChevronDown, ExternalLink, ShieldCheck } from 'lucide-react';
import { useId, useRef, useState, type KeyboardEvent } from 'react';
import { createPortal } from 'react-dom';
import { api } from '#lib/api/daemon.ts';
import { useAnchoredPopover } from '#lib/components/ui/anchored-popover.ts';
import Button from '#lib/components/ui/Button.tsx';
import { m } from '#lib/i18n/messages.ts';
import { REPUTATION_SERVICES, type ReputationService } from '#lib/models/reputation.ts';
import { daemon } from '#lib/stores/daemon.ts';
import { displayText } from '#lib/utils/index.ts';
import styles from './RecordReputationMenu.module.css';

interface Props {
  /** A validated public hostname (see `lookupHostname`). */
  domain: string;
}

export function RecordReputationMenu({ domain }: Props) {
  const menuId = useId();
  const [open, setOpen] = useState(false);
  const wrapEl = useRef<HTMLDivElement>(null);
  const triggerEl = useRef<HTMLButtonElement>(null);
  const {
    present: menuPresent,
    ref: menuRef,
    element: menuEl,
    style: menuStyle,
  } = useAnchoredPopover<HTMLDivElement>({
    open,
    anchor: wrapEl,
    trigger: triggerEl,
    align: 'end',
    onDismiss: () => setOpen(false),
  });

  function items(): HTMLButtonElement[] {
    return [...(menuEl.current?.querySelectorAll<HTMLButtonElement>('button') ?? [])];
  }

  function close(focusTrigger = false) {
    setOpen(false);
    if (focusTrigger) queueMicrotask(() => triggerEl.current?.focus());
  }

  function toggle() {
    const next = !open;
    setOpen(next);
    if (next) requestAnimationFrame(() => items()[0]?.focus());
  }

  // The report opens natively in the default browser; this needs no daemon.
  async function pick(service: ReputationService) {
    close(true);
    try {
      await api.openDomainReputation(service.id, domain);
    } catch (error) {
      daemon.addToast(
        m.records_reputation_failed({ service: service.name }),
        error instanceof Error ? error.message : String(error),
        'var(--bad)',
      );
    }
  }

  function onMenuKeydown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') {
      // Close only the menu: the inspector also closes on Escape.
      event.preventDefault();
      event.stopPropagation();
      close(true);
      return;
    }
    if (event.key === 'Tab') {
      // A menu closes on Tab, and focus moves on from its trigger.
      triggerEl.current?.focus();
      close();
      return;
    }
    if (!['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    const buttons = items();
    if (!buttons.length) return;
    event.preventDefault();
    const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next =
      event.key === 'Home'
        ? 0
        : event.key === 'End'
          ? buttons.length - 1
          : (index + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % buttons.length;
    buttons[next]?.focus();
  }

  return (
    <div className={styles.wrap} ref={wrapEl}>
      <span className={styles.trigger}>
        <Button
          ref={triggerEl}
          variant="ghost"
          size="sm"
          aria-haspopup="menu"
          aria-expanded={open}
          aria-controls={open ? menuId : undefined}
          onClick={toggle}
        >
          <ShieldCheck size={13} strokeWidth={2} />
          {m.records_reputation_button()}
          <ChevronDown
            size={12}
            strokeWidth={2}
            className={clsx(styles.chevron, open && styles.open)}
          />
        </Button>
      </span>
      {menuPresent &&
        createPortal(
          <div
            ref={menuRef}
            id={menuId}
            className={clsx(styles.menu, 'anchored-popover')}
            role="menu"
            aria-label={m.records_reputation_menu({ domain: displayText(domain) })}
            style={menuStyle}
            onKeyDown={onMenuKeydown}
          >
            <p className={styles.caption} aria-hidden="true">
              {m.records_reputation_caption({ domain: displayText(domain) })}
            </p>
            {REPUTATION_SERVICES.map((service) => (
              <button
                key={service.id}
                type="button"
                role="menuitem"
                className={styles.item}
                aria-label={m.records_reputation_item_aria({
                  domain: displayText(domain),
                  service: service.name,
                })}
                onClick={() => void pick(service)}
              >
                <span className={styles.text}>
                  <span className={styles.name}>{service.name}</span>
                  <span className={styles.desc}>{service.description()}</span>
                </span>
                <ExternalLink size={12} strokeWidth={2} aria-hidden="true" />
              </button>
            ))}
          </div>,
          document.body,
        )}
    </div>
  );
}

export default RecordReputationMenu;
