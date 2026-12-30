import clsx from 'clsx';
import { ArrowDown, ArrowUp, Cable } from 'lucide-react';
import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FocusEvent,
  type PointerEvent,
} from 'react';
import { AnimatedText } from '#lib/components/ui/AnimatedText.tsx';
import { AppAvatar } from '#lib/components/ui/AppAvatar.tsx';
import { BarSpark } from '#lib/components/ui/BarSpark.tsx';
import { ConnectionOrigin } from '#lib/components/ui/ConnectionOrigin.tsx';
import { ScrollFade } from '#lib/components/ui/ScrollFade.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  ACTIVE_APP_HISTORY_POINTS,
  ACTIVE_APPS_MIN_ROWS,
  activeRowKey,
  activeRows,
  destinationSummary,
  isNewlyActive,
  rankActiveRows,
  type ActiveRow,
} from '#lib/models/active-apps.ts';
import { EASING, MOTION, playMotion } from '#lib/motion.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { activeApps } from '#lib/stores/active-apps.ts';
import { displayText, formatThroughput } from '#lib/utils/index.ts';
import styles from './ActiveApplicationsPanel.module.css';
import shared from './DashboardPanel.module.css';
import { PanelHeader } from './PanelHeader.tsx';

interface Props {
  connected: boolean;
  onOpen: (applicationName: string) => void;
  /** Places the panel in the page's layout; the list fills whatever height it gets. */
  className?: string;
}

function nowMs(): number {
  return Date.now();
}

const NO_HISTORY: readonly number[] = [];

interface RowProps {
  row: ActiveRow;
  fresh: boolean;
  /** Recent throughput, oldest first; the panel hides it when narrow. */
  history: readonly number[];
  onOpen: (applicationName: string) => void;
}

const ActiveAppRow = memo(function ActiveAppRow({ row, fresh, history, onOpen }: RowProps) {
  const destination = destinationSummary(row);
  return (
    <button type="button" className={clsx(shared.row, styles.row)} onClick={() => onOpen(row.name)}>
      <span className={styles.avatar}>
        <AppAvatar name={row.name} path={row.path} size={24} />
        {fresh && (
          <span
            className={clsx(styles.newDot, 'new-dot')}
            role="img"
            aria-label={m.dashboard_active_new_aria()}
          ></span>
        )}
      </span>
      <span className={styles.identity}>
        <span className={styles.name}>
          <ConnectionOrigin application={row.name} script={row.script} />
        </span>
        {destination.primary && (
          <span className={styles.destination}>
            <span className={styles.host}>{displayText(destination.primary)}</span>
            {destination.more > 0 && <span className={styles.more}>+{destination.more}</span>}
          </span>
        )}
      </span>
      <span className={styles.spark}>
        <BarSpark
          values={history}
          slots={ACTIVE_APP_HISTORY_POINTS}
          width="100%"
          height={20}
          gap={1}
        />
      </span>
      <span
        className={styles.conns}
        aria-label={m.dashboard_active_connections_aria({ count: row.connections })}
      >
        <Cable size={12} strokeWidth={2} aria-hidden="true" />
        {row.connections}
      </span>
      <span className={styles.rates}>
        <span className={clsx(styles.rate, styles.down)}>
          <ArrowDown size={11} strokeWidth={2.2} aria-hidden="true" />
          <AnimatedText text={formatThroughput(row.downloadRate).label} />
        </span>
        <span className={clsx(styles.rate, styles.up)}>
          <ArrowUp size={11} strokeWidth={2.2} aria-hidden="true" />
          <AnimatedText text={formatThroughput(row.uploadRate).label} />
        </span>
      </span>
    </button>
  );
});

/**
 * Plays a FLIP move for rows whose position changed since the last render
 * and fades in rows that were not there before (not on the list's first
 * paint).
 */
function useListMotion(keys: readonly string[]) {
  const elements = useRef(new Map<string, HTMLLIElement>());
  const positions = useRef<Map<string, number> | null>(null);

  const register = useCallback((key: string, element: HTMLLIElement | null) => {
    if (element) elements.current.set(key, element);
    else elements.current.delete(key);
  }, []);

  useLayoutEffect(() => {
    if (keys.length === 0) {
      // The list unmounts; its next first paint does not animate either.
      positions.current = null;
      return;
    }
    const previous = positions.current;
    const next = new Map<string, number>();
    for (const key of keys) {
      const element = elements.current.get(key);
      if (!element) continue;
      const top = element.offsetTop;
      next.set(key, top);
      if (!previous) continue;
      const before = previous.get(key);
      if (before === undefined) {
        playMotion(element, {
          duration: MOTION.base,
          easing: 'linear',
          keyframes: [{ opacity: 0 }, { opacity: 1 }],
        });
      } else if (before !== top) {
        playMotion(element, {
          duration: MOTION.slow,
          easing: EASING.out,
          keyframes: [
            { transform: `translateY(${before - top}px)` },
            { transform: 'translateY(0px)' },
          ],
        });
      }
    }
    positions.current = next;
  }, [keys]);

  return register;
}

export const ActiveApplicationsPanel = memo(function ActiveApplicationsPanel({
  connected,
  onOpen,
  className,
}: Props) {
  const page = useSelector(activeApps, (store) => store.page);
  const history = useSelector(activeApps, (store) => store.history);
  const fetchedAt = useSelector(activeApps, (store) => store.fetchedAt);
  const now = fetchedAt || nowMs();

  /**
   * While the pointer or keyboard focus is in the list, rows keep their order
   * (values still update, newcomers go last) so nothing slides out from under
   * a click or a scroll. The live ranking resumes on leave.
   */
  const [heldOrder, setHeldOrder] = useState<string[] | null>(null);
  const ranked = useMemo(() => (page ? rankActiveRows(activeRows(page.applications)) : []), [page]);
  const rows = useMemo(() => {
    if (!heldOrder) return ranked;
    const position = new Map(heldOrder.map((key, index) => [key, index]));
    return [...ranked].sort(
      (a, b) =>
        (position.get(activeRowKey(a)) ?? Number.MAX_SAFE_INTEGER) -
        (position.get(activeRowKey(b)) ?? Number.MAX_SAFE_INTEGER),
    );
  }, [ranked, heldOrder]);
  const keys = useMemo(() => rows.map(activeRowKey), [rows]);
  const register = useListMotion(keys);

  const holdOrder = () => {
    setHeldOrder((held) => held ?? keys);
  };

  const releaseOnFocusOut = (event: FocusEvent<HTMLUListElement>) => {
    const list = event.currentTarget;
    // Keep holding while focus is still inside, or the pointer is still over it.
    if (list.contains(event.relatedTarget as Node | null)) return;
    if (list.matches(':hover')) return;
    setHeldOrder(null);
  };

  const releaseOnPointerLeave = (event: PointerEvent<HTMLUListElement>) => {
    if (event.currentTarget.contains(document.activeElement)) return;
    setHeldOrder(null);
  };

  // Hiding the kept dashboard (a click here opens another page) sends no pointer or focus
  // event, so the hold ends with the page's effects instead.
  useEffect(() => () => setHeldOrder(null), []);

  // The shared poll runs while this panel is on screen and connected.
  useEffect(() => {
    if (!connected) return;
    return activeApps.retain();
  }, [connected]);

  return (
    <section
      className={clsx('panel', shared.panel, className)}
      aria-labelledby="active-apps-title"
      data-motion-stage="3"
    >
      <PanelHeader
        id="active-apps-title"
        title={m.dashboard_active_title()}
        badge={
          page?.available &&
          rows.length > 0 && (
            <span className={styles.count} aria-hidden="true">
              {rows.length}
            </span>
          )
        }
        sub={
          <>
            <span className={clsx(styles.liveDot, 'live-dot')} aria-hidden="true"></span>
            {m.dashboard_active_sub()}
          </>
        }
        to="/records"
      />

      {page === null ? (
        Array.from({ length: ACTIVE_APPS_MIN_ROWS }, (_, index) => (
          <div
            key={index}
            className={clsx(shared.row, styles.row, shared.placeholder)}
            aria-hidden="true"
          >
            <span className={shared.phAvatar}></span>
            <span className={shared.phLines}>
              <span></span>
              <span className={shared.short}></span>
            </span>
            <span className={shared.phEnd}></span>
          </div>
        ))
      ) : !page.available ? (
        <p className={shared.note}>{m.dashboard_active_unavailable()}</p>
      ) : rows.length === 0 ? (
        <p className={shared.note}>{m.dashboard_active_empty()}</p>
      ) : (
        <ScrollFade minRows={ACTIVE_APPS_MIN_ROWS} rowHeight={44} bleed={8}>
          <ul
            className={shared.rows}
            onPointerEnter={holdOrder}
            onPointerLeave={releaseOnPointerLeave}
            onFocus={holdOrder}
            onBlur={releaseOnFocusOut}
          >
            {rows.map((row) => {
              const key = activeRowKey(row);
              return (
                <li key={key} ref={(element) => register(key, element)}>
                  <ActiveAppRow
                    row={row}
                    fresh={isNewlyActive(row, now)}
                    history={history.get(key) ?? NO_HISTORY}
                    onOpen={onOpen}
                  />
                </li>
              );
            })}
          </ul>
        </ScrollFade>
      )}
    </section>
  );
});

export default ActiveApplicationsPanel;
