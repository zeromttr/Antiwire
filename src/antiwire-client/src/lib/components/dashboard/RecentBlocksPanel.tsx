import clsx from 'clsx';
import { useEffect, useRef, useState } from 'react';
import { api } from '#lib/api/daemon.ts';
import { AppAvatar } from '#lib/components/ui/AppAvatar.tsx';
import { ConnectionOrigin } from '#lib/components/ui/ConnectionOrigin.tsx';
import { ScrollFade } from '#lib/components/ui/ScrollFade.tsx';
import { m } from '#lib/i18n/messages.ts';
import { formatBlocklistNames } from '#lib/models/blocklists.ts';
import {
  RECENT_BLOCKS_LIMIT,
  RECENT_BLOCKS_MIN_ROWS,
  RECENT_BLOCKS_TICK_MS,
  RECENT_BLOCKS_WINDOW_SECONDS,
  blockedTarget,
  recentBlocksStale,
  type RecentBlocksFetch,
} from '#lib/models/recent-blocks.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { traffic } from '#lib/stores/traffic.ts';
import type { ConnectionLog } from '#lib/types/index.ts';
import { debugError, displayText, formatTimeAgo } from '#lib/utils/index.ts';
import shared from './DashboardPanel.module.css';
import { PanelHeader } from './PanelHeader.tsx';
import styles from './RecentBlocksPanel.module.css';

interface Props {
  connected: boolean;
  onOpen: (applicationName: string) => void;
  /** Places the panel in the page's layout; the list fills whatever height it gets. */
  className?: string;
}

// At module scope: React Compiler cannot compile an effect closure that holds a try/catch.
/** The newest blocked connections in the window, or null when the load failed (already logged). */
async function loadRecentBlocks(): Promise<ConnectionLog[] | null> {
  try {
    const page = await api.getConnectionLogs({
      offset: 0,
      actionFilter: 'Blocked',
      limit: RECENT_BLOCKS_LIMIT,
      timeFilterSeconds: RECENT_BLOCKS_WINDOW_SECONDS,
    });
    return [...page.logs];
  } catch (error) {
    debugError('dashboard', 'recent-blocks-load-failed', error);
    return null;
  }
}

function BlockRow({
  log,
  now,
  onOpen,
}: {
  log: ConnectionLog;
  now: number;
  onOpen: (applicationName: string) => void;
}) {
  const lists = formatBlocklistNames(log.blocklistNames);
  return (
    <button
      type="button"
      className={clsx(shared.row, styles.row)}
      onClick={() => onOpen(log.applicationName)}
    >
      <AppAvatar name={log.applicationName} path={log.applicationPath} size={24} />
      <span className={styles.identity}>
        <span className={styles.target}>{displayText(blockedTarget(log))}</span>
        <span className={styles.origin}>
          <span className={styles.app}>
            <ConnectionOrigin application={log.applicationName} script={log.scriptRun?.script} />
          </span>
          {lists && <span className={styles.lists}>{displayText(lists)}</span>}
        </span>
      </span>
      {log.countryCode && <span className={styles.country}>{log.countryCode}</span>}
      <span className={styles.when}>{formatTimeAgo(log.lastSeen, now)}</span>
    </button>
  );
}

/** The newest blocked connections, so "Blocked today" has the detail behind its number. */
export function RecentBlocksPanel({ connected, onOpen, className }: Props) {
  const blockedCount = useSelector(traffic, (t) => t.stats.blockedConnections);
  const [logs, setLogs] = useState<ConnectionLog[] | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const lastFetch = useRef<RecentBlocksFetch | null>(null);
  const inFlight = useRef(false);
  // The tick reads the latest count without restarting its interval each second.
  const latestCount = useRef(blockedCount);
  useEffect(() => {
    latestCount.current = blockedCount;
  }, [blockedCount]);

  useEffect(() => {
    if (!connected) return;
    let cancelled = false;
    const tick = () => {
      const at = Date.now();
      setNow(at);
      const count = latestCount.current;
      if (inFlight.current || !recentBlocksStale(lastFetch.current, count, at)) return;
      inFlight.current = true;
      void loadRecentBlocks().then((rows) => {
        inFlight.current = false;
        if (cancelled || !rows) return;
        lastFetch.current = { blockedCount: count, at };
        setLogs(rows);
      });
    };
    tick();
    const timer = setInterval(tick, RECENT_BLOCKS_TICK_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
      // A reconnect fetches at once instead of trusting what it saw before.
      lastFetch.current = null;
    };
  }, [connected]);

  return (
    <section
      className={clsx('panel', shared.panel, className)}
      aria-labelledby="recent-blocks-title"
      data-motion-stage="3"
    >
      <PanelHeader
        id="recent-blocks-title"
        title={m.dashboard_blocks_title()}
        sub={m.dashboard_blocks_sub()}
        to="/records"
      />

      {logs === null ? (
        Array.from({ length: RECENT_BLOCKS_MIN_ROWS }, (_, index) => (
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
      ) : logs.length === 0 ? (
        <p className={shared.note}>{m.dashboard_blocks_empty()}</p>
      ) : (
        <ScrollFade minRows={RECENT_BLOCKS_MIN_ROWS} rowHeight={44} bleed={8}>
          <ul className={shared.rows}>
            {logs.map((log, index) => (
              // Rows the daemon has not stored yet have id 0.
              <li key={log.id > 0 ? log.id : `new-${index}`}>
                <BlockRow log={log} now={now} onOpen={onOpen} />
              </li>
            ))}
          </ul>
        </ScrollFade>
      )}
    </section>
  );
}

export default RecentBlocksPanel;
