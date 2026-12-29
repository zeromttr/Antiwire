import clsx from 'clsx';
import { ArrowDown, ArrowUp, Download, RotateCcw, SlidersHorizontal } from 'lucide-react';
import { lazy, Suspense, useEffect, useState } from 'react';
import { invoke, isNative, listen } from '#lib/bridge.ts';
import { AnimatedText } from '#lib/components/ui/AnimatedText.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  UPDATE_CHECK_MS,
  UPDATE_INSTALL_POLL_MS,
  installProgressLabel,
  updateFooterView,
} from '#lib/models/update-status.ts';
import { shallowEqual, useSelector } from '#lib/state/reactive.ts';
import { activity } from '#lib/stores/activity.ts';
import { connection } from '#lib/stores/connection.ts';
import { traffic } from '#lib/stores/traffic.ts';
import { updates } from '#lib/stores/updates.ts';
import { formatBytes, formatThroughput } from '#lib/utils/index.ts';
import styles from './StatusBar.module.css';

// Both show only once an update needs attention, so they load then, not at start-up.
const UpdateInstallDialog = lazy(() => import('./UpdateInstallDialog.tsx'));
const Tooltip = lazy(() => import('#lib/components/ui/Tooltip.tsx'));

interface Props {
  /** Re-opens the setup wizard; the button only shows in debug builds. */
  onShowSetup?: () => void;
}

export function StatusBar({ onShowSetup }: Props) {
  const update = useSelector(
    updates,
    (u) => ({
      status: u.status,
      dialogOpen: u.installDialogOpen,
      restart: u.restart,
    }),
    shallowEqual,
  );
  const updateStatus = update.status;
  // Kept once opened, so the dialog's closing animation still plays.
  const [dialogLoaded, setDialogLoaded] = useState(false);
  if (update.dialogOpen && !dialogLoaded) setDialogLoaded(true);
  const updateView = updateFooterView(updateStatus);
  const installing = updateStatus?.state === 'installing';
  const [debugBuild, setDebugBuild] = useState<boolean>(import.meta.env.DEV);

  const live = useSelector(
    traffic,
    ({ downloadRate, uploadRate, stats }) => ({
      downloadRate,
      uploadRate,
      socketsAvailable: stats.activeConnectionsAvailable,
      socketsStale: stats.activeConnectionsStale,
      activeConnections: stats.activeConnections,
    }),
    shallowEqual,
  );
  const download = formatThroughput(live.downloadRate).label;
  const upload = formatThroughput(live.uploadRate).label;
  const socketsLabel = !live.socketsAvailable
    ? m.shell_sockets({ count: m.common_em_dash() })
    : live.socketsStale
      ? m.shell_sockets_stale({ count: live.activeConnections })
      : m.shell_sockets({ count: live.activeConnections });
  const today = formatBytes(useSelector(activity, (a) => a.bytesToday));

  useEffect(() => {
    if (!isNative()) return;
    let cancelled = false;
    invoke<boolean>('is_debug_build').then(
      (value) => {
        if (!cancelled) setDebugBuild(value);
      },
      () => {
        if (!cancelled) setDebugBuild(import.meta.env.DEV);
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  const openInstallDialog = () => updates.setInstallDialogOpen(true);
  useEffect(
    () => listen('update-notification://open', () => updates.setInstallDialogOpen(true)),
    [],
  );

  // The status comes from the daemon, which the shell connects to only after the footer
  // mounts. A reconnect can also be to a daemon that restarted as another version.
  const connected = useSelector(connection, (c) => c.connected);
  useEffect(() => {
    if (connected) void updates.refresh();
  }, [connected]);

  useEffect(() => {
    const onVisibilityChange = () => {
      if (!document.hidden) void updates.refresh();
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    const timer = setInterval(() => void updates.refresh(), UPDATE_CHECK_MS);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, []);

  useEffect(() => {
    if (!installing) return;
    const timer = setInterval(() => void updates.refresh(), UPDATE_INSTALL_POLL_MS);
    return () => clearInterval(timer);
  }, [installing]);

  return (
    <>
      <footer className={styles.statusbar}>
        <div className={styles.left}>
          <span
            className={clsx(
              live.socketsStale && styles.stale,
              !live.socketsAvailable && styles.unavailable,
            )}
          >
            {socketsLabel}
          </span>
          <span className={styles.separator} aria-hidden="true"></span>
          <span className={clsx(styles.metric, styles.down)}>
            <ArrowDown size={10} />
            {m.shell_down()} <AnimatedText text={download} />
          </span>
          <span className={clsx(styles.metric, styles.up)}>
            <ArrowUp size={10} />
            {m.shell_up()} <AnimatedText text={upload} />
          </span>
        </div>
        <div className={styles.right}>
          {debugBuild && (
            <button
              type="button"
              className={styles.setupButton}
              onClick={onShowSetup}
              aria-label={m.shell_setup_aria()}
            >
              <SlidersHorizontal size={10} />
              {m.shell_setup()}
            </button>
          )}
          {updateView.kind === 'installing' ? (
            <span>{installProgressLabel(updateStatus)}</span>
          ) : updateView.kind === 'reopen' ? (
            update.restart === 'offer' ? (
              <button
                type="button"
                className={styles.updateButton}
                onClick={() => void updates.relaunch()}
              >
                <RotateCcw size={10} />
                {m.shell_update_restart()}
              </button>
            ) : update.restart === 'manual' ? (
              <span>{m.shell_update_reopen({ version: updateView.version })}</span>
            ) : (
              <>
                <span role="status">
                  {m.shell_update_restarting({ version: updateView.version })}
                </span>
                {update.restart === 'countdown' && (
                  <button
                    type="button"
                    className={styles.updateButton}
                    onClick={updates.cancelRestart}
                  >
                    {m.common_cancel()}
                  </button>
                )}
              </>
            )
          ) : updateView.kind === 'unsupported' ? (
            <span>{m.shell_update_unsupported({ version: updateView.version })}</span>
          ) : updateView.kind === 'available' ? (
            <button type="button" className={styles.updateButton} onClick={openInstallDialog}>
              <Download size={10} />
              {m.shell_update_available({ version: updateView.version })}
            </button>
          ) : updateView.kind === 'retry' ? (
            <button
              type="button"
              className={clsx(styles.updateButton, styles.failed)}
              onClick={openInstallDialog}
            >
              {m.shell_update_retry()}
            </button>
          ) : updateView.kind === 'failed' ? (
            <span className={styles.updateFailed}>
              <Suspense fallback={m.settings_updates_failed()}>
                <Tooltip text={updateView.detail}>{m.settings_updates_failed()}</Tooltip>
              </Suspense>
            </span>
          ) : null}
          <span>{m.shell_today({ bytes: today })}</span>
        </div>
      </footer>

      {dialogLoaded && (
        <Suspense fallback={null}>
          <UpdateInstallDialog />
        </Suspense>
      )}
    </>
  );
}

export default StatusBar;
