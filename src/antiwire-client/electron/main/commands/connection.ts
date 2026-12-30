import {
  isSignerAlert,
  raisesDesktopNotification,
  setNotificationSettings,
} from '../alert-notifications';
import {
  daemon,
  notificationTask,
  shutdownDaemon,
  stopDaemonStreams,
  trafficStreamTask,
} from '../daemon/connection';
import { pumpBatched } from '../daemon/stream-pump';
import { eventToDto } from '../dto/alerts';
import { settingsToDto } from '../dto/settings';
import { showDesktopNotification } from '../notifications';
import { emitToMain, showMainWindow } from '../windows';
import { noArgs, type CommandTable } from './define';

/** Live traffic events counted per tick; beyond this the count stops growing. */
const MAX_PENDING_TRAFFIC = 500;
/**
 * Alerts sent per tick; beyond this the oldest are dropped. The renderer keeps only
 * the newest this many, so it would drop them anyway, and the daemon has saved them all.
 */
const MAX_PENDING_NOTIFICATIONS = 100;

/** Shows what there is to decide on. Nothing is decided by a click on a notification. */
function openSignerReview(): void {
  showMainWindow();
  emitToMain('signer-review://open', null);
}

/**
 * Reads the notification stream until it ends. The stream is the
 * connection's heartbeat: when it ends the daemon is gone, so report
 * disconnected and tell the UI.
 *
 * The daemon raises an alert for every blocked connection, so an app retrying
 * against a rule sends bursts; they cross to the renderer as one batch per tick.
 */
async function runNotificationStream(signal: AbortSignal): Promise<void> {
  const closed = () => {
    if (signal.aborted) return;
    notificationTask.finish(signal);
    daemon.disconnect();
    emitToMain('daemon://stream-closed', null);
  };
  try {
    const stream = await daemon.openStream('StreamNotifications', {}, signal);
    await pumpBatched({
      source: stream,
      signal,
      map: eventToDto,
      emit: (batch) => {
        emitToMain('daemon-notification', batch);
        for (const dto of batch.filter(raisesDesktopNotification)) {
          showDesktopNotification(
            dto.title,
            dto.body,
            isSignerAlert(dto) ? openSignerReview : undefined,
          );
        }
        // Keep reading with no window: the stream is the heartbeat, and desktop
        // notifications still show.
        return true;
      },
      maxPending: MAX_PENDING_NOTIFICATIONS,
      onEnd: (flush) => flush(),
    });
  } catch {
    // Any failure ends the connection the same way as the stream ending.
  }
  closed();
}

async function connect(): Promise<true> {
  // Stopped first: closing the old channel ends its streams, which must not
  // be mistaken for the new connection dropping.
  stopDaemonStreams();
  await daemon.connect();
  // Fail closed until the daemon confirms the persisted preference.
  setNotificationSettings(null);
  try {
    setNotificationSettings(settingsToDto(await daemon.unary('GetSettings', {})));
  } catch {
    // Leave desktop notifications off.
  }
  void runNotificationStream(notificationTask.replace());
  return true;
}

/** The connection attempt under way, shared by every caller that asks meanwhile. */
let connecting: Promise<true> | null = null;

export const connectionCommands = {
  /**
   * One attempt at a time. Two that overlapped (a page reloading while it connects)
   * would each replace the other's channel, and the first one's heartbeat, ending with
   * its channel, would report the second connection as lost.
   */
  connect_daemon: noArgs(() => {
    connecting ??= connect().finally(() => {
      connecting = null;
    });
    return connecting;
  }),

  disconnect_daemon: noArgs(() => shutdownDaemon()),

  /**
   * Signals the daemon's live traffic as `traffic://event`, one count per
   * 100ms tick. The Records page only needs to know traffic arrived (it reloads
   * its rows), so the events are not converted or sent. Events only flow while
   * the daemon has subscribers, so the UI can stop the stream when its
   * real-time toggle is off.
   */
  start_realtime_traffic: noArgs(async () => {
    const signal = trafficStreamTask.replace();
    const stream = await daemon.openStream('StreamRealtimeTraffic', {}, signal).catch((error) => {
      trafficStreamTask.finish(signal);
      throw error;
    });
    void pumpBatched({
      source: stream,
      signal,
      map: () => null,
      emit: (batch) => emitToMain('traffic://event', batch.length),
      maxPending: MAX_PENDING_TRAFFIC,
    }).finally(() => trafficStreamTask.finish(signal));
  }),

  stop_realtime_traffic: noArgs(() => trafficStreamTask.abort()),
} satisfies Partial<CommandTable>;
