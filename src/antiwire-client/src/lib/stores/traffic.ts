import { api } from '#lib/api/daemon.ts';
import { counterRatePerSecond } from '#lib/models/throughput.ts';
import { browserPreviewMode } from '#lib/preview/runtime.ts';
import { Reactive, shallowEqual } from '#lib/state/reactive.ts';
import type { Stats } from '#lib/types/index.ts';
import { connection, type ConnectionStore } from './connection.ts';
import { dashboardStatHistory } from './dashboard-stat-history.ts';
import { Poll } from './poll.ts';
import { savedHistory, type SavedHistory } from './saved-history.ts';
import { throughputChart } from './throughput-chart.ts';
import { livePace } from './window-activity.ts';

const FOREGROUND_POLL_MS = 1_000;
/** Visible but unfocused: the rates stay live without redrawing every second. */
const BACKGROUND_POLL_MS = 3_000;

const UNKNOWN_STATS: Stats = {
  bytesSent: 0,
  bytesReceived: 0,
  activeConnections: 0,
  blockedConnections: 0,
  // Assume healthy until the daemon says otherwise, so the warning never flashes on load.
  byteAccountingAvailable: true,
  collectorStatusDetail: '',
  // Unknown until the daemon reports a real sample so a failed read cannot look like zero.
  activeConnectionsAvailable: false,
  activeConnectionsStale: false,
  activeApplications: null,
  databaseSizeBytes: null,
};

/**
 * The daemon's counters and the rates between them, read every second. It notifies only
 * when something it reports changed, so an idle machine redraws nothing.
 */
export class TrafficStore extends Reactive {
  #stats = UNKNOWN_STATS;
  #downloadRate = 0;
  #uploadRate = 0;
  /** The byte counters of the last reading on this connection, which the next rate starts from. */
  #previous: { received: number; sent: number; at: number } | null = null;
  /** The last socket count that could be read on this connection. */
  #sockets: number | null = null;

  constructor(link: ConnectionStore, history: SavedHistory) {
    super();
    const poll = new Poll({
      connection: link,
      read: () => api.getStats(),
      apply: this.#apply,
      failed: link.lost,
      pace: () => livePace(FOREGROUND_POLL_MS, BACKGROUND_POLL_MS),
    });
    link.onOpen(() => {
      this.#previous = null;
      this.#sockets = null;
      dashboardStatHistory.reset();
    });
    history.onDeleted(() => void poll.readNow());
    poll.start();
  }

  get stats(): Stats {
    return this.#stats;
  }

  /** Bytes received per second. */
  get downloadRate(): number {
    return this.#downloadRate;
  }

  /** Bytes sent per second. */
  get uploadRate(): number {
    return this.#uploadRate;
  }

  readonly #apply = (stats: Stats) => {
    const at = performance.now();
    const previous = this.#previous;
    this.#previous = { received: stats.bytesReceived, sent: stats.bytesSent, at };
    const download = previous
      ? counterRatePerSecond(stats.bytesReceived, previous.received, at - previous.at)
      : 0;
    const upload = previous
      ? counterRatePerSecond(stats.bytesSent, previous.sent, at - previous.at)
      : 0;
    this.#show(stats, download, upload);

    // The histories hold one sample per reading, so a reading that changed nothing still
    // adds one: otherwise the last burst of traffic would sit at the live edge for as long
    // as the machine stays idle. Each skips a sample that would draw the same picture. A
    // failed socket count repeats the last one read.
    if (stats.activeConnectionsAvailable) this.#sockets = stats.activeConnections;
    if (this.#sockets !== null) {
      dashboardStatHistory.record(this.#sockets, stats.blockedConnections);
    }
    if (previous) throughputChart.record(download, upload);
    else if (import.meta.env?.DEV && browserPreviewMode === 'sample') this.#fillPreview(stats);
  };

  #show(stats: Stats, downloadRate: number, uploadRate: number) {
    if (
      downloadRate === this.#downloadRate &&
      uploadRate === this.#uploadRate &&
      shallowEqual(stats, this.#stats)
    ) {
      return;
    }
    this.#stats = stats;
    this.#downloadRate = downloadRate;
    this.#uploadRate = uploadRate;
    this.changed();
  }

  /** Fills the histories at once, so a newly opened browser preview has useful charts. */
  #fillPreview(stats: Stats) {
    for (let i = 0; i < 80; i++) {
      throughputChart.record(2600000 + Math.sin(i / 5) * 900000, 340000 + Math.cos(i / 7) * 150000);
      dashboardStatHistory.record(42 + Math.round(Math.sin(i / 6) * 8), stats.blockedConnections);
    }
    this.#show(stats, 2600000, 340000);
  }
}

export const traffic = new TrafficStore(connection, savedHistory);
