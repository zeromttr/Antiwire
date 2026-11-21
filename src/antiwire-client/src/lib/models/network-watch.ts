import { m } from '#lib/i18n/messages.ts';

export const WATCH_INTERVALS = [1, 5, 10, 30, 60] as const;
export type WatchInterval = (typeof WATCH_INTERVALS)[number];

export interface DeviceWatch {
  id: number;
  ipAddress: string;
  macAddress: string;
  intervalMinutes: number;
  enabled: boolean;
  isPresent: boolean;
  lastChecked: string;
}

export interface NetworkDeviceIdentity {
  ipAddress: string;
  macAddress: string;
}

export interface NetworkDeviceRow extends NetworkDeviceIdentity {
  manufacturer: string;
  mdnsName: string;
  isPresent: boolean;
  lastSeen: string;
  isWatched: boolean;
}

/**
 * Finds a device's watch: the first that names its MAC (any case) or its IP. The
 * watches are indexed once, so matching every device costs one pass over each list
 * rather than one over the watches per device.
 */
export function deviceWatchLookup(
  watches: readonly DeviceWatch[],
): (device: NetworkDeviceIdentity) => DeviceWatch | undefined {
  const byMac = new Map<string, number>();
  const byIp = new Map<string, number>();
  watches.forEach((watch, index) => {
    const mac = watch.macAddress.toLowerCase();
    if (mac && !byMac.has(mac)) byMac.set(mac, index);
    if (watch.ipAddress && !byIp.has(watch.ipAddress)) byIp.set(watch.ipAddress, index);
  });
  return (device) => {
    const index = Math.min(
      byMac.get(device.macAddress.toLowerCase()) ?? Number.POSITIVE_INFINITY,
      byIp.get(device.ipAddress) ?? Number.POSITIVE_INFINITY,
    );
    return Number.isFinite(index) ? watches[index] : undefined;
  };
}

export function deviceWatchTarget(watch: Pick<DeviceWatch, 'ipAddress' | 'macAddress'>): string {
  if (watch.ipAddress && watch.macAddress) return `${watch.ipAddress} · ${watch.macAddress}`;
  return watch.ipAddress || watch.macAddress;
}

export function formatWatchInterval(minutes: number, compact = false): string {
  if (minutes === 60) {
    return compact ? m.network_watch_interval_compact_hour() : m.network_watch_interval_1_hour();
  }
  if (compact) return m.network_watch_interval_compact_minutes({ count: minutes });
  return minutes === 1
    ? m.network_watch_interval_1_minute()
    : m.network_watch_interval_n_minutes({ count: minutes });
}

export function watchIntervalDescription(minutes: WatchInterval): string {
  if (minutes === 1) return m.network_watch_interval_1_desc();
  if (minutes === 5) return m.network_watch_interval_5_desc();
  if (minutes === 10) return m.network_watch_interval_10_desc();
  if (minutes === 30) return m.network_watch_interval_30_desc();
  return m.network_watch_interval_60_desc();
}

export function mergeDevicesWithWatches(
  devices: NetworkDeviceRow[],
  watches: DeviceWatch[],
): NetworkDeviceRow[] {
  const watchFor = deviceWatchLookup(watches);
  const rows = devices.map((device) => ({
    ...device,
    isWatched: watchFor(device) !== undefined,
  }));

  // A watch no row matches gets a row of its own; the sets grow with those rows too.
  const macs = new Set(rows.map((row) => row.macAddress.toLowerCase()).filter(Boolean));
  const ips = new Set(rows.map((row) => row.ipAddress).filter(Boolean));
  for (const watch of watches) {
    const mac = watch.macAddress.toLowerCase();
    if ((mac && macs.has(mac)) || (watch.ipAddress && ips.has(watch.ipAddress))) continue;
    if (mac) macs.add(mac);
    if (watch.ipAddress) ips.add(watch.ipAddress);
    rows.push({
      ipAddress: watch.ipAddress,
      macAddress: watch.macAddress,
      manufacturer: '',
      mdnsName: '',
      isPresent: watch.isPresent,
      lastSeen: watch.lastChecked,
      isWatched: true,
    });
  }
  return rows;
}
