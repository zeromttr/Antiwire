import { recordStateTone } from '#lib/components/records/detail/record-detail.ts';
import type { ConnectionLog } from '#lib/types/index.ts';
import { formatBytes, formatTimestamp } from './format';
import { m } from '#lib/i18n/messages.ts';
import { isUnknownCountryCode, type RegionStats } from './region-stats';
import { wellKnownPortName } from '#lib/models/well-known-ports.ts';

export interface AnalyticsHostRow {
  host: string;
  org: string;
  geo: string;
  sockets: number;
  total: number;
  totalLabel: string;
  pct: number;
  color: string;
  seen: string;
  rep: string;
  repFg: string;
  repBg: string;
}

export interface AnalyticsPortBar {
  label: string;
  count: number;
  h: number;
  /** Share of all sampled connections, 0–100. */
  share: number;
  /** Well-known service name (HTTPS, DNS…), empty when the port is unassigned. */
  service: string;
}

export interface AnalyticsDnsSummary {
  /** Lookups across every sampled domain, not just the listed top entries. */
  lookups: number;
  blocked: number;
}

export interface AnalyticsCountryShare {
  code: string;
  count: number;
  /** Share of connections with a known country, 0–100. */
  share: number;
}

export interface AnalyticsDnsEntry {
  name: string;
  q: number;
  verdict: string;
  color: string;
}

export interface AnalyticsAggregates {
  hosts: AnalyticsHostRow[];
  regionStats: RegionStats;
  ports: AnalyticsPortBar[];
  dnsEntries: AnalyticsDnsEntry[];
  dnsSummary: AnalyticsDnsSummary;
}

export const PORT_BAR_MAX_HEIGHT = 88;
const PORT_BAR_MIN_HEIGHT = 8;
const MAX_PORT_BARS = 10;
const MAX_DNS_ENTRIES = 8;

/** What the rows of one host add up to, before it is drawn. */
interface HostTotals {
  host: string;
  resolved: boolean;
  geo: string;
  sockets: number;
  total: number;
  /** Any of its connections was blocked. */
  flagged: boolean;
  /** The latest time any of them started, in unix seconds. */
  seenAt: number;
}

export function aggregateAnalyticsLogs(logs: ConnectionLog[]): AnalyticsAggregates {
  const hosts = new Map<string, HostTotals>();
  const portCounts = new Map<number, number>();
  const dns = new Map<string, { q: number; blocked: number }>();
  const countryCounts: Record<string, number> = {};
  let unknownCount = 0;

  for (const log of logs) {
    const bytes = log.bytesSent + log.bytesReceived;
    const flagged = recordStateTone(log.action) === 'blocked';
    const hostKey = log.domain || log.destinationIp;
    // Every row counts towards its host, not only the first one seen: a host is flagged
    // when any connection to it was blocked, wherever that row falls in the sample.
    const host = hosts.get(hostKey);
    if (host) {
      host.sockets += 1;
      host.total += bytes;
      host.flagged ||= flagged;
      host.seenAt = Math.max(host.seenAt, log.timestamp);
      host.geo ||= log.countryCode;
    } else {
      hosts.set(hostKey, {
        host: hostKey,
        resolved: Boolean(log.domain),
        geo: log.countryCode,
        sockets: 1,
        total: bytes,
        flagged,
        seenAt: log.timestamp,
      });
    }

    portCounts.set(log.port, (portCounts.get(log.port) ?? 0) + 1);

    if (log.domain) {
      const lookups = dns.get(log.domain) ?? { q: 0, blocked: 0 };
      lookups.q += 1;
      if (flagged) lookups.blocked += 1;
      dns.set(log.domain, lookups);
    }

    if (isUnknownCountryCode(log.countryCode)) {
      unknownCount += 1;
    } else {
      const code = log.countryCode.trim().toUpperCase();
      countryCounts[code] = (countryCounts[code] || 0) + 1;
    }
  }

  const hostTotals = [...hosts.values()].sort((a, b) => b.total - a.total);
  const hostMax = Math.max(...hostTotals.map((h) => h.total), 1);
  const hostRows = hostTotals.map((host): AnalyticsHostRow => ({
    host: host.host,
    org: host.resolved ? m.analytics_org_resolved() : m.analytics_org_unattributed(),
    geo: host.geo || m.common_em_dash(),
    sockets: host.sockets,
    total: host.total,
    totalLabel: formatBytes(host.total),
    pct: Math.round((host.total / hostMax) * 100),
    color: host.flagged ? 'var(--bad)' : 'var(--acc)',
    seen: formatTimestamp(host.seenAt),
    rep: host.flagged ? m.analytics_rep_flagged() : m.analytics_rep_trusted(),
    repFg: host.flagged ? 'var(--bad)' : 'var(--ok)',
    repBg: host.flagged
      ? 'color-mix(in oklab, var(--bad) 13%, transparent)'
      : 'color-mix(in oklab, var(--ok) 12%, transparent)',
  }));

  const portEntries = [...portCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX_PORT_BARS);
  const portMax = Math.max(...portEntries.map(([, count]) => count), 1);
  const ports = portEntries.map(([port, count]) => ({
    label: String(port),
    count,
    h: Math.max(PORT_BAR_MIN_HEIGHT, Math.round((count / portMax) * PORT_BAR_MAX_HEIGHT)),
    share: logs.length ? Math.round((count / logs.length) * 100) : 0,
    service: wellKnownPortName(port, '') ?? '',
  }));

  let lookups = 0;
  let blockedLookups = 0;
  for (const { q, blocked } of dns.values()) {
    lookups += q;
    blockedLookups += blocked;
  }

  const dnsEntries = [...dns.entries()]
    .sort((a, b) => b[1].q - a[1].q)
    .slice(0, MAX_DNS_ENTRIES)
    .map(([name, { q, blocked }]) => ({
      name,
      q,
      verdict: blocked ? m.analytics_dns_blocked() : m.analytics_dns_resolved(),
      color: blocked ? 'var(--bad)' : 'var(--ok)',
    }));

  const totalCount = logs.length;
  const regionStats: RegionStats = {
    countryCounts,
    unknownCount,
    totalCount,
    unknownPct: totalCount ? Math.round((unknownCount / totalCount) * 100) : 0,
  };

  return {
    hosts: hostRows,
    regionStats,
    ports,
    dnsEntries,
    dnsSummary: { lookups, blocked: blockedLookups },
  };
}

/** Every country ranked by connection count, with its share of the known total. */
export function topCountries(stats: RegionStats): AnalyticsCountryShare[] {
  const known = stats.totalCount - stats.unknownCount;
  return Object.entries(stats.countryCounts)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([code, count]) => ({
      code,
      count,
      share: known > 0 ? (count / known) * 100 : 0,
    }));
}
