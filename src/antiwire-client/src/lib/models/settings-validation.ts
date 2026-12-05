import { isValidBlocklistUrl } from './blocklists';

/** Absolute http(s) URL, or empty (optional field). */
export function isValidOptionalHttpUrl(value: string): boolean {
  return isValidBlocklistUrl(value);
}

const RESOLVER_SCHEMES: ReadonlySet<string> = new Set([
  'https:',
  'tls:',
  'dot:',
  'quic:',
  'udp:',
  'tcp:',
]);

/**
 * A DNS upstream the daemon can dial, or empty (the provider's default is used): an
 * `https://` URL for DNS over HTTPS, `tls://` or `dot://` for DNS over TLS, `quic://`
 * for DNS over QUIC, `udp://` or `tcp://` for plain DNS, or a bare `host` or
 * `host:port` on the selected protocol. A bare entry with a path is an `https://`
 * URL, as the daemon reads it. An IPv6 address may stand alone or bracketed, and a
 * name may end in the dot of a fully qualified name. The daemon refuses plain
 * `http://`, and DNS over HTTPS to an IPv6 address it has no name for.
 */
export function isValidOptionalResolverUrl(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (!trimmed.includes('://')) {
    if (trimmed.includes('/')) return isValidOptionalResolverUrl(`https://${trimmed}`);
    // An IPv6 address alone has colons of its own, and takes the protocol's default port.
    if (isIpv6(trimmed)) return true;
    const port = /:(\d{1,5})$/.exec(trimmed);
    const host = port ? trimmed.slice(0, port.index) : trimmed;
    const name = host.endsWith('.') ? host.slice(0, -1) : host;
    return name !== '' && isValidOptionalHostname(name) && (!port || isValidPort(Number(port[1])));
  }
  try {
    const url = new URL(trimmed);
    return RESOLVER_SCHEMES.has(url.protocol) && url.hostname !== '';
  } catch {
    return false;
  }
}

/**
 * IP addresses separated by commas or spaces, an IPv6 one bracketed or not, or empty
 * (an optional field). The daemon dials a custom resolver's host at these.
 */
export function isValidOptionalAddressList(value: string): boolean {
  return value
    .split(/[\s,]+/)
    .filter((entry) => entry !== '')
    .every((entry) => {
      const bare = entry.startsWith('[') && entry.endsWith(']') ? entry.slice(1, -1) : entry;
      return isIpv4(bare) || isIpv6(bare);
    });
}

/** Hostname, IPv4, or bracketed IPv6 — empty is valid for an optional field. */
export function isValidOptionalHostname(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes(' ')) {
    return false;
  }
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return isIpv6(trimmed.slice(1, -1));
  }
  if (isIpv4(trimmed)) return true;
  return isDnsHostname(trimmed);
}

export function isValidPort(value: number): boolean {
  return Number.isInteger(value) && value >= 1 && value <= 65535;
}

function isIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

/** An IPv6 address without brackets or a zone, as the daemon parses one. */
function isIpv6(value: string): boolean {
  if (!/^[0-9a-f:.]+$/i.test(value) || !value.includes(':')) return false;
  try {
    return new URL(`http://[${value}]`).hostname !== '';
  } catch {
    return false;
  }
}

function isDnsHostname(value: string): boolean {
  if (value.length > 253) return false;
  return value.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}
