import { describe, expect, it } from 'bun:test';
import {
  isValidOptionalHostname,
  isValidOptionalHttpUrl,
  isValidOptionalResolverUrl,
  isValidPort,
} from './settings-validation';

describe('settings validation', () => {
  it('accepts empty optional http urls and rejects non-http schemes', () => {
    expect(isValidOptionalHttpUrl('')).toBe(true);
    expect(isValidOptionalHttpUrl('https://dns.example.com/dns-query')).toBe(true);
    expect(isValidOptionalHttpUrl('ftp://dns.example.com/dns-query')).toBe(false);
    expect(isValidOptionalHttpUrl('not-a-url')).toBe(false);
  });

  it('accepts hostnames and IP addresses, rejects urls', () => {
    expect(isValidOptionalHostname('')).toBe(true);
    expect(isValidOptionalHostname('siem.internal')).toBe(true);
    expect(isValidOptionalHostname('10.0.0.8')).toBe(true);
    expect(isValidOptionalHostname('[::1]')).toBe(true);
    expect(isValidOptionalHostname('https://siem.internal')).toBe(false);
    expect(isValidOptionalHostname('host/path')).toBe(false);
  });

  it('accepts a resolver as a url, a hostname or an address', () => {
    for (const resolver of [
      '',
      'https://dns.nextdns.io/abc123',
      'https://dns.nextdns.io:8443/abc123',
      'https://1.1.1.1/dns-query',
      'https://[2606:4700:4700::1111]/dns-query',
      'tls://DNS.NextDNS.io',
      'tls://[2620:fe::fe]:853',
      'quic://dns.nextdns.io:853',
      'dns.nextdns.io',
      'dns.nextdns.io:8853',
    ]) {
      expect(isValidOptionalResolverUrl(resolver), resolver).toBe(true);
    }
  });

  it('rejects a resolver whose hostname ends with a dot', () => {
    for (const resolver of [
      'https://dns.nextdns.io./abc123',
      'https://dns.nextdns.io.:8443/abc123',
      'tls://dns.nextdns.io.',
      'dot://dns.nextdns.io.:853',
      'quic://dns.nextdns.io.',
      'dns.nextdns.io.',
      'dns.nextdns.io.:8853',
    ]) {
      expect(isValidOptionalResolverUrl(resolver), resolver).toBe(false);
    }
  });

  it('accepts TCP/UDP ports in the 1-65535 range', () => {
    expect(isValidPort(1)).toBe(true);
    expect(isValidPort(514)).toBe(true);
    expect(isValidPort(65535)).toBe(true);
    expect(isValidPort(0)).toBe(false);
    expect(isValidPort(65536)).toBe(false);
    expect(isValidPort(1.5)).toBe(false);
  });
});
