import { describe, expect, it } from 'bun:test';
import {
  isValidOptionalAddressList,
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

  it('accepts resolver urls on every transport the daemon dials', () => {
    for (const url of [
      '',
      'https://dns.example.com/dns-query',
      'tls://192.168.1.10',
      'quic://dns.example.com:8853',
      'udp://192.168.1.10',
      'tcp://127.0.0.1:5335',
      '10.0.0.53:53',
      'xyxwzlb4i56zjr3iryra.molecrab.localhost',
      'dns.example.com:8853',
      'molecrab.localhost:8443/dns-query/xyxwzlb4i56zjr3iryra',
      'fd00::53',
      '[fd00::53]',
      '[fd00::53]:853',
      'dns.example.com.',
      'dns.example.com.:853',
      'https://dns.example.com/dns-query?token=abc',
      'https://dns.example.com/dns-query{?dns}',
    ]) {
      expect([url, isValidOptionalResolverUrl(url)]).toEqual([url, true]);
    }
    for (const url of [
      'http://dns.example.com',
      'ftp://192.168.1.10',
      'udp://',
      'dns example.com/dns-query',
      '.',
      ':853',
      'fd00:::53',
      '[fd00::53',
    ]) {
      expect([url, isValidOptionalResolverUrl(url)]).toEqual([url, false]);
    }
  });

  it('accepts lists of IP addresses, and nothing else', () => {
    expect(isValidOptionalAddressList('')).toBe(true);
    expect(isValidOptionalAddressList('203.0.113.5')).toBe(true);
    expect(isValidOptionalAddressList('203.0.113.5, 2001:db8::5')).toBe(true);
    expect(isValidOptionalAddressList(' 203.0.113.5 [2001:db8::5],')).toBe(true);
    expect(isValidOptionalAddressList('203.0.113.5, resolver.lan')).toBe(false);
    expect(isValidOptionalAddressList('203.0.113.5:53')).toBe(false);
    expect(isValidOptionalAddressList('256.0.0.1')).toBe(false);
    expect(isValidOptionalAddressList('2001:db8:::5')).toBe(false);
    expect(isValidOptionalAddressList('::ffff:203.0.113.5')).toBe(true);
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
