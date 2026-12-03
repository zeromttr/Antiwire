import { describe, expect, it } from 'bun:test';
import { IconCache } from './icon-cache';
import { localAbsolutePath, stripNtPathPrefix } from '../local-path';
import { macosIconSource, normalizeIconPath } from './icon-path';

describe('normalizeIconPath', () => {
  it('strips the svchost service and rundll32 module suffixes', () => {
    expect(normalizeIconPath('C:\\Windows\\System32\\svchost.exe::DnsCache', 'win32')).toBe(
      'C:\\Windows\\System32\\svchost.exe',
    );
    expect(
      normalizeIconPath('C:\\Windows\\System32\\rundll32.exe::shell32.dll,Control_RunDLL', 'win32'),
    ).toBe('C:\\Windows\\System32\\rundll32.exe');
  });

  it('rejects network paths', () => {
    for (const p of [
      '\\\\server\\share\\app.exe',
      '\\\\?\\UNC\\server\\share\\app.exe',
      '\\??\\UNC\\server\\share\\app.exe',
      '//server/share/app.exe',
      '\\\\server\\share\\svchost.exe::Service',
    ]) {
      expect([p, normalizeIconPath(p, 'win32')]).toEqual([p, null]);
    }
    expect(normalizeIconPath('\\\\?\\C:\\Windows\\System32\\cmd.exe', 'win32')).toBe(
      'C:\\Windows\\System32\\cmd.exe',
    );
  });

  it('rejects placeholders, bare names and relative paths', () => {
    for (const p of [
      'unknown',
      'Path unavailable',
      'System / Elevated Process',
      'notepad.exe',
      'a\\b.exe',
      '\\Windows\\x.exe',
    ]) {
      expect([p, normalizeIconPath(p, 'win32')]).toEqual([p, null]);
    }
  });

  it('takes an icon only from a program on Windows', () => {
    for (const p of [
      'C:\\Users\\me\\Downloads\\invoice.lnk',
      'C:\\Users\\me\\Desktop\\site.url',
      'C:\\Windows\\win.ini',
      'C:\\Windows\\System32',
    ]) {
      expect([p, normalizeIconPath(p, 'win32')]).toEqual([p, null]);
    }
    expect(normalizeIconPath('C:\\Apps\\Tool.EXE', 'win32')).toBe('C:\\Apps\\Tool.EXE');
  });

  it('uses the enclosing app bundle on macOS', () => {
    expect(normalizeIconPath('/Applications/Safari.app/Contents/MacOS/Safari', 'darwin')).toBe(
      '/Applications/Safari.app',
    );
    expect(macosIconSource('/Applications/Utilities/Terminal.app')).toBe(
      '/Applications/Utilities/Terminal.app',
    );
  });

  it('uses the application a macOS helper belongs to, which has the icon', () => {
    const helper =
      '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework' +
      '/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper';
    expect(normalizeIconPath(helper, 'darwin')).toBe('/Applications/Google Chrome.app');
    expect(
      normalizeIconPath(
        '/Applications/Safari.app/Contents/XPCServices/Web.xpc/Contents/MacOS/Web',
        'darwin',
      ),
    ).toBe('/Applications/Safari.app');
  });

  it('gives a macOS binary outside any application no icon source', () => {
    // The system draws one stock picture for all of these; initials tell them apart.
    for (const p of ['/usr/bin/curl', '/usr/libexec/trustd', '/usr/sbin/mDNSResponder']) {
      expect([p, normalizeIconPath(p, 'darwin')]).toEqual([p, null]);
    }
    // The same paths are ordinary icon sources on Linux.
    expect(normalizeIconPath('/usr/bin/curl', 'linux')).toBe('/usr/bin/curl');
  });

  it('drops the mark Linux puts on an executable replaced while it runs', () => {
    expect(normalizeIconPath('/usr/lib/firefox/firefox (deleted)', 'linux')).toBe(
      '/usr/lib/firefox/firefox',
    );
  });

  it('strips extended and NT prefixes', () => {
    expect(stripNtPathPrefix('\\\\?\\C:\\Apps\\tool.exe')).toBe('C:\\Apps\\tool.exe');
    expect(stripNtPathPrefix('\\??\\C:\\Apps\\tool.exe')).toBe('C:\\Apps\\tool.exe');
    expect(stripNtPathPrefix('\\\\?\\UNC\\server\\share\\app.exe')).toBe(
      '\\\\server\\share\\app.exe',
    );
    expect(stripNtPathPrefix('C:\\Apps\\tool.exe')).toBe('C:\\Apps\\tool.exe');
  });
});

describe('localAbsolutePath', () => {
  it('accepts a path on a local drive, with or without an NT prefix', () => {
    expect(localAbsolutePath('C:\\Program Files\\App', 'win32')).toBe('C:\\Program Files\\App');
    expect(localAbsolutePath('\\\\?\\D:\\Tools\\a.exe', 'win32')).toBe('D:\\Tools\\a.exe');
    expect(localAbsolutePath('/usr/bin', 'linux')).toBe('/usr/bin');
  });

  it("refuses network locations, which Windows would contact with the user's credentials", () => {
    for (const p of [
      '\\\\server\\share',
      '\\\\server\\share\\app.exe',
      '//server/share',
      '\\\\?\\UNC\\server\\share',
      '\\??\\UNC\\server\\share',
      '\\\\server@SSL\\DavWWWRoot\\x',
      '\\\\server@8080\\share',
      '\\\\.\\pipe\\x',
    ]) {
      expect([p, localAbsolutePath(p, 'win32')]).toEqual([p, null]);
    }
  });

  it('refuses relative and driveless paths', () => {
    for (const p of ['', '  ', 'app.exe', 'a\\b.exe', '\\Windows\\x.exe', 'C:app.exe']) {
      expect([p, localAbsolutePath(p, 'win32')]).toEqual([p, null]);
    }
    expect(localAbsolutePath('bin/tool', 'linux')).toBeNull();
  });
});

describe('IconCache', () => {
  it('loads once for concurrent requests', async () => {
    const cache = new IconCache();
    let loads = 0;
    const load = async () => {
      loads++;
      await new Promise((resolve) => setTimeout(resolve, 20));
      return 'data:image/png;base64,AA==';
    };
    const results = await Promise.all(Array.from({ length: 8 }, () => cache.get('k', load)));
    expect(new Set(results)).toEqual(new Set(['data:image/png;base64,AA==']));
    expect(loads).toBe(1);
  });

  it('remembers missing icons for a while but never errors', async () => {
    let now = 0;
    const cache = new IconCache(16, 1_000, () => now);
    let loads = 0;
    const none = async () => (loads++, null);
    await cache.get('none', none);
    await cache.get('none', none);
    expect(loads).toBe(1);
    now = 2_000;
    await cache.get('none', none);
    expect(loads).toBe(2);

    let failures = 0;
    const fail = async (): Promise<string | null> => {
      failures++;
      throw new Error('disk full');
    };
    await expect(cache.get('bad', fail)).rejects.toThrow('disk full');
    await expect(cache.get('bad', fail)).rejects.toThrow('disk full');
    expect(failures).toBe(2);
  });

  it('evicts the least recently used entry', async () => {
    const cache = new IconCache(2);
    await cache.get('a', async () => 'A');
    await cache.get('b', async () => 'B');
    await cache.get('a', async () => 'A2'); // touch a
    await cache.get('c', async () => 'C');
    expect(cache.size).toBe(2);
    expect(await cache.get('a', async () => 'reloaded')).toBe('A');
    expect(await cache.get('b', async () => 'reloaded')).toBe('reloaded');
  });
});
