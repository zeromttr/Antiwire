import path from 'node:path';

/**
 * Paths that arrive from the renderer and are then handed to the operating system: an
 * executable to take an icon from, a folder to open a file dialog at.
 */

/** Strips `\\?\` / `\??\` prefixes so the shell can open the file. */
export function stripNtPathPrefix(value: string): string {
  const trimmed = value.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('\\\\?\\unc\\')) return '\\\\' + trimmed.slice('\\\\?\\unc\\'.length);
  for (const prefix of ['\\\\?\\', '\\??\\']) {
    if (lower.startsWith(prefix)) return trimmed.slice(prefix.length);
  }
  return trimmed;
}

/**
 * True for `\\server\share` paths in any spelling, WebDAV ones (`\\host@SSL\share`)
 * included. Opening one makes Windows contact that server and offer the user's
 * credentials, and the path comes from the renderer, so a network location is never
 * handed to the system.
 */
function isNetworkPath(value: string): boolean {
  const local = stripNtPathPrefix(value);
  return (
    local.startsWith('\\\\') ||
    local.startsWith('//') ||
    value.trim().toLowerCase().startsWith('\\??\\unc\\')
  );
}

/**
 * `raw` as a path on this machine, or `null` when it is not an absolute local one: a
 * network location, a relative path, or on Windows a path with no drive letter.
 */
export function localAbsolutePath(
  raw: string,
  platform: NodeJS.Platform = process.platform,
): string | null {
  if (!raw.trim() || raw.includes('\0') || isNetworkPath(raw)) return null;
  const local = stripNtPathPrefix(raw);
  const p = platform === 'win32' ? path.win32 : path.posix;
  if (!p.isAbsolute(local)) return null;
  // Windows also treats a rooted path without a drive (`\Windows\x.exe`) as absolute; require one.
  if (platform === 'win32' && !/^[a-zA-Z]:[\\/]/.test(local)) return null;
  return local;
}
