import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { isFontChoice, type SystemFont } from '#shared/appearance';

/**
 * Installed font families, for Settings > General. The renderer cannot list
 * them itself: Chromium's Local Font Access API needs a permission that
 * security.ts refuses. So this reads the `name` table of each font file in the
 * standard font folders, without running another program.
 */

/** One face in a font file: its family names, best first, and whether it is fixed-pitch. */
export interface FontFace {
  names: string[];
  monospace: boolean;
}

const FONT_FILE = /\.(ttf|otf|ttc|otc)$/i;
/** Bounds the walk on a system with a runaway font folder. */
const MAX_FILES = 20_000;
/** A font's table directory and name table are small; refuse anything larger. */
const MAX_NAME_TABLE = 256 * 1024;
const MAX_TABLES = 512;
const MAX_COLLECTION_FONTS = 256;
const PARALLEL_READS = 16;

/** Family name ids, in the order the list prefers them: typographic, WWS, legacy. */
const FAMILY_NAME_IDS: readonly number[] = [16, 21, 1];
const PLATFORM_UNICODE = 0;
const PLATFORM_MAC = 1;
const PLATFORM_WINDOWS = 3;
const LANGUAGE_EN_US = 0x0409;

/** The folders each OS installs fonts into, system-wide and per user. */
export function fontDirectories(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  home: string = os.homedir(),
): string[] {
  if (platform === 'win32') {
    const dirs = [path.join(env.WINDIR ?? 'C:\\Windows', 'Fonts')];
    if (env.LOCALAPPDATA) dirs.push(path.join(env.LOCALAPPDATA, 'Microsoft', 'Windows', 'Fonts'));
    return dirs;
  }
  if (platform === 'darwin') {
    return ['/System/Library/Fonts', '/Library/Fonts', path.join(home, 'Library', 'Fonts')];
  }
  return [
    '/usr/share/fonts',
    '/usr/local/share/fonts',
    path.join(env.XDG_DATA_HOME ?? path.join(home, '.local', 'share'), 'fonts'),
    path.join(home, '.fonts'),
  ];
}

/** Reads `length` bytes at `offset`, or null when the file is shorter. */
export type ReadAt = (offset: number, length: number) => Promise<Buffer | null>;

function decodeName(platform: number, bytes: Buffer): string {
  if (platform === PLATFORM_MAC) return bytes.toString('latin1');
  let text = '';
  for (let i = 0; i + 1 < bytes.length; i += 2) text += String.fromCharCode(bytes.readUInt16BE(i));
  return text;
}

/** Ranks a name record: Windows US English first, then any Windows or Unicode record, then Mac. */
function nameRank(platform: number, language: number): number {
  if (platform === PLATFORM_WINDOWS) return language === LANGUAGE_EN_US ? 0 : 1;
  if (platform === PLATFORM_UNICODE) return 2;
  if (platform === PLATFORM_MAC) return language === 0 ? 3 : 4;
  return 5;
}

/**
 * The family names in a `name` table, typographic first, without repeats. For
 * each name id it reads the best-ranked record (`nameRank`).
 */
export function familyNames(table: Buffer): string[] {
  if (table.length < 6) return [];
  const count = table.readUInt16BE(2);
  const stringsAt = table.readUInt16BE(4);
  const best = new Map<number, { rank: number; text: string }>();
  for (let i = 0; i < count; i += 1) {
    const at = 6 + i * 12;
    if (at + 12 > table.length) break;
    const id = table.readUInt16BE(at + 6);
    if (!FAMILY_NAME_IDS.includes(id)) continue;
    const platform = table.readUInt16BE(at);
    const rank = nameRank(platform, table.readUInt16BE(at + 4));
    const known = best.get(id);
    if (known && known.rank <= rank) continue;
    const start = stringsAt + table.readUInt16BE(at + 10);
    const end = start + table.readUInt16BE(at + 8);
    if (end > table.length) continue;
    const text = decodeName(platform, table.subarray(start, end)).trim();
    if (text) best.set(id, { rank, text });
  }
  const names: string[] = [];
  for (const id of FAMILY_NAME_IDS) {
    const text = best.get(id)?.text;
    if (text && !names.includes(text)) names.push(text);
  }
  return names;
}

/** One font in a file (`offset` 0, or an entry of a collection). */
async function readFace(read: ReadAt, offset: number): Promise<FontFace | null> {
  const header = await read(offset, 12);
  if (!header) return null;
  const tableCount = header.readUInt16BE(4);
  if (tableCount === 0 || tableCount > MAX_TABLES) return null;
  const records = await read(offset + 12, tableCount * 16);
  if (!records) return null;
  let name: { at: number; length: number } | null = null;
  let post: number | null = null;
  for (let i = 0; i < tableCount; i += 1) {
    const tag = records.toString('latin1', i * 16, i * 16 + 4);
    const at = records.readUInt32BE(i * 16 + 8);
    if (tag === 'name') name = { at, length: records.readUInt32BE(i * 16 + 12) };
    else if (tag === 'post') post = at;
  }
  if (!name || name.length > MAX_NAME_TABLE) return null;
  const table = await read(name.at, name.length);
  const names = table ? familyNames(table) : [];
  if (names.length === 0) return null;
  const fixedPitch = post === null ? null : await read(post + 12, 4);
  return { names, monospace: fixedPitch !== null && fixedPitch.readUInt32BE(0) !== 0 };
}

/** The faces in one font file; a collection (`.ttc`) holds several. */
export async function readFontFile(read: ReadAt): Promise<FontFace[]> {
  const tag = await read(0, 12);
  if (!tag) return [];
  if (tag.toString('latin1', 0, 4) !== 'ttcf') {
    const face = await readFace(read, 0);
    return face ? [face] : [];
  }
  const count = Math.min(tag.readUInt32BE(8), MAX_COLLECTION_FONTS);
  const offsets = await read(12, count * 4);
  if (!offsets) return [];
  const faces: FontFace[] = [];
  for (let i = 0; i < count; i += 1) {
    const face = await readFace(read, offsets.readUInt32BE(i * 4));
    if (face) faces.push(face);
  }
  return faces;
}

async function facesInFile(file: string): Promise<FontFace[]> {
  let handle: fs.FileHandle | null = null;
  try {
    handle = await fs.open(file, 'r');
    const opened = handle;
    const size = (await opened.stat()).size;
    return await readFontFile(async (offset, length) => {
      if (offset < 0 || length < 0 || offset + length > size) return null;
      const buffer = Buffer.alloc(length);
      const { bytesRead } = await opened.read(buffer, 0, length, offset);
      return bytesRead === length ? buffer : null;
    });
  } catch {
    // Unreadable or malformed: leave it out.
    return [];
  } finally {
    await handle?.close();
  }
}

async function fontFiles(dirs: readonly string[]): Promise<string[]> {
  const files: string[] = [];
  for (const dir of dirs) {
    let entries: string[];
    try {
      // Does not follow symbolic links into other folders, so a link loop cannot trap it.
      entries = await fs.readdir(dir, { recursive: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (FONT_FILE.test(entry)) files.push(path.join(dir, entry));
      if (files.length >= MAX_FILES) return files;
    }
  }
  return files;
}

/**
 * Merges faces into families by their first name, sorted by name. A family is
 * monospace when any face is, and collects every face's other names. Names a
 * font choice cannot hold (hidden macOS system fonts such as `.SF NS`, names
 * with quotes or commas) are left out, since Settings could not save them.
 */
export function mergeFamilies(faces: readonly FontFace[]): SystemFont[] {
  const families = new Map<string, SystemFont>();
  for (const face of faces) {
    const [family, ...others] = face.names.filter(isFontChoice);
    if (!family) continue;
    const key = family.toLowerCase();
    let known = families.get(key);
    if (!known) {
      known = { family, alternatives: [], monospace: false };
      families.set(key, known);
    }
    known.monospace ||= face.monospace;
    for (const name of others) {
      if (name !== known.family && !known.alternatives.includes(name)) {
        known.alternatives.push(name);
      }
    }
  }
  return [...families.values()].sort((a, b) =>
    a.family.localeCompare(b.family, undefined, { sensitivity: 'base' }),
  );
}

/** Scans `dirs` for font files and returns their families. */
export async function scanFontDirectories(dirs: readonly string[]): Promise<SystemFont[]> {
  const files = await fontFiles(dirs);
  const faces: FontFace[] = [];
  for (let i = 0; i < files.length; i += PARALLEL_READS) {
    const batch = await Promise.all(files.slice(i, i + PARALLEL_READS).map(facesInFile));
    for (const found of batch) faces.push(...found);
  }
  return mergeFamilies(faces);
}

let cached: Promise<SystemFont[]> | null = null;

/**
 * The installed font families, scanned once per app run (tens of milliseconds
 * on a typical system) and kept for the rest of it. A font installed while the
 * app runs appears after a restart; Settings can still use it by name.
 */
export function listSystemFonts(): Promise<SystemFont[]> {
  cached ??= scanFontDirectories(fontDirectories()).catch((error: unknown) => {
    cached = null;
    throw error;
  });
  return cached;
}
