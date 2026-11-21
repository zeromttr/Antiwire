import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  familyNames,
  fontDirectories,
  mergeFamilies,
  readFontFile,
  scanFontDirectories,
  type ReadAt,
} from './system-fonts';

interface NameRecord {
  platform: number;
  language: number;
  id: number;
  text: string;
}

function encode(record: NameRecord): Buffer {
  if (record.platform === 1) return Buffer.from(record.text, 'latin1');
  const bytes = Buffer.alloc(record.text.length * 2);
  for (let i = 0; i < record.text.length; i += 1)
    bytes.writeUInt16BE(record.text.charCodeAt(i), i * 2);
  return bytes;
}

function nameTable(records: NameRecord[]): Buffer {
  const strings = records.map(encode);
  const header = Buffer.alloc(6 + records.length * 12);
  header.writeUInt16BE(0, 0);
  header.writeUInt16BE(records.length, 2);
  header.writeUInt16BE(header.length, 4);
  let offset = 0;
  records.forEach((record, i) => {
    const at = 6 + i * 12;
    header.writeUInt16BE(record.platform, at);
    header.writeUInt16BE(record.platform === 3 ? 1 : 0, at + 2);
    header.writeUInt16BE(record.language, at + 4);
    header.writeUInt16BE(record.id, at + 6);
    header.writeUInt16BE(strings[i].length, at + 8);
    header.writeUInt16BE(offset, at + 10);
    offset += strings[i].length;
  });
  return Buffer.concat([header, ...strings]);
}

/** A minimal sfnt with a `name` table and, when given, a `post` table's isFixedPitch. */
function font(records: NameRecord[], fixedPitch?: boolean): Buffer {
  const tables: [string, Buffer][] = [['name', nameTable(records)]];
  if (fixedPitch !== undefined) {
    const post = Buffer.alloc(32);
    post.writeUInt32BE(fixedPitch ? 1 : 0, 12);
    tables.push(['post', post]);
  }
  const directory = Buffer.alloc(12 + tables.length * 16);
  directory.writeUInt32BE(0x00010000, 0);
  directory.writeUInt16BE(tables.length, 4);
  let offset = directory.length;
  tables.forEach(([tag, data], i) => {
    const at = 12 + i * 16;
    directory.write(tag, at, 'latin1');
    directory.writeUInt32BE(offset, at + 8);
    directory.writeUInt32BE(data.length, at + 12);
    offset += data.length;
  });
  return Buffer.concat([directory, ...tables.map(([, data]) => data)]);
}

/** A `.ttc` holding `fonts`, each rebased to its offset in the collection. */
function collection(fonts: Buffer[]): Buffer {
  const header = Buffer.alloc(12 + fonts.length * 4);
  header.write('ttcf', 0, 'latin1');
  header.writeUInt32BE(0x00010000, 4);
  header.writeUInt32BE(fonts.length, 8);
  const parts: Buffer[] = [header];
  let offset = header.length;
  fonts.forEach((data, i) => {
    header.writeUInt32BE(offset, 12 + i * 4);
    const rebased = Buffer.from(data);
    const tableCount = rebased.readUInt16BE(4);
    for (let t = 0; t < tableCount; t += 1) {
      const at = 12 + t * 16 + 8;
      rebased.writeUInt32BE(rebased.readUInt32BE(at) + offset, at);
    }
    parts.push(rebased);
    offset += rebased.length;
  });
  return Buffer.concat(parts);
}

function reader(data: Buffer): ReadAt {
  return (offset, length) =>
    Promise.resolve(offset + length <= data.length ? data.subarray(offset, offset + length) : null);
}

const win = (id: number, text: string, language = 0x0409): NameRecord => ({
  platform: 3,
  language,
  id,
  text,
});

describe('system fonts', () => {
  it('reads the typographic family first, then the legacy one, preferring US English', () => {
    expect(
      familyNames(
        nameTable([
          { platform: 1, language: 0, id: 1, text: 'Mac Name' },
          win(1, 'Segoe UI Semibold'),
          win(16, 'Segoe UI', 0x0407),
          win(16, 'Segoe UI'),
        ]),
      ),
    ).toEqual(['Segoe UI', 'Segoe UI Semibold']);
    expect(familyNames(nameTable([{ platform: 1, language: 0, id: 1, text: 'Monaco' }]))).toEqual([
      'Monaco',
    ]);
    expect(familyNames(Buffer.alloc(3))).toEqual([]);
  });

  it('reads single fonts, collections and the fixed-pitch flag', async () => {
    expect(await readFontFile(reader(font([win(1, 'Consolas')], true)))).toEqual([
      { names: ['Consolas'], monospace: true },
    ]);
    expect(
      await readFontFile(
        reader(collection([font([win(1, 'MS Gothic')], true), font([win(1, 'MS UI Gothic')])])),
      ),
    ).toEqual([
      { names: ['MS Gothic'], monospace: true },
      { names: ['MS UI Gothic'], monospace: false },
    ]);
  });

  it('ignores truncated or malformed files', async () => {
    const whole = font([win(1, 'Arial')]);
    expect(await readFontFile(reader(whole.subarray(0, 20)))).toEqual([]);
    expect(await readFontFile(reader(Buffer.from('not a font at all')))).toEqual([]);
    const lying = Buffer.from(whole);
    lying.writeUInt32BE(0xffffff, 12 + 8);
    expect(await readFontFile(reader(lying))).toEqual([]);
  });

  it('merges faces into sorted families and drops names Settings cannot save', () => {
    expect(
      mergeFamilies([
        { names: ['Segoe UI', 'Segoe UI Light'], monospace: false },
        { names: ['segoe ui', 'Segoe UI Semibold'], monospace: false },
        { names: ['Cascadia Mono'], monospace: true },
        { names: ['.SF NS'], monospace: false },
        { names: ['Bad, Name', 'Good Name'], monospace: false },
      ]),
    ).toEqual([
      { family: 'Cascadia Mono', alternatives: [], monospace: true },
      { family: 'Good Name', alternatives: [], monospace: false },
      {
        family: 'Segoe UI',
        alternatives: ['Segoe UI Light', 'Segoe UI Semibold'],
        monospace: false,
      },
    ]);
  });

  it('lists the per-user font folders too', () => {
    expect(
      fontDirectories('win32', { WINDIR: 'C:\\Windows', LOCALAPPDATA: 'C:\\L' }, 'C:\\H'),
    ).toEqual([
      path.join('C:\\Windows', 'Fonts'),
      path.join('C:\\L', 'Microsoft', 'Windows', 'Fonts'),
    ]);
    expect(fontDirectories('darwin', {}, '/Users/me')).toContain(
      path.join('/Users/me', 'Library', 'Fonts'),
    );
    expect(fontDirectories('linux', {}, '/home/me')).toContain(
      path.join('/home/me', '.local', 'share', 'fonts'),
    );
  });

  describe('scanning folders', () => {
    let dir: string;
    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'antiwire-fonts-'));
    });
    afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

    it('finds font files in nested folders and skips everything else', async () => {
      fs.mkdirSync(path.join(dir, 'truetype', 'noto'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'truetype', 'noto', 'NotoSans.TTF'),
        font([win(1, 'Noto Sans')]),
      );
      fs.writeFileSync(path.join(dir, 'broken.otf'), 'nope');
      fs.writeFileSync(path.join(dir, 'readme.txt'), font([win(1, 'Not A Font File')]));
      expect(await scanFontDirectories([dir, path.join(dir, 'missing')])).toEqual([
        { family: 'Noto Sans', alternatives: [], monospace: false },
      ]);
    });
  });
});
