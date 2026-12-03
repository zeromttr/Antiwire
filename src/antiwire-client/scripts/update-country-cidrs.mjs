import { mkdir, rm, writeFile } from 'node:fs/promises';
import { gunzipSync } from 'node:zlib';

const RELEASE_URL =
  'https://github.com/ipverse/country-ip-blocks/releases/download/latest/country-ip-blocks.tar.gz';
// One file per country, so picking a country loads only its networks (a few KB, 0.8 MB for
// the largest) rather than the whole table. The app builds a path only from a code in the index.
const OUTPUT_DIR_URL = new URL('../src/lib/assets/country-cidrs/', import.meta.url);
// Tiny eager index (codes only, ~2 KB). The firewall route bundles this.
const INDEX_URL = new URL('../src/lib/assets/country-index.json', import.meta.url);

console.log(`Downloading country CIDR data from ${RELEASE_URL}...`);
const response = await fetch(RELEASE_URL);
if (!response.ok) {
  throw new Error(`Download failed: ${response.status} ${response.statusText}`);
}

const buffer = Buffer.from(await response.arrayBuffer());
const tar = gunzipSync(buffer);

/** A country code is two letters. It names the output file, so nothing else is accepted. */
const COUNTRY_CODE = /^[A-Z]{2}$/;
/** An IPv4 or IPv6 network: digits, hex, dots and colons, then a prefix length. */
const CIDR = /^[0-9a-fA-F.:]{2,45}\/\d{1,3}$/;

const countryCidrs = {};
/** What the archive held that it should not; any of it stops the run before a file is written. */
const problems = [];
let totalCidrs = 0;
let offset = 0;

while (offset + 512 <= tar.length) {
  const header = tar.subarray(offset, offset + 512);
  offset += 512;
  if (header.every((b) => b === 0)) break;

  const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '').trim();
  const sizeStr = header.subarray(124, 136).toString('utf8').replace(/\0.*$/, '').trim();
  const size = parseInt(sizeStr, 8) || 0;
  const content = tar.subarray(offset, offset + size).toString('utf8');
  offset += Math.ceil(size / 512) * 512;

  if (name.endsWith('/aggregated.json')) {
    try {
      const data = JSON.parse(content);
      const code = String(data.countryCode || '').toUpperCase();
      if (COUNTRY_CODE.test(code)) {
        const v4 = data.prefixes?.ipv4 || [];
        const v6 = data.prefixes?.ipv6 || [];
        const combined = [...v4, ...v6];
        const invalid = combined.find((cidr) => typeof cidr !== 'string' || !CIDR.test(cidr));
        if (invalid !== undefined) {
          problems.push(`${name}: not a network: ${JSON.stringify(invalid)}`);
        }
        countryCidrs[code] = combined;
        totalCidrs += combined.length;
      } else if (code) {
        // The code becomes a file name, so one that is not two letters could name any path.
        problems.push(`${name}: unexpected country code ${JSON.stringify(code)}`);
      }
    } catch (e) {
      console.error(`Failed to parse ${name}:`, e);
    }
  }
}

if (problems.length > 0) {
  // The release is a moving "latest" with nothing to verify it against, so what it holds
  // is checked instead, and the data already in the repository stays if any of it is off.
  throw new Error(`The archive is not what was expected:\n  ${problems.join('\n  ')}`);
}

// Sort keys alphabetically for deterministic output
const sortedCountryCidrs = Object.keys(countryCidrs)
  .sort()
  .reduce((acc, code) => {
    acc[code] = countryCidrs[code];
    return acc;
  }, {});

const countryCount = Object.keys(sortedCountryCidrs).length;
// Start from an empty directory, so a country that is no longer listed loses its file.
await rm(OUTPUT_DIR_URL, { recursive: true, force: true });
await mkdir(OUTPUT_DIR_URL, { recursive: true });
for (const [code, cidrs] of Object.entries(sortedCountryCidrs)) {
  // Pretty-printed so an update reads as a diff; the build compacts it (compactJsonAssets).
  const file = new URL(`${code}.json`, OUTPUT_DIR_URL);
  await writeFile(file, `${JSON.stringify(cidrs, null, 2)}\n`, 'utf8');
}
await writeFile(INDEX_URL, `${JSON.stringify(Object.keys(sortedCountryCidrs))}\n`, 'utf8');

console.log(
  `Wrote ${totalCidrs} CIDRs across ${countryCount} countries to ${OUTPUT_DIR_URL.pathname}`,
);
