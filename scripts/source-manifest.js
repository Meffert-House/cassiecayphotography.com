/**
 * Remembers a content hash for every original in images/, so the optimizer can
 * tell when an original was replaced under the same file name and regenerate
 * its variants (existing outputs are otherwise skipped).
 *
 * An original with no recorded hash (first run, or a brand-new file) is never
 * treated as changed: its hash is recorded and any existing variants are kept.
 */
import { createHash } from 'crypto';
import fs from 'fs-extra';

export const MANIFEST_FILE = '.source-hashes.json';

export async function hashFile(filePath) {
  return createHash('sha256').update(await fs.readFile(filePath)).digest('hex');
}

export async function loadManifest(manifestPath) {
  try {
    return JSON.parse(await fs.readFile(manifestPath, 'utf8'));
  } catch {
    return {};
  }
}

export async function saveManifest(manifestPath, manifest) {
  const sorted = Object.fromEntries(Object.entries(manifest).sort(([a], [b]) => a.localeCompare(b)));
  await fs.outputFile(manifestPath, `${JSON.stringify(sorted, null, 2)}\n`);
}

/** True when the original differs from what the existing variants were built from. */
export function isSourceChanged(manifest, key, hash) {
  return manifest[key] !== undefined && manifest[key] !== hash;
}
