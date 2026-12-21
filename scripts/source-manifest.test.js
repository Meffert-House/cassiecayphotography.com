import { test } from 'node:test';
import assert from 'node:assert/strict';
import os from 'os';
import path from 'path';
import fs from 'fs-extra';
import { hashFile, isSourceChanged, loadManifest, saveManifest } from './source-manifest.js';

test('replacing a file under the same name changes its hash and is detected', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'manifest-'));
  const file = path.join(dir, 'photo.jpg');
  const manifestPath = path.join(dir, 'm.json');
  await fs.writeFile(file, 'old bytes');
  const manifest = await loadManifest(manifestPath);
  const first = await hashFile(file);
  assert.equal(isSourceChanged(manifest, 'images/photo.jpg', first), false, 'unknown file is not "changed"');
  manifest['images/photo.jpg'] = first;
  await saveManifest(manifestPath, manifest);

  const reloaded = await loadManifest(manifestPath);
  assert.equal(isSourceChanged(reloaded, 'images/photo.jpg', await hashFile(file)), false);
  await fs.writeFile(file, 'new bytes');
  assert.equal(isSourceChanged(reloaded, 'images/photo.jpg', await hashFile(file)), true);
  await fs.remove(dir);
});

test('missing manifest loads as empty', async () => {
  assert.deepEqual(await loadManifest('/nonexistent/manifest.json'), {});
});
