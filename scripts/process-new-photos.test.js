import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import sharp from 'sharp';
import { parse } from 'node-html-parser';
import { stageNewPhotos, injectHtmlSnippets } from './process-new-photos.js';

async function createSampleImage(destPath, width, height) {
  await fs.mkdir(path.dirname(destPath), { recursive: true });
  await sharp({
    create: { width, height, channels: 3, background: { r: 160, g: 140, b: 120 } },
  })
    .jpeg({ quality: 85 })
    .toFile(destPath);
}

async function makeOptimizedVariants(root, baseName, width, height) {
  const widths = [
    { name: 'full', width: null },
    { name: '1800w', width: 1800 },
    { name: '1200w', width: 1200 },
    { name: '800w', width: 800 },
  ];
  for (const w of widths) {
    if (w.width && width < w.width) continue;
    const targetW = w.width || width;
    const targetH = Math.round((height * targetW) / width);
    for (const [fmt, ext] of [
      ['jpeg', 'jpg'],
      ['webp', 'webp'],
      ['avif', 'avif'],
    ]) {
      const out = path.join(root, 'images-optimized', fmt, w.name, `${baseName}.${ext}`);
      await fs.mkdir(path.dirname(out), { recursive: true });
      const img = sharp({
        create: { width: targetW, height: targetH, channels: 3, background: { r: 120, g: 130, b: 140 } },
      });
      if (fmt === 'jpeg') await img.jpeg().toFile(out);
      else if (fmt === 'webp') await img.webp().toFile(out);
      else await img.avif({ quality: 50 }).toFile(out);
    }
  }
}

const SAMPLE_HTML = `<!DOCTYPE html>
<html lang="en">
<body>
  <section id="portfolio">
    <div id="portfolio-grid" class="portfolio-grid light-gallery">
      <!-- NEW-IMAGES-INSERT-POINT -->
    </div>
    <!--/.portfolio-grid -->
  </section>
</body>
</html>
`;

test('stages and injects landscape, narrow portrait, space-named, service, and hero uploads safely', async () => {
  const root = await fs.mkdtemp(path.join(tmpdir(), 'photo-intake-'));
  try {
    await fs.writeFile(path.join(root, 'index.html'), SAMPLE_HTML, 'utf8');

    // 1. Landscape portfolio image with spaces and parens in filename
    await createSampleImage(path.join(root, 'new-photos', 'Smith Family (1).JPG'), 1200, 800);
    // 2. Narrow portrait (<800px wide) in new-photos/portfolio/
    await createSampleImage(path.join(root, 'new-photos', 'portfolio', 'portrait-narrow.jpg'), 600, 900);
    // 3. Service image (cropped to 500x500)
    await createSampleImage(path.join(root, 'new-photos', 'services', 'Fall Minis.jpg'), 1000, 700);
    // 4. Hero image
    await createSampleImage(path.join(root, 'new-photos', 'hero', 'Lake Sunset.jpg'), 2000, 1333);

    const manifest = await stageNewPhotos(root);

    assert.deepEqual(manifest.portfolio, ['Smith-Family-1', 'portrait-narrow']);
    assert.deepEqual(manifest.services, ['cassiecay-service-Fall-Minis']);
    assert.deepEqual(manifest.hero, ['cassiecay-slider-Lake-Sunset']);

    // Verify service crop is 500x500
    const serviceMeta = await sharp(path.join(root, 'images', 'cassiecay-service-Fall-Minis.jpg')).metadata();
    assert.equal(serviceMeta.width, 500);
    assert.equal(serviceMeta.height, 500);

    // Simulate optimize-images outputs
    await makeOptimizedVariants(root, 'Smith-Family-1', 1200, 800);
    await makeOptimizedVariants(root, 'portrait-narrow', 600, 900);
    await makeOptimizedVariants(root, 'cassiecay-service-Fall-Minis', 500, 500);
    await makeOptimizedVariants(root, 'cassiecay-slider-Lake-Sunset', 2000, 1333);

    const injected = await injectHtmlSnippets(root, manifest);
    assert.equal(injected.portfolio.length, 2);
    assert.equal(injected.services.length, 1);
    assert.equal(injected.hero.length, 1);

    const updatedHtml = await fs.readFile(path.join(root, 'index.html'), 'utf8');
    const doc = parse(updatedHtml);

    // Portfolio items MUST live inside #portfolio-grid
    const gridItems = doc.querySelectorAll('#portfolio-grid .portfolio-item');
    assert.equal(gridItems.length, 2);

    // Landscape item uses 800w with width/height attributes
    const landscapeImg = gridItems[0].querySelector('img');
    assert.equal(landscapeImg.getAttribute('src'), 'images-optimized/jpeg/800w/Smith-Family-1.jpg');
    assert.equal(landscapeImg.getAttribute('width'), '800');
    assert.equal(landscapeImg.getAttribute('height'), '533');

    // Narrow portrait (<800px) falls back to full instead of being skipped
    const portraitImg = gridItems[1].querySelector('img');
    assert.equal(portraitImg.getAttribute('src'), 'images-optimized/jpeg/full/portrait-narrow.jpg');
    assert.equal(portraitImg.getAttribute('width'), '600');
    assert.equal(portraitImg.getAttribute('height'), '900');

    // Marker preserved inside #portfolio-grid for future uploads
    assert.ok(updatedHtml.includes('<!-- NEW-IMAGES-INSERT-POINT -->'));

    // Service and hero snippets are inside HTML comments before </body>, NOT live DOM nodes or after </html>
    assert.equal(doc.querySelectorAll('img.octagon').length, 0);
    assert.equal(doc.querySelectorAll('.embla__slide').length, 0);
    assert.ok(updatedHtml.includes('NEW SERVICE IMAGE: cassiecay-service-Fall-Minis'));
    assert.ok(updatedHtml.includes('NEW HERO SLIDE: cassiecay-slider-Lake-Sunset'));
    const bodyEnd = updatedHtml.indexOf('</body>');
    const htmlEnd = updatedHtml.indexOf('</html>');
    assert.ok(updatedHtml.indexOf('NEW SERVICE IMAGE') < bodyEnd);
    assert.ok(updatedHtml.indexOf('NEW HERO SLIDE') < bodyEnd);
    assert.equal(updatedHtml.slice(htmlEnd + '</html>'.length).trim(), '');

    // Original upload files were moved/removed
    assert.equal(existsSync(path.join(root, 'new-photos', 'Smith Family (1).JPG')), false);
    assert.equal(existsSync(path.join(root, 'new-photos', 'services', 'Fall Minis.jpg')), false);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
