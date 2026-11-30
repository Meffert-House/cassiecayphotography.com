#!/usr/bin/env node
/**
 * Photo intake and HTML snippet insertion for .github/workflows/process-images.yml.
 *
 * Replaces fragile bash word-splitting and sed insertion with two safe steps:
 *   1. `stage`: moves/crops uploaded photos from new-photos/{,portfolio,services,hero}
 *      into images/ with URL-safe filenames and writes a JSON manifest.
 *   2. `inject`: after `npm run preprocess` generates images-optimized/, injects
 *      properly sized <picture> markup into index.html:
 *        - Portfolio items go INSIDE #portfolio-grid (before NEW-IMAGES-INSERT-POINT)
 *          with real width/height attributes and full-size fallback for <800px portraits.
 *        - Service and hero snippets are placed inside real HTML comments right before
 *          </body> (never uncommented live HTML after </html>).
 */

import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import sharp from 'sharp';

const IMAGE_EXT_RE = /\.(jpe?g|png)$/i;
const DEFAULT_ALT = 'Photography by Cassie Cay Photography in Madison, Wisconsin';
const INSERT_MARKER = '<!-- NEW-IMAGES-INSERT-POINT -->';
const PORTFOLIO_END_RE = /([ \t]*<\/div>\s*\n[ \t]*<!--\/\.portfolio-grid -->)/;

/**
 * Normalize an uploaded filename into a URL-safe stem + lowercase extension.
 * Preserves existing conventions like `cassiecay-F99.jpg` unchanged.
 */
function sanitizeStem(stem) {
  const cleaned = stem
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned || 'photo';
}

function uniqueDestPath(imagesDir, baseName, ext) {
  let candidate = baseName;
  let suffix = 2;
  while (existsSync(path.join(imagesDir, `${candidate}${ext}`))) {
    candidate = `${baseName}-${suffix}`;
    suffix += 1;
  }
  return {
    baseName: candidate,
    filename: `${candidate}${ext}`,
    destPath: path.join(imagesDir, `${candidate}${ext}`),
  };
}

async function listImages(dir, { recursive = false } = {}) {
  if (!existsSync(dir)) return [];
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const results = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (recursive) {
        results.push(...(await listImages(full, { recursive: true })));
      }
    } else if (entry.isFile() && IMAGE_EXT_RE.test(entry.name)) {
      results.push(full);
    }
  }
  return results.sort();
}

/**
 * Move/crop new uploads from new-photos/ into images/ and return a manifest.
 */
export async function stageNewPhotos(projectRoot = process.cwd()) {
  const newPhotosDir = path.join(projectRoot, 'new-photos');
  const imagesDir = path.join(projectRoot, 'images');
  await fs.mkdir(imagesDir, { recursive: true });

  const manifest = { portfolio: [], services: [], hero: [] };

  // 1. Portfolio: root new-photos/ + new-photos/portfolio/
  const portfolioFiles = [
    ...(await listImages(newPhotosDir, { recursive: false })),
    ...(await listImages(path.join(newPhotosDir, 'portfolio'), { recursive: true })),
  ];
  for (const srcPath of portfolioFiles) {
    const ext = path.extname(srcPath).toLowerCase().replace('.jpeg', '.jpg');
    const rawStem = path.basename(srcPath, path.extname(srcPath));
    const safeStem = sanitizeStem(rawStem);
    const { baseName, destPath } = uniqueDestPath(imagesDir, safeStem, ext);
    await fs.rename(srcPath, destPath);
    manifest.portfolio.push(baseName);
  }

  // 2. Services: crop to 500x500 square JPEG with attention positioning
  const serviceFiles = await listImages(path.join(newPhotosDir, 'services'), { recursive: true });
  for (const srcPath of serviceFiles) {
    const rawStem = path.basename(srcPath, path.extname(srcPath));
    const safeStem = sanitizeStem(rawStem);
    const prefixedStem = safeStem.startsWith('cassiecay-service-')
      ? safeStem
      : `cassiecay-service-${safeStem}`;
    const { baseName, destPath } = uniqueDestPath(imagesDir, prefixedStem, '.jpg');
    await sharp(srcPath)
      .resize(500, 500, { fit: 'cover', position: 'attention' })
      .jpeg({ quality: 90 })
      .toFile(destPath);
    await fs.unlink(srcPath);
    manifest.services.push(baseName);
  }

  // 3. Hero slides
  const heroFiles = await listImages(path.join(newPhotosDir, 'hero'), { recursive: true });
  for (const srcPath of heroFiles) {
    const ext = path.extname(srcPath).toLowerCase().replace('.jpeg', '.jpg');
    const rawStem = path.basename(srcPath, path.extname(srcPath));
    const safeStem = sanitizeStem(rawStem);
    const prefixedStem = safeStem.startsWith('cassiecay-slider')
      ? safeStem
      : `cassiecay-slider-${safeStem}`;
    const { baseName, destPath } = uniqueDestPath(imagesDir, prefixedStem, ext);
    await fs.rename(srcPath, destPath);
    manifest.hero.push(baseName);
  }

  return manifest;
}

async function buildPortfolioSnippet(projectRoot, baseName) {
  const optDir = path.join(projectRoot, 'images-optimized');
  const fullJpg = path.join(optDir, 'jpeg', 'full', `${baseName}.jpg`);
  const thumb800Jpg = path.join(optDir, 'jpeg', '800w', `${baseName}.jpg`);

  if (!existsSync(fullJpg)) return null;

  const has800w = existsSync(thumb800Jpg);
  const displayPath = has800w ? thumb800Jpg : fullJpg;
  const meta = await sharp(displayPath).metadata();
  const widthAttr = meta.width ? ` width="${meta.width}"` : '';
  const heightAttr = meta.height ? ` height="${meta.height}"` : '';
  const sizes = '(max-width: 600px) 100vw, (max-width: 1200px) 50vw, 400px';

  const pictureLines = has800w
    ? [
        `                <source srcset="images-optimized/avif/800w/${baseName}.avif 800w" sizes="${sizes}" type="image/avif">`,
        `                <source srcset="images-optimized/webp/800w/${baseName}.webp 800w" sizes="${sizes}" type="image/webp">`,
        `                <img src="images-optimized/jpeg/800w/${baseName}.jpg"${widthAttr}${heightAttr} srcset="images-optimized/jpeg/800w/${baseName}.jpg 800w" sizes="${sizes}" alt="${DEFAULT_ALT}" loading="lazy">`,
      ]
    : [
        `                <source srcset="images-optimized/avif/full/${baseName}.avif" type="image/avif">`,
        `                <source srcset="images-optimized/webp/full/${baseName}.webp" type="image/webp">`,
        `                <img src="images-optimized/jpeg/full/${baseName}.jpg"${widthAttr}${heightAttr} alt="${DEFAULT_ALT}" loading="lazy">`,
      ];

  return [
    `      <!-- ========== MOVE THIS BLOCK START ========== -->`,
    `      <!-- Image: ${baseName} | TODO: set Category (family, milestone, senior, newborn, couples, wedding) and refine the generic alt text below -->`,
    `      <div class="portfolio-item family">`,
    `        <div class="portfolio-item-content">`,
    `          <figure class="overlay overlay2">`,
    `            <a href="images-optimized/jpeg/full/${baseName}.jpg">`,
    `              <picture>`,
    ...pictureLines,
    `              </picture>`,
    `            </a>`,
    `          </figure>`,
    `        </div>`,
    `      </div>`,
    `      <!-- ========== MOVE THIS BLOCK END ========== -->`,
  ].join('\n');
}

async function buildServiceComment(projectRoot, baseName) {
  const fullJpg = path.join(projectRoot, 'images-optimized', 'jpeg', 'full', `${baseName}.jpg`);
  if (!existsSync(fullJpg)) return null;
  const meta = await sharp(fullJpg).metadata();
  const widthAttr = meta.width ? ` width="${meta.width}"` : '';
  const heightAttr = meta.height ? ` height="${meta.height}"` : '';

  return [
    `<!--`,
    `========== NEW SERVICE IMAGE: ${baseName} ==========`,
    `Copy the <figure>...</figure> block below to replace an existing service image,`,
    `update the alt text, and then delete this entire comment block.`,
    ``,
    `<figure><picture>`,
    `  <source srcset="images-optimized/avif/full/${baseName}.avif" type="image/avif">`,
    `  <source srcset="images-optimized/webp/full/${baseName}.webp" type="image/webp">`,
    `  <img class="octagon" src="images-optimized/jpeg/full/${baseName}.jpg"${widthAttr}${heightAttr} loading="lazy" alt="${DEFAULT_ALT}">`,
    `</picture></figure>`,
    `========== END SERVICE IMAGE ==========`,
    `-->`,
  ].join('\n');
}

async function buildHeroComment(projectRoot, baseName) {
  const optDir = path.join(projectRoot, 'images-optimized');
  const fullJpg = path.join(optDir, 'jpeg', 'full', `${baseName}.jpg`);
  if (!existsSync(fullJpg)) return null;
  const meta = await sharp(fullJpg).metadata();
  const widthAttr = meta.width ? ` width="${meta.width}"` : '';
  const heightAttr = meta.height ? ` height="${meta.height}"` : '';

  const buildSrcset = (fmt, ext) => {
    const entries = [];
    for (const w of ['800w', '1200w', '1800w']) {
      if (existsSync(path.join(optDir, fmt, w, `${baseName}.${ext}`))) {
        entries.push(`images-optimized/${fmt}/${w}/${baseName}.${ext} ${w}`);
      }
    }
    if (existsSync(path.join(optDir, fmt, 'full', `${baseName}.${ext}`))) {
      entries.push(`images-optimized/${fmt}/full/${baseName}.${ext} ${meta.width || 2000}w`);
    }
    return entries.join(', ');
  };

  return [
    `<!--`,
    `========== NEW HERO SLIDE: ${baseName} ==========`,
    `Copy the <div class="embla__slide">...</div> block below into .embla__container,`,
    `update the alt text, and then delete this entire comment block.`,
    ``,
    `<div class="embla__slide">`,
    `  <picture>`,
    `    <source srcset="${buildSrcset('avif', 'avif')}" sizes="100vw" type="image/avif">`,
    `    <source srcset="${buildSrcset('webp', 'webp')}" sizes="100vw" type="image/webp">`,
    `    <img src="images-optimized/jpeg/full/${baseName}.jpg" srcset="${buildSrcset('jpeg', 'jpg')}" sizes="100vw"${widthAttr}${heightAttr} alt="${DEFAULT_ALT}" loading="lazy">`,
    `  </picture>`,
    `</div>`,
    `========== END HERO SLIDE ==========`,
    `-->`,
  ].join('\n');
}

/**
 * Inject generated HTML snippets for staged photos into index.html.
 */
export async function injectHtmlSnippets(projectRoot, manifest) {
  const htmlPath = path.join(projectRoot, 'index.html');
  let html = await fs.readFile(htmlPath, 'utf8');
  const injected = { portfolio: [], services: [], hero: [] };

  // 1. Portfolio blocks go INSIDE #portfolio-grid
  const portfolioBlocks = [];
  for (const baseName of manifest.portfolio || []) {
    if (html.includes(`href="images-optimized/jpeg/full/${baseName}.jpg"`)) continue;
    const snippet = await buildPortfolioSnippet(projectRoot, baseName);
    if (snippet) {
      portfolioBlocks.push(snippet);
      injected.portfolio.push(baseName);
    }
  }
  if (portfolioBlocks.length > 0) {
    const payload = `${portfolioBlocks.join('\n\n')}\n\n`;
    if (html.includes(INSERT_MARKER)) {
      html = html.replace(INSERT_MARKER, () => `${payload}      ${INSERT_MARKER}`);
    } else if (PORTFOLIO_END_RE.test(html)) {
      html = html.replace(PORTFOLIO_END_RE, (_m, end) => `\n${payload}${end}`);
    } else {
      throw new Error('Could not find portfolio insertion point in index.html');
    }
  }

  // 2. Service & hero blocks go inside valid HTML comments before </body>
  const commentBlocks = [];
  for (const baseName of manifest.services || []) {
    if (html.includes(`images-optimized/jpeg/full/${baseName}.jpg`)) continue;
    const block = await buildServiceComment(projectRoot, baseName);
    if (block) {
      commentBlocks.push(block);
      injected.services.push(baseName);
    }
  }
  for (const baseName of manifest.hero || []) {
    if (html.includes(`images-optimized/jpeg/full/${baseName}.jpg`)) continue;
    const block = await buildHeroComment(projectRoot, baseName);
    if (block) {
      commentBlocks.push(block);
      injected.hero.push(baseName);
    }
  }
  if (commentBlocks.length > 0) {
    const commentPayload = `\n${commentBlocks.join('\n\n')}\n`;
    if (html.includes('</body>')) {
      html = html.replace('</body>', () => `${commentPayload}</body>`);
    } else {
      html += commentPayload;
    }
  }

  await fs.writeFile(htmlPath, html, 'utf8');
  return injected;
}

async function runCli() {
  const [command, manifestArg] = process.argv.slice(2);
  const manifestPath = path.resolve(manifestArg || '.new-photos-manifest.json');

  if (command === 'stage') {
    const manifest = await stageNewPhotos(process.cwd());
    await fs.writeFile(manifestPath, JSON.stringify(manifest, null, 2), 'utf8');
    const total =
      manifest.portfolio.length + manifest.services.length + manifest.hero.length;
    console.log(
      `Staged ${total} image(s): portfolio=${manifest.portfolio.length}, services=${manifest.services.length}, hero=${manifest.hero.length}`
    );
    if (process.env.GITHUB_OUTPUT) {
      const lines = [
        `has_portfolio=${manifest.portfolio.length > 0}`,
        `has_services=${manifest.services.length > 0}`,
        `has_hero=${manifest.hero.length > 0}`,
        `has_images=${total > 0}`,
      ];
      await fs.appendFile(process.env.GITHUB_OUTPUT, `${lines.join('\n')}\n`);
    }
  } else if (command === 'inject') {
    const manifest = JSON.parse(await fs.readFile(manifestPath, 'utf8'));
    const injected = await injectHtmlSnippets(process.cwd(), manifest);
    console.log(
      `Injected HTML: portfolio=${injected.portfolio.length}, services=${injected.services.length}, hero=${injected.hero.length}`
    );
    await fs.rm(manifestPath, { force: true });
  } else {
    console.error('Usage: node scripts/process-new-photos.js <stage|inject> [manifest-path]');
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runCli().catch((err) => {
    console.error('Photo processing failed:', err);
    process.exitCode = 1;
  });
}
