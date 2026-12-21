import { defineConfig } from 'vite'
import { viteStaticCopy } from 'vite-plugin-static-copy'
import { dirname, resolve } from 'path'
import { createHash } from 'crypto'
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'

const rootDir = import.meta.dirname

const HASHED_SCRIPTS = [
  'style/js/custom-scripts.js',
]

function cacheBustStaticScripts() {
  return {
    name: 'cache-bust-static-scripts',
    transformIndexHtml: {
      order: 'post',
      handler(html) {
        for (const src of HASHED_SCRIPTS) {
          const content = readFileSync(resolve(rootDir, src))
          const hash = createHash('md5').update(content).digest('hex').slice(0, 8)
          const escaped = src.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
          const pattern = new RegExp(`(<script[^>]*\\bsrc=")(${escaped})(")`)
          html = html.replace(pattern, `$1$2?v=${hash}$3`)
        }
        return html
      },
    },
  }
}

/**
 * Copy only the images-optimized/ files actually referenced by the built HTML
 * (lightbox <a href>, data-image-src backgrounds, og/twitter meta images, and
 * JSON-LD URLs). Vite already fingerprints all <picture>/<img>/<source> assets
 * into dist/assets/, so copying images-optimized/ wholesale would ship hundreds
 * of unused or duplicated files (~40MB+) to S3 on every deploy.
 */
function copyReferencedOptimizedImages() {
  return {
    name: 'copy-referenced-optimized-images',
    closeBundle() {
      const distDir = resolve(rootDir, 'dist')
      const pages = ['index.html', '404.html']
      const referenced = new Set()

      // Same-named replacements must not be hidden by browser caches (the files are
      // served `immutable`), so every reference gets a ?v=<content hash> suffix.
      const versions = new Map()
      const versionOf = (relPath) => {
        if (!versions.has(relPath)) {
          const srcPath = resolve(rootDir, relPath)
          if (!existsSync(srcPath)) {
            throw new Error(`Referenced optimized image not found: ${relPath}`)
          }
          versions.set(relPath, createHash('md5').update(readFileSync(srcPath)).digest('hex').slice(0, 8))
        }
        return versions.get(relPath)
      }

      for (const page of pages) {
        const pagePath = resolve(distDir, page)
        if (!existsSync(pagePath)) continue
        const html = readFileSync(pagePath, 'utf8')
        const versioned = html.replace(/images-optimized\/[A-Za-z0-9_./-]+(?![A-Za-z0-9_./?-])/g, (relPath) => {
          referenced.add(relPath)
          return `${relPath}?v=${versionOf(relPath)}`
        })
        writeFileSync(pagePath, versioned)
      }

      for (const relPath of referenced) {
        const srcPath = resolve(rootDir, relPath)
        const destPath = resolve(distDir, relPath)
        mkdirSync(dirname(destPath), { recursive: true })
        copyFileSync(srcPath, destPath)
      }

      console.log(`Copied ${referenced.size} referenced images-optimized/ file(s) to dist/.`)
    },
  }
}

export default defineConfig({
  root: '.',
  publicDir: false, // Don't copy public folder (we manage assets explicitly)

  build: {
    outDir: 'dist',
    emptyOutDir: true,
    cssCodeSplit: false,

    rollupOptions: {
      input: {
        main: resolve(rootDir, 'index.html'),
        '404': resolve(rootDir, '404.html'),
      },

      // Keep vendor JS files external - loaded via script tags
      external: [
        /^style\/js\/bootstrap\.bundle\.min\.js$/,
        /^style\/js\/embla-carousel\.umd\.js$/,
        /^style\/js\/embla-carousel-autoplay\.umd\.js$/,
        /^style\/js\/muuri\.min\.js$/,
      ],

      output: {
        assetFileNames: 'assets/[name]-[hash][extname]',
        chunkFileNames: 'assets/[name]-[hash].js',
        entryFileNames: 'assets/[name]-[hash].js',
      }
    }
  },

  plugins: [
    cacheBustStaticScripts(),
    viteStaticCopy({
      targets: [
        // NOTE: vite-plugin-static-copy v4 preserves the full src path under `dest`
        // (v3 placed a file at dest/<basename>). So `dest` must be '.' here — the src
        // already carries the 'style/js/' prefix. Using dest:'style/js'
        // double-nests to dist/style/js/style/js/... and 404s every script in prod.
        // Copy vendor JS files that should not be bundled
        {
          src: 'style/js/bootstrap.bundle.min.js',
          dest: '.'
        },
        {
          src: 'style/js/muuri.min.js',
          dest: '.'
        },
        // Copy Embla Carousel (Phase 8 - replaced Revolution Slider)
        {
          src: 'style/js/embla-carousel.umd.js',
          dest: '.'
        },
        {
          src: 'style/js/embla-carousel-autoplay.umd.js',
          dest: '.'
        },
        // Copy GLightbox (Phase 8 - replaced LightGallery)
        {
          src: 'style/js/glightbox.min.js',
          dest: '.'
        },
        // Copy custom JS (custom-plugins.js was removed when the quote slider moved
        // from Swiper to the already-loaded Embla — see custom-scripts.js)
        {
          src: 'style/js/custom-scripts.js',
          dest: '.'
        },
        // Note: CSS (style/style.css, style/css/*) is bundled & purged by Vite/PostCSS
        // into dist/assets/style-[hash].css — no static copy needed.
        // Note: images-optimized/ files referenced by built HTML (lightbox links,
        // data-image-src backgrounds, OG/JSON-LD) are copied selectively by
        // copyReferencedOptimizedImages() above; <picture>/<img> assets are already
        // fingerprinted into dist/assets/ by Vite.
        // Copy other static files
        {
          src: 'robots.txt',
          dest: '.'
        },
        // llms.txt for AI discoverability
        {
          src: 'llms.txt',
          dest: '.'
        },
        // Note: sitemap.xml is generated by postbuild script
      ]
    }),
    copyReferencedOptimizedImages(),
  ],

  // Dev server configuration
  server: {
    open: true, // Open browser on start
    port: 3000,
  },
})
