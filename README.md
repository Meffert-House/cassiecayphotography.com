# Cassie Cay Photography

The public website for [cassiecayphotography.com](https://cassiecayphotography.com), the portfolio of Cassie Cay
Photography (Cassie Meffert), a Madison, Wisconsin photographer who specializes in family, newborn, senior,
milestone and couples photography. Visitors are mostly Madison-area families who arrive by referral; they look at
the photos, read about the services and send a message through the contact form. Cassie edits text and adds photos
herself through GitHub (see [EDITING-GUIDE.md](EDITING-GUIDE.md)); Mitchell Meffert maintains the code and the AWS
setup.

**Status:** active. The site is a single static page served from AWS (S3 behind CloudFront, DNS in Route 53) in a
personal AWS account (241654197557, us-east-1). A push to `main` builds, checks and publishes it (pushes that only
touch infrastructure, new photos or this README are skipped; see Tests and CI).

## How it works

- **Language and tools:** plain HTML, CSS and JavaScript, built with [Vite](https://vite.dev) 8 on Node.js 22 or
  later (`engines` in `package.json`; CI uses Node 22). Bootstrap 5.3, Embla Carousel, GLightbox and Muuri are
  loaded as separate script files, not bundled. Image processing uses `sharp`.
- **Infrastructure:** AWS CDK v2 in TypeScript (`infrastructure/`), plus one small Node.js 24 Lambda for the contact
  form.

```
 Cassie (GitHub web editor / her Mac)        Developer
            \                                   /
             v                                 v
        GitHub: Meffert-House/cassiecayphotography.com  (main)
             |                         |
   new photos in new-photos/     any other push to main
             |                         |
   "Process New Photos" workflow       |
   (resize, inject HTML, commit) ----->|
                                       v
                       "Deploy to AWS" workflow
                 test -> validate -> vite build -> check dist/
                                       |
                                       v  (GitHub OIDC role, no stored AWS keys)
               S3 bucket cassiecayphotography.com-site-content
                                       |
                                       v
                 CloudFront (HTTPS, www -> apex redirect, 404 page)
                                       |
                                       v
                                    Visitor
                                       |
                        contact form POST (with reCAPTCHA token)
                                       v
             Lambda "cassiecayphotography-website-contact-form"
              -> Google reCAPTCHA Enterprise check -> SES email to Cassie
```

### Main files and folders

| Path | What it is |
|------|------------|
| `index.html` | The whole site: hero slider, portfolio, services, about, contact. No routing or templates. |
| `404.html` | The only other page; CloudFront serves it for missing paths. |
| `style/style.css`, `style/css/` | Site and component stylesheets, including the colour theme `style/css/color/oasis.css`. All are bundled into one CSS file at build time. |
| `style/js/` | Vendor scripts (Bootstrap, Embla, GLightbox, Muuri) and `custom-scripts.js`, the only site-specific script. |
| `style/type/` | Self-hosted fonts and icon fonts. One more font stylesheet loads from Adobe Fonts (`use.typekit.net`). |
| `images/` | Original photos. Never deployed directly. |
| `images-optimized/` | AVIF, WebP and JPEG variants generated from `images/` (committed so CI has them). |
| `new-photos/{hero,portfolio,services}/` | Drop zone for new photos; a workflow processes them (see below). |
| `scripts/` | Build, validation and photo-intake scripts, and their unit tests (`*.test.js`). |
| `vite.config.js` | Build config: two page inputs, vendor JS kept external, static-file copying, script cache-busting, copying only the optimized images the built HTML still references. |
| `postcss.config.js` | PurgeCSS (with a safelist), autoprefixer and cssnano for the CSS bundle. |
| `infrastructure/` | CDK app with three stacks (see Deploy). |
| `infrastructure/lambda/contact-form/index.js` | Contact form handler. |
| `.github/workflows/` | CI and automation (see Tests and CI). |
| `.husky/pre-commit` | Runs `npm run validate:staged` before each local commit. |
| `PRODUCT.md`, `DESIGN.md`, `DESIGN.json` | Brand strategy and the visual design system. Read before any visual change. |
| `EDITING-GUIDE.md` | Plain-language guide for Cassie: editing text, adding and removing photos. |
| `GOOGLE-BUSINESS-PROFILE.md` | Setup notes for the Google Business Profile listing. |
| `CLAUDE.md`, `.claude/` | Instructions and settings for Claude Code agents working in this repo. |
| `robots.txt`, `llms.txt` | Crawler files, deployed as-is. |

## Setup

Prerequisites: Node.js 22 or later and npm. Nothing else is needed to work on the site itself.

```bash
npm ci            # install exactly what package-lock.json pins (also installs the husky pre-commit hook)
npm run dev       # dev server on http://localhost:3000
npm run build     # full production build into dist/
npm run preview   # serve the built dist/ locally
```

`npm run build` runs three stages: `prebuild` creates any missing variants in `images-optimized/` from `images/`
(`scripts/optimize-images.js`; slow when many photos are new), `vite build` writes `dist/`, and `postbuild`
generates the sitemaps and then runs `validate:dist`, which fails the build if a built page points at a file the
build did not produce.

The contact form does not work from `localhost`: the Lambda's CORS setting only lets browsers on
`https://cassiecayphotography.com` and `https://www.cassiecayphotography.com` call it. Test it on the live site.

## Config and secrets

The site needs no local configuration or `.env` file. Settings that do exist, and where they come from:

| Setting | Where it lives |
|---------|----------------|
| AWS account, region, domain, stack names | `infrastructure/bin/infrastructure.ts`. The account id, bucket name and deploy role are also written out in `.github/workflows/deploy.yml`. |
| Contact form email addresses, reCAPTCHA project id and site key, score threshold | Lambda environment variables set in `infrastructure/lib/contact-form-stack.ts` (none of these are secret). The reCAPTCHA site key is also in the contact form script in `index.html`; change both together. |
| reCAPTCHA Enterprise API key | AWS Secrets Manager, secret name `cassiecayphotography-website/recaptcha-api-key`. Created by hand; CDK only imports it. |
| Contact form endpoint (Lambda Function URL) | Hard-coded in the contact form script in `index.html`. It changes only if the contact form stack is recreated. |
| Google Analytics 4 measurement id `G-TQDYZMGR2H` | Inline in `index.html` (public by design). Property details are in `CLAUDE.md`. |
| AWS access from CI | GitHub OIDC; role `CassiePhotoGitHubActionsDeploymentRole` (defined in `infrastructure/lib/github-oidc-stack.ts`). No AWS keys are stored in GitHub. |
| `CLAUDE_CODE_OAUTH_TOKEN` | GitHub Actions repository secret, used by the Claude workflows. |
| `ADD_TO_PROJECT_PAT` | GitHub Actions repository secret, used to add new issues to a GitHub project board. |
| AWS access from a developer machine | An AWS CLI profile for account 241654197557 (the maintainer's is named `personal`). Only needed for CDK work. |

## Tests and CI

Run these before opening a pull request (the same steps CI runs):

```bash
npm ci && npm test && npm run build && npm run validate:html && npm run validate:refs
```

| Command | What it checks |
|---------|----------------|
| `npm test` | Node's built-in test runner over `scripts/*.test.js`: dist reference checking, sitemap generation, the contact form Lambda, and the photo-intake script. |
| `npm run validate:html` | `index.html` structure with html-validate (duplicate ids, malformed attributes). |
| `npm run validate:refs` | Images and internal links in the source `index.html` point at files that exist. |
| `npm run validate:dist` | Every script, stylesheet, image, page link and `#section` link in the built pages resolves inside `dist/`. Runs automatically after every build. |
| `npm run validate:images` | Warns about oversized images. Never fails. |
| `npm run validate:staged` | HTML and reference checks with plain-language errors; the pre-commit hook. |

Workflows in `.github/workflows/`:

| Workflow | Runs on | What it does |
|----------|---------|--------------|
| `deploy.yml` ("Deploy to AWS") | Push to `main` (except changes only to `infrastructure/`, `new-photos/`, `README.md`, `.github/dependabot.yml` or `.planning/`), or manual dispatch | Tests, validates and builds, runs Lighthouse (report only), then syncs `dist/` to S3, sets cache headers and invalidates CloudFront. Emails the maintainer through SES if it fails. One deploy at a time. |
| `process-images.yml` ("Process New Photos") | Push to `main` that adds files under `new-photos/` | Moves the photos into `images/`, generates optimized variants, adds portfolio photos to the gallery in `index.html` (hero and service photos only get a commented-out snippet; see Gotchas), validates, commits, then dispatches the deploy. |
| `dependabot-auto-merge.yml` | Dependabot pull requests | Runs the full test and build; merges patch and minor updates of the site's own npm packages and of the GitHub Actions, then dispatches a deploy. Major updates, 0.x minor updates and `infrastructure/` updates wait for a person. |
| `claude.yml` | New issues, comments, `@claude` mentions, Claude review comments | Claude Code works on new issues (opens a pull request or asks questions), answers comments, and fixes its own review feedback for up to 3 rounds. |
| `claude-code-review.yml` | Pull requests (not Dependabot) | Advisory Claude code review. A used-up subscription quota is a warning, not a failure. |
| `auto-merge.yml` | After the Claude review, or when a review is submitted | Merges a pull request opened by Claude only after a real person approves it and all checks pass, then dispatches the deploy. |
| `add-to-project.yml` | New, reopened or transferred issues | Adds the issue to the maintainer's GitHub project board. |

Dependabot (`.github/dependabot.yml`) checks the site's npm packages, the `infrastructure/` npm packages and the
GitHub Actions monthly, waits 7 days after a release, and groups only minor and patch updates.

## Deploy and release

**The site:** merge or push to `main`. `deploy.yml` builds and publishes it; nothing is deployed by hand. Merges done
by a workflow (Dependabot, Claude, photo processing) dispatch the deploy themselves, because GitHub does not start
workflows from pushes made with the workflow token.

**Infrastructure** (`infrastructure/`) is deployed by hand with the CDK and never from CI. Review the change first
with `npx cdk diff`, then deploy from `infrastructure/` with an AWS profile for the account. `infrastructure/` has no
lock file, so `npm install` there picks up the newest versions its ranges allow; `cdk.json` type-checks the app
before every synth.

```bash
cd infrastructure
npm install
npx cdk diff
npx cdk deploy --all
```

The three stacks are `CassiePhotoGitHubOidcStack` (the GitHub Actions deploy role; it uses the account's existing
GitHub OIDC provider rather than creating one),
`CassiePhotoStaticSiteStack` (S3 bucket, CloudFront with security headers and a www/`index.html` redirect function,
ACM certificate, Route 53 records) and `CassiePhotoContactFormStack` (the contact form Lambda and its Function URL). Three things must already exist in the
account before a fresh deploy: the GitHub OIDC provider (`token.actions.githubusercontent.com`), the Route 53
hosted zone for `cassiecayphotography.com` (the site stack looks it up rather than creating it), and the Secrets
Manager secret `cassiecayphotography-website/recaptcha-api-key`. Sending email also depends on SES being set up for
`no-reply@cassiecayphotography.com`, which is not in the CDK code.

## Gotchas and history

- **Unused CSS is removed at build time.** PurgeCSS keeps only classes it finds in `index.html`, `404.html` or
  `style/js/`, plus the safelist in `postcss.config.js`. A class that is only added by JavaScript at runtime must be
  added to the safelist or it silently disappears in production (added 2026-06-12).
- **Check the built output, not just the source.** A `vite-plugin-static-copy` 3 -> 4 upgrade, merged unreviewed
  inside a grouped Dependabot pull request, nested `style/js/` twice in `dist/` and broke every script on the live
  site (carousel, lightbox, gallery); it was fixed on 2026-05-28. Since then the static-copy `dest` values are `'.'` (see the comment
  in `vite.config.js`), `validate:dist` runs after every build, and Dependabot opens major updates on their own.
- **Cassie's edits go straight to `main`.** She edits through GitHub's web editor, and her Mac also pushes saved edits
  to `main` (the family-git-sync job, which lives in the MeffertHouse-Infrastructure repo). The deploy checks are the
  only gate before those go live, so keep them strict.
- **Don't hand-edit `images/` or `images-optimized/` for new photos.** Put photos in `new-photos/` and let the
  workflow process them. Only portfolio photos (in `new-photos/portfolio/`, or loose in `new-photos/`) go live
  automatically. Hero and service photos are processed, but their HTML is added as a commented-out snippet just
  before `</body>` in `index.html`; someone has to move it into place and uncomment it (`EDITING-GUIDE.md` explains
  how). Service photos are first cropped to a 500x500 square.
- **Photo variants are only created when missing.** `scripts/optimize-images.js` makes AVIF, WebP and JPEG copies
  at full size and at 1800, 1200 and 800 pixels wide (never wider than the original), and skips any variant file that
  already exists. If you replace a photo in `images/` under the same file name, its old variants stay; use a new file
  name instead (published variant files are also cached by browsers for a year).
- **The S3 bucket holds files the repo does not.** The deploy's `s3 sync --delete` excludes `ClientPhotos/*` so it
  does not wipe that folder (2026-01-23). Keep the exclusion when editing the deploy.
- **Cache headers.** The S3 sync marks everything as cacheable for a year, then resets HTML, sitemaps, `robots.txt`,
  `llms.txt` and every script in `style/js/` to short lifetimes (2026-06-11). `custom-scripts.js` also gets a content
  hash in its URL at build time, so browsers fetch a changed version straight away.
- **The deploy role trusts only two GitHub identities:** the `production` environment and the `main` branch. The
  Claude workflows deliberately lack permission to request AWS credentials.
- **The Lambda caps concurrent runs at 5** to limit cost if the form is abused.
- The site started on 2021-04-26 as a hand-maintained template site. The CDK stacks and GitHub Actions deploy were
  added on 2025-12-25 and the Vite build on 2026-01-20.

## Where to read more

- [EDITING-GUIDE.md](EDITING-GUIDE.md): how Cassie edits text and adds or removes photos.
- [PRODUCT.md](PRODUCT.md) and [DESIGN.md](DESIGN.md): audience, brand and visual design system.
- [CLAUDE.md](CLAUDE.md): build architecture notes and analytics details.
- [GOOGLE-BUSINESS-PROFILE.md](GOOGLE-BUSINESS-PROFILE.md): Google Business Profile setup.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- Comments at the top of each file in `scripts/` and `.github/workflows/` explain the reasons behind each step.
