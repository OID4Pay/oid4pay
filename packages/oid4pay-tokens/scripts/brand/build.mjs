#!/usr/bin/env node
// Builds every brand asset from brand/mark.js and the vendored Bricolage
// Grotesque display font: SVG marks and lockups (wordmark outlined, no live
// text), favicon set, web manifest and the Open Graph images. Rasters use
// ImageMagick and fontTools; the OG images use headless Firefox, a directory of
// photographs (one <name>.jpg per page, see OG_PAGES) and a Geist Mono 500 woff2
// file. Pass --sync <dir> (repeatable) to copy the web assets, the Open Graph
// images and the SVG marks into each <dir>.
//
//   node scripts/brand/build.mjs [--sync <dir>]... [--skip-og]
//     [--photos <dir>] [--mono-font <file.woff2>]
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, copyFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { COLORS, markSvg, markSmallSvg, faviconSvg } from '../../brand/mark.js';

const here = dirname(fileURLToPath(import.meta.url));
const pkg = resolve(here, '..', '..');
const out = join(pkg, 'brand');
const args = process.argv.slice(2);
const flagValues = (flag) => args.flatMap((a, i) => (a === flag && args[i + 1] ? [resolve(args[i + 1])] : []));
const syncDirs = flagValues('--sync');
const photosDir = flagValues('--photos')[0] ?? resolve('photography');
const monoFont = flagValues('--mono-font')[0];
const skipOg = args.includes('--skip-og');

const write = (name, body) => writeFileSync(join(out, name), body.endsWith('\n') ? body : `${body}\n`);
const run = (cmd, argv) => execFileSync(cmd, argv, { stdio: ['ignore', 'pipe', 'inherit'], timeout: 120000 });
const round = (d) => d.replace(/-?\d+\.\d+/g, (n) => String(Math.round(Number(n) * 100) / 100));

// ---- SVG marks -------------------------------------------------------------
write('mark-on-brand.svg', markSvg({ frame: COLORS.white, dot: COLORS.sun, title: 'OID4Pay' }));
write('mark-on-light.svg', markSvg({ frame: COLORS.ink, dot: COLORS.cobalt, title: 'OID4Pay' }));
write('mark-mono.svg', markSvg({ frame: COLORS.ink, dot: COLORS.ink, title: 'OID4Pay' }));
write('mark-small.svg', markSmallSvg());
write('favicon.svg', faviconSvg());

// ---- Lockup with outlined wordmark ------------------------------------------
const fontFile = join(pkg, 'fonts', 'bricolage-grotesque-latin-wght-display.woff2');
const glyphData = JSON.parse(
  run('python3', [join(here, 'lockup_paths.py'), fontFile, 'OID4Pay']).toString(),
);
function lockup({ frame, text, dot }) {
  const fs = 21;
  const s = fs / glyphData.upm;
  const baseline = 12 + (glyphData.capHeight * s) / 2;
  let x = 32;
  const parts = glyphData.glyphs.map((g) => {
    const d = round(g.d);
    const el = `<path transform="translate(${x.toFixed(2)} ${baseline.toFixed(2)}) scale(${s} ${-s})" d="${d}" fill="${text}"/>`;
    x += g.adv * s - 0.35;
    return el;
  });
  const width = Math.ceil(x + 1);
  const mark = markSvg({ frame, dot }).replace(/^<svg[^>]*>|<\/svg>$/g, '');
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} 24" fill="none" role="img" aria-label="OID4Pay">` +
    `<title>OID4Pay</title>${mark}${parts.join('')}</svg>`
  );
}
write('lockup-on-brand.svg', lockup({ frame: COLORS.white, text: COLORS.white, dot: COLORS.sun }));
write('lockup-on-light.svg', lockup({ frame: COLORS.ink, text: COLORS.ink, dot: COLORS.cobalt }));

// ---- Rasters -----------------------------------------------------------------
const magick = (argv) => run('magick', argv);
const png = (svg, file, size, { background = 'none', pad = 0 } = {}) => {
  const inner = Math.round(size * (1 - pad * 2));
  magick([
    '-background', background, '-density', '1200', join(out, svg),
    '-resize', `${inner}x${inner}`, '-gravity', 'center', '-extent', `${size}x${size}`,
    join(out, file),
  ]);
};
// favicon.svg is already a cobalt rounded square; the app icons pad it.
png('favicon.svg', 'favicon-32.png', 32);
png('favicon.svg', 'favicon-48.png', 48);
png('favicon.svg', 'favicon-16.png', 16);
png('favicon.svg', 'icon-192.png', 192);
png('favicon.svg', 'icon-512.png', 512);
png('favicon.svg', 'apple-touch-icon.png', 180, { background: COLORS.cobalt, pad: 0.06 });
png('favicon.svg', 'icon-maskable-512.png', 512, { background: COLORS.cobalt, pad: 0.16 });
magick([join(out, 'favicon-16.png'), join(out, 'favicon-32.png'), join(out, 'favicon-48.png'), join(out, 'favicon.ico')]);
rmSync(join(out, 'favicon-16.png'));
rmSync(join(out, 'favicon-48.png'));

write(
  'site.webmanifest',
  JSON.stringify(
    {
      name: 'OID4Pay',
      short_name: 'OID4Pay',
      description: 'The trust layer for agent payments.',
      start_url: '/',
      display: 'browser',
      background_color: COLORS.cobalt,
      theme_color: COLORS.cobalt,
      icons: [
        { src: '/icon-192.png', sizes: '192x192', type: 'image/png' },
        { src: '/icon-512.png', sizes: '512x512', type: 'image/png' },
        { src: '/icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
      ],
    },
    null,
    2,
  ),
);

// ---- Open Graph images ----------------------------------------------------------
// `quiet` sets context in a muted tone; `title` is the bright promise; `mark`
// is the word that gets the yellow highlighter; `photo` is the name of a
// photograph (<name>.jpg) in the --photos directory.
export const OG_PAGES = [
  { slug: 'default', eyebrow: 'Authorisation and proof for agent payments', quiet: 'Let AI agents pay.', title: 'Only what a human signed for.', mark: 'human', photo: 'kitchen-phone', focal: '62% 40%' },
  { slug: 'how-it-works', eyebrow: 'How it works', quiet: 'A human approves.', title: 'The merchant checks before the charge.', mark: 'checks', photo: 'signing-desk', focal: '40% 55%' },
  { slug: 'payment-providers', eyebrow: 'For payment providers', title: 'Accept agent payments with proof of approval.', mark: 'proof', photo: 'bookshop-owner', focal: '55% 45%' },
  { slug: 'developers', eyebrow: 'For developers', title: 'Check a mandate in five minutes.', mark: 'five', photo: 'dev-pair', focal: '60% 45%' },
  { slug: 'trust', eyebrow: 'Trust', title: 'What OID4Pay is, and what it is not.', mark: 'not', photo: 'ceramics-owner', focal: '45% 45%' },
];

function ogHtml({ eyebrow, quiet, title, mark, photo, focal }, fonts) {
  const size = (quiet ? quiet.length + title.length : title.length) > 50 ? 60 : 70;
  const marked = title.replace(mark, `<mark>${mark}</mark>`);
  const photoFile = join(photosDir, `${photo}.jpg`);
  return `<!doctype html><meta charset="utf-8"><style>
@font-face{font-family:B;font-weight:600 800;src:url('file://${fonts.display}')}
@font-face{font-family:S;font-weight:400 700;src:url('file://${fonts.text}')}
@font-face{font-family:M;font-weight:500;src:url('file://${fonts.mono}')}
*{box-sizing:border-box;margin:0}
html,body{width:1200px;height:630px;background:${COLORS.cobalt};color:#fff;font-family:S,sans-serif;overflow:hidden}
.glow{position:absolute;inset:0;background:radial-gradient(60% 90% at 84% 16%,rgba(255,255,255,.18),transparent 62%),radial-gradient(40% 55% at 6% 100%,rgba(255,216,77,.16),transparent 70%)}
.logo{position:absolute;left:72px;top:56px;height:36px}
.eyebrow{position:absolute;left:72px;top:150px;padding:10px 16px;border-radius:999px;background:rgba(255,255,255,.16);font:500 17px M,monospace;letter-spacing:.08em;text-transform:uppercase}
.eyebrow:before{content:"";display:inline-block;width:9px;height:9px;margin-right:10px;border-radius:50%;background:${COLORS.sun}}
h1{position:absolute;left:72px;top:212px;width:600px;font:800 ${size}px/.98 B,sans-serif;letter-spacing:-.028em}
h1 span{display:block}.q{color:#c3ccff}
h1 mark{display:inline-block;padding:0 .14em .06em;margin:0 -.03em;border-radius:.2em;background:${COLORS.sun};color:${COLORS.ink};transform:rotate(-1.8deg)}
.host{position:absolute;left:72px;bottom:54px;font:500 17px M,monospace;letter-spacing:.08em;color:#c3ccff}
.arch{position:absolute;right:92px;top:62px;width:340px;height:454px;border-radius:999px 999px 28px 28px;overflow:hidden;box-shadow:0 40px 60px -30px rgba(7,10,60,.7)}
.arch img{width:100%;height:100%;object-fit:cover;object-position:${focal}}
.card{position:absolute;right:300px;top:330px;width:268px;padding:18px 20px 16px;border-radius:22px;background:#fff;color:${COLORS.ink};transform:rotate(-3deg);box-shadow:0 30px 50px -22px rgba(7,10,60,.65)}
.card .l{font:500 11px M,monospace;letter-spacing:.08em;text-transform:uppercase;color:#5b6490}
.card .a{margin-top:10px;font:800 36px/1 B,sans-serif;letter-spacing:-.03em}
.card .s{margin-top:6px;font-size:13px;line-height:1.35;color:#3b4372}
.card .r{display:flex;gap:8px;margin-top:14px}
.card .r span{flex:1;height:36px;line-height:32px;text-align:center;border:2px solid #e9e2d0;border-radius:999px;font-weight:700;font-size:13px}
.card .r .go{background:${COLORS.cobalt};border-color:${COLORS.cobalt};color:#fff}
.stamp{position:absolute;right:62px;top:452px;padding:12px 18px;border-radius:999px;background:${COLORS.sun};color:${COLORS.ink};font:800 18px B,sans-serif;transform:rotate(4deg);box-shadow:0 16px 30px -14px rgba(7,10,60,.6)}
</style><div class="glow"></div>
<img class="logo" src="file://${join(out, 'lockup-on-brand.svg')}">
<div class="eyebrow">${eyebrow}</div><h1>${quiet ? `<span class="q">${quiet}</span>` : ''}<span>${marked}</span></h1><div class="host">OID4PAY.COM</div>
<div class="arch"><img src="file://${photoFile}"></div>
<div class="card"><div class="l">Approval request</div><div class="a">EUR 50.00</div><div class="s">at shop.example, Standard Starter Set, until 18:00</div><div class="r"><span>Decline</span><span class="go">Approve</span></div></div>
<div class="stamp">&#10003; Accepted</div>`;
}

if (!skipOg) {
  const fonts = {
    display: fontFile,
    text: join(pkg, 'fonts', 'instrument-sans-latin-wght-normal.woff2'),
    mono: monoFont,
  };
  if (!fonts.mono || !existsSync(fonts.mono)) throw new Error('pass --mono-font <geist-mono-latin-500-normal.woff2>');
  if (!existsSync(photosDir)) throw new Error(`photographs not found: pass --photos <dir> (looked in ${photosDir})`);
  mkdirSync(join(out, 'og'), { recursive: true });
  const tmp = join('/tmp', 'oid4pay-og');
  const profile = join(tmp, 'profile');
  mkdirSync(profile, { recursive: true });
  for (const page of OG_PAGES) {
    const html = join(tmp, `${page.slug}.html`);
    writeFileSync(html, ogHtml(page, fonts));
    run('firefox', [
      '--headless', '--no-remote', '--profile', profile,
      '--screenshot', join(out, 'og', `${page.slug}.png`), '--window-size=1200,630', `file://${html}`,
    ]);
  }
}

// ---- Sync into the apps ------------------------------------------------------------
const webAssets = ['favicon.svg', 'favicon.ico', 'favicon-32.png', 'apple-touch-icon.png', 'icon-192.png', 'icon-512.png', 'icon-maskable-512.png', 'site.webmanifest'];
for (const dest of syncDirs) {
  mkdirSync(join(dest, 'brand', 'og'), { recursive: true });
  for (const f of webAssets) copyFileSync(join(out, f), join(dest, f));
  for (const p of OG_PAGES) {
    const src = join(out, 'og', `${p.slug}.png`);
    if (existsSync(src)) copyFileSync(src, join(dest, 'brand', 'og', `${p.slug}.png`));
  }
  for (const f of ['mark-on-brand.svg', 'mark-on-light.svg', 'lockup-on-brand.svg', 'lockup-on-light.svg']) {
    copyFileSync(join(out, f), join(dest, 'brand', f));
  }
  console.log(`synced assets into ${dest}`);
}
console.log('brand assets built');
