#!/usr/bin/env node
// Resolves the token CSS (through var() chains) and checks every foreground and
// background pair that ships: both themes, the marketing grounds (cream, white,
// cobalt, ink) and the state tags and state text.
// Text pairs need 4.5:1 (3:1 for large text); UI and graphic pairs need 3:1.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const css = join(dirname(fileURLToPath(import.meta.url)), '..', 'css');
const read = (f) => readFileSync(join(css, f), 'utf8');

function declarations(source, selectorRe) {
  const out = {};
  const blocks = source.matchAll(/([^{}]+)\{([^{}]*)\}/g);
  for (const [, selector, body] of blocks) {
    if (!selectorRe.test(selector)) continue;
    for (const m of body.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  }
  return out;
}

const primitives = declarations(read('primitives.css'), /:root/);
const light = { ...primitives, ...declarations(read('semantic.css'), /:root/) };
const dark = { ...light, ...declarations(read('dark-class.css'), /\.dark/) };
// The marketing grounds: the default (cream and white) and the two band grounds.
const brandCss = read('theme-brand.css');
const mkLight = { ...light, ...declarations(brandCss, /:root/) };
const mkBrand = { ...mkLight, ...declarations(brandCss, /\.op-on-brand/) };
const mkInk = { ...mkBrand, ...declarations(brandCss, /\.op-on-ink\s*$/) };

function resolve(map, name, depth = 0) {
  let v = map[name];
  if (v === undefined) throw new Error(`unknown token ${name}`);
  if (depth > 8) throw new Error(`token cycle at ${name}`);
  const ref = v.match(/^var\((--[\w-]+)\)$/);
  return ref ? resolve(map, ref[1], depth + 1) : v;
}

function hslToRgb(triple) {
  const [h, s, l] = triple.match(/[\d.]+/g).map(Number);
  const S = s / 100;
  const L = l / 100;
  const a = S * Math.min(L, 1 - L);
  const f = (n) => {
    const k = (n + h / 30) % 12;
    return L - a * Math.max(-1, Math.min(k - 3, 9 - k, 1));
  };
  return [f(0), f(8), f(4)];
}

const lum = ([r, g, b]) => {
  const c = (x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
  return 0.2126 * c(r) + 0.7152 * c(g) + 0.0722 * c(b);
};

function ratio(map, fg, bg) {
  const a = lum(hslToRgb(resolve(map, fg)));
  const b = lum(hslToRgb(resolve(map, bg)));
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

const TEXT = 4.5;
const UI = 3;
const pairs = (map, name) => {
  const list = [
    ['--foreground', '--background', TEXT],
    ['--card-foreground', '--card', TEXT],
    ['--muted-foreground', '--background', TEXT],
    ['--muted-foreground', '--muted', TEXT],
    ['--secondary-foreground', '--secondary', TEXT],
    ['--primary-foreground', '--primary', TEXT],
    ['--primary', '--background', TEXT],
    ['--accent-foreground', '--accent', TEXT],
    ['--destructive-foreground', '--destructive', TEXT],
    ['--destructive', '--background', TEXT],
    ['--success-foreground', '--success', TEXT],
    ['--success', '--background', TEXT],
    ['--warning-foreground', '--warning', TEXT],
    ['--info-foreground', '--info', TEXT],
    ['--info', '--background', TEXT],
    ['--input', '--background', UI],
    ['--ring', '--background', UI],
  ];
  return list.map(([fg, bg, min]) => ({ set: name, fg, bg, min, map }));
};

// Marketing, cream and white grounds: body text, the accent, state text and the
// white labels on state fills.
const mkLightPairs = [
  ['--mk-text-1', '--stage', TEXT],
  ['--mk-text-2', '--stage', TEXT],
  ['--mk-text-3', '--stage', TEXT],
  ['--mk-text-1', '--mk-surface', TEXT],
  ['--mk-text-2', '--mk-surface', TEXT],
  ['--mk-text-3', '--mk-surface', TEXT],
  ['--mk-text-3', '--mk-surface-2', TEXT],
  ['--mk-accent', '--stage', TEXT],
  ['--mk-accent', '--mk-surface', TEXT],
  ['--mk-accent-fg', '--mk-accent', TEXT],
  ['--mk-in', '--mk-surface', TEXT],
  ['--mk-in', '--stage', TEXT],
  ['--mk-in-fg', '--mk-in', TEXT],
  ['--mk-out', '--mk-surface', TEXT],
  ['--mk-out', '--mk-out-soft', TEXT],
  ['--mk-out-fg', '--mk-out', TEXT],
  ['--mk-pending', '--mk-surface', TEXT],
  ['--mk-pending', '--mk-pending-soft', TEXT],
  ['--mk-pending-fg', '--mk-pending-fill', TEXT],
  ['--mk-highlight-fg', '--mk-highlight', TEXT],
  ["--mk-idle", "--stage", UI],
  ['--mk-focus', '--stage', UI],
];
// Marketing, cobalt band: white and tinted text, the sun accent and its label,
// state colours on the band, ink on the state fills.
const mkBrandPairs = [
  ['--mk-text-1', '--band-brand', TEXT],
  ['--mk-text-2', '--band-brand', TEXT],
  ['--mk-text-3', '--band-brand', TEXT],
  ['--mk-text-1', '--band-deep', TEXT],
  ['--mk-text-2', '--band-deep', TEXT],
  ['--mk-accent', '--band-brand', TEXT],
  ['--mk-accent', '--band-deep', TEXT],
  ['--mk-accent-fg', '--mk-accent', TEXT],
  ['--mk-in', '--band-brand', TEXT],
  ['--mk-out', '--band-brand', TEXT],
  ['--mk-pending', '--band-brand', TEXT],
  ['--mk-in-fg', '--mk-in', TEXT],
  ['--mk-out-fg', '--mk-out', TEXT],
  ['--mk-focus', '--band-brand', UI],
];
// Marketing, ink band (footer, developers).
const mkInkPairs = [
  ['--mk-text-1', '--band-ink', TEXT],
  ['--mk-text-2', '--band-ink', TEXT],
  ['--mk-text-3', '--band-ink', TEXT],
  ['--mk-accent', '--band-ink', TEXT],
  ['--mk-accent-fg', '--mk-accent', TEXT],
];

const all = [
  ...pairs(light, 'light'),
  ...pairs(dark, 'dark'),
  ...mkLightPairs.map(([fg, bg, min]) => ({ set: 'cream', fg, bg, min, map: mkLight })),
  ...mkBrandPairs.map(([fg, bg, min]) => ({ set: 'cobalt', fg, bg, min, map: mkBrand })),
  ...mkInkPairs.map(([fg, bg, min]) => ({ set: 'ink', fg, bg, min, map: mkInk })),
];

let failed = 0;
for (const { set, fg, bg, min, map } of all) {
  const r = ratio(map, fg, bg);
  const ok = r >= min;
  if (!ok) failed += 1;
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${set.padEnd(6)} ${fg} on ${bg}: ${r.toFixed(2)} (need ${min})`);
}
if (failed) {
  console.error(`\n${failed} pair(s) below the contrast floor`);
  process.exit(1);
}
console.log(`\nAll ${all.length} pairs pass.`);
