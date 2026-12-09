#!/usr/bin/env node
// Tailwind v4's theme layer defines custom properties with some of the same
// names as these tokens (--radius-lg, --leading-tight, ...). Token values are
// unlayered, so they win over Tailwind's. That keeps a Tailwind app on the
// token look, but it also means a token edit can move radii or line heights in
// such an app by accident. This guard freezes every colliding name and value: a
// changed value or a new collision fails until the snapshot is updated on
// purpose.
//
// The Tailwind theme is found by resolving `tailwindcss/theme.css` from the
// current directory, or from the path given.
//
//   node scripts/check-tw-collisions.mjs [path/to/tailwindcss/theme.css] [--update]
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const css = join(here, '..', 'css');
const snapshotPath = join(here, 'tw-collisions.snapshot.json');
const args = process.argv.slice(2);
const update = args.includes('--update');

function findTheme() {
  const given = args.find((a) => a.endsWith('theme.css'));
  if (given) return resolve(given);
  try {
    return createRequire(join(process.cwd(), 'noop.js')).resolve('tailwindcss/theme.css');
  } catch {
    return null;
  }
}

const themePath = findTheme();
if (!themePath) {
  console.error('tailwindcss/theme.css not found: install tailwindcss or pass the path');
  process.exit(2);
}

const decl = (source) => {
  const out = {};
  for (const m of source.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].replace(/\s+/g, ' ').trim();
  return out;
};
const tokens = {
  ...decl(readFileSync(join(css, 'primitives.css'), 'utf8')),
  ...decl(readFileSync(join(css, 'semantic.css'), 'utf8')),
};
const tailwind = decl(readFileSync(themePath, 'utf8'));

const collisions = {};
for (const name of Object.keys(tokens).sort()) {
  if (name in tailwind) collisions[name] = tokens[name];
}

if (update) {
  writeFileSync(snapshotPath, `${JSON.stringify(collisions, null, 2)}\n`);
  console.log(`snapshot written: ${Object.keys(collisions).length} colliding names`);
  process.exit(0);
}

const frozen = JSON.parse(readFileSync(snapshotPath, 'utf8'));
const problems = [];
for (const [name, value] of Object.entries(collisions)) {
  if (!(name in frozen)) problems.push(`new collision with Tailwind: ${name}: ${value}`);
  else if (frozen[name] !== value) problems.push(`${name} changed: "${frozen[name]}" -> "${value}" (moves Tailwind consumers)`);
}
for (const name of Object.keys(frozen)) {
  if (!(name in collisions)) problems.push(`frozen collision no longer present: ${name}`);
}
if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`OK: ${Object.keys(collisions).length} colliding names unchanged`);
