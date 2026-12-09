// Build the OID4Pay CDN bundle.
//
// Produces:
//   dist/loader.esm.js          ES module bundle for modern <script type="module">
//   dist/loader.umd.js          UMD bundle for one-line <script src="..."> use
//                               (this is the file shipped at
//                                cdn.oid4pay.com/oid4ac-merchant/v1/loader.js).
//   dist/loader.umd.js.sri      Subresource Integrity manifest the merchant
//                               can pin with `integrity="sha384-..."`.
//   dist/loader.esm.js.sri      SRI manifest for the ESM build.
//
// Both bundles are minified and ship without source maps (a map would
// inline every bundled source). esbuild inlines @noble/post-quantum (the ML-DSA-65 verifier), so the bundle
// needs nothing from the page but the Web Crypto digest.

import { build } from "esbuild";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, resolve, basename } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, "..");

await mkdir(resolve(root, "dist"), { recursive: true });

// ESM bundle for modern browsers.
await build({
  entryPoints: [resolve(root, "src/index.js")],
  bundle: true,
  format: "esm",
  target: ["es2022"],
  platform: "browser",
  outfile: resolve(root, "dist/loader.esm.js"),
  minify: true,
  legalComments: "linked",
});

// UMD bundle. esbuild does not emit UMD directly; we wrap an IIFE
// build into a UMD shell that exposes the module under
// ``globalThis.OID4Pay`` and, when present, declares an AMD module.
const iifeResult = await build({
  entryPoints: [resolve(root, "src/index.js")],
  bundle: true,
  format: "iife",
  globalName: "_OID4Pay_module",
  target: ["es2022"],
  platform: "browser",
  outfile: resolve(root, "dist/loader.umd.js"),
  minify: true,
  legalComments: "linked",
  banner: {
    js:
      "(function(root, factory) { if (typeof define === 'function' && define.amd) { define(['exports'], factory); } else if (typeof module === 'object' && module.exports) { factory(module.exports); } else { factory(root.OID4Pay = root.OID4Pay || {}); } }(typeof self !== 'undefined' ? self : this, function(exports) {",
  },
  footer: {
    js:
      "if (typeof _OID4Pay_module !== 'undefined') { Object.assign(exports, _OID4Pay_module); } }));",
  },
});

if (iifeResult.errors.length > 0) {
  console.error(iifeResult.errors);
  process.exit(1);
}

// Emit Subresource Integrity manifests next to each bundle. Merchants
// pin against the SHA-384 digest so a corrupted edge cache cannot
// silently substitute a hostile bundle (W3C Subresource Integrity).
//
// The manifest is plain text: a single ``sha384-<base64>`` line. We
// also write a JSON sibling for tooling that wants the SRI digest
// programmatically.
async function writeSriManifest(bundlePath) {
  const bytes = await readFile(bundlePath);
  const digest = createHash("sha384").update(bytes).digest("base64");
  const integrity = `sha384-${digest}`;
  const manifestPath = `${bundlePath}.sri`;
  await writeFile(manifestPath, `${integrity}\n`, "utf-8");
  const jsonPath = `${bundlePath}.sri.json`;
  await writeFile(
    jsonPath,
    `${JSON.stringify(
      {
        bundle: basename(bundlePath),
        algorithm: "sha384",
        integrity,
        bytes: bytes.length,
      },
      null,
      2,
    )}\n`,
    "utf-8",
  );
  return integrity;
}

const umdSri = await writeSriManifest(resolve(root, "dist/loader.umd.js"));
const esmSri = await writeSriManifest(resolve(root, "dist/loader.esm.js"));

// Ship a hand-written .d.ts so TypeScript consumers importing the
// ESM bundle pick up the window-bound globals + the
// `oid4pay:metric` CustomEvent shape.
await copyFile(
  resolve(root, "src/index.d.ts"),
  resolve(root, "dist/loader.esm.d.ts"),
);
await copyFile(
  resolve(root, "src/index.d.ts"),
  resolve(root, "dist/loader.umd.d.ts"),
);

// eslint-disable-next-line no-console
console.log("OK build emitted dist/loader.{esm,umd}.js");
// eslint-disable-next-line no-console
console.log(`OK SRI loader.umd.js: ${umdSri}`);
// eslint-disable-next-line no-console
console.log(`OK SRI loader.esm.js: ${esmSri}`);
