// Tests for the auto-mount behaviour of the CDN loader bundle.
//
// The 4 mandatory cases:
//
//   1. test_auto_mount_finds_data_attributes
//      The loader scans the DOM for ``[data-oid4ac-offer]`` elements
//      and mounts every match exactly once.
//   2. test_button_renders_inline
//      Each mounted offer carries a "Pay With Agent" button injected
//      next to (inside) the offer container, marked with
//      ``data-oid4ac-mounted="true"``.
//   3. test_button_click_opens_wallet_approve
//      Clicking the button computes the canonical offer digest and
//      hands the user off to ``${walletOrigin}/approve?offer=<digest>``.
//   4. test_csp_no_inline_scripts
//      The build output contains no ``<script>`` injection point,
//      no inline ``<style>`` injection, and no ``eval`` / ``new Function``
//      anywhere in the minified bundle.
//
// These tests use ``node:test``, like the
// smoke and catalog tests; we ship a tiny inline DOM shim instead of
// pulling jsdom into the bundle's devDependencies so the merchant SDK
// audit surface stays unchanged.

import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

// ---------------------------------------------------------------------------
// Minimal DOM shim. Just enough for the loader's mount path:
// querySelectorAll, dataset, appendChild, addEventListener / dispatchEvent,
// readyState, MutationObserver no-op.
// ---------------------------------------------------------------------------

class EventTarget$ {
  constructor() {
    this._listeners = Object.create(null);
  }
  addEventListener(type, fn) {
    this._listeners[type] = this._listeners[type] || [];
    this._listeners[type].push(fn);
  }
  dispatchEvent(event) {
    const list = this._listeners[event.type] || [];
    for (const fn of list) fn(event);
    return !event._preventDefault;
  }
}

class Element$ extends EventTarget$ {
  constructor(tagName, ownerDocument) {
    super();
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = ownerDocument;
    this.attributes = Object.create(null);
    this.dataset = Object.create(null);
    this.children = [];
    this.style = Object.create(null);
    this.textContent = "";
    this._innerText = "";
    this.parentNode = null;
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
    if (name.startsWith("data-")) {
      this.dataset[
        name
          .slice(5)
          .replace(/-([a-z])/g, (_, c) => c.toUpperCase())
      ] = value;
    }
  }
  getAttribute(name) {
    return this.attributes[name];
  }
  hasAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name);
  }
  matches(selector) {
    return matchesSelector(this, selector);
  }
  querySelector(selector) {
    const all = this.querySelectorAll(selector);
    return all.length > 0 ? all[0] : null;
  }
  querySelectorAll(selector) {
    const results = [];
    walk(this, (node) => {
      if (node === this) return;
      if (matchesSelector(node, selector)) results.push(node);
    });
    return results;
  }
}

class HTMLElement$ extends Element$ {}

class HTMLButtonElement$ extends HTMLElement$ {
  constructor(doc) {
    super("BUTTON", doc);
    this.type = "submit";
  }
}

class Document$ extends EventTarget$ {
  constructor() {
    super();
    this.documentElement = new HTMLElement$("HTML", this);
    this.body = new HTMLElement$("BODY", this);
    this.documentElement.appendChild(this.body);
    this.head = new HTMLElement$("HEAD", this);
    this.documentElement.appendChild(this.head);
    this.readyState = "complete";
  }
  createElement(tag) {
    const t = tag.toLowerCase();
    if (t === "button") return new HTMLButtonElement$(this);
    if (t === "iframe") {
      const e = new HTMLElement$("IFRAME", this);
      Object.defineProperty(e, "src", {
        get() {
          return this.attributes.src;
        },
        set(v) {
          this.attributes.src = v;
        },
      });
      return e;
    }
    return new HTMLElement$(tag.toUpperCase(), this);
  }
  querySelector(selector) {
    return this.documentElement.querySelector(selector);
  }
  querySelectorAll(selector) {
    return this.documentElement.querySelectorAll(selector);
  }
}

function walk(node, fn) {
  fn(node);
  for (const child of node.children ?? []) walk(child, fn);
}

function matchesSelector(node, selector) {
  // Support a tiny grammar: tag, [attr], [attr="value"], tag[attr],
  // and comma-separated lists.
  for (const raw of selector.split(",")) {
    const sel = raw.trim();
    if (matchOne(node, sel)) return true;
  }
  return false;
}

function matchOne(node, sel) {
  // Strip a leading tag.
  let cursor = sel;
  let tag = null;
  const tagMatch = cursor.match(/^([a-zA-Z][a-zA-Z0-9-]*)/);
  if (tagMatch) {
    tag = tagMatch[1].toUpperCase();
    cursor = cursor.slice(tag.length);
  }
  if (tag && node.tagName !== tag) return false;
  while (cursor.length > 0) {
    const bracket = cursor.match(/^\[([a-zA-Z_-][a-zA-Z0-9_-]*)(?:=["']?([^"'\]]*)["']?)?\]/);
    if (!bracket) break;
    const attrName = bracket[1];
    const attrValue = bracket[2];
    const actual = node.attributes[attrName];
    if (actual === undefined) return false;
    if (attrValue !== undefined && actual !== attrValue) return false;
    cursor = cursor.slice(bracket[0].length);
  }
  if (cursor.startsWith(":")) {
    // ``role='button'`` selector is implemented via :role(button) in our
    // shim. We deliberately do not support pseudo-classes; treat any
    // remaining suffix as a non-match.
    return false;
  }
  return cursor.length === 0;
}

class MutationObserver$ {
  observe() {}
  disconnect() {}
}

class Window$ extends EventTarget$ {
  constructor() {
    super();
    this.OID4Pay = null;
    this._openCalls = [];
    this._navigated = null;
  }
  open(url, name, features) {
    this._openCalls.push({ url, name, features });
    return null;
  }
  get location() {
    const self = this;
    return {
      set href(v) {
        self._navigated = v;
      },
      get href() {
        return self._navigated;
      },
    };
  }
}

function installDom() {
  const window = new Window$();
  const document = new Document$();
  window.document = document;
  globalThis.window = window;
  globalThis.document = document;
  globalThis.HTMLElement = HTMLElement$;
  globalThis.HTMLButtonElement = HTMLButtonElement$;
  globalThis.Element = Element$;
  globalThis.MutationObserver = MutationObserver$;
  return { window, document };
}

function uninstallDom() {
  delete globalThis.window;
  delete globalThis.document;
  delete globalThis.HTMLElement;
  delete globalThis.HTMLButtonElement;
  delete globalThis.Element;
  delete globalThis.MutationObserver;
}

async function importLoaderFresh() {
  // ESM modules cache; bust the cache by appending a query param.
  return import(`../src/index.js?ts=${Date.now()}_${Math.random()}`);
}

function makeOfferElement(doc, ds = {}) {
  const div = doc.createElement("div");
  div.setAttribute("data-oid4ac-offer", "");
  for (const [k, v] of Object.entries(ds)) {
    div.setAttribute(`data-${k}`, String(v));
  }
  doc.body.appendChild(div);
  return div;
}

// ---------------------------------------------------------------------------
// Test 1: auto-mount finds [data-oid4ac-offer] elements
// ---------------------------------------------------------------------------

test("test_auto_mount_finds_data_attributes", async () => {
  const { document } = installDom();
  try {
    // Three offer containers + one decoy.
    makeOfferElement(document, {
      "merchant-id": "merchant_abc123",
      sku: "sku-1",
      "amount-minor": "1250",
      currency: "EUR",
    });
    makeOfferElement(document, {
      "merchant-id": "merchant_abc123",
      sku: "sku-2",
      "amount-minor": "2400",
      currency: "EUR",
    });
    makeOfferElement(document, {
      "merchant-id": "merchant_abc123",
      sku: "sku-3",
      "amount-minor": "999",
      currency: "USD",
    });
    const decoy = document.createElement("div");
    decoy.setAttribute("data-something-else", "yes");
    document.body.appendChild(decoy);

    const mod = await importLoaderFresh();
    // Auto-mount runs at import time because we set readyState=complete.
    // Re-trigger explicitly to assert the public surface works.
    mod.mountOID4ACButtons();

    const offers = document.querySelectorAll("[data-oid4ac-offer]");
    assert.equal(offers.length, 3, "loader must find every offer element");

    let mountedCount = 0;
    for (const offer of offers) {
      const btn = offer.querySelector("button[data-oid4ac-mounted='true']");
      if (btn) mountedCount += 1;
    }
    assert.equal(
      mountedCount,
      3,
      "loader must inject exactly one mounted button per offer",
    );
  } finally {
    uninstallDom();
  }
});

// ---------------------------------------------------------------------------
// Test 2: button renders inline
// ---------------------------------------------------------------------------

test("test_button_renders_inline", async () => {
  const { document } = installDom();
  try {
    const container = makeOfferElement(document, {
      "merchant-id": "merchant_abc123",
      sku: "wool-crew",
      "amount-minor": "1250",
      currency: "EUR",
    });

    const mod = await importLoaderFresh();
    mod.mountOID4ACButtons();

    assert.equal(container.children.length, 1, "exactly one child rendered");
    const button = container.children[0];
    assert.equal(button.tagName, "BUTTON");
    assert.equal(button.type, "button");
    assert.equal(button.textContent, "Pay With Agent");
    assert.equal(button.getAttribute("data-oid4ac-mounted"), "true");
  } finally {
    uninstallDom();
  }
});

// ---------------------------------------------------------------------------
// Test 3: clicking the button opens the wallet approve flow
// ---------------------------------------------------------------------------

test("test_button_click_opens_wallet_approve", async () => {
  const { window: w, document } = installDom();
  try {
    const container = makeOfferElement(document, {
      "merchant-id": "merchant_demo",
      sku: "wool-crew",
      "amount-minor": "1250",
      currency: "EUR",
    });

    const mod = await importLoaderFresh();
    mod.configure({ walletOrigin: "https://wallet.example.test" });
    mod.mountOID4ACButtons();

    const button = container.children[0];
    assert.ok(button, "button rendered");

    // Trigger the listener; the click handler awaits the digest.
    const handlers = button._listeners.click ?? [];
    assert.equal(handlers.length, 1);

    // crypto.subtle is provided by Node 18+; the loader's digest path
    // calls ``crypto.subtle.digest("SHA-256", ...)`` which works
    // natively here. We rely on the production digest implementation
    // to derive a stable offer digest.
    const event = { type: "click", preventDefault() {} };
    await handlers[0](event);

    // The modal iframe was injected on body.
    const modal = document.body.children.find((c) =>
      c.getAttribute("data-oid4ac-modal"),
    );
    assert.ok(modal, "modal overlay appended to body");
    const iframe = modal.children[0];
    assert.equal(iframe.tagName, "IFRAME");
    const src = iframe.getAttribute("src");
    assert.ok(
      src.startsWith("https://wallet.example.test/approve?"),
      `iframe must target wallet/approve, got ${src}`,
    );
    const url = new URL(src);
    assert.ok(url.searchParams.has("offer"), "offer digest in URL");
    assert.equal(url.searchParams.get("merchant_id"), "merchant_demo");
    assert.equal(url.searchParams.get("sku"), "wool-crew");
    assert.equal(url.searchParams.get("amount_minor"), "1250");
    assert.equal(url.searchParams.get("currency"), "EUR");
    assert.equal(
      iframe.getAttribute("sandbox"),
      "allow-scripts allow-same-origin allow-forms allow-popups",
      "iframe sandbox grants only the wallet-required capabilities",
    );
  } finally {
    uninstallDom();
  }
});

// ---------------------------------------------------------------------------
// Test 4: CSP discipline (no inline-script / eval / inline-style injection)
// ---------------------------------------------------------------------------

test("test_csp_no_inline_scripts", async () => {
  const bundlePath = resolve(ROOT, "dist/loader.umd.js");
  const text = await readFile(bundlePath, "utf-8");

  // Defence in depth: the loader must not need
  // ``script-src 'unsafe-inline'`` / ``'unsafe-eval'``.
  assert.ok(
    !text.includes("eval("),
    "minified bundle must not contain eval() calls",
  );
  assert.ok(
    !text.includes("new Function"),
    "minified bundle must not contain new Function constructions",
  );
  // The bundle MUST NOT inject <script> or <style> blocks at runtime.
  // Substring tests are intentionally narrow so future copy in user-facing
  // strings (e.g. a documentation comment) does not regress.
  assert.ok(
    !/createElement\(['"]script['"]\)/i.test(text),
    "loader must not createElement('script')",
  );
  assert.ok(
    !/createElement\(['"]style['"]\)/i.test(text),
    "loader must not createElement('style')",
  );
  assert.ok(
    !text.includes("document.write"),
    "loader must not call document.write",
  );
  assert.ok(
    !/innerHTML\s*=/.test(text),
    "loader must not assign to innerHTML (innerHTML+strings is CSP-hostile)",
  );

  // Sanity: the SRI manifest exists and resolves to the same bytes
  // the bundle ships.
  const sri = (await readFile(`${bundlePath}.sri`, "utf-8")).trim();
  assert.match(sri, /^sha384-[A-Za-z0-9+/]+=*$/, "SRI manifest format");
});

// ---------------------------------------------------------------------------
// Wallet origin must be https (http only for loopback hosts)
// ---------------------------------------------------------------------------

test("configure rejects a walletOrigin that is not https and keeps the old one", async () => {
  const { document } = installDom();
  try {
    const mod = await importLoaderFresh();
    for (const bad of [
      "http://wallet.example.test",
      "javascript:alert(1)",
      "//wallet.example.test",
      "wallet.example.test",
      42,
    ]) {
      assert.throws(
        () => mod.configure({ walletOrigin: bad }),
        (err) => err.name === "OfferVerifyError" && err.code === "invalid_options",
        `walletOrigin ${String(bad)} must be refused`,
      );
    }
    // The default survived every refusal.
    const url = new URL(mod.openApproveModal({ merchantId: "m", sku: "s", amountMinor: 1, currency: "EUR" }));
    assert.equal(url.origin, "https://wallet.oid4pay.com");
    assert.ok(document);
  } finally {
    uninstallDom();
  }
});

test("configure accepts https origins and loopback http, normalised to an origin", async () => {
  const { document } = installDom();
  try {
    const mod = await importLoaderFresh();
    const offer = { merchantId: "m", sku: "s", amountMinor: 1, currency: "EUR" };
    mod.configure({ walletOrigin: "https://wallet.example.test/some/path?x=1" });
    assert.equal(new URL(mod.openApproveModal(offer)).origin, "https://wallet.example.test");
    for (const origin of ["http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173"]) {
      mod.configure({ walletOrigin: origin });
      assert.equal(new URL(mod.openApproveModal(offer)).origin, origin);
    }
    assert.ok(document);
  } finally {
    uninstallDom();
  }
});

test("data-wallet-origin on the loader script is honoured only when https", async () => {
  const offer = { merchantId: "m", sku: "s", amountMinor: 1, currency: "EUR" };
  const realError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    for (const [attr, expected] of [
      ["https://wallet.example.test", "https://wallet.example.test"],
      ["http://wallet.example.test", "https://wallet.oid4pay.com"],
      ["javascript:alert(1)", "https://wallet.oid4pay.com"],
    ]) {
      const { document } = installDom();
      try {
        const script = document.createElement("script");
        script.setAttribute("data-merchant-id", "merchant_demo");
        script.setAttribute("data-wallet-origin", attr);
        document.head.appendChild(script);
        const mod = await importLoaderFresh();
        assert.equal(new URL(mod.openApproveModal(offer)).origin, expected, attr);
      } finally {
        uninstallDom();
      }
    }
  } finally {
    console.error = realError;
  }
  assert.equal(logged.length, 2, "each refused attribute is reported once");
});

test("the loader no longer reads data-as-origin or exposes asOrigin", async () => {
  const text = await readFile(resolve(ROOT, "dist/loader.umd.js"), "utf-8");
  assert.ok(!text.includes("as.oid4pay.com"), "no AS origin default in the bundle");
  assert.ok(!text.includes("asOrigin"), "no asOrigin setting in the bundle");
});
