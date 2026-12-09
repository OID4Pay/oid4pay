/**
 * OID4Pay merchant CDN bundle.
 *
 * Browser entry point for one-line storefront integration on Wix,
 * Squarespace, and raw-HTML sites. A merchant adds:
 *
 *   <script src="https://cdn.oid4pay.com/oid4ac-merchant/v1/loader.js"
 *           data-merchant-id="merchant_abc123"></script>
 *
 *   <div data-oid4ac-offer
 *        data-sku="demo-tote"
 *        data-amount-minor="1250"
 *        data-currency="EUR">
 *     <button>Pay with Agent</button>
 *   </div>
 *
 * Behaviour:
 *
 *   1. On boot, scan the DOM for elements carrying the
 *      ``data-oid4ac-offer`` attribute.
 *   2. For each match, render an inline "Pay With Agent" button next
 *      to the existing content (or wire the merchant's own button if
 *      one is provided).
 *   3. On click, open a hosted checkout modal pointed at
 *      ``https://wallet.oid4pay.com/approve?offer=<offer_digest>``.
 *      Falls back to a popup, then a same-tab navigation, if the
 *      modal cannot be inserted (e.g. extremely locked-down CSP).
 *
 * The amount, currency and SKU in the markup are read from the page
 * DOM, which any script or browser extension can change. They are
 * hints for the wallet, not evidence: the wallet must check them
 * against a signed offer before it shows or approves anything.
 *
 * Loader script attributes: ``data-merchant-id`` (required),
 * ``data-wallet-origin`` (https origin; default
 * ``https://wallet.oid4pay.com``). An origin that is not https is
 * ignored (http is accepted only for localhost, 127.0.0.1 and ::1).
 *
 * CSP discipline:
 *
 *   - No inline ``<script>`` tags injected at runtime.
 *   - No ``eval``; no ``new Function``.
 *   - All styling is applied via the ``style`` property on programmatically
 *     created elements; no ``<style>`` injection.
 *   - All anchors / iframes carry ``rel="noopener noreferrer"`` /
 *     ``sandbox="allow-scripts allow-same-origin allow-forms"`` where the
 *     remote document needs scripting.
 */

import { OfferVerifyError } from "./errors.js";
import {
  canonicalOfferDigest,
  verifyOffer,
} from "./offer.js";
import {
  CATALOG_CONTEXT_IRI,
  CATALOG_TYPE,
  CATALOG_VERSION,
  DEFAULT_CATALOG_PAGE_SIZE,
  DEFAULT_CATALOG_PATH,
  DEFAULT_CATALOG_TTL_SECONDS,
  pickCheapestMatching,
  pickInStock,
  verifyCatalog,
} from "./catalog.js";

export {
  MandateVerifyError,
  NetworkError,
  OfferVerifyError,
} from "./errors.js";
export {
  METRIC_EVENT,
  emitJwksFetchError,
  emitJwksFetchOk,
  emitJwksFetchStart,
  emitJwksRetry,
  emitVerifyError,
  emitVerifyOk,
  emitVerifyStart,
} from "./observability.js";
export { canonicalOfferDigest, verifyOffer };
export {
  CATALOG_CONTEXT_IRI,
  CATALOG_TYPE,
  CATALOG_VERSION,
  DEFAULT_CATALOG_PAGE_SIZE,
  DEFAULT_CATALOG_PATH,
  DEFAULT_CATALOG_TTL_SECONDS,
  pickCheapestMatching,
  pickInStock,
  verifyCatalog,
};

/**
 * Default wallet origin. Production deploys override via the
 * ``data-wallet-origin`` attribute on the loader script tag, or via
 * ``OID4Pay.configure({ walletOrigin })``.
 */
const DEFAULT_WALLET_ORIGIN = "https://wallet.oid4pay.com";
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const BUTTON_LABEL = "Pay With Agent";
const BUTTON_ATTR = "data-oid4ac-mounted";
const MODAL_ATTR = "data-oid4ac-modal";

/**
 * Bundle version. Single source for the window global, the ESM named
 * export, and internal state so the three surfaces never drift.
 */
export const version = "0.1.0";

const _state = {
  merchantId: null,
  walletOrigin: DEFAULT_WALLET_ORIGIN,
  mounted: new WeakSet(),
  version,
};

/**
 * Normalise an origin setting to ``scheme://host[:port]``, or return null
 * when it is not an https origin (http is accepted only for localhost,
 * 127.0.0.1 and ::1, for local development).
 */
function normaliseOrigin(value) {
  if (typeof value !== "string") return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol === "https:") return url.origin;
  if (url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname)) return url.origin;
  return null;
}

/**
 * Override the loader settings at runtime. ``walletOrigin`` must be an
 * https origin (http only for localhost, 127.0.0.1 and ::1); anything
 * else throws an OfferVerifyError with code ``invalid_options`` and
 * leaves the current settings unchanged.
 */
export function configure(options = {}) {
  let walletOrigin;
  if (options.walletOrigin !== undefined) {
    walletOrigin = normaliseOrigin(options.walletOrigin);
    if (walletOrigin === null) {
      throw new OfferVerifyError(
        "invalid_options",
        `walletOrigin ${JSON.stringify(options.walletOrigin)} must be an https origin`,
      );
    }
  }
  if (options.merchantId !== undefined) {
    _state.merchantId = options.merchantId;
  }
  if (walletOrigin !== undefined) {
    _state.walletOrigin = walletOrigin;
  }
}

/**
 * Build the offer body the button's digest is computed over, from the
 * attributes in the page DOM. This is a hint for the wallet: the digest
 * covers what the markup says, which is not necessarily what the
 * merchant signed (a signed catalog or offer body has more members), so
 * it will not match a signed offer's digest. The wallet checks the
 * amount against a signed offer; the DOM values are untrusted until it
 * has.
 */
function offerCanonicalBody(offer) {
  return {
    "@context": "https://schema.org",
    "@type": "Offer",
    merchant_id: offer.merchantId,
    sku: offer.sku,
    amount_minor: offer.amountMinor,
    currency: offer.currency,
    availability: offer.availability ?? "InStock",
  };
}

function readDatasetOffer(element) {
  const ds = element.dataset;
  const offer = {
    merchantId: ds.merchantId ?? _state.merchantId,
    sku: ds.sku,
    amountMinor:
      ds.amountMinor !== undefined ? Number.parseInt(ds.amountMinor, 10) : undefined,
    currency: ds.currency,
    availability: ds.availability ?? "InStock",
    offerDigest: ds.offerDigest,
  };
  if (
    !offer.merchantId ||
    !offer.sku ||
    !Number.isFinite(offer.amountMinor) ||
    !offer.currency
  ) {
    return null;
  }
  return offer;
}

async function resolveOfferDigest(offer) {
  if (offer.offerDigest) return offer.offerDigest;
  try {
    return await canonicalOfferDigest(offerCanonicalBody(offer));
  } catch {
    return null;
  }
}

function walletApproveUrl(offer, digest) {
  const url = new URL(`${_state.walletOrigin}/approve`);
  if (digest) {
    url.searchParams.set("offer", digest);
  }
  url.searchParams.set("merchant_id", offer.merchantId);
  url.searchParams.set("sku", offer.sku);
  url.searchParams.set("amount_minor", String(offer.amountMinor));
  url.searchParams.set("currency", offer.currency);
  return url.toString();
}

/**
 * Render an inline "Pay With Agent" button next to the offer element.
 * Returns the rendered (or existing-author-provided) button.
 *
 * CSP rule: all styling is applied via the inline ``style`` property
 * because the loader has no permission to inject a ``<style>`` block
 * on hosts that send ``Content-Security-Policy: style-src 'self'``.
 */
function renderInlineButton(container) {
  const author = container.querySelector("button, a[role='button']");
  if (author instanceof HTMLElement) {
    return author;
  }
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = BUTTON_LABEL;
  button.setAttribute(BUTTON_ATTR, "true");
  // The styling is deliberately minimal: a host stylesheet can override
  // via the ``[data-oid4ac-mounted]`` selector. We avoid any visual
  // depending on a Cloudflare-hosted webfont so the bundle does NOT
  // open a font-src network request against the storefront's CSP.
  button.style.display = "inline-block";
  button.style.padding = "0.5rem 1rem";
  button.style.marginLeft = "0.5rem";
  button.style.border = "1px solid currentColor";
  button.style.borderRadius = "0.25rem";
  button.style.background = "transparent";
  button.style.color = "inherit";
  button.style.font = "inherit";
  button.style.cursor = "pointer";
  container.appendChild(button);
  return button;
}

/**
 * Open the wallet approve flow as a hosted modal iframe overlaying the
 * storefront. The iframe is sandboxed; on platforms where iframe
 * insertion is blocked (CSP frame-src), we fall back to a popup, and
 * then to a full-tab navigation.
 *
 * Returns the URL we asked the browser to open, so tests can assert
 * the constructed checkout link without touching window state.
 */
function openWalletApprove(url) {
  if (typeof document === "undefined") return url;

  // Strategy 1: modal iframe overlay.
  try {
    if (document.body && typeof document.body.appendChild === "function") {
      const overlay = document.createElement("div");
      overlay.setAttribute(MODAL_ATTR, "true");
      overlay.style.position = "fixed";
      overlay.style.inset = "0";
      overlay.style.zIndex = "2147483647";
      overlay.style.background = "rgba(0, 0, 0, 0.5)";
      overlay.style.display = "flex";
      overlay.style.alignItems = "center";
      overlay.style.justifyContent = "center";
      overlay.addEventListener("click", (ev) => {
        if (ev.target === overlay) {
          overlay.remove();
        }
      });

      const frame = document.createElement("iframe");
      frame.src = url;
      frame.title = "OID4Pay Wallet Approve";
      frame.referrerPolicy = "no-referrer";
      // sandbox is required for cross-origin iframe interaction; we
      // grant the minimum (scripts + same-origin for the wallet origin
      // + forms for the approve action).
      frame.setAttribute(
        "sandbox",
        "allow-scripts allow-same-origin allow-forms allow-popups",
      );
      frame.style.width = "min(480px, 100vw)";
      frame.style.height = "min(720px, 100vh)";
      frame.style.border = "0";
      frame.style.borderRadius = "0.5rem";
      frame.style.background = "white";
      frame.style.boxShadow = "0 8px 32px rgba(0, 0, 0, 0.25)";

      overlay.appendChild(frame);
      document.body.appendChild(overlay);
      return url;
    }
  } catch {
    // Fall through to popup.
  }

  // Strategy 2: popup window.
  try {
    const popup = window.open(url, "oid4pay-wallet", "popup,width=480,height=720");
    if (popup && !popup.closed) {
      return url;
    }
  } catch {
    // Fall through.
  }

  // Strategy 3: full-tab navigation. Last resort.
  try {
    window.location.href = url;
  } catch {
    // Test or noscript environment; the URL is returned for the caller.
  }
  return url;
}

/**
 * Public test hook so headless DOM tests can invoke the same modal
 * machinery without round-tripping through a click event.
 */
export function openApproveModal(offer) {
  const url = walletApproveUrl(offer, null);
  return openWalletApprove(url);
}

async function mountElement(element) {
  if (_state.mounted.has(element)) {
    return;
  }
  const offer = readDatasetOffer(element);
  if (!offer) {
    // eslint-disable-next-line no-console
    console.warn(
      "[OID4Pay] data-oid4ac-offer is missing required attributes; skipping",
      element,
    );
    return;
  }
  _state.mounted.add(element);
  const button = renderInlineButton(element);
  if (!(button instanceof HTMLElement)) return;
  button.addEventListener("click", async (event) => {
    event.preventDefault();
    const digest = await resolveOfferDigest(offer);
    const url = walletApproveUrl(offer, digest);
    openWalletApprove(url);
  });
}

export function mountOID4ACButtons(root) {
  const where = root ?? (typeof document !== "undefined" ? document : null);
  if (!where || typeof where.querySelectorAll !== "function") return;
  const elements = where.querySelectorAll("[data-oid4ac-offer]");
  for (const element of elements) {
    mountElement(element);
  }
}

function autoBoot() {
  if (typeof document === "undefined") return;
  // Read configuration from the loader <script> tag's dataset.
  const scripts = Array.from(document.querySelectorAll("script[data-merchant-id]"));
  for (const script of scripts) {
    if (script.dataset.merchantId) {
      _state.merchantId = script.dataset.merchantId;
    }
    if (script.dataset.walletOrigin) {
      const origin = normaliseOrigin(script.dataset.walletOrigin);
      if (origin === null) {
        // eslint-disable-next-line no-console
        console.error(
          "[OID4Pay] data-wallet-origin must be an https origin; keeping",
          _state.walletOrigin,
        );
      } else {
        _state.walletOrigin = origin;
      }
    }
  }
  // Mount existing markup.
  mountOID4ACButtons();
  // Observe future markup (single-page app navigations and any framework
  // that hydrates client-side).
  if (typeof MutationObserver === "undefined") return;
  const observer = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      for (const added of mutation.addedNodes) {
        if (added instanceof Element) {
          if (added.matches?.("[data-oid4ac-offer]")) {
            mountElement(added);
          }
          added
            .querySelectorAll?.("[data-oid4ac-offer]")
            ?.forEach((el) => mountElement(el));
        }
      }
    }
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
}

// Expose the public surface on a global namespace so consumers loading
// the UMD bundle can call from raw HTML.
if (typeof window !== "undefined") {
  window.OID4Pay = Object.assign(window.OID4Pay ?? {}, {
    configure,
    mountOID4ACButtons,
    openApproveModal,
    canonicalOfferDigest,
    verifyOffer,
    verifyCatalog,
    pickInStock,
    pickCheapestMatching,
    version: _state.version,
  });
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", autoBoot, { once: true });
  } else {
    autoBoot();
  }
}
