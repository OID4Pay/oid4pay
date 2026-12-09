// Observability hook tests for the CDN bundle.
//
// The CDN bundle dispatches `CustomEvent('oid4pay:metric')` on every
// observable step. We don't depend on jsdom; we shim a minimal
// CustomEvent + window so the assertions stay in plain Node.

import test from "node:test";
import assert from "node:assert/strict";

function withFakeWindow(fn) {
  const events = [];
  const listeners = [];
  const fake = {
    dispatchEvent(ev) {
      events.push(ev);
      for (const l of listeners) l(ev);
      return true;
    },
    addEventListener(name, listener) {
      // We only support a single event type here.
      assert.equal(name, "oid4pay:metric");
      listeners.push(listener);
    },
  };
  const realWindow = globalThis.window;
  const realCustomEvent = globalThis.CustomEvent;
  globalThis.window = fake;
  if (typeof globalThis.CustomEvent !== "function") {
    globalThis.CustomEvent = class CustomEvent {
      constructor(type, init) {
        this.type = type;
        this.detail = init?.detail;
      }
    };
  }
  try {
    return fn(events);
  } finally {
    if (realWindow === undefined) delete globalThis.window;
    else globalThis.window = realWindow;
    if (realCustomEvent === undefined) delete globalThis.CustomEvent;
    else globalThis.CustomEvent = realCustomEvent;
  }
}

test("emit* helpers dispatch oid4pay:metric CustomEvents", async () => {
  const mod = await import("../src/observability.js");
  withFakeWindow((events) => {
    mod.emitVerifyStart("offer");
    mod.emitVerifyOk("offer");
    mod.emitVerifyError("offer", "offer_signature_invalid");
    mod.emitJwksFetchStart("https://as.example.com/jwks.json", 0);
    mod.emitJwksFetchOk("https://as.example.com/jwks.json", 0);
    mod.emitJwksFetchError("https://as.example.com/jwks.json", 0, "jwks_fetch_5xx");
    mod.emitJwksRetry("https://as.example.com/jwks.json", 1, 200);
    assert.equal(events.length, 7);
    assert.equal(events[0].type, "oid4pay:metric");
    assert.deepEqual(events[0].detail, { kind: "verify_start", name: "offer" });
    assert.deepEqual(events[2].detail, {
      kind: "verify_error",
      name: "offer",
      code: "offer_signature_invalid",
    });
    assert.equal(events[5].detail.code, "jwks_fetch_5xx");
    assert.equal(events[6].detail.delayMs, 200);
  });
});

test("observability emitters never throw when window is unavailable", async () => {
  const mod = await import("../src/observability.js");
  const realWindow = globalThis.window;
  delete globalThis.window;
  try {
    // None of these may throw.
    mod.emitVerifyStart("x");
    mod.emitVerifyOk("x");
    mod.emitVerifyError("x", "y");
    mod.emitJwksFetchStart("u", 0);
    mod.emitJwksFetchOk("u", 0);
    mod.emitJwksFetchError("u", 0, "c");
    mod.emitJwksRetry("u", 1, 50);
    assert.ok(true);
  } finally {
    if (realWindow !== undefined) globalThis.window = realWindow;
  }
});

test("NetworkError class carries code + retryable + statusCode", async () => {
  const { NetworkError } = await import("../src/errors.js");
  const err = new NetworkError({
    code: "jwks_fetch_5xx",
    message: "boom",
    retryable: true,
    statusCode: 503,
  });
  assert.equal(err.name, "NetworkError");
  assert.equal(err.code, "jwks_fetch_5xx");
  assert.equal(err.retryable, true);
  assert.equal(err.statusCode, 503);
  assert.equal(err.message, "boom");
});
