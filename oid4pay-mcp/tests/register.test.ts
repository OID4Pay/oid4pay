// test_agent_register_persists_keypair: register writes key to
// `~/.local/share/oid4pay-mcp/dpop_jwk.json` mode 0600.
//
// We point `OID4PAY_MCP_DATA_DIR` at a temp directory so the test
// does not touch the user's real home dir. After the register call:
//   - dpop_jwk.json exists with mode 0600
//   - client_assertion_jwk.json exists with mode 0600
//   - client.json contains the issued client_id
//   - the two stored keys are distinct ML-DSA-65 keys, each an AKP
//     private JWK {kty, alg, pub, kid, priv} (DPoP and private_key_jwt
//     MUST NOT share a key)

import { mkdtemp, rm, stat, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { OID4PayClient } from "../src/lib/oid4ac.js";
import { publicJwkOnly } from "../src/lib/jwk.js";
import { loadOrCreateKeys, writeRegistration } from "../src/server/state.js";
import { buildFakeAs } from "./fakeAs.js";

describe("test_agent_register_persists_keypair", () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-test-"));
    process.env.OID4PAY_MCP_DATA_DIR = tempDir;
  });

  afterEach(async () => {
    delete process.env.OID4PAY_MCP_DATA_DIR;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("register persists DPoP + client_assertion keys mode 0600 and writes client.json", async () => {
    const keys = await loadOrCreateKeys();
    const fake = await buildFakeAs({ asUrl: "https://as.oid4pay.com" });
    const client = new OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      dpopKey: keys.dpopKey,
      clientAssertionKey: keys.clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const resp = await client.register({
      setupToken: "alpha-bravo-charlie",
      redirectUris: ["https://agent.oid4pay.local/oid4ac/callback"],
      clientName: "Example agent test",
      dpopPublicJwk: publicJwkOnly(keys.dpopKey),
      clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
    });
    expect(resp.client_id).toBe("client-alpha-bravo-charlie");
    await writeRegistration({
      client_id: resp.client_id,
      as_url: "https://as.oid4pay.com",
      registered_at: Math.floor(Date.now() / 1000),
    });

    // DPoP key file exists, mode 0600.
    const dpopPath = join(tempDir, "dpop_jwk.json");
    const dpopStat = await stat(dpopPath);
    const dpopMode = dpopStat.mode & 0o777;
    expect(dpopMode).toBe(0o600);

    // private_key_jwt key file exists, mode 0600.
    const caPath = join(tempDir, "client_assertion_jwk.json");
    const caStat = await stat(caPath);
    expect(caStat.mode & 0o777).toBe(0o600);

    // client.json exists, mode 0600, contains the issued client_id.
    const regPath = join(tempDir, "client.json");
    const regStat = await stat(regPath);
    expect(regStat.mode & 0o777).toBe(0o600);
    const regBody = JSON.parse(await readFile(regPath, "utf-8"));
    expect(regBody.client_id).toBe("client-alpha-bravo-charlie");
    expect(regBody.as_url).toBe("https://as.oid4pay.com");

    // Keys are distinct (DPoP and private_key_jwt MUST NOT share a
    // key).
    const dpopBody = JSON.parse(await readFile(dpopPath, "utf-8"));
    const caBody = JSON.parse(await readFile(caPath, "utf-8"));
    // On disk: an AKP private JWK; `priv` is the 32-byte seed.
    expect(Object.keys(dpopBody)).toEqual(["kty", "alg", "pub", "kid", "priv"]);
    expect(dpopBody.kty).toBe("AKP");
    expect(dpopBody.alg).toBe("ML-DSA-65");
    expect(Buffer.from(dpopBody.priv, "base64url").length).toBe(32);
    expect(Buffer.from(dpopBody.pub, "base64url").length).toBe(1952);
    expect(dpopBody.pub).not.toBe(caBody.pub);
    expect(dpopBody.kid).not.toBe(caBody.kid);

    // Register endpoint received the JSON body with both public JWKs.
    const regEvent = fake.state.events.find((e) =>
      e.url.endsWith("/oauth/register"),
    );
    expect(regEvent).toBeDefined();
    const body = JSON.parse(regEvent!.body!) as Record<string, unknown>;
    expect(body.client_type).toBe("agent");
    expect(body.token_endpoint_auth_method).toBe("private_key_jwt");
    expect(body.setup_token).toBe("alpha-bravo-charlie");
    expect(body.client_name).toBe("Example agent test");
    expect(body.dpop_jwk).toBeDefined();
    expect(body.private_key_jwt_jwk).toBeDefined();
    const sentDpop = body.dpop_jwk as Record<string, string>;
    // The registered key is the public AKP JWK: never the seed.
    expect(sentDpop).toEqual({
      kty: "AKP",
      alg: "ML-DSA-65",
      pub: dpopBody.pub,
      kid: dpopBody.kid,
    });
    expect((sentDpop as Record<string, unknown>).priv).toBeUndefined();
    expect((sentDpop as Record<string, unknown>).d).toBeUndefined();
    const sentCa = body.private_key_jwt_jwk as Record<string, string>;
    expect(sentCa.pub).toBe(caBody.pub);
    expect((sentCa as Record<string, unknown>).priv).toBeUndefined();
  });

  it("re-runs are idempotent on the local file system: keys are reused", async () => {
    const first = await loadOrCreateKeys();
    const second = await loadOrCreateKeys();
    expect(first.dpopKey.kid).toBe(second.dpopKey.kid);
    expect(first.clientAssertionKey.kid).toBe(second.clientAssertionKey.kid);
  });
});

// -----------------------------------------------------------------------
// Error paths for the RFC 7591 DCR call (private_key_jwt key setup).
//
// The AS-side validator rejects:
//   - invalid client_name (empty / oversized): we cannot exercise the AS
//     directly, but we can build a fake AS fetch that returns the RFC 7591
//     error shape and assert the client surfaces it cleanly.
//   - redirect_uris with disallowed schemes (only https + custom registered
//     callbacks)
//   - jwks_uri that is unreachable (we do not use jwks_uri in the MCP; the
//     MCP embeds the JWK inline, so this slot covers the "AS rejects an
//     unknown registration field" branch)
//
// The MCP register() surface is a thin wrapper that surfaces non-2xx with
// the AS status and body. We assert the error wire shape is preserved.
// -----------------------------------------------------------------------

import { OID4PayClient as _OID4PayClient } from "../src/lib/oid4ac.js";
import { generateMlDsaKey as _gen, publicJwkOnly as _pub } from "../src/lib/jwk.js";

describe("agent_register RFC 7591 error wire shapes", () => {
  it("surfaces RFC 7591 invalid_client_metadata error when client_name is empty", async () => {
    const dpopKey = await _gen();
    const clientAssertionKey = await _gen();
    const errorFetch: typeof fetch = (async () => {
      return new Response(
        JSON.stringify({
          error: "invalid_client_metadata",
          error_description: "client_name MUST be non-empty",
        }),
        {
          status: 400,
          headers: { "content-type": "application/json" },
        },
      );
    }) as typeof fetch;
    const client = new _OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      dpopKey,
      clientAssertionKey,
      fetchImpl: errorFetch,
    });
    let caught: unknown;
    try {
      await client.register({
        setupToken: "tok-1",
        redirectUris: ["https://agent.oid4pay.local/cb"],
        clientName: "",
        dpopPublicJwk: _pub(dpopKey),
        clientAssertionPublicJwk: _pub(clientAssertionKey),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toContain("400");
    expect((caught as Error).message).toContain("invalid_client_metadata");
  });

  it("surfaces RFC 7591 invalid_redirect_uri when a redirect_uri scheme is disallowed (e.g. ftp://)", async () => {
    const dpopKey = await _gen();
    const clientAssertionKey = await _gen();
    const errorFetch: typeof fetch = (async (_url, init) => {
      const body = JSON.parse((init?.body as string) ?? "{}") as Record<string, unknown>;
      const uris = body.redirect_uris as string[];
      const offending = uris.find(
        (u) => !u.startsWith("https://") && !u.startsWith("http://localhost"),
      );
      if (offending !== undefined) {
        return new Response(
          JSON.stringify({
            error: "invalid_redirect_uri",
            error_description: `scheme not allowed: ${offending}`,
          }),
          {
            status: 400,
            headers: { "content-type": "application/json" },
          },
        );
      }
      return new Response("{}", { status: 201 });
    }) as typeof fetch;
    const client = new _OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      dpopKey,
      clientAssertionKey,
      fetchImpl: errorFetch,
    });
    let caught: unknown;
    try {
      await client.register({
        setupToken: "tok-2",
        redirectUris: ["ftp://example.com/cb"],
        clientName: "Test agent",
        dpopPublicJwk: _pub(dpopKey),
        clientAssertionPublicJwk: _pub(clientAssertionKey),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toContain("invalid_redirect_uri");
    expect((caught as Error).message).toContain("ftp://");
  });

  it("surfaces a transport-error when the AS register endpoint is unreachable (jwks_uri-equivalent failure mode)", async () => {
    const dpopKey = await _gen();
    const clientAssertionKey = await _gen();
    const flakyFetch: typeof fetch = (async () => {
      throw new TypeError("fetch failed: ECONNREFUSED");
    }) as typeof fetch;
    const client = new _OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      dpopKey,
      clientAssertionKey,
      fetchImpl: flakyFetch,
    });
    let caught: unknown;
    try {
      await client.register({
        setupToken: "tok-3",
        redirectUris: ["https://agent.oid4pay.local/cb"],
        clientName: "Test agent",
        dpopPublicJwk: _pub(dpopKey),
        clientAssertionPublicJwk: _pub(clientAssertionKey),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TypeError);
    expect((caught as TypeError).message).toContain("ECONNREFUSED");
  });

  it("surfaces RFC 7591 error wire shape verbatim (status code + body) so callers can pattern-match", async () => {
    const dpopKey = await _gen();
    const clientAssertionKey = await _gen();
    const errorBody = JSON.stringify({
      error: "invalid_software_statement",
      error_description: "software_statement signature failed",
    });
    const errorFetch: typeof fetch = (async () => {
      return new Response(errorBody, {
        status: 400,
        statusText: "Bad Request",
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;
    const client = new _OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      dpopKey,
      clientAssertionKey,
      fetchImpl: errorFetch,
    });
    let caught: unknown;
    try {
      await client.register({
        setupToken: "tok-4",
        redirectUris: ["https://agent.oid4pay.local/cb"],
        clientName: "Test agent",
        dpopPublicJwk: _pub(dpopKey),
        clientAssertionPublicJwk: _pub(clientAssertionKey),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    // The wrapper format includes status, statusText, and the body verbatim.
    const msg = (caught as Error).message;
    expect(msg).toContain("agent_register failed");
    expect(msg).toContain("400");
    expect(msg).toContain("Bad Request");
    expect(msg).toContain("invalid_software_statement");
    expect(msg).toContain("software_statement signature failed");
  });
});
