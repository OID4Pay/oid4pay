// Agent key files (src/lib/jwk.ts, src/server/state.ts): an ML-DSA-65
// AKP private JWK per key, mode 0600; an Ed25519 (kty OKP) or P-256
// (kty EC) key is refused with ClassicalKeyError,
// never converted and never overwritten, and the message tells the
// operator to generate a new key and register the agent again.

import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { generateKeyPairSync } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { AgentNotRegisteredError, AgentPaymentsClient } from "../src/agent-sdk.js";
import {
  ClassicalKeyError,
  dpopHeaderJwk,
  generateMlDsaKey,
  jktThumbprint,
  loadOrCreateStoredKey,
  publicJwkOnly,
  readStoredKey,
  signingKeyPair,
  storedKeyFromPrivateJwk,
  storedKeyFromSeed,
  writeStoredKey,
  type StoredKey,
} from "../src/lib/jwk.js";
import { MlDsaKeyError, jwkThumbprint } from "../src/lib/mldsa.js";
import { OID4PayClient } from "../src/lib/oid4ac.js";
import { loadOrCreateKeys, readKeysStrict } from "../src/server/state.js";

// An Ed25519 key in an {alg, publicJwk, privateJwk, kid} envelope.
function classicalEnvelope(): Record<string, unknown> {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" });
  const priv = privateKey.export({ format: "jwk" });
  return {
    alg: "EdDSA",
    kid: "classical-kid",
    publicJwk: { ...pub, alg: "EdDSA", kid: "classical-kid" },
    privateJwk: { ...priv, alg: "EdDSA", kid: "classical-kid" },
  };
}

function bareClassicalPrivateJwk(kty: "OKP" | "EC"): Record<string, unknown> {
  const { privateKey } =
    kty === "OKP"
      ? generateKeyPairSync("ed25519")
      : generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { ...privateKey.export({ format: "jwk" }), kid: `bare-${kty}` };
}

describe("agent key files", () => {
  let dir: string;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-jwk-"));
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("writes the AKP private JWK mode 0600 and reads the same key back", async () => {
    const key = await generateMlDsaKey();
    const path = join(dir, "dpop_jwk.json");
    await writeStoredKey(path, key);
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    const onDisk = JSON.parse(await readFile(path, "utf-8")) as Record<string, string>;
    expect(onDisk).toEqual({
      kty: "AKP",
      alg: "ML-DSA-65",
      pub: key.publicJwk.pub,
      kid: key.kid,
      priv: key.privateJwk.priv,
    });
    const back = await readStoredKey(path);
    expect(back.kid).toBe(key.kid);
    expect(back.publicJwk).toEqual(publicJwkOnly(key));
    // The kid is the RFC 7638 thumbprint, which is also the cnf.jkt.
    expect(key.kid).toBe(jwkThumbprint(key.publicJwk));
    expect(await jktThumbprint(back)).toBe(key.kid);
    expect(dpopHeaderJwk(back)).toEqual({ kty: "AKP", alg: "ML-DSA-65", pub: key.publicJwk.pub });
  });

  it("creates a key on first use and reuses it afterwards", async () => {
    const path = join(dir, "client_assertion_jwk.json");
    const first = await loadOrCreateStoredKey(path);
    const second = await loadOrCreateStoredKey(path);
    expect(second.kid).toBe(first.kid);
    expect(second.privateJwk.priv).toBe(first.privateJwk.priv);
  });

  it("a key from a seed is deterministic and its pub must belong to its seed", () => {
    const seed = new Uint8Array(32).fill(7);
    const a = storedKeyFromSeed(seed);
    const b = storedKeyFromSeed(seed);
    expect(a.publicJwk).toEqual(b.publicJwk);
    const other = storedKeyFromSeed(new Uint8Array(32).fill(8));
    expect(() =>
      storedKeyFromPrivateJwk({ ...a.privateJwk, pub: other.publicJwk.pub }),
    ).toThrow(/does not match/);
  });

  it("refuses a key file that holds an Ed25519 key in an envelope and leaves it in place", async () => {
    const path = join(dir, "dpop_jwk.json");
    const body = JSON.stringify(classicalEnvelope(), null, 2);
    await writeFile(path, body, { mode: 0o600 });

    for (const load of [readStoredKey, loadOrCreateStoredKey]) {
      let caught: unknown;
      try {
        await load(path);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ClassicalKeyError);
      const message = (caught as Error).message;
      expect(message).toContain(path);
      expect(message).toContain("Ed25519");
      expect(message).toContain("ML-DSA-65");
      expect(message).toContain("register the agent again");
      expect(message).toContain("oid4pay-mcp register --setup-token");
    }
    // Not converted, not replaced.
    expect(await readFile(path, "utf-8")).toBe(body);
  });

  it.each(["OKP", "EC"] as const)(
    "refuses a bare kty %s private JWK in a key file",
    async (kty) => {
      const path = join(dir, "dpop_jwk.json");
      const body = JSON.stringify(bareClassicalPrivateJwk(kty));
      await writeFile(path, body, { mode: 0o600 });
      await expect(readStoredKey(path)).rejects.toThrow(ClassicalKeyError);
      await expect(loadOrCreateStoredKey(path)).rejects.toThrow(
        /generate a new key and register the agent again/i,
      );
      expect(await readFile(path, "utf-8")).toBe(body);
    },
  );

  it("refuses another AKP algorithm and a file that is not a key", async () => {
    const key = await generateMlDsaKey();
    const path = join(dir, "dpop_jwk.json");
    await writeFile(path, JSON.stringify({ ...key.privateJwk, alg: "ML-DSA-44" }));
    await expect(readStoredKey(path)).rejects.toThrow(MlDsaKeyError);
    await writeFile(path, "not json");
    await expect(readStoredKey(path)).rejects.toThrow(/not a JSON key file/);
  });

  it("a whole store of Ed25519 keys: the MCP state loaders and the SDK refuse it with the re-register message", async () => {
    await writeFile(join(dir, "dpop_jwk.json"), JSON.stringify(classicalEnvelope()), { mode: 0o600 });
    await writeFile(join(dir, "client_assertion_jwk.json"), JSON.stringify(classicalEnvelope()), {
      mode: 0o600,
    });
    await writeFile(
      join(dir, "client.json"),
      JSON.stringify({ client_id: "client-old", as_url: "https://as.oid4pay.com", registered_at: 1 }),
      { mode: 0o600 },
    );
    await expect(loadOrCreateKeys(dir)).rejects.toThrow(ClassicalKeyError);
    await expect(readKeysStrict(dir)).rejects.toThrow(ClassicalKeyError);
    let caught: unknown;
    try {
      await AgentPaymentsClient.fromAgentState({ storeDir: dir });
    } catch (err) {
      caught = err;
    }
    // Not "not registered": the operator is told what to do instead.
    expect(caught).toBeInstanceOf(ClassicalKeyError);
    expect(caught).not.toBeInstanceOf(AgentNotRegisteredError);
  });
});

describe("a StoredKey an integrator builds from its own storage", () => {
  it("refuses an Ed25519 StoredKey before anything is signed", async () => {
    const classical = classicalEnvelope();
    const stored = {
      alg: "EdDSA",
      kid: "classical-kid",
      publicJwk: classical["publicJwk"],
      privateJwk: classical["privateJwk"],
    } as unknown as StoredKey;
    expect(() => signingKeyPair(stored)).toThrow(ClassicalKeyError);
    expect(() => publicJwkOnly(stored)).toThrow(ClassicalKeyError);
    expect(
      () =>
        new OID4PayClient({
          asUrl: "https://as.oid4pay.com",
          clientId: "agent",
          dpopKey: stored,
        }),
    ).toThrow(ClassicalKeyError);
  });

  it("refuses a StoredKey whose alg is not ML-DSA-65", async () => {
    const key = await generateMlDsaKey();
    const relabelled = { ...key, alg: "EdDSA" } as unknown as StoredKey;
    expect(() => signingKeyPair(relabelled)).toThrow(/agent keys are ML-DSA-65/);
  });
});
