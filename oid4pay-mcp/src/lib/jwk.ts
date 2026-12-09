// Agent keys for the OID4Pay MCP.
//
// The MCP keeps two long-lived asymmetric keys per agent: the DPoP
// key (RFC 9449) and the private_key_jwt key (RFC 7523). Both are
// ML-DSA-65 keys (FIPS 204, RFC 9964): OID4AC signs with that one
// algorithm at every end, so there is no second key type to choose.
//
// On disk each key is its AKP private JWK, mode 0600:
//
//   {"kty":"AKP","alg":"ML-DSA-65","pub":"<1952 bytes b64url>",
//    "kid":"<RFC 7638 thumbprint>","priv":"<32-byte seed b64url>"}
//
// The seed in `priv` IS the private key: the expanded ML-DSA secret
// key is derived from it in memory and never written. Back up the
// seed, not anything derived from it.
//
// An OKP (Ed25519) or EC (P-256) key is refused with ClassicalKeyError.
// It is never converted: an Ed25519 key cannot become an ML-DSA-65 key,
// and the Authorization Server accepts only ML-DSA-65, so the operator
// generates a new key and registers the agent again.
//
// The RFC 7638 thumbprint ({"alg","kty","pub"}) is what the AS embeds
// in JWT-AT cnf.jkt and in the SD-JWT VC mandate cnf.jkt; the MCP
// recomputes it locally so it can present matching proofs without
// asking the AS what value was bound.

import { promises as fs } from "node:fs";
import { dirname } from "node:path";

import {
  ALG,
  KTY,
  MlDsaKeyError,
  b64urlEncode,
  generateKeyPair,
  jwkThumbprint,
  keyPairFromPrivateJwk,
  keyPairFromSeed,
  privateJwk as akpPrivateJwk,
  publicJwk as akpPublicJwk,
  type AkpPrivateJwk,
  type AkpPublicJwk,
  type MlDsaKeyPair,
} from "./mldsa.js";

export interface StoredKey {
  alg: typeof ALG;
  /** RFC 7638 thumbprint unless the key was created with another kid. */
  kid: string;
  /** {kty, alg, pub, kid}: what the AS registration records. */
  publicJwk: AkpPublicJwk;
  /** {kty, alg, pub, kid, priv}: what the key file holds. */
  privateJwk: AkpPrivateJwk;
}

/**
 * A persisted or supplied key is an Ed25519 (kty OKP) or P-256 (kty EC)
 * key. The message tells the operator what to do; nothing is converted
 * or replaced silently.
 */
export class ClassicalKeyError extends MlDsaKeyError {
  constructor(message: string) {
    super(message);
    this.name = "ClassicalKeyError";
  }
}

const REGISTER_AGAIN =
  "OID4AC signs with ML-DSA-65 only, and the Authorization Server " +
  "refuses any other key. Generate a new key and register the agent again: remove " +
  "the agent's key files (dpop_jwk.json and client_assertion_jwk.json; " +
  "client.json goes stale with them), then run `oid4pay-mcp register " +
  "--setup-token <code>` with a new setup token from the Wallet Portal " +
  "(or registerAgentForUser for each end user). The new keys are " +
  "ML-DSA-65 AKP JWKs.";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function describeClassicalKey(jwk: Record<string, unknown>): string | undefined {
  const kty = jwk["kty"];
  if (kty !== "OKP" && kty !== "EC") {
    return undefined;
  }
  const crv = typeof jwk["crv"] === "string" ? jwk["crv"] : undefined;
  const alg = typeof jwk["alg"] === "string" ? `, alg ${jwk["alg"]}` : "";
  const name = crv ?? (kty === "OKP" ? "OKP" : "EC");
  return `a classical ${name} key (kty ${kty}${alg})`;
}

// Refuse a classical key wherever one enters: a key file, a StoredKey
// an integrator built from its own storage, a private JWK.
function refuseClassical(jwk: unknown, where: string): void {
  if (!isRecord(jwk)) {
    return;
  }
  const classical = describeClassicalKey(jwk);
  if (classical !== undefined) {
    throw new ClassicalKeyError(`${where} holds ${classical}. ${REGISTER_AGAIN}`);
  }
}

// Derived key pairs per StoredKey object: ML-DSA keygen from the seed
// costs more than a map lookup, and every proof and assertion signs.
// The cached seed and pub are compared on every hit so a StoredKey
// object whose JWK was replaced is derived again.
const pairCache = new WeakMap<object, { priv: string; pub: string; pair: MlDsaKeyPair }>();

function remember(stored: StoredKey, pair: MlDsaKeyPair): void {
  pairCache.set(stored, {
    priv: stored.privateJwk.priv,
    pub: stored.privateJwk.pub,
    pair,
  });
}

function storedKeyFromPair(pair: MlDsaKeyPair): StoredKey {
  const stored: StoredKey = {
    alg: ALG,
    kid: pair.kid,
    publicJwk: akpPublicJwk(pair),
    privateJwk: akpPrivateJwk(pair),
  };
  remember(stored, pair);
  return stored;
}

/** A StoredKey from a 32-byte seed (deterministic; tests and key import). */
export function storedKeyFromSeed(seed: Uint8Array, kid?: string): StoredKey {
  return storedKeyFromPair(keyPairFromSeed(seed, kid));
}

/**
 * A StoredKey from an AKP private JWK ({kty:"AKP", alg:"ML-DSA-65", pub,
 * priv, kid?}). An OKP or EC JWK raises ClassicalKeyError; another kty
 * or alg, a malformed seed or a pub that does not belong to the seed
 * raises MlDsaKeyError.
 */
export function storedKeyFromPrivateJwk(
  jwk: unknown,
  where: string = "the private JWK",
): StoredKey {
  refuseClassical(jwk, where);
  try {
    return storedKeyFromPair(keyPairFromPrivateJwk(jwk));
  } catch (err) {
    if (err instanceof MlDsaKeyError) {
      throw new MlDsaKeyError(`${where}: ${err.message}`);
    }
    throw err;
  }
}

// Generate a fresh ML-DSA-65 key: 32 random seed bytes, the key pair
// derived from them, kid = RFC 7638 thumbprint. Async so callers can `await` it.
export async function generateMlDsaKey(kid?: string): Promise<StoredKey> {
  return storedKeyFromPair(generateKeyPair(kid));
}

/**
 * The key pair that signs with a StoredKey. Refuses a StoredKey holding
 * an OKP or EC key (ClassicalKeyError) and one whose priv, pub and alg
 * do not form an ML-DSA-65 key (MlDsaKeyError); the alg is checked
 * before the key is used.
 */
export function signingKeyPair(stored: StoredKey): MlDsaKeyPair {
  if (!isRecord(stored)) {
    throw new MlDsaKeyError("agent key must be a StoredKey object");
  }
  const cached = pairCache.get(stored);
  const priv = isRecord(stored.privateJwk) ? stored.privateJwk.priv : undefined;
  const pub = isRecord(stored.privateJwk) ? stored.privateJwk.pub : undefined;
  if (cached !== undefined && cached.priv === priv && cached.pub === pub && stored.alg === ALG) {
    return cached.pair;
  }
  const where = `the agent key ${JSON.stringify(stored.kid)}`;
  refuseClassical(stored.privateJwk, where);
  if (stored.alg !== ALG) {
    throw new MlDsaKeyError(
      `${where} has alg ${JSON.stringify(stored.alg)}; agent keys are ${ALG}. ${REGISTER_AGAIN}`,
    );
  }
  let pair: MlDsaKeyPair;
  try {
    pair = keyPairFromPrivateJwk(stored.privateJwk);
  } catch (err) {
    throw new MlDsaKeyError(`${where}: ${(err as Error).message}`);
  }
  remember(stored, pair);
  return pair;
}

// Public-only view of a stored key: {kty, alg, pub, kid}. This is the
// JWK the AS registration records (dpop_jwk, private_key_jwt_jwk and
// the jwks of the wallet registration). `kid` stays because audit
// traces reference it; `priv` never leaves the key file.
export function publicJwkOnly(stored: StoredKey): AkpPublicJwk {
  const pair = signingKeyPair(stored);
  return { kty: KTY, alg: ALG, pub: b64urlEncode(pair.publicKey), kid: stored.kid };
}

// The JWK a DPoP proof (and a KB-JWT) embeds in its header: exactly
// {kty, alg, pub} (RFC 9449
// section 4.2 forbids private members; `kid` is dropped because the
// binding is the thumbprint, which covers alg, kty and pub only.
export function dpopHeaderJwk(stored: StoredKey): AkpPublicJwk {
  const pair = signingKeyPair(stored);
  return { kty: KTY, alg: ALG, pub: b64urlEncode(pair.publicKey) };
}

export async function jktThumbprint(stored: StoredKey): Promise<string> {
  return jwkThumbprint(dpopHeaderJwk(stored));
}

// Persist a StoredKey to disk as its AKP private JWK. The file is
// rewritten atomically (write to .tmp then rename) and chmod-ed 0600
// so only the owning user can read the seed. A key that does not
// validate (a classical key, a seed that does not match its pub) is
// refused before anything is written.
export async function writeStoredKey(
  path: string,
  stored: StoredKey,
): Promise<void> {
  const pair = signingKeyPair(stored);
  const jwk: AkpPrivateJwk = {
    kty: KTY,
    alg: ALG,
    pub: b64urlEncode(pair.publicKey),
    kid: stored.kid,
    priv: b64urlEncode(pair.seed),
  };
  await fs.mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const body = JSON.stringify(jwk, null, 2);
  const tmp = `${path}.tmp`;
  await fs.writeFile(tmp, body, { encoding: "utf-8", mode: 0o600 });
  await fs.chmod(tmp, 0o600);
  await fs.rename(tmp, path);
  // The rename above preserves the mode but defensively chmod the
  // destination too: on platforms where rename copies metadata
  // weirdly the explicit chmod is the load-bearing line.
  await fs.chmod(path, 0o600);
}

// Read a key file. The file holds the AKP private JWK. Any OKP or EC JWK
// (bare or wrapped as {alg, publicJwk, privateJwk, kid}) raises
// ClassicalKeyError naming the file; nothing is converted and nothing
// is overwritten.
export async function readStoredKey(path: string): Promise<StoredKey> {
  const body = await fs.readFile(path, "utf-8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new MlDsaKeyError(`${path} is not a JSON key file`);
  }
  if (!isRecord(parsed)) {
    throw new MlDsaKeyError(`${path} does not hold a JWK`);
  }
  const wrapped = isRecord(parsed["privateJwk"]) ? parsed["privateJwk"] : undefined;
  if (wrapped !== undefined) {
    refuseClassical(wrapped, path);
  }
  return storedKeyFromPrivateJwk(parsed, path);
}

export async function loadOrCreateStoredKey(
  path: string,
): Promise<StoredKey> {
  try {
    return await readStoredKey(path);
  } catch (err: unknown) {
    if (
      err !== null &&
      typeof err === "object" &&
      "code" in err &&
      (err as { code: string }).code === "ENOENT"
    ) {
      const fresh = await generateMlDsaKey();
      await writeStoredKey(path, fresh);
      return fresh;
    }
    throw err;
  }
}
