// On-disk state for the MCP server.
//
// State lives under ${XDG_DATA_HOME:-$HOME/.local/share}/oid4pay-mcp/.
// We keep two distinct ML-DSA-65 keys (DPoP and private_key_jwt) plus
// the issued client_id in JSON files mode 0600.
//
// Layout:
//   <data_dir>/dpop_jwk.json               DPoP key: AKP private JWK
//                                           {kty, alg, pub, kid, priv}
//   <data_dir>/client_assertion_jwk.json   private_key_jwt key: same shape
//   <data_dir>/client.json                 { client_id, as_url, registered_at,
//                                            redirect_uris }
//
// `priv` is the 32-byte ML-DSA-65 seed, which is the whole private key.
// A key file that holds an Ed25519 or P-256 key is refused: reading
// one raises ClassicalKeyError (see lib/jwk.ts) instead of replacing it,
// and the operator removes the file and registers the agent again.
//
// Tests inject a custom data_dir via the `OID4PAY_MCP_DATA_DIR`
// environment variable so they never touch the user's real home dir.
//
// The module also keeps the pending human approvals of this process in
// memory (never on disk): see the "Pending approvals" section below.

import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import {
  loadOrCreateStoredKey,
  readStoredKey,
  writeStoredKey,
  type StoredKey,
} from "../lib/jwk.js";
import type { PayArgs } from "../lib/oid4ac.js";

export interface RegistrationRecord {
  client_id: string;
  as_url: string;
  registered_at: number;
  /** The redirect URIs registered; absent in records of older versions. */
  redirect_uris?: string[];
}

// The hosted Authorization Server, used when neither a flag nor
// OID4PAY_AS_URL names one.
export const DEFAULT_AS_URL = "https://as.oid4pay.com";

// The RFC 8252 loopback redirect URI an agent registers with when the
// caller names none.
export const DEFAULT_REDIRECT_URI = "http://127.0.0.1:8765/oid4ac/callback";

export const DPOP_KEY_FILE = "dpop_jwk.json";
export const CLIENT_ASSERTION_KEY_FILE = "client_assertion_jwk.json";
export const REGISTRATION_FILE = "client.json";

export function dataDir(): string {
  const overridden = process.env.OID4PAY_MCP_DATA_DIR;
  if (overridden !== undefined && overridden.length > 0) {
    return overridden;
  }
  const xdg = process.env.XDG_DATA_HOME;
  if (xdg !== undefined && xdg.length > 0) {
    return join(xdg, "oid4pay-mcp");
  }
  return join(homedir(), ".local", "share", "oid4pay-mcp");
}

export interface KeySet {
  dpopKey: StoredKey;
  clientAssertionKey: StoredKey;
}

export async function loadOrCreateKeys(dir?: string): Promise<KeySet> {
  const d = dir ?? dataDir();
  const dpopKey = await loadOrCreateStoredKey(join(d, DPOP_KEY_FILE));
  const clientAssertionKey = await loadOrCreateStoredKey(
    join(d, CLIENT_ASSERTION_KEY_FILE),
  );
  return { dpopKey, clientAssertionKey };
}

export async function readRegistration(
  dir?: string,
): Promise<RegistrationRecord | undefined> {
  const d = dir ?? dataDir();
  try {
    const raw = await fs.readFile(join(d, REGISTRATION_FILE), "utf-8");
    return JSON.parse(raw) as RegistrationRecord;
  } catch (err) {
    if (
      err !== null &&
      typeof err === "object" &&
      "code" in err &&
      (err as { code: string }).code === "ENOENT"
    ) {
      return undefined;
    }
    throw err;
  }
}

export async function writeRegistration(
  record: RegistrationRecord,
  dir?: string,
): Promise<void> {
  const d = dir ?? dataDir();
  await fs.mkdir(d, { recursive: true, mode: 0o700 });
  const path = join(d, REGISTRATION_FILE);
  const body = JSON.stringify(record, null, 2);
  await fs.writeFile(path, body, { encoding: "utf-8", mode: 0o600 });
  await fs.chmod(path, 0o600);
}

// Convenience: read DPoP and client_assertion keys without creating
// new ones. Used by tools that must fail when the agent is not
// registered yet.
export async function readKeysStrict(dir?: string): Promise<KeySet> {
  const d = dir ?? dataDir();
  const dpopKey = await readStoredKey(join(d, DPOP_KEY_FILE));
  const clientAssertionKey = await readStoredKey(
    join(d, CLIENT_ASSERTION_KEY_FILE),
  );
  return { dpopKey, clientAssertionKey };
}

// Persist a pre-generated keypair (used by the register CLI command
// to commit the registered keys to disk).
export async function writeKeys(keys: KeySet, dir?: string): Promise<void> {
  const d = dir ?? dataDir();
  await fs.mkdir(d, { recursive: true, mode: 0o700 });
  await writeStoredKey(join(d, DPOP_KEY_FILE), keys.dpopKey);
  await writeStoredKey(join(d, CLIENT_ASSERTION_KEY_FILE), keys.clientAssertionKey);
}

// ---------------------------------------------------------------------------
// Pending approvals
// ---------------------------------------------------------------------------
//
// When the AS answers an authorization request with "a human must approve",
// the agent call returns at once with an opaque resume token instead of
// waiting. The record below keeps what the later resume needs: the PKCE
// verifier, the keys that signed the PAR (the token request must prove the
// same DPoP key), the request_uri to poll, and the arguments of the payment
// or budget request to finish. Records live in this process only and expire
// with the pending approval: the expires_in of the AS pending answer, or
// 900 s when the AS gives none.

export type PendingApprovalKind = "payment" | "budget_grant";

export interface PendingApproval {
  kind: PendingApprovalKind;
  asUrl: string;
  clientId: string;
  dpopKey: StoredKey;
  clientAssertionKey: StoredKey;
  codeVerifier: string;
  redirectUri: string;
  requestUri: string;
  approveUrl: string;
  approvalCode?: string;
  /** Epoch milliseconds after which the record is no longer usable. */
  expiresAt: number;
  /** The payment to finish after approval (kind "payment"). */
  payArgs?: PayArgs;
  /** The requested budget grant entry (kind "budget_grant"). */
  grantRequest?: Record<string, unknown>;
}

export type PendingApprovalClaim =
  | { state: "claimed"; record: PendingApproval }
  | { state: "busy"; record: PendingApproval }
  | { state: "expired" }
  | { state: "unknown" };

interface PendingEntry {
  record: PendingApproval;
  inFlight: boolean;
}

const pendingApprovals = new Map<string, PendingEntry>();

function prunePendingApprovals(now: number): void {
  for (const [token, entry] of pendingApprovals) {
    if (!entry.inFlight && entry.record.expiresAt <= now) {
      pendingApprovals.delete(token);
    }
  }
}

/** Store a pending approval and return its opaque resume token. */
export function savePendingApproval(record: PendingApproval): string {
  prunePendingApprovals(Date.now());
  const token = randomBytes(32).toString("base64url");
  pendingApprovals.set(token, { record, inFlight: false });
  return token;
}

/**
 * Take a pending approval for one resume step. A claimed record stays in
 * the store, marked busy, until the caller releases it (still pending) or
 * deletes it (decided). A concurrent resume of the same token sees "busy",
 * so an authorization code is never redeemed twice.
 */
export function claimPendingApproval(token: string): PendingApprovalClaim {
  const entry = pendingApprovals.get(token);
  if (entry === undefined) {
    return { state: "unknown" };
  }
  if (entry.inFlight) {
    return { state: "busy", record: entry.record };
  }
  if (entry.record.expiresAt <= Date.now()) {
    pendingApprovals.delete(token);
    return { state: "expired" };
  }
  entry.inFlight = true;
  return { state: "claimed", record: entry.record };
}

/** Return a claimed record to the store; the human has not decided yet. */
export function releasePendingApproval(token: string): void {
  const entry = pendingApprovals.get(token);
  if (entry !== undefined) {
    entry.inFlight = false;
  }
}

/** Forget a pending approval: it was decided, or it failed for good. */
export function deletePendingApproval(token: string): void {
  pendingApprovals.delete(token);
}

/** Test hook: drop every pending approval of this process. */
export function __clearPendingApprovalsForTest(): void {
  pendingApprovals.clear();
}
