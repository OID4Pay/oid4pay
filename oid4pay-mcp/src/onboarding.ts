// Builder onboarding: register one agent client per end user.
//
// The AS binds an agent client to ONE owner principal: the end user who
// minted the setup token in the Wallet Portal. An agent builder that acts
// for many end users therefore registers one client per end user, each
// with its own DPoP and private_key_jwt key pair and its own registration
// record, kept in a store directory of that end user. This is the same
// RFC 7591 dynamic client registration the `oid4pay-mcp register` CLI
// runs, as a function.

import { OID4PayClient } from "./lib/oid4ac.js";
import { publicJwkOnly } from "./lib/jwk.js";
import {
  DEFAULT_REDIRECT_URI,
  loadOrCreateKeys,
  writeRegistration,
} from "./server/state.js";

export interface RegisterAgentForUserArgs {
  /** One-shot setup token the end user minted in the Wallet Portal. */
  setupToken: string;
  /** Authorization Server base URL, e.g. https://as.oid4pay.com. */
  asUrl: string;
  /**
   * Directory that holds this end user's agent keys and registration
   * (files mode 0600). Use one directory per end user; pass the same
   * directory to `AgentPaymentsClient.fromAgentState({ storeDir })`.
   */
  storeDir: string;
  /** Redirect URIs to register. Defaults to the RFC 8252 loopback URI. */
  redirectUris?: string[];
  /** Human-readable agent label shown to the end user. */
  clientName?: string;
  fetchImpl?: typeof fetch;
}

export interface RegisteredAgent {
  /** The client_id the AS issued for this end user's agent. */
  clientId: string;
  asUrl: string;
  storeDir: string;
}

/**
 * Register an agent client for one end user and persist its keys and
 * registration under `storeDir`. Keys already in `storeDir` are reused.
 * Throws when the AS refuses the registration (for example a used or
 * expired setup token); nothing is written to the registration record
 * then.
 */
export async function registerAgentForUser(
  args: RegisterAgentForUserArgs,
): Promise<RegisteredAgent> {
  if (args.setupToken.length === 0) {
    throw new Error("registerAgentForUser: setupToken is required");
  }
  if (args.storeDir.length === 0) {
    throw new Error("registerAgentForUser: storeDir is required");
  }
  const redirectUris =
    args.redirectUris !== undefined && args.redirectUris.length > 0
      ? args.redirectUris
      : [DEFAULT_REDIRECT_URI];
  const keys = await loadOrCreateKeys(args.storeDir);
  const client = new OID4PayClient({
    asUrl: args.asUrl,
    dpopKey: keys.dpopKey,
    clientAssertionKey: keys.clientAssertionKey,
    ...(args.fetchImpl !== undefined ? { fetchImpl: args.fetchImpl } : {}),
  });
  const reg = await client.register({
    setupToken: args.setupToken,
    redirectUris,
    ...(args.clientName !== undefined ? { clientName: args.clientName } : {}),
    dpopPublicJwk: publicJwkOnly(keys.dpopKey),
    clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
  });
  if (typeof reg.client_id !== "string" || reg.client_id.length === 0) {
    throw new Error("registerAgentForUser: the AS answered without a client_id");
  }
  await writeRegistration(
    {
      client_id: reg.client_id,
      as_url: args.asUrl,
      registered_at: Math.floor(Date.now() / 1000),
      redirect_uris: redirectUris,
    },
    args.storeDir,
  );
  return { clientId: reg.client_id, asUrl: args.asUrl, storeDir: args.storeDir };
}
