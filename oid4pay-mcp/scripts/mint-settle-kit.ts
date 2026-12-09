// Mint a settlement kit for a merchant conformance runner.
//
//   npx vite-node scripts/mint-settle-kit.ts -- \
//     --offer-url https://shop.example.com/agent/<store>/oid4ac/offer/<ref> \
//     --redirect-uri http://127.0.0.1:8976/callback > kit.json
//
// Hand kit.json to the runner, which posts the payment itself.
//
// It drives the registered agent through verify offer -> PAR -> authorize ->
// token -> merchant nonce -> presentation, then STOPS before the payment and
// prints the kit. It asks for scan consent, so someone must approve the pending
// authorization while it waits (the shopper in the wallet). The kit carries
// a live access token and the agent's DPoP private key (an ML-DSA-65 AKP
// private JWK; `priv` is the seed): keep the file out of version control
// and delete it after use. Use a test-mode order of a merchant that is in
// test mode.

import { OID4PayClient } from "../src/lib/oid4ac.js";
import { prepareOrderPayment } from "../src/lib/orderPayment.js";
import { readKeysStrict, readRegistration } from "../src/server/state.js";
import { mintSettleKit } from "./settle-kit.js";

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

async function main(): Promise<void> {
  const offerUrl = arg("--offer-url");
  const redirectUri = arg("--redirect-uri");
  if (offerUrl === undefined || redirectUri === undefined) {
    throw new Error("usage: --offer-url <url> --redirect-uri <url> [--payment-api-base <url>]");
  }
  const reg = await readRegistration();
  if (reg === undefined) throw new Error("agent is not registered; run `oid4pay-mcp register`");
  const keys = await readKeysStrict();
  const client = new OID4PayClient({
    asUrl: reg.as_url,
    clientId: reg.client_id,
    dpopKey: keys.dpopKey,
    clientAssertionKey: keys.clientAssertionKey,
  });
  const directory = process.env["OID4PAY_DISCOVERY_URL"];
  const prepared = await prepareOrderPayment({
    offerUrl,
    redirectUri,
    scope: "openid oid4ac:payment",
    paymentApiBase: arg("--payment-api-base"),
    discovery: directory ? { baseUrl: directory } : undefined,
  });
  // The shopper approves in the wallet: ask for scan consent and wait for it.
  const details = prepared.payArgs.authorizationDetails[0] as Record<string, unknown>;
  details["consent_mode_hint"] = arg("--consent") ?? "scan";
  const kit = await mintSettleKit({
    client,
    payArgs: prepared.payArgs,
    consentPollTimeoutSeconds: 150,
  });
  process.stdout.write(JSON.stringify(kit, null, 2) + "\n");
}

main().catch((err) => {
  process.stderr.write(`mint-settle-kit failed: ${(err as Error).message}\n`);
  process.exit(1);
});
