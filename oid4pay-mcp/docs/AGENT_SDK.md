# OID4Pay Agent-Payments SDK: minimal public spec

This is the default integration surface for AI-agent frameworks that
need an agent to make payments. It is a thin, opinionated facade over
the OID4AC protocol; an integrator uses it WITHOUT reading the full
protocol specification.

Status: stable public surface. Adds no wire shapes. Every call
delegates to the existing `OID4PayClient` and the existing discovery /
catalog helpers; token issuance stays with the Authorization Server
(the SDK never mints tokens).

Module: `@oid4pay/oid4pay-mcp/agent-sdk` (also re-exported from the package
root). Source: `src/agent-sdk.ts`.

## Role in the architecture

OID4Pay is a server-side agent-payments OAuth 2.0 profile. There is no
holder-side OpenID4VP and no mobile tier in this package. The
**agent** is the credential holder: `oid4pay-mcp` holds the mandate
SD-JWT VC plus the DPoP and `private_key_jwt` keys on disk and mints a
KB-JWT per merchant. This SDK is the framework-agnostic way to drive
that agent-as-holder.

```
AI-agent framework  ->  AgentPaymentsClient  ->  OID4PayClient  ->  OID4Pay AS
(LangChain, custom         (this SDK,             (raw OID4AC          (issues the
 tool loop, MCP,            opinionated            wire client)         mandate; the
 LlamaIndex, ...)           facade)                                     SDK never
                                                                        issues tokens)
```

## Bootstrapping (the agent-as-holder)

The agent must be paired once with a principal. The principal issues a
one-shot **setup token** from the Wallet Portal; the agent registers
with it (RFC 7591 Dynamic Client Registration). Three paths:

1. CLI (operator runs once):
   `oid4pay-mcp register --setup-token <code>`
   This mints the agent's DPoP + `private_key_jwt` keys, registers,
   and persists the `client_id` on disk.

2. Programmatic (inside a framework integration):

```ts
import { AgentPaymentsClient, loadOrCreateKeys } from "@oid4pay/oid4pay-mcp/agent-sdk";

const keys = await loadOrCreateKeys();
const client = AgentPaymentsClient.fromConfig({ keys });
const { clientId } = await client.register({
  setupToken: "<code from the Wallet Portal>",
  keys,
  clientName: "my-agent",
});
```

3. Programmatic, one agent client per end user (agent builders). The
   Authorization Server binds a client to the one end user who minted
   the setup token, so a builder acting for many end users registers
   one client per end user, each in its own store directory:

```ts
import { registerAgentForUser } from "@oid4pay/oid4pay-mcp/agent-sdk";

const { clientId } = await registerAgentForUser({
  setupToken: "<code the end user minted in the Wallet Portal>",
  asUrl: "https://as.oid4pay.com",
  storeDir: "/var/lib/my-agent/users/<user id>",
});
```

After pairing, every subsequent process start uses:

```ts
const client = await AgentPaymentsClient.fromAgentState();
// or, for one end user of a builder:
const forUser = await AgentPaymentsClient.fromAgentState({
  storeDir: "/var/lib/my-agent/users/<user id>",
});
```

`fromAgentState()` reads the persisted keys + registration. If the
agent was never paired it throws `AgentNotRegisteredError` with an
operator-actionable message (run `register` first). If the store holds
an Ed25519 or P-256 key it throws `ClassicalKeyError`: remove
the key files and `client.json` and register again with a new setup
token (the keys are never converted). These are the only expected
throws on the happy path; everything else returns a discriminated
result.

## The capability surface

All amounts are integer minor units (e.g. cents). Currency is ISO
4217. The SDK builds the OID4AC `authorization_details` for you; you
never hand-write a wire object.

### `discoverMerchants(filters?) -> DiscoveryMerchant[]`

Proxy the OID4Pay merchant directory (`discover.oid4pay.com`). Filter
by `country`, `currency`, `rail`, `q`, `page`, `pageSize`. The
directory only lists verified merchant identities, never their
inventory.

### `browseMerchantCatalog(merchantId) -> VerifiedCatalogPage`

Fetch one merchant's RFC 9421-signed catalog via the directory proxy
and verify its ML-DSA-65 signature against the JWKS of the merchant's
verified directory registration. The catalog must be unexpired, name
the merchant you asked for and carry the `catalog_url` of its
registration. Throws `UnverifiedCatalogError` if the body is not
signed, and `CatalogVerificationError` or `OrderOfferError` if the
signature, the merchant or the catalog URL does not check out, so an
agent never feeds an unverified catalog into a payment decision. The
result adds `signature_verified` and `verified_key_id`.

### `fetchStoreCatalog(storeUrl) -> Catalog`

Fetch a known store's catalog directly from its
`/.well-known/oid4ac-catalog` path.

### `pickCheapest(catalog, { category?, maxAmountMinor?, currency? }) -> CatalogItem | undefined`

Pure local helper: cheapest in-stock item matching the filter. No
network.

### `pay(args) -> AgentPaymentOutcome`

The mandate-bound payment act. Drives
PAR -> authorize -> token -> KB-JWT presentation -> the merchant leg
end to end. The payment is order-bound: the agent fetches the
merchant's signed per-order offer, verifies its RFC 9421 signature
against the JWKS in the merchant's directory registration, and takes
the merchant, amount, currency and lines from the signed body.

| field | meaning |
|---|---|
| `offerUrl` | the https URL of the merchant's signed per-order offer |
| `paymentApiBase?` | the merchant's payment API base (defaults to the directory's `payment_api_base`; a base on another origin than that registration is refused) |
| `extraScope?` | scope beyond the implicit `openid oid4ac:payment` |
| `consentModeHint?` | `"scan"` asks the Authorization Server for a human approval |

### `resume(resumeToken) -> AgentPaymentOutcome`

One step of a payment that answered `approval_pending`. It checks the
approval once (it never waits) and answers `approval_pending` again
while the human has not decided. After an approval it finishes the
payment and answers like `pay()`; after a refusal it answers `failed`
(`consent_denied`). A resume token lives in the memory of the agent
process only and expires with the pending approval: `expires_in` is
the number of seconds the Authorization Server gives the human (900
when it does not say).

### `requestBudget(args) -> BudgetGrantResult`

Ask the human once for a budget: a standing, bounded spend authority
of this agent. Payments inside the budget then get their mandate
without a human step; anything outside it steps up to the human.
`args`:

| field | meaning |
|---|---|
| `currency` | ISO 4217 code of the budget |
| `maxTotalMinor` | lifetime cap in minor units |
| `maxPerPaymentMinor` | cap per payment; `0 < maxPerPaymentMinor <= maxTotalMinor` |
| `validUntil?` / `validDays?` | exactly one: a Unix time at most 30 days ahead, or 1 to 30 days |
| `payees?` | up to 20 merchant audiences (https origins); absent means any payee |
| `maxPayments?` | cap on the number of payments |
| `label?` | shown to the human; at most 80 characters |
| `consentModeHint?` | `"scan"` (default) or `"dashboard"`; a budget always needs a human |

The rules are checked before anything is sent; a broken rule answers
`failed` (`invalid_authorization_details`). The usual answer is
`approval_pending`; `resume(resume_token)` then answers
`{ status: "granted", grant_id, currency, max_total_minor,
max_per_payment_minor, valid_until, payees?, max_payments?, label? }`
once the human approved, or `failed`.

### `buyCheapest(args) -> BuyCheapestOutcome`

Browse a store, pick the cheapest matching SKU under a cap, and pay
that item's signed per-order offer: the canonical agentic-commerce
act. `args`: `storeUrl`, `category?`, `maxAmountMinor`, `currency`,
`paymentApiBase?`, `consentModeHint?`. The signed offer decides what
is bought: an offer for another item, in another currency or over
`maxAmountMinor` answers `failed` (`offer_mismatch`) and nothing is
paid. Returns `{ status: "no_match" }` when nothing satisfies the
filter, otherwise the chosen item alongside the payment outcome.

## The single result shape

`pay`, `resume` and `buyCheapest` answer with exactly one `status`.
An agent loop branches on `status`; it never catches an exception for
an expected protocol result.

| `status` | meaning | members |
|---|---|---|
| `approval_pending` | a human must approve (scan or dashboard) | `approve_url`, `approval_code?`, `request_uri`, `expires_in`, `resume_token`: show `approve_url` to the human, then call `resume(resume_token)` |
| `paid` | the merchant reports the settlement `succeeded` | `order_id`, `settlement_id`, `receipt` |
| `processing` | the settlement is not final yet | `order_id`, `settlement_id` |
| `action_required` | the card needs its holder | `order_id`, `settlement_id` |
| `failed` | refused or failed | `error: { code, description? }`, `failure_code?` (the code the refusing party named in its 402 or other 4xx body) |

`paid` is never derived from an HTTP status: only a `succeeded`
settlement is `paid`. `buyCheapest` adds a `no_match` status and, on
a payment, a `chosen` field carrying the selected `CatalogItem`.

## Example: an agent buying the cheapest in-stock item

```ts
import { AgentPaymentsClient } from "@oid4pay/oid4pay-mcp/agent-sdk";

const client = await AgentPaymentsClient.fromAgentState();

const merchants = await client.discoverMerchants({ country: "NL", currency: "EUR" });
if (merchants.length === 0) throw new Error("no merchants discovered");
const m = merchants[0];

let result = await client.buyCheapest({
  storeUrl: m.catalog_url.replace(/\/\.well-known\/.*/, ""),
  category: "tea",
  maxAmountMinor: 1500,
  currency: "EUR",
});

if (result.status === "approval_pending") {
  console.log("ask the principal to approve at", result.approve_url);
  // later, for example when the agent loop comes back to this task:
  result = { chosen: result.chosen, ...(await client.resume(result.resume_token)) };
}

switch (result.status) {
  case "paid":
    console.log("bought", result.chosen.sku, "order", result.order_id);
    break;
  case "approval_pending":
    console.log("still waiting for the principal");
    break;
  case "no_match":
    console.log("nothing matched:", result.reason);
    break;
  default:
    console.log("not bought:", result.status);
}
```

## Security notes

- The SDK adds no OID4AC wire shapes and bypasses no AS check. It is
  a consumer of the Authorization Server contract.
- The agent's DPoP and `private_key_jwt` keys are distinct (RFC 7523
  client assertion vs RFC 9449 proof-of-possession use separate keys)
  ML-DSA-65 keys, each an AKP private JWK (`priv` is the 32-byte seed)
  in a mode-0600 file under the MCP data dir. Everything the agent
  signs is ML-DSA-65; it refuses EdDSA, ES256 and `alg=none` input and
  OKP or EC keys. Hardware-bound and attested keys are a future
  hardening.
- Every mandate presentation carries a per-merchant KB-JWT bound to
  the merchant audience and a fresh nonce; a leaked mandate is not
  replayable across merchants.
- The mandate stays with this agent-as-holder. The SDK never custodies
  an EUDIW PID and never mints a token; both are out of scope by
  design.

## What this SDK is not

- Not a merchant SDK. Merchants verify mandates with the
  `@oid4pay/oid4ac-merchant` SDKs (Node / Python / Go).
- Not a Wallet Portal client. The principal-facing consent surface is
  the OID4Pay wallet.
- Not an EUDIW wallet. PID custody belongs to the member-state wallet;
  this SDK is a pure client of the OID4Pay AS.
