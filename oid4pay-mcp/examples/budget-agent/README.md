# Budget agent: OID4Pay Approvals in one example

Status: test mode only. The backend's charge function is a stub and moves no
money.

This example runs the whole Approvals loop with the agent SDK of
`@oid4pay/oid4pay-mcp` and the merchant SDK `@oid4pay/oid4ac-merchant`:

1. Your agent registers for one end user, with the setup token that user made
   in the OID4Pay wallet.
2. It asks the user once for a budget: EUR 50 for 7 days, at most EUR 20 per
   payment.
3. It prints the approve link and resumes until the user decides.
4. It pays EUR 12 inside the budget: OID4Pay issues the mandate without a human
   step. Then it tries EUR 35, over the cap per payment: the answer is
   `approval_pending`, and the user approves that one payment on its own.

Your backend is the payee. It verifies each mandate with the merchant SDK,
charges the user on your own payment provider, and reports the outcome to
OID4Pay with `POST /settlement/external`. The report charges nothing: OID4Pay
records it under the mandate and signs a receipt when the payment succeeded.

## Files

| File | What it does |
| --- | --- |
| `src/agent.ts` | The agent: register for the user, ask for the budget, resume, pay. |
| `src/backend.ts` | Your backend as the payee: orders, signed per-order offers, nonces and the payment endpoint. |
| `src/report.ts` | The report to OID4Pay: the merchant assertion and `POST /settlement/external`. |

## What you need

- Node.js 22.6 or later. The scripts run the TypeScript files with Node's type
  stripping, so there is no build step.
- A tenant in test mode with budgets and payment reports switched on. We set
  it up with you: partners@oid4pay.com.
- A test user in the OID4Pay wallet, who makes the setup token and approves
  the requests.
- Your backend at a public https origin (a tunnel to your machine works),
  registered as a payee in the OID4Pay directory with the three values that
  `npm run backend` prints: the merchant audience, `jwks_url` and
  `payment_api_base`. The agent checks every offer against that registration.

## Keys: ML-DSA-65 only

OID4Pay signs and verifies with one algorithm, ML-DSA-65 (FIPS 204). The
payee key in `.data/payee-key.json`, the signatures on your offers
(`alg="ml-dsa-65"`), the merchant assertion of your reports and the agent's
keys in `AGENT_STORE_DIR` are all ML-DSA-65. The payee key file holds the AKP
private JWK `{"kty":"AKP","alg":"ML-DSA-65","pub":"...","kid":"...","priv":"..."}`,
where `priv` is the 32-byte seed; `/.well-known/jwks.json` serves the public
half with `"alg":"ML-DSA-65"`.

A key of another type (for example Ed25519) is refused, never converted.

- If `.data/payee-key.json` (or your `PAYEE_KEY_FILE`) holds another key type,
  the backend stops with a message. Delete the file; the backend creates an
  ML-DSA-65 key on the next start. The directory registration keeps its
  `jwks_url`, which then serves the new key.
- If the agent's store directory (`AGENT_STORE_DIR`) holds another key type,
  delete it and run the agent again with a new `SETUP_TOKEN` from the wallet:
  the agent registers again with new keys.

ML-DSA-65 tokens are large: the agent's payment request carries about 13 KB
in its `Authorization` and `DPoP` headers. The backend accepts headers up to
64 KB (`createServer({ maxHeaderSize: 65536 })`); give a proxy or tunnel in
front of it the same limit.

## Install and typecheck

```sh
npm install
npm run typecheck
```

The typecheck needs no credentials and no network once the dependencies are
installed. `tsconfig.json` maps `@oid4pay/oid4pay-mcp/agent-sdk` to this
repository's `src/agent-sdk.ts` (`paths`); run `npm ci` once in `oid4pay-mcp/`
first. Outside this repository, delete the `paths` block and the installed
package is used.

## Run

Terminal 1, your backend:

```sh
PUBLIC_URL=https://pay.example.com npm run backend
```

Terminal 2, the agent. The first run registers the agent for the user:

```sh
BACKEND_URL=https://pay.example.com SETUP_TOKEN=<setup token> npm run agent
```

Leave `SETUP_TOKEN` out on later runs: the agent's keys and registration stay
in `AGENT_STORE_DIR`. A resume token lives in the agent process only, so the
agent waits for each decision in the same run.

| Variable | Used by | Default |
| --- | --- | --- |
| `PUBLIC_URL` | backend | none: the https origin of your backend, which is also your merchant audience |
| `PORT` | backend | `8787` |
| `PAYEE_KEY_FILE` | backend | `.data/payee-key.json`, created on the first start |
| `BACKEND_URL` | agent | none: the same origin as `PUBLIC_URL` |
| `SETUP_TOKEN` | agent | none: needed on the first run for a user |
| `AGENT_STORE_DIR` | agent | `.data/agent/user-1`: one directory per end user |
| `OID4PAY_AS_URL` | both | `https://as.oid4pay.com` |

## What you see

```text
Registered agent client <client_id> for this user.
Asking for a budget: EUR 50.00 for 7 days, at most EUR 20.00 per payment.
  Ask the user to approve: <approve_url>
  Waiting up to 900 seconds for the decision.
Budget granted: <grant_id>, EUR 50.00 in total, EUR 20.00 per payment, until <date>.
Paying EUR 12.00 for coffee beans (inside the budget).
  paid: order <order_id>, receipt signed
Paying EUR 35.00 for headphones (over the cap per payment).
  approval_pending: the human must approve this request
  Ask the user to approve: <approve_url>
  Waiting up to 900 seconds for the decision.
  paid: order <order_id>, receipt signed
```

The payment inside the budget never waits for a human. The agent passes the
`scan` consent hint on every payment; it only takes effect when a payment
falls outside the budget.

## How the backend handles a payment

`POST /oid4ac/payment` in `src/backend.ts` runs four steps:

1. Verify the mandate with `verifyMandate` from `@oid4pay/oid4ac-merchant`.
   Every expected value comes from your order, never from the request: the
   nonce you issued, the order's `offer_digest`, the amount, the currency and
   your own audience as the payee.
2. Charge the user on your payment provider (`chargeOnYourProvider`, a stub).
3. Report the outcome to OID4Pay (`src/report.ts`).
4. Answer the agent with `{"order_id", "settlement": {"id", "status"}, "receipt"}`.
   The agent reports `paid` only when `settlement.status` is `succeeded`.

The report is authenticated with a merchant assertion: an ML-DSA-65 JWT signed
with the key in your directory JWKS. OID4Pay refuses an assertion signed with
any other algorithm.

```text
header  {"alg": "ML-DSA-65", "typ": "JWT", "kid": "<kid in your JWKS>"}
claims  {"iss": "<your audience>", "sub": "<your audience>",
         "aud": "https://as.oid4pay.com", "iat": <now>, "exp": <now + 60>,
         "jti": "<unique>"}
```

```http
POST /settlement/external
Authorization: Bearer <merchant assertion>
Content-Type: application/json

{"presentation": "<the agent's presentation>", "order_id": "<order id>",
 "offer_digest": "<the order's offer_digest>", "amount_minor": 1200,
 "currency": "EUR", "idempotency_key": "order-<order id>",
 "outcome": "succeeded", "psp_reference": "<your provider's reference>"}
```

The answer is `{"settlement_id", "status": "succeeded|failed", "rail": "external", "receipt"}`.
`receipt` is a signed JWS for `succeeded` and null for `failed`. It attests that
your backend reported the payment under a valid mandate; your payment provider,
not OID4Pay, saw the funds.

- The mandate is single use: the report uses it up.
- The report is idempotent on `idempotency_key`. The same key with a different
  body answers `409 idempotency_key_conflict`.
- `"outcome": "failed"` (with a `failure_code`) gives the budget its amount back.
- `503 external_rail_disabled` means payment reports are switched off for your
  tenant.

## Payment results

`pay()` and `resume()` answer with exactly one `status`:

| `status` | Meaning |
| --- | --- |
| `approval_pending` | A human must approve. Show `approve_url`, then call `resume(resume_token)`. |
| `paid` | Your backend answered with a settlement status of `succeeded`. |
| `processing` | The payment is not final yet. |
| `action_required` | The card holder must act. |
| `failed` | Refused or failed: `error.code`, and `failure_code` when the refusing party named one. |

`requestBudget()` answers `approval_pending`, then `resume()` answers `granted`
with the `grant_id`, or `failed`.

## Before you build on it

- Keep the payee key in your secret store. The example writes
  `.data/payee-key.json` (an ML-DSA-65 seed) on the first start, for a local
  trial only.
- Protect `POST /orders` with your own authentication: only your agent should
  create orders.
- Keep orders and nonces in your database. The example keeps them in memory.
- When a report fails on the network, the charge stands: send the same report
  again later with the same idempotency key. The example answers the agent
  `processing` and logs the order.
- When OID4Pay refuses a report (for example because the user revoked the
  budget a moment earlier), refund or void the charge. The example calls a stub.
- The payment request also carries a DPoP proof, which this example does not
  check: the key-binding JWT in the presentation already proves that the agent
  holds the mandate key, for your nonce and your audience.
