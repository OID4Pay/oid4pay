# @oid4pay/oid4pay-mcp

[![release](https://img.shields.io/github/v/release/OID4Pay/oid4pay)](https://github.com/OID4Pay/oid4pay/releases)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

OID4Pay MCP server: agent-initiated payments via OID4AC.

This package lets an AI agent (Claude Desktop, an IDE MCP client, or a bespoke
tool loop) pay on behalf of an authenticated human under a cryptographically
bounded authorisation. The agent holds its own DPoP and `private_key_jwt`
keys on disk, mints a Key-Binding JWT per merchant, and drives the full OID4AC
flow (PAR, DPoP, JWT access tokens, SD-JWT VC mandates) against the OID4Pay
Authorization Server. Token issuance always stays with the Authorization
Server; this package never mints tokens itself.

## Install

The package is not on the npm registry yet. Install it from the
[v0.1.0 GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0):

```sh
npm install -g https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-oid4pay-mcp-0.1.0.tgz
```

This installs the `oid4pay-mcp` binary on your PATH.

## Pair the agent

Before the agent can transact it must be paired with a human's wallet. Issue a
one-shot setup token from the Wallet Portal, then run:

```sh
oid4pay-mcp register --setup-token <code>
```

Options:

- `--setup-token <code>` (required): the one-shot token from the Wallet Portal.
- `--as-url <url>`: Authorization Server URL, https only (default
  `$OID4PAY_AS_URL`, then `https://as.oid4pay.com`).
- `--redirect-uri <url>`: redirect URI the agent uses after consent
  (default `http://127.0.0.1:8765/oid4ac/callback`, an RFC 8252 loopback).
- `--client-name <name>`: a human-readable label for the agent.

`register` generates the agent's DPoP and `private_key_jwt` keys (if not
already present), calls the AS `/oauth/register` endpoint (RFC 7591 dynamic
client registration), and persists the resulting `client_id` under
`${XDG_DATA_HOME:-$HOME/.local/share}/oid4pay-mcp/` (files mode 0600).

`register` is the way to pair, and the only way to pair again: it replaces an
existing registration, which a tool never does (see
[Security model](#security-model)).

### Keys: ML-DSA-65 only

OID4AC signs with one algorithm, ML-DSA-65 (FIPS 204). Both agent keys are
ML-DSA-65 keys, each stored as its AKP private JWK:

```text
dpop_jwk.json              {"kty":"AKP","alg":"ML-DSA-65","pub":"...","kid":"...","priv":"..."}
client_assertion_jwk.json  the same shape, a different key
client.json                {"client_id", "as_url", "registered_at", "redirect_uris"}
```

`priv` is the 32-byte seed, which is the whole private key: back up and
protect these files as secrets. `kid` is the RFC 7638 thumbprint of
`{"alg","kty","pub"}`, the value the AS binds into `cnf.jkt`. The AS
registration receives the public JWK only (`kty`, `alg`, `pub`, `kid`).

DPoP proofs, client assertions and KB-JWTs are ML-DSA-65 JWTs (`"alg":"ML-DSA-65"`);
a signature is 3309 bytes, so a DPoP proof is about 8.2 KB and a merchant
payment request carries about 13 KB in its `Authorization` and `DPoP`
headers. A proxy or server in that path needs a header limit of 64 KB.

### A key file of another type

The Authorization Server accepts ML-DSA-65 keys only, and the MCP does not
convert other keys. If a key file holds an Ed25519 or P-256 key, the MCP
stops with a `ClassicalKeyError` that names the file. Remove
`dpop_jwk.json`, `client_assertion_jwk.json` and `client.json` from the data
directory (or from the end user's `storeDir`), mint a new setup token in the
Wallet Portal, and run `oid4pay-mcp register --setup-token <code>` again (or
`registerAgentForUser` for that end user).

## One agent client per end user (agent builders)

The Authorization Server binds an agent client to ONE owner: the end user who
minted the setup token in the Wallet Portal. Every mandate and every budget
that client obtains is that end user's. An agent that acts for many end users
therefore registers one client per end user, each with its own keys and
registration in its own store directory. A client acting for many end users is
not supported.

```ts
import { AgentPaymentsClient, registerAgentForUser } from "@oid4pay/oid4pay-mcp/agent-sdk";

// Once per end user, with the setup token that user minted in the wallet.
const { clientId } = await registerAgentForUser({
  setupToken: tokenFromTheUser,
  asUrl: "https://as.oid4pay.com",
  storeDir: `/var/lib/my-agent/users/${userId}`,
});

// Whenever the agent acts for that user.
const agent = await AgentPaymentsClient.fromAgentState({
  storeDir: `/var/lib/my-agent/users/${userId}`,
});
```

`registerAgentForUser` runs the same registration as the `register` command
(no Authorization Server change), reuses keys already in `storeDir`, records
the redirect URIs it registered, and throws when the Authorization Server
refuses the setup token. Keep each store directory private to the end user it
belongs to: it holds that agent's private keys.

## Run the server (Claude Desktop and other MCP clients)

The server speaks MCP over stdio. Start it with:

```sh
oid4pay-mcp serve
```

`serve --as-url <url>` names the Authorization Server that a first registration
through a tool (`agent_register`, `agent_wallet_register`) uses; without it the
server uses `$OID4PAY_AS_URL`, then `https://as.oid4pay.com`. A tool never takes
an Authorization Server URL as input.

To wire it into Claude Desktop, add an entry to your
`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "oid4pay": {
      "command": "oid4pay-mcp",
      "args": ["serve"]
    }
  }
}
```

Restart Claude Desktop; the OID4Pay tools then appear to the model.

## Tools

The server registers thirteen tools. The `auth` column records what credential
each tool requires: `setup_token` (a one-shot Wallet Portal token), `agent_at`
(an agent access token the server obtains for you), or `wallet_at` (a
wallet-session access token the principal authorised the agent to present).
Tools that pay, register, revoke or otherwise change state carry the MCP
annotations `destructiveHint` and `openWorldHint`; the listing and browse tools
carry `readOnlyHint`.

Every payment tool pays a merchant-signed per-order offer: the merchant,
amount, currency and line items come from the signed offer, never from tool
input.

| Tool | Auth | What it does |
| --- | --- | --- |
| `agent_register` | `setup_token` | First-time pairing only: generate or load the agent's keypairs and register with the configured AS; persists the issued `client_id`. Refuses when the agent is already registered. |
| `agent_payment_initiate` | `agent_at` | Pay one signed per-order offer (`offer_url`) through the OID4AC flow (PAR, authorize, token, merchant leg). Optional `payment_api_base` (same origin as the directory registration only), `scope`, `redirect_uri`, `consent_mode_hint`. |
| `agent_pay_uri` | `agent_at` | Pay the order named by an `oid4ac://pay` URI (QR or link): verifies the signed offer, then runs the order-bound payment. |
| `agent_payment_resume` | `agent_at` | Check once whether the human approved a payment or budget request that answered `approval_pending`, and finish it after the approval. |
| `agent_budget_request` | `agent_at` | Ask the human once for a budget: a standing, bounded spend authority of this agent (total, per-payment cap, currency, payees, expiry). |
| `discovery_list_merchants` | none | List verified merchants from the OID4Pay directory, with optional country, currency, rail, and free-text filters. |
| `agent_browse_merchant` | none | Fetch a single merchant's signed catalog via the directory proxy and verify its ML-DSA-65 RFC 9421 signature against the JWKS of the merchant's verified directory registration; an unsigned or unverifiable catalog is refused. |
| `agent_wallet_register` | `setup_token` | First-time pairing only: register an agent with display metadata (label, purpose) for the Wallet Portal agents list. Refuses when the agent is already registered. |
| `agent_wallet_list_agents` | `wallet_at` | List the principal's registered agents (requires the `wallet:read` scope). |
| `agent_wallet_revoke_agent` | `wallet_at` | Cascade-revoke an agent's active token families (requires the `wallet:write` scope). |
| `agent_dsar_initiate` | `wallet_at` | Initiate a GDPR Article 15 (access) or Article 20 (portability) data request on behalf of the principal. Takes the wallet-session bearer token as a tool argument (see the warning below). |
| `agent_payment_history` | `wallet_at` | Return the principal's payment history (succeeded and disputed) in a UI-friendly projection. Takes the wallet-session bearer token as a tool argument (see the warning below). The AS endpoint has a kill switch, `OID4PAY_WALLET_PAYMENT_HISTORY_ENABLED`, on the AS side: while the AS operator has it off the tool reports the 503. |
| `agent_buy_cheapest_from_store` | `agent_at` | Fetch a merchant's catalog, pick the cheapest in-stock match under a cap, and pay that item's signed per-order offer (order-bound; refuses an offer over the cap). |

A machine-readable specification of every tool (input schema, output shape,
auth requirement, annotations) ships at `docs/tool-spec.json`.

**Warning: the wallet session token passes through the model.**
`agent_dsar_initiate` and `agent_payment_history` take a `principal_token`
argument: the principal's wallet-session bearer token, a credential for the
human's whole wallet (not a mandate, and not scoped to this agent). Because it
is a tool argument it passes through the model context and any log of the
conversation, and a prompt injection can ask for it or send it on. Hand the
agent that token only for one request you trust it with, and prefer the Wallet
Portal for these requests. The agent's own mandate is never sent by these
tools.

## Security model

The model that drives the tools is untrusted: a prompt injection can make it
call any tool with any argument. The server therefore:

- never lets a tool name the Authorization Server. Every tool uses the AS in
  `client.json`. `agent_register` and `agent_wallet_register` work only while
  no registration exists, take the AS from `serve --as-url` or `OID4PAY_AS_URL`
  (default `https://as.oid4pay.com`), and refuse otherwise with a message that
  tells the human to run `oid4pay-mcp register` in a terminal.
- requires https for every outbound URL: the AS, the directory
  (`OID4PAY_DISCOVERY_URL`), `offer_url`, `store_url`, the merchant payment
  API and the merchant JWKS. A URL with credentials in it is refused.
- refuses model-supplied and merchant-supplied hosts that are or resolve to a
  loopback, link-local, private (RFC 1918, ULA), unspecified or reserved
  address. The name is resolved before the connection and every answer must be
  public. The lookup narrows the window for a DNS rebinding answer but cannot
  close it, because the runtime fetch resolves the name again when it
  connects; run the server where it has no route to internal services.
- refuses redirects on every request that carries a token, a proof or an
  assertion, and reads at most 1 MiB of any response.
- shows the human an `approve_url` only when it is https and on the origin of
  the registered AS or its wallet portal (`https://wallet.oid4pay.com` for
  `https://as.oid4pay.com`). Another wallet portal origin is listed in
  `OID4PAY_MCP_APPROVE_ORIGINS`.
- accepts a `payment_api_base` only on the origin of the merchant's directory
  registration.
- creates the data directory mode 0700 and the key files mode 0600.

## Payment results

`agent_payment_initiate`, `agent_pay_uri`, `agent_buy_cheapest_from_store` and
`agent_payment_resume` answer with exactly one `status`:

| `status` | Meaning | Members |
| --- | --- | --- |
| `approval_pending` | A human must approve (scan or dashboard). | `approve_url`, `approval_code` (optional), `request_uri`, `expires_in`, `resume_token` |
| `paid` | The merchant reports the settlement `succeeded`. | `order_id`, `settlement_id`, `receipt` |
| `processing` | The settlement is not final yet. | `order_id`, `settlement_id` |
| `action_required` | The card needs its holder. | `order_id`, `settlement_id` |
| `failed` | Refused or failed. | `error` (`code`, `description`), `failure_code` (optional: the code the refusing party named in its 402 or other 4xx body) |

`paid` comes only from the settlement status in the merchant's answer, never
from an HTTP status (a merchant answers 202 for a payment that is still
processing).

No tool waits for a human. When the Authorization Server asks for an
approval, the tool answers `approval_pending` at once: show `approve_url` to
the human, then call `agent_payment_resume` with the `resume_token`. Each
resume checks the approval once and answers `approval_pending` again until
the human decides; after an approval it finishes the payment and answers like
the call that started it. A `resume_token` lives in the memory of this server
process only and expires with the pending approval: `expires_in` is the number
of seconds the Authorization Server gives the human (900 when it does not
say).

## Budgets

`agent_budget_request` asks the human once for a budget: currency,
`max_total_minor`, `max_per_payment_minor`, `valid_until` (Unix time) or
`valid_days`, and optionally `payees`, `max_payments` and `label`. The tool
checks the budget rules before it sends anything (integer amounts,
`0 < max_per_payment_minor <= max_total_minor`, at most 30 days, at most 20
payees given as https origins, a label of at most 80 characters) and answers
`failed` (`invalid_authorization_details`) when a rule is broken. A budget
always needs a human, so the tool answers `approval_pending`;
`agent_payment_resume` then answers `granted` with the `grant_id` and the
approved budget. Payments inside the budget get their mandate without a human
step; a payment outside it steps up to the human as usual.

## Environment

- `OID4PAY_AS_URL`: the Authorization Server (https) for `register` and for a
  first registration through a tool (defaults to `https://as.oid4pay.com`).
  Once registered, the AS in `client.json` is used.
- `OID4PAY_DISCOVERY_URL`: override the discovery service base URL, https only
  (defaults to `https://discover.oid4pay.com`).
- `OID4PAY_MCP_DATA_DIR`: override the on-disk state directory. Without it the
  state lives in `${XDG_DATA_HOME:-$HOME/.local/share}/oid4pay-mcp/`.
- `OID4PAY_MCP_APPROVE_ORIGINS`: comma-separated https origins of a
  self-hosted wallet portal whose `approve_url` the server may show.
- `OID4PAY_WALLET_PAYMENT_HISTORY_ENABLED`: not read by this package. It is the
  kill switch of the Authorization Server's `GET /wallet/payment-history`
  endpoint; while the AS operator has it off, `agent_payment_history` reports
  the 503 the AS answers.
- `OID4PAY_MCP_ALLOW_LOOPBACK_HTTP`: test-only, off by default. Set to `1` to
  let the server talk plain http to a loopback address (a local fake AS or
  merchant in a test suite). It does not lift the https requirement for any
  other host, and it must never be set in production.

## MCP registry

`server.json` describes this server for the MCP registry (name
`com.oid4pay/oid4pay-mcp`, an npm package that runs over stdio, with the
environment variables under Environment). The `mcpName` field in
`package.json` carries the same name. The `com.oid4pay` namespace is verified
by DNS: the owner of `oid4pay.com` publishes the proof record, so only that
owner can publish under it.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
