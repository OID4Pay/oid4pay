# oid4pay-oid4ac (Python)

[![PyPI](https://img.shields.io/pypi/v/oid4pay-oid4ac)](https://pypi.org/project/oid4pay-oid4ac/)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

The OID4Pay merchant SDK for Python. Verifies SD-JWT VC mandates and
RFC 9421 signed offers against the OID4Pay protocol surface.

OID4AC signs with one algorithm at every end: ML-DSA-65 (FIPS 204, in
the JOSE form of RFC 9964), a post-quantum signature. This SDK
verifies OID4Pay mandates, KB-JWTs, offers and catalogs signed with
ML-DSA-65 only, and signs catalogs with it; anything signed with
`EdDSA` or `ES256` is refused. See [Keys](#keys).

Stability: beta (`0.1.x`). Semantic Versioning: additive fields ride
a minor bump; wire-version bumps land via a major release.

## Try the verifier

`oid4pay_oid4ac.try_the_verifier` mints a fresh sample mandate with a stand-in
issuer, checks it with `verify_mandate`, and then shows what a merchant refuses:
a different order, an amount over the limit, another shop, an expired mandate
and another agent. It runs offline and makes no payment.

```sh
pip install oid4pay-oid4ac
python -m oid4pay_oid4ac.try_the_verifier
```


## Install

```
pip install oid4pay-oid4ac
```

Compatible with Flask, Django, and FastAPI. Python 3.10+. Needs
`cryptography` 50 or later (its wheels carry ML-DSA-65). The wheel
ships a `py.typed` marker so mypy strict and pyright see the inline
annotations.

## Keys

Every OID4AC key is an ML-DSA-65 key written as an RFC 9964 `AKP` JWK:

```json
{"kty": "AKP", "alg": "ML-DSA-65", "pub": "<base64url of the 1952-byte public key>",
 "kid": "merchant-key-1", "use": "sig"}
```

The private JWK adds `priv`: the base64url of the 32-byte seed, which is
the whole private key (the expanded key is derived from it and never
stored). The RFC 7638 thumbprint of the key, which `cnf.jkt` carries,
is the SHA-256 of `{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}`, members
in that order. OKP (Ed25519) and EC (P-256) JWKs are refused wherever an
OID4AC key enters.

A merchant that signs catalogs or offers generates one key, keeps the
private JWK in its secret store, and publishes the public half in its
JWKS:

```python
import base64

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


key = MLDSA65PrivateKey.generate()
public_jwk = {
    "kty": "AKP",
    "alg": "ML-DSA-65",
    "pub": b64url(key.public_key().public_bytes_raw()),
    "kid": "merchant-key-1",
    "use": "sig",
}
private_jwk = {**public_jwk, "priv": b64url(key.private_bytes_raw())}  # secret
merchant_jwks = {"keys": [public_jwk]}
```

A JWKS may also list keys OID4AC never verifies with: the AS JWKS may
carry an X25519 `use=enc` key for its audit export, and a merchant
JWKS may keep other keys. `use=enc` entries are skipped and only the
entry the `kid` (or RFC 9421 `keyid`) names is parsed; that entry must
be the AKP ML-DSA-65 key.

Sizes: a signature is 3309 bytes and a public key 1952 bytes. A mandate
presentation (issuer JWT about 5.4 KB, KB-JWT about 8.2 KB) is about
14 KB, and an offer's `Signature` header about 4.4 KB. Where a
presentation travels in an HTTP header, raise both limits in front of
the verifier: each header line up to 16 KB
(nginx `large_client_header_buffers 4 16k`), and the whole request head
up to 64 KB, since a presentation and an 8.2 KB DPoP proof together
pass 16 KB (uvicorn `h11_max_incomplete_event_size` 65536, whose
default is 16 KB; Node `--max-http-header-size=65536`). Signing is
randomised, so the same claims signed twice give different signature
bytes.

## Quick start

```python
from oid4pay_oid4ac import verify_mandate

result = verify_mandate(presentation, "https://shop.example.com",
                        jwks=as_jwks, expected_issuer="https://as.oid4pay.com",
                        expected_nonce=nonce, expected_offer_digest=digest)
print(result.mandate_id, result.amount_minor, result.currency)
```

`expected_issuer` and `expected_nonce` are required (see
[Required options](#required-options)).

## Required options

The verifier does not guess what to pin. A call that leaves one of
these out raises `MandateVerifyError` or `OfferVerifyError` with the
code `invalid_options`, naming the missing option, before any network
or crypto work. There is no opt-out flag.

| Call | Required | Why |
|---|---|---|
| `verify_mandate` | `expected_issuer` | A mandate from an issuer you did not configure is never accepted. |
| `verify_mandate` | `expected_nonce` | The KB-JWT nonce check runs on every presentation; the nonce is the one you minted for it. |
| `verify_offer` | `expected_target_uri` | Binds the signature to the URL you fetched. |
| `verify_catalog` | `expected_merchant` | Binds the catalog to the merchant you asked. |

A call that configures only `trusted_issuers` (at least one entry, and no AS
JWKS) needs no `expected_issuer`: the list is the pin. An empty list does not
satisfy the requirement, and with an AS JWKS next to `trusted_issuers` the
`expected_issuer` is required, so OID4Pay mandates route to the AS keys.

Every error the SDK raises on purpose derives from `OID4PayError`, so
one `except OID4PayError` covers them all. `MandateVerifyError` and
`OfferVerifyError` also stay `ValueError`, and `NetworkError` stays
`RuntimeError`, for callers that already catch those.

An offer signature may live at most 300 seconds (`expires - created`)
and a catalog signature at most 600 seconds; a longer one is refused
with `offer_signature_lifetime_exceeded` (`catalog_signature_lifetime_exceeded`
for a catalog). A KB-JWT whose payload is not a JSON object is refused with
`kb_jwt_payload_invalid`.

## Usage

### Verify a mandate

```python
from oid4pay_oid4ac import verify_mandate

result = verify_mandate(
    presentation,                          # the agent-supplied compact SD-JWT VC + KB-JWT
    "https://shop.example.com",            # your storefront origin
    jwks_url="https://as.oid4pay.com/oauth/jwks.json",
    expected_issuer="https://as.oid4pay.com",
    expected_nonce=server_minted_nonce,    # KB-JWT nonce you pinned for this presentation
    expected_offer_digest=offer_digest,    # the digest you signed at offer-publication time
)

print(result.mandate_id, result.amount_minor, result.currency)
```

`verify_mandate`, `verify_catalog` (given a JWKS URL) and `fetch_jwks`
block on `httpx`. In async code (FastAPI, aiohttp) call them with
`asyncio.to_thread(...)` so they do not stall the event loop; pass a
pre-fetched `jwks` dict to avoid the network call altogether.

`result.to_dict()` returns a JSON-serialisable representation suitable
for logging or for forwarding into your fulfillment pipeline.

### Accept credentials from trusted issuers (AP2, Verifiable Intent)

By default `verify_mandate` accepts only mandates issued by the OID4Pay
Authorization Server. To also accept SD-JWT VC credentials from other
issuers, such as AP2 or Verifiable Intent shaped credentials, list
each issuer explicitly:

```python
from oid4pay_oid4ac import JWKSCache, TrustedIssuer, verify_mandate

jwks_cache = JWKSCache()
result = verify_mandate(
    presentation,
    "https://shop.example.com",
    # OID4Pay mandates: the AS issuer and its JWKS.
    jwks_url="https://as.oid4pay.com/oauth/jwks.json",
    expected_issuer="https://as.oid4pay.com",
    jwks_cache=jwks_cache,
    # Every other accepted issuer: exact `iss` to its JWKS (or https JWKS URL).
    trusted_issuers=[
        TrustedIssuer(
            issuer="https://credentials.issuer.example",
            jwks_url="https://credentials.issuer.example/jwks.json",
            vct=["mandate.checkout.1"],
        ),
    ],
    expected_nonce=nonce_you_minted_for_this_presentation,
    expected_amount_minor=4200,
    expected_currency="EUR",
    expected_payee="https://shop.example.com",
)

if result.profile == "oid4ac":
    ...  # OID4Pay mandate: mandate_id, agent_client_id and principal_id are set.
else:
    ...  # Trusted-issuer credential: see result.issuer and result.vct.
    # mandate_id, agent_client_id and principal_id are None when absent.
```

How a presentation is routed and checked:

- The credential `iss` selects the profile. `expected_issuer` selects
  the OID4Pay profile and the AS JWKS; an entry's `issuer` selects that
  entry's JWKS. Any other `iss` fails with `untrusted_issuer` before a
  key is used. `expected_issuer` is required when the AS JWKS and
  `trusted_issuers` are both configured; with `trusted_issuers` alone
  (no AS JWKS) the list stands in for it.
- OID4Pay mandates keep every requirement: `ML-DSA-65` for the issuer
  JWT and the KB-JWT, the OID4Pay `vct`, `oid4ac_version`,
  `mandate_id`, `agent_client_id` and `sub`.
  The AS issuer cannot be listed as a trusted issuer, and an OID4Pay
  mandate type from any other issuer is refused.
- A trusted-issuer credential is checked for its signature
  (`ML-DSA-65`, `EdDSA` or `ES256`; an entry may narrow this with
  `algorithms`), `typ`,
  `vct` (present, and in the entry's `vct` list when set), `iat` and
  `exp` (both required), `nbf`, `aud` when present, holder binding,
  the KB-JWT (`typ`, `iat`, `aud`, `nonce`, `sd_hash`), `_sd_alg`
  (`sha-256` only), and the shape of `amount_minor`, `currency` and
  `merchant` when present. OID4Pay-only claims are not required.
- Issuer keys come only from the configured JWKS; `jku`, `x5c` and
  embedded `jwk` headers on the issuer JWT are never used. JWKS
  members are skipped when their key type does not match the
  algorithm, they carry private material, or their `kid`, `alg`,
  `use` or `key_ops` does not permit the verification. An issuer JWT
  carrying `b64` (`invalid_mandate_format`) or `crit`
  (`invalid_mandate_signature`) is refused. A JWKS URL must be https
  and goes through the same cache and `kid`-miss refresh as the AS
  JWKS (an entry may carry its own `jwks_cache`).
- `expected_amount_minor`, `expected_currency` and `expected_payee`
  (the `merchant` claim) apply to both profiles: when set, the
  credential must carry the claim with exactly that value.

A trusted issuer signs under its own protocol, so this path is the one
place the SDK verifies a classical (`EdDSA` or `ES256`) signature,
for the issuer JWT and for the holder's KB-JWT. It is never used for an
`iss` that is the OID4Pay AS: an OID4Pay mandate signed with `EdDSA` or
`ES256` is refused with or without `trusted_issuers`.

Without `trusted_issuers` only OID4Pay mandates verify, and
the result type stays `VerifiedMandate`; with it the result is a
`VerifiedMandate` or a `VerifiedTrustedCredential`. New error codes:
`untrusted_issuer` and `issuer_config_invalid` (with
`trusted_issuers`); `holder_binding_mismatch`, `amount_mismatch`,
`currency_mismatch` and `payee_mismatch` (both profiles).

Not supported yet: verification of a Verifiable Intent delegation
chain (each presentation is verified as a single credential), nested or
recursive selective disclosure (refused, see below), and claim names
other than `amount_minor`, `currency` and `merchant` for amount,
currency and payee. JSON numbers written with a fraction or exponent
(`4200.0`) are not integers for this SDK, for amounts as for
timestamps.

### Verify a signed offer

```python
from oid4pay_oid4ac import OfferSignatureHeaders, verify_offer

headers = OfferSignatureHeaders(
    signature_input=response.headers["Signature-Input"],
    signature=response.headers["Signature"],
    content_digest=response.headers["Content-Digest"],
    content_type=response.headers["Content-Type"],
    method="GET",
    target_uri=str(response.url),
)
verified = verify_offer(
    offer_body,
    headers,
    merchant_jwks,
    expected_target_uri="https://shop.example.com/offers/socks-01",  # the URL you fetched
)
```

The offer must be signed with RFC 9421 `alg="ml-dsa-65"`, and the JWK
its `keyid` names must be an AKP ML-DSA-65 public key whose `alg` is the
JOSE spelling `ML-DSA-65` (the two spellings are not interchangeable).

### Verify a signed catalog

A merchant publishes a signed catalog at
`/.well-known/oid4ac-catalog`. `serve_catalog` builds the body signed
with ML-DSA-65 (the merchant serializes it with `json.dumps`); an agent
fetches it and calls `verify_catalog`, then ranks the verified items.
`merchant_signing_key` is the private AKP JWK from [Keys](#keys) or a
`cryptography` `MLDSA65PrivateKey`; an Ed25519 or P-256 key raises
`ValueError`.

```python
from oid4pay_oid4ac import (
    CatalogItem,
    pick_cheapest_matching,
    serve_catalog,
    verify_catalog,
)

# Merchant side: sign the catalog body.
body = serve_catalog(
    merchant_audience="https://shop.example.com",
    items=[
        CatalogItem(
            sku="SOCKS-01",
            name="Merino socks",
            amount_minor=499,
            currency="EUR",
            in_stock=True,
            offer_url="/offers/socks-01",
        ),
    ],
    merchant_signing_key=private_jwk,           # private AKP JWK, see Keys
    keyid="merchant-key-1",                     # resolves in the merchant JWKS
)

# Agent side: verify, then select.
catalog = verify_catalog(
    body,                                       # the parsed JSON body
    merchant_jwks,                              # a JWKS dict or an HTTPS URL string
    expected_merchant="https://shop.example.com",
)
cheapest = pick_cheapest_matching(catalog.items, "SOCKS-*")
print(catalog.keyid, cheapest.sku, cheapest.amount_minor)
```

## Wire shapes

The verifier implements the canonical OID4AC wire shapes:

- SD-JWT VC mandate (issuer JWT + disclosures + KB-JWT)
- RFC 9421 HTTP Message Signature for signed offers
- RFC 8707 audience binding
- algorithm whitelist (no `alg=none`; no HMAC)

Accepted SD-JWT VC shapes:

- Issuer JWT header `typ`: `dc+sd-jwt` or `vc+sd-jwt` (the SD-JWT VC
  media type is moving from the second to the first; both verify the
  same way). Any other `typ` is refused.
- A KB-JWT (`typ: kb+jwt`) is always required.
- Disclosures: top-level claims and elements of top-level arrays only.
  A disclosure named `_sd` or `...`, or named like a claim already at
  the top level (including `_sd_alg`), is refused; a digest may appear
  only once in the issuer payload; an `_sd` key or a `...` array
  element below the top level, in the payload or inside a disclosed
  value, is refused rather than skipped. All of these fail with
  `invalid_mandate_format`.
- Issuer JWT header: `{"typ":"vc+sd-jwt","alg":"ML-DSA-65","kid":"..."}`,
  signed by the AKP key with that `kid` in the AS JWKS.
- KB-JWT header: `{"typ":"kb+jwt","alg":"ML-DSA-65","jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"..."}}`
  (or no `jwk` when the mandate binds the holder through `cnf.jwk`).
- Holder binding: `cnf.jkt` (RFC 9449) or `cnf.jwk` (RFC 7800). For
  `cnf.jwk` the SDK computes the RFC 7638 thumbprint; a credential
  carrying both must have them agree (`holder_binding_mismatch`). The
  KB-JWT key is a header `jwk` whose thumbprint matches the binding, or
  the `cnf.jwk` key itself. `result.cnf_jkt` is the holder key
  thumbprint either way.
- Holder keys: ML-DSA-65 AKP keys. A trusted-issuer credential's holder
  key may also be Ed25519 (`EdDSA`) or P-256 (`ES256`).

## Canonical JSON interop

Catalog and offer digests are computed over canonical JSON (sorted
keys, no whitespace) with every string emitted as raw UTF-8, so another
implementation that does the same computes the same digest. That
includes non-ASCII text (accented names like `café` or `naïve`), the
characters `<`, `>`, and `&`, and the line and paragraph separators
U+2028 and U+2029.

## Algorithm whitelist

Enforced at every JWS / JWT verify call, the SDK accepts exactly
these algorithms:

| Surface | Accepted | Refused |
|---|---|---|
| SD-JWT VC issuer JWT, OID4Pay AS | `ML-DSA-65` | everything else: `EdDSA`, `ES256`, `RS256`, `PS256`, `HS256`, `none` |
| KB-JWT of an OID4Pay mandate | `ML-DSA-65` | everything else: `EdDSA`, `ES256`, `RS256`, `PS256`, `HS256`, `none` |
| Issuer JWT and KB-JWT, trusted issuer | `ML-DSA-65`, `EdDSA`, `ES256` | `none`, `HS256`, `RS256`, `PS256` |
| Signed offer (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512` |
| Signed catalog (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512` |

The algorithm is checked before any key is resolved and before any
JWKS is fetched, so a refused signature costs no network call. The key
the `kid` or `keyid` names must then be an AKP ML-DSA-65 key; on the
trusted-issuer path the key type must match the algorithm (`EdDSA` with
OKP Ed25519, `ES256` with EC P-256, `ML-DSA-65` with AKP).

Algorithm names appear verbatim from the wire; the verifier refuses
to fall back to a different family even when the JWS / signature
input lists a permitted algorithm in a different position.

## Threat model: what we verify and what we don't

The SDK is the merchant-side verifier. The merchant runs it inside
their own service, which means the merchant owns the application-
local state the SDK does NOT have access to. Be explicit about
where the trust boundary lives.

**The SDK verifies:**

- The SD-JWT VC issuer JWT signature against the AS JWKS, with an
  explicit `ML-DSA-65`-only algorithm gate that runs before the JWKS
  is fetched. `EdDSA`, `ES256`, `RS256`, HMAC and `alg=none` are
  refused.
- With `trusted_issuers`: the issuer JWT `iss` is in the configured
  list, and the signature verifies under that issuer's own JWKS
  (`ML-DSA-65`, `EdDSA` or `ES256`).
- Every canonical SD-JWT VC claim (`iss`, `vct`, `oid4ac_version`,
  `iat`, `exp`, `cnf.jkt` or `cnf.jwk`, `mandate_id`,
  `agent_client_id`, `sub`) for OID4Pay mandates; the shared claims
  listed above for trusted-issuer credentials.
- The merchant audience appears in the mandate's `aud` claim
  (RFC 8707). A trusted-issuer credential without `aud` is bound to
  the merchant by the KB-JWT `aud` alone.
- The Key-Binding JWT: `typ`, `alg`, key bound by `cnf.jkt` or
  `cnf.jwk`, signature, `iat` window, `aud`, `nonce` (always checked against `expected_nonce`),
  and `sd_hash` over the SD-JWT VC bytes.
- The RFC 9421 signed offer / catalog: `expires > now`, `created`
  skew, mandatory components (`@method`, `@target-uri`,
  `@authority`, `content-type`, `content-digest`), `Content-Digest`
  matches the canonical SHA-256 of the body, signature verifies
  under the merchant's per-store JWKS key; the signature lifetime
  (`expires - created`) is at most 300 seconds for an offer and 600
  for a catalog.
- The optional disclosed `offer_digest` claim against the digest
  the caller pins via `expected_offer_digest`.

**The SDK does NOT verify:**

- **Single-use of the mandate's `mandate_id`.** A presented mandate
  could be replayed against the merchant; the SDK has no per-call
  state. Merchants MUST persist `mandate_id` (with TTL = `exp`) and
  refuse a second presentation. A trusted-issuer credential may have
  no `mandate_id`: key the store on its `jti` when present, else on
  the SHA-256 of the issuer JWT payload segment. Never key it on the
  signature or the whole presentation string: ML-DSA-65 signing is
  randomised and ECDSA signatures are malleable, so one credential can
  be presented with different signature bytes.
- **First-use of the `nonce`.** The merchant mints a fresh nonce
  per pending presentation and passes it as `expected_nonce`. The
  SDK checks equality. The merchant MUST persist the nonce so a
  KB-JWT minted against a captured nonce cannot replay.
- **JWKS cache invalidation across processes.** The
  `JWKSCache` is per-process. A multi-worker merchant SHOULD
  share a JWKS cache via Redis or pass a pre-fetched JWKS to the
  verifier from a central refresh job.
- **Rate-limiting / abuse detection.** A merchant SHOULD wrap the
  verifier call in a per-`agent_client_id` rate limiter so a
  brute-force agent cannot exhaust the JWKS-fetch budget.
- **Network-side TLS verification of the AS or merchant JWKS URL.**
  `httpx` enforces TLS by default; merchants on Python < 3.11
  SHOULD set `SSL_CERT_FILE` or pass a custom client.

## Network policy: retries + structured errors

The JWKS fetch path retries with exponential backoff + jitter on
5xx responses and transport errors (3 retries, base 100ms, max 5s).
4xx responses surface immediately. A JWKS URL must be `https` (plain
`http` only for `localhost`, `127.0.0.1` and `::1`), a response body is
capped at 1 MiB, redirects are never followed, and each fetch runs inside
a timeout (5 seconds by default). A violation raises a non-retryable
`NetworkError` (`jwks_url_insecure`, `jwks_url_invalid`,
`jwks_redirect_refused`, `jwks_body_too_large`). `JWKSCache` keeps a
document for the shorter of its `ttl_seconds` and the response's
`Cache-Control: max-age`, never more than 300 seconds (also the default
when there is no header), and keeps nothing marked `no-store`. Failures raise
`NetworkError(code=..., retryable=..., status_code=...)`; verifier
failures raise `MandateVerifyError` / `OfferVerifyError`. Distinct
classes so a caller can apply network-aware policy (circuit
breaker, cached-JWKS fallback) without conflating with a
protocol-level signature failure.

`NetworkError` propagates when you call `fetch_jwks` or
`JWKSCache.get` directly. Inside `verify_mandate` and `verify_catalog` a
JWKS-fetch failure is normalised to `MandateVerifyError` or
`OfferVerifyError` with `code="jwks_fetch_failed"`, and the
`NetworkError` is its `__cause__` (`err.__cause__.code` names the specific
failure), so a breaker keyed on `NetworkError` around `verify_mandate` will
not see it; branch on that code instead.

OID4Pay mandates, KB-JWTs, offers and catalogs never go through
`joserfc`. Only on the trusted-issuer path, when the SDK verifies
another party's `EdDSA` signature, may `joserfc` emit an informational
`SecurityWarning` ("EdDSA is deprecated via RFC 9864"). That issuer
chose the algorithm, so the warning is expected there; filter it at the
call site if it is noisy.

## Observability

```python
from opentelemetry import trace
from oid4pay_oid4ac import JWKSCache, OpenTelemetryObserver

cache = JWKSCache(
    observer=OpenTelemetryObserver(trace.get_tracer("oid4pay.sdk")),
)
```

The default observer is a no-op; the SDK never imports OpenTelemetry
unless the adapter is constructed.

### OpenTelemetry adapter

The SDK ships a built-in OpenTelemetry adapter behind an explicit
constructor. It is OFF by default; spans, metrics, and structured
logs only fire after a consumer constructs
`oid4pay_oid4ac.otel.OTelAdapter` and wires its three composition
surfaces (Observer slot, `httpx` event hooks, recorder methods).

Install with the optional extra:

```
pip install 'oid4pay-oid4ac[otel]'
```

```python
from opentelemetry import metrics, trace
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.trace import TracerProvider
import httpx

from oid4pay_oid4ac import JWKSCache
from oid4pay_oid4ac.otel import (
    ENDPOINT_HEADER,
    ENDPOINT_PAR,
    OTelAdapter,
)

# Per-process providers (or use the OTel SDK global providers).
tracer_provider = TracerProvider()
meter_provider = MeterProvider()
trace.set_tracer_provider(tracer_provider)
metrics.set_meter_provider(meter_provider)

adapter = OTelAdapter(
    tracer_provider=tracer_provider,
    meter_provider=meter_provider,
)

# 1. Wire the Observer slot into the JWKS cache.
cache = JWKSCache(observer=adapter.observer)

# 2. Install the httpx event hooks on the consumer's AS client.
as_client = httpx.Client(event_hooks=adapter.event_hooks())

# 3. Tag the next outbound call as a PAR / token / status-list
#    round-trip so the span and histogram label carry
#    oid4pay.endpoint=par etc. The header is stripped before
#    transport.
resp = as_client.post(
    "https://as.example.com/oauth/par",
    headers={ENDPOINT_HEADER: ENDPOINT_PAR},
    data={"client_id": "agent-x"},
)

# 4. Consumer-driven recorders for DPoP proofs and status-list
#    checks (the verifier SDK owns neither code path).
adapter.record_dpop_proof(alg="ML-DSA-65")
adapter.record_status_list_check("ok", mandate_id="mandate-abc")
```

Span shape (per AS round-trip):

| Attribute | Type | Notes |
|---|---|---|
| `oid4pay.endpoint` | string | `par`, `token`, `jwks`, `status_list`, ... |
| `oid4pay.status_code` | int | HTTP status when known |
| `oid4pay.mandate_id` | string | when known (per-call) |
| `oid4pay.agent_client_id` | string | when known (per-call) |
| `oid4pay.alg` | string | JWT / JWS alg when known |
| `oid4pay.dpop_jti` | string | DPoP proof jti when known |

W3C Trace Context (`traceparent` + `tracestate`) and Baggage are
injected into every outbound request the wrapped `httpx` client
makes.

Metrics:

| Metric | Type | Unit | Labels |
|---|---|---|---|
| `oid4pay_sdk_request_duration_seconds` | histogram (f64) | s | `endpoint`, `outcome` |
| `oid4pay_sdk_dpop_proof_total` | counter (i64) | | |
| `oid4pay_sdk_status_list_check_total` | counter (i64) | | `outcome` |

Known limitation: the adapter does not currently expose hook points
inside `verify_mandate` / `verify_offer`, so per-step spans
(issuer JWT verify, KB-JWT verify, disclosure unfold) are not yet
emitted. Callers who need per-step spans wrap the verifier themselves
and use `adapter.span("verify_mandate")` plus the recorder helpers
above.

## Version compatibility

| SDK version | OID4AC wire version |
|---|---|
| 0.1.x | 1.0, signed with ML-DSA-65 only |

Wire-version bumps land via a major SDK release; additive fields
ride a minor bump.

## Licence

MIT
