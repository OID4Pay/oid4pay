"""OID4AC catalog protocol serving + verification.

The catalog protocol defines a per-merchant catalog endpoint hosted
at ``/.well-known/oid4ac-catalog`` on each merchant's domain. The
endpoint returns a JSON-LD ``OID4ACCatalog`` body, signed with the
merchant's RFC 9421 key (the same key used for individual signed
Offers). An autonomous agent uses it to enumerate the
merchant's currently in-stock Offers without having to crawl the
storefront HTML.

This module ships:

- :func:`serve_catalog`: emits a signed catalog response. The signer
  reuses the same canonical JSON form and RFC 9421 base assembly the
  Offer signer uses; the merchant therefore needs exactly one
  signing key for both the per-product signed Offer and the
  per-merchant catalog. That key is an ML-DSA-65 key (RFC 9964), held as a private AKP JWK whose ``priv`` member is
  the 32-byte seed; the signature names ``alg="ml-dsa-65"``.
- :func:`verify_catalog`: verifies the detached RFC 9421 signature on
  the catalog body (fetching the merchant JWKS only once the
  algorithm and the other header checks have passed), refuses any
  expired body, returns a parsed :class:`VerifiedCatalog`.
- :func:`pick_cheapest_matching`: small selection helper an agent
  uses after verification (returns the cheapest in-stock item
  matching the SKU pattern).
- :func:`pick_in_stock`: returns only the in-stock items (an agent
  filter that runs after a fresh fetch).

The detached signature is carried inside the body itself
(``signature`` member) so the catalog endpoint can serve the body as
``application/json`` without HTTP-header gymnastics. Wire shape:

```
{
  "@context": "https://oid4pay.com/contexts/oid4ac-catalog/v1",
  "@type": "OID4ACCatalog",
  "merchant": "https://shop.example.com",
  "version": "1.0",
  "generated_at": "...",
  "expires_at": "...",
  "page": {...},
  "next": "/.well-known/oid4ac-catalog?page=2",
  "items": [...],
  "signature": "<RFC 9421 signature header value>"
}
```

The signature header value is the same shape an HTTP ``Signature``
header carries, i.e. ``<label>=:<base64>:``; we ship the matching
``Signature-Input`` value via the body's ``signature_input`` member
and the ``Content-Digest`` value via ``content_digest``. Carrying
the three pieces inside the body lets the catalog endpoint sit
behind any HTTP cache (CDN, reverse proxy) without losing the
signature on header rewriting.

References:

- ``oid4pay_oid4ac.offer``: the per-Offer verifier this module
  delegates to for the signature-base computation.
- RFC 9421 (HTTP Message Signatures), RFC 9530 (Content-Digest),
  RFC 7517 (JWK).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional, Union
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from oid4pay_oid4ac._jwk import b64url_encode
from oid4pay_oid4ac._jwks import JWKSCache, fetch_jwks
from oid4pay_oid4ac._mldsa import HTTP_SIG_ALG, MLDSAKey
from oid4pay_oid4ac.errors import NetworkError, OfferVerifyError
from oid4pay_oid4ac.offer import (
    DEFAULT_OFFER_CREATED_SKEW_SECONDS,
    MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
    JwksLoader,
    OfferSignatureHeaders,
    _verify_offer,
)

MerchantSigningKey = Union[Mapping[str, Any], MLDSA65PrivateKey]
"""A merchant signing key: a private AKP JWK
``{"kty": "AKP", "alg": "ML-DSA-65", "pub": ..., "priv": <seed>}`` (the
form a secrets store keeps), or a ``cryptography`` ML-DSA-65 private
key."""

CATALOG_CONTEXT_IRI = "https://oid4pay.com/contexts/oid4ac-catalog/v1"
"""JSON-LD context IRI for an OID4ACCatalog body. Any other
``@context`` is a malformed catalog."""

CATALOG_TYPE = "OID4ACCatalog"
"""Pinned ``@type`` for a catalog body."""

CATALOG_VERSION = "1.0"
"""Wire-version pin for the catalog protocol. Bumped only when a
breaking field is added (additive fields are version-compatible)."""

DEFAULT_CATALOG_TTL_SECONDS = 300
"""The catalog body ``expires - created`` window is capped at 600s
(vs 300s for offers). We pick 300s as the default so a storefront's
catalog stays cache-friendly without going beyond the half-life
agents expect."""

DEFAULT_CATALOG_PAGE_SIZE = 50
"""Reasonable default page size; large enough that most storefronts
fit in one page, small enough that the response stays under 1 MB."""

DEFAULT_CATALOG_PATH = "/.well-known/oid4ac-catalog"
"""Default catalog endpoint path."""


@dataclass(frozen=True, slots=True)
class CatalogItem:
    """A single Offer entry in a catalog body.

    The catalog is served by the merchant and carries the prices and
    stock state.

    Each item gets a deterministic ``offer_digest`` derived from the
    canonical body of the item itself; the agent can later round-trip
    the digest into the SD-JWT VC mandate's ``offer_digest`` claim to
    cement the agent's intent.
    """

    sku: str
    name: str
    amount_minor: int
    currency: str
    in_stock: bool
    offer_url: str
    """Relative or absolute URL agents follow to fetch the
    individually-signed Offer body for this SKU."""

    image_url: str | None = None
    """Optional product image URL. Browsers in the Wallet Portal show
    it in the consent screen."""

    description: str | None = None
    """Optional short product description."""


@dataclass(frozen=True, slots=True)
class CatalogPage:
    """Page metadata for a catalog page response."""

    number: int
    size: int
    total_pages: int
    total_items: int


@dataclass(frozen=True, slots=True)
class VerifiedCatalog:
    """Parsed + verified catalog response."""

    merchant: str
    version: str
    generated_at: int
    """UNIX seconds; mirrors ``catalog_signature.created``."""

    expires_at: int
    """UNIX seconds; mirrors ``catalog_signature.expires``."""

    page: CatalogPage
    next: str | None
    items: list[CatalogItem]
    keyid: str
    alg: str


# ---------------------------------------------------------------------------
# Item-digest helpers
# ---------------------------------------------------------------------------


def _item_canonical_body(item: CatalogItem) -> dict[str, Any]:
    """Canonical dict form of a CatalogItem used for the per-item
    ``offer_digest`` and JSON-LD output. ``None`` fields are dropped
    so the digest stays stable across optional-field defaults."""

    body: dict[str, Any] = {
        "@type": "Offer",
        "sku": item.sku,
        "name": item.name,
        "amount_minor": item.amount_minor,
        "currency": item.currency,
        "in_stock": item.in_stock,
        "offer_url": item.offer_url,
    }
    if item.image_url is not None:
        body["image_url"] = item.image_url
    if item.description is not None:
        body["description"] = item.description
    return body


def _item_digest(item: CatalogItem) -> str:
    """Per-item canonical SHA-256 digest. Returned as unpadded base64url."""

    canonical = json.dumps(
        _item_canonical_body(item),
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


# ---------------------------------------------------------------------------
# Body assembly
# ---------------------------------------------------------------------------


def _format_iso_utc(unix_seconds: int) -> str:
    """Render an RFC 3339 UTC timestamp; second precision is fine
    because the spec already pins ``generated_at`` to UNIX seconds."""

    return datetime.fromtimestamp(unix_seconds, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _parse_iso_utc(value: str) -> int:
    """Inverse of :func:`_format_iso_utc`. Accepts ``...Z`` or
    ``...+00:00`` shapes; rejects non-UTC offsets."""

    # ``datetime.fromisoformat`` only learned ``Z`` in Python 3.11; the
    # SDK supports 3.10 too, so normalise here.
    if not isinstance(value, str):
        raise OfferVerifyError(
            "catalog_signature_malformed",
            f"catalog timestamp must be a string, got {type(value).__name__}",
        )
    normalised = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise OfferVerifyError(
            "catalog_signature_malformed",
            f"catalog timestamp {value!r} is not ISO-8601: {exc}",
        ) from None
    if dt.utcoffset() != timezone.utc.utcoffset(None):
        raise OfferVerifyError(
            "catalog_signature_malformed",
            f"catalog timestamp {value!r} must be UTC (Z suffix)",
        )
    return int(dt.timestamp())


def _strip_signature_fields(body: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the body without the signature container so
    the canonical digest is computed over the integrity-protected
    region only. The signature wraps everything the merchant
    promises; the signature fields themselves are NOT inside that
    promise."""

    out = dict(body)
    for key in ("signature", "signature_input", "content_digest"):
        out.pop(key, None)
    return out


def _canonical_body_bytes(body: dict[str, Any]) -> bytes:
    """Sorted-key, no-whitespace JSON bytes of the integrity-protected
    region."""

    return json.dumps(
        _strip_signature_fields(body),
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")


def _build_signature_base(
    *,
    components: list[str],
    params_serialised: str,
    method: str,
    target_uri: str,
    content_type: str,
    content_digest_header: str,
) -> bytes:
    """Assemble the RFC 9421 signature base for a catalog response.

    Same algorithm as the Offer signer; broken out so the catalog
    sign path stays in this module without dragging the public Offer
    verifier into the import graph of the storefront SDK consumer.
    """

    parsed = urlparse(target_uri)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"target_uri must be absolute, got {target_uri!r}")
    authority = parsed.netloc.lower()
    if parsed.scheme == "https" and authority.endswith(":443"):
        authority = authority[: -len(":443")]
    elif parsed.scheme == "http" and authority.endswith(":80"):
        authority = authority[: -len(":80")]

    lines: list[str] = []
    for component in components:
        name = component.lower()
        if name == "@method":
            lines.append(f'"@method": {method.upper()}')
        elif name == "@target-uri":
            lines.append(f'"@target-uri": {target_uri}')
        elif name == "@authority":
            lines.append(f'"@authority": {authority}')
        elif name == "content-type":
            lines.append(f'"content-type": {content_type}')
        elif name == "content-digest":
            lines.append(f'"content-digest": {content_digest_header}')
        else:
            raise ValueError(f"unsupported signature input component {component!r}")
    lines.append(f'"@signature-params": {params_serialised}')
    return "\n".join(lines).encode("utf-8")


def _merchant_key(merchant_signing_key: Any) -> MLDSAKey:
    """Turn the caller's signing key into an ML-DSA-65 private key.

    A private AKP JWK must carry ``priv`` (the seed) and a ``pub`` that
    matches it. Ed25519 and P-256 keys are not accepted: the
    merchant generates an ML-DSA-65 key and publishes its public AKP
    JWK.
    """

    if isinstance(merchant_signing_key, MLDSA65PrivateKey):
        return MLDSAKey(merchant_signing_key.public_key(), merchant_signing_key)
    if isinstance(merchant_signing_key, Mapping):
        return MLDSAKey.from_jwk(merchant_signing_key, private=True)
    raise ValueError(
        f"unsupported merchant_signing_key type "
        f"{type(merchant_signing_key).__name__}; expected a private AKP "
        f"ML-DSA-65 JWK (Ed25519 and P-256 keys are not accepted)"
    )


# ---------------------------------------------------------------------------
# serve_catalog
# ---------------------------------------------------------------------------


def serve_catalog(
    *,
    merchant_audience: str,
    items: list[CatalogItem],
    merchant_signing_key: MerchantSigningKey,
    keyid: str,
    page: int = 1,
    page_size: int = DEFAULT_CATALOG_PAGE_SIZE,
    catalog_url: str | None = None,
    ttl_seconds: int = DEFAULT_CATALOG_TTL_SECONDS,
    now: int | None = None,
    label: str = "catalog-sig",
) -> dict[str, Any]:
    """Build a signed OID4ACCatalog page response body.

    Args:
        merchant_audience: The merchant's canonical origin (eg
            ``https://shop.example.com``). Echoed into the body as
            ``merchant`` and used to derive the default
            ``target_uri`` when ``catalog_url`` is omitted.
        items: The full inventory the catalog endpoint exposes for
            the merchant; the function paginates internally so the
            caller hands the entire set once and selects pages via
            ``page`` / ``page_size``.
        merchant_signing_key: The merchant's ML-DSA-65 private key: a
            private AKP JWK (``kty`` ``AKP``, ``alg`` ``ML-DSA-65``,
            ``pub``, and ``priv``, the base64url 32-byte seed), or a
            ``cryptography`` ``MLDSA65PrivateKey``. The signature
            names ``alg="ml-dsa-65"``.
        keyid: The ``kid`` value that resolves to this key in the
            merchant JWKS. Carried in the signature so the verifier
            can pick the right key from the published JWKS, whose
            entry is the public AKP JWK (``priv`` removed).
        page: 1-based page number; default 1.
        page_size: Maximum items per page; default 50.
        catalog_url: Absolute URL the catalog is served from. Used
            as the RFC 9421 ``@target-uri`` derived component;
            defaults to ``{merchant_audience}/.well-known/oid4ac-catalog``.
        ttl_seconds: Body lifetime; the body carries an
            ``expires_at`` that is ``now + ttl_seconds``. Capped at
            600s.
        now: Override UNIX wall clock; pass an integer to make a
            test deterministic.
        label: Signature label inside the ``signature_input`` field.
            Mostly cosmetic; defaults to ``catalog-sig``.

    Returns:
        A dict that round-trips through :func:`verify_catalog`. The
        merchant typically passes the dict through ``json.dumps`` to
        emit the response body.

    Raises:
        ValueError: when ``page`` < 1, ``page_size`` < 1, the signing
            key is not an ML-DSA-65 private key (an Ed25519 or P-256
            key, or a JWK without ``priv``), or ``ttl_seconds`` is
            outside the permitted window.
    """

    if page < 1:
        raise ValueError(f"page must be >= 1, got {page}")
    if page_size < 1:
        raise ValueError(f"page_size must be >= 1, got {page_size}")
    if ttl_seconds <= 0 or ttl_seconds > 600:
        raise ValueError(
            f"ttl_seconds must be in (0, 600], got {ttl_seconds}"
        )

    total_items = len(items)
    total_pages = max(1, (total_items + page_size - 1) // page_size)
    start = (page - 1) * page_size
    end = start + page_size
    page_items = items[start:end]

    wall_clock = now if now is not None else int(time.time())
    expires_at = wall_clock + ttl_seconds

    if catalog_url is None:
        catalog_url = merchant_audience.rstrip("/") + DEFAULT_CATALOG_PATH

    signing_key = _merchant_key(merchant_signing_key)
    alg = HTTP_SIG_ALG

    next_link: str | None = None
    if page < total_pages:
        parsed = urlparse(catalog_url)
        path = parsed.path or DEFAULT_CATALOG_PATH
        next_link = f"{path}?page={page + 1}"

    items_json: list[dict[str, Any]] = []
    for item in page_items:
        body = _item_canonical_body(item)
        body["offer_digest"] = _item_digest(item)
        items_json.append(body)

    integrity_body: dict[str, Any] = {
        "@context": CATALOG_CONTEXT_IRI,
        "@type": CATALOG_TYPE,
        "merchant": merchant_audience,
        "version": CATALOG_VERSION,
        "catalog_url": catalog_url,
        "generated_at": _format_iso_utc(wall_clock),
        "expires_at": _format_iso_utc(expires_at),
        "page": {
            "number": page,
            "size": page_size,
            "total_pages": total_pages,
            "total_items": total_items,
        },
        "next": next_link,
        "items": items_json,
    }

    try:
        canonical = json.dumps(
            integrity_body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise OfferVerifyError(
            "catalog_signature_malformed",
            f"catalog body is not canonical JSON: {exc}",
        ) from None
    body_digest = hashlib.sha256(canonical).digest()
    content_digest_header = (
        f"sha-256=:{base64.b64encode(body_digest).decode('ascii')}:"
    )

    nonce = b64url_encode(secrets.token_bytes(16))
    components = [
        "@method",
        "@target-uri",
        "@authority",
        "content-type",
        "content-digest",
    ]
    components_serialised = " ".join(f'"{c}"' for c in components)
    params_str = (
        f'keyid="{keyid}";created={wall_clock};expires={expires_at};'
        f'alg="{alg}";nonce="{nonce}"'
    )
    params_serialised = f"({components_serialised});{params_str}"
    signature_input_header = f"{label}={params_serialised}"
    signature_base = _build_signature_base(
        components=components,
        params_serialised=params_serialised,
        method="GET",
        target_uri=catalog_url,
        content_type="application/json",
        content_digest_header=content_digest_header,
    )

    # Pure ML-DSA-65, empty context, hedged: 3309 bytes that differ on
    # every call, so a verifier checks the signature, never its bytes.
    raw_sig = signing_key.sign(signature_base)
    signature_header = (
        f"{label}=:{base64.b64encode(raw_sig).decode('ascii')}:"
    )

    out = dict(integrity_body)
    out["signature_input"] = signature_input_header
    out["signature"] = signature_header
    out["content_digest"] = content_digest_header
    return out


# ---------------------------------------------------------------------------
# verify_catalog
# ---------------------------------------------------------------------------


def _jwks_loaders(
    jwks_or_url: Union[dict[str, Any], str], jwks_cache: Optional[JWKSCache]
) -> tuple[JwksLoader, Optional[JwksLoader]]:
    """Loaders for a pre-fetched JWKS dict or an HTTPS URL (the
    production path: an agent passes the merchant's JWKS URI it learned
    from a directory). Nothing is fetched until the verifier
    calls the first loader; the second re-fetches once on a ``keyid``
    miss and exists only where a cache could hold a stale document."""

    if isinstance(jwks_or_url, dict):
        return (lambda: jwks_or_url), None
    url = jwks_or_url

    def fetched(get: Callable[[], dict[str, Any]]) -> JwksLoader:
        # A failed fetch is an OfferVerifyError("jwks_fetch_failed"), the
        # same outer shape verify_mandate gives it; the NetworkError with
        # the specific code stays reachable as ``__cause__``.
        def load() -> dict[str, Any]:
            try:
                return get()
            except NetworkError as exc:
                raise OfferVerifyError("jwks_fetch_failed", str(exc)) from exc

        return load

    if jwks_cache is not None:
        cache = jwks_cache
        return (
            fetched(lambda: cache.get(url)),
            fetched(lambda: cache.get(url, force_refresh=True)),
        )
    return fetched(lambda: fetch_jwks(url)), None


def verify_catalog(
    catalog_response: dict[str, Any],
    merchant_jwks_url: dict[str, Any] | str,
    *,
    expected_merchant: str | None = None,
    now: int | None = None,
    created_skew_seconds: int = DEFAULT_OFFER_CREATED_SKEW_SECONDS,
    jwks_cache: JWKSCache | None = None,
) -> VerifiedCatalog:
    """Verify a catalog response.

    The function delegates the cryptographic checks to the existing
    :func:`oid4pay_oid4ac.verify_offer` so the catalog protocol and
    the Offer protocol share a single signature-base implementation;
    drift between the two would be a real interop hazard.

    Args:
        catalog_response: The parsed catalog body dict (a fresh
            ``json.loads`` of the response).
        merchant_jwks_url: Either a pre-fetched JWKS dict or the
            JWKS URL string; when a string is passed and
            ``jwks_cache`` is set, the cache resolves the URL.
        expected_merchant: Required. The catalog's ``merchant`` field
            MUST match byte-for-byte. Pass the audience the agent
            intended to query to defeat a JWKS-substitution attack
            on a foreign merchant's host. A missing or empty value
            raises ``invalid_options``.
        now: Override the UNIX wall clock; pass an integer to make
            a test deterministic.
        created_skew_seconds: Forward clock skew permitted on
            ``catalog_signature.created``.
        jwks_cache: Optional :class:`JWKSCache`. When set and the
            JWKS comes from a URL, the cache resolves and stores
            the JWKS to amortise the HTTP fetch.

    Returns:
        :class:`VerifiedCatalog` on success; raises
        :class:`OfferVerifyError` on any failure (reusing the
        existing error type so a caller can branch on the same
        ``code`` field across Offer and Catalog verification).
    """

    if not isinstance(expected_merchant, str) or not expected_merchant:
        raise OfferVerifyError(
            "invalid_options",
            "expected_merchant is required (a non-empty string): pass the "
            "merchant audience the catalog was requested for",
        )
    if not isinstance(catalog_response, dict):
        raise OfferVerifyError(
            "catalog_signature_malformed",
            "catalog_response must be a JSON object",
        )

    for required in ("@context", "@type", "merchant", "version", "items"):
        if required not in catalog_response:
            raise OfferVerifyError(
                "catalog_signature_malformed",
                f"catalog response missing required field {required!r}",
            )

    if catalog_response["@context"] != CATALOG_CONTEXT_IRI:
        raise OfferVerifyError(
            "catalog_context_mismatch",
            f"catalog @context {catalog_response['@context']!r} does not match "
            f"the pinned value {CATALOG_CONTEXT_IRI!r}",
        )
    if catalog_response["@type"] != CATALOG_TYPE:
        raise OfferVerifyError(
            "catalog_type_mismatch",
            f"catalog @type {catalog_response['@type']!r} does not match the "
            f"pinned value {CATALOG_TYPE!r}",
        )

    for required in ("signature", "signature_input", "content_digest", "catalog_url"):
        if required not in catalog_response:
            raise OfferVerifyError(
                "catalog_signature_malformed",
                f"catalog response missing signature member {required!r}",
            )

    if catalog_response["merchant"] != expected_merchant:
        raise OfferVerifyError(
            "catalog_merchant_mismatch",
            f"catalog merchant {catalog_response['merchant']!r} does not "
            f"match expected {expected_merchant!r}",
        )

    generated_at = _parse_iso_utc(catalog_response.get("generated_at", ""))
    expires_at = _parse_iso_utc(catalog_response.get("expires_at", ""))

    wall_clock = now if now is not None else int(time.time())
    if expires_at <= wall_clock:
        raise OfferVerifyError(
            "catalog_expired",
            f"catalog body expired at {expires_at} (now={wall_clock})",
        )

    integrity_body = _strip_signature_fields(catalog_response)
    try:
        canonical = json.dumps(
            integrity_body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise OfferVerifyError(
            "catalog_signature_malformed",
            f"catalog body is not canonical JSON: {exc}",
        ) from None
    body_digest = hashlib.sha256(canonical).digest()
    expected_content_digest = (
        f"sha-256=:{base64.b64encode(body_digest).decode('ascii')}:"
    )
    if catalog_response["content_digest"] != expected_content_digest:
        raise OfferVerifyError(
            "catalog_body_digest_mismatch",
            "content_digest field does not match the canonical body's SHA-256",
        )

    # The merchant JWKS is a pre-fetched dict (the test path) or a URL
    # (the production path). It is fetched inside the offer verifier,
    # after the algorithm gate, so a catalog signed with a refused
    # algorithm costs no network call.
    load_jwks, reload_jwks = _jwks_loaders(merchant_jwks_url, jwks_cache)

    # Delegate the signature check to verify_offer; the canonical
    # JSON body of the catalog (minus the signature container) is
    # exactly the integrity-protected payload the merchant signed.
    headers = OfferSignatureHeaders(
        signature_input=catalog_response["signature_input"],
        signature=catalog_response["signature"],
        content_digest=catalog_response["content_digest"],
        content_type="application/json",
        method="GET",
        target_uri=catalog_response["catalog_url"],
    )
    try:
        offer_result = _verify_offer(
            integrity_body,
            headers,
            load_jwks,
            reload_jwks,
            now=now,
            created_skew_seconds=created_skew_seconds,
            max_lifetime_seconds=MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
        )
    except OfferVerifyError as exc:
        # Re-tag the error code so callers can tell a catalog
        # signature failure from a per-Offer signature failure.
        if not exc.code.startswith("offer_"):
            raise
        new_code = exc.code.replace("offer_", "catalog_", 1)
        raise OfferVerifyError(new_code, exc.message) from None

    page_record = catalog_response.get("page") or {}
    if not isinstance(page_record, dict):
        raise OfferVerifyError(
            "catalog_signature_malformed",
            "page field must be an object",
        )

    try:
        page = CatalogPage(
            number=int(page_record.get("number", 1)),
            size=int(page_record.get("size", DEFAULT_CATALOG_PAGE_SIZE)),
            total_pages=int(page_record.get("total_pages", 1)),
            total_items=int(page_record.get("total_items", 0)),
        )
    except (TypeError, ValueError, OverflowError):
        raise OfferVerifyError(
            "catalog_signature_malformed",
            "page members must be integers",
        ) from None

    raw_items = catalog_response.get("items") or []
    if not isinstance(raw_items, list):
        raise OfferVerifyError(
            "catalog_signature_malformed",
            "items field must be a list",
        )
    items: list[CatalogItem] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            raise OfferVerifyError(
                "catalog_signature_malformed",
                f"items entry is not an object: {raw!r}",
            )
        # Recompute the per-item digest defensively; reject the
        # catalog if the signed body's offer_digest disagrees with
        # the canonical hash of the item itself. A tampered
        # offer_digest would let an attacker bind an SD-JWT VC
        # mandate to a different Offer.
        offer_digest_claimed = raw.get("offer_digest")
        try:
            item = CatalogItem(
                sku=str(raw.get("sku", "")),
                name=str(raw.get("name", "")),
                amount_minor=int(raw.get("amount_minor", 0)),
                currency=str(raw.get("currency", "")),
                in_stock=bool(raw.get("in_stock", False)),
                offer_url=str(raw.get("offer_url", "")),
                image_url=(
                    str(raw["image_url"]) if raw.get("image_url") is not None else None
                ),
                description=(
                    str(raw["description"])
                    if raw.get("description") is not None
                    else None
                ),
            )
        except (TypeError, ValueError, OverflowError):
            raise OfferVerifyError(
                "catalog_signature_malformed",
                "items entry has a malformed member (amount_minor must be an integer)",
            ) from None
        recomputed = _item_digest(item)
        if offer_digest_claimed is not None and offer_digest_claimed != recomputed:
            raise OfferVerifyError(
                "catalog_item_digest_mismatch",
                f"item {item.sku!r} carries offer_digest "
                f"{offer_digest_claimed!r} but recomputed digest is "
                f"{recomputed!r}",
            )
        items.append(item)

    return VerifiedCatalog(
        merchant=catalog_response["merchant"],
        version=catalog_response["version"],
        generated_at=generated_at,
        expires_at=expires_at,
        page=page,
        next=catalog_response.get("next"),
        items=items,
        keyid=offer_result.keyid,
        alg=offer_result.alg,
    )


# ---------------------------------------------------------------------------
# Selection helpers
# ---------------------------------------------------------------------------


def pick_in_stock(items: list[CatalogItem]) -> list[CatalogItem]:
    """Return the subset of items currently in stock.

    A common first filter an agent applies after verifying a catalog
    page: drop items the merchant marked out of stock so a downstream
    pricing comparison only ranks fulfillable offers.
    """

    return [item for item in items if item.in_stock]


def pick_cheapest_matching(
    items: list[CatalogItem], sku_pattern: str
) -> CatalogItem | None:
    """Return the cheapest in-stock item whose SKU matches the
    pattern.

    ``sku_pattern`` is a glob-ish substring filter: a pattern with no
    metacharacters matches via case-insensitive ``in``; a pattern
    containing ``*`` is converted to a regex. If no item qualifies
    the function returns ``None`` so the caller can branch without
    catching an exception.

    Args:
        items: A page of items from a verified catalog.
        sku_pattern: Substring or glob over the item SKUs.
    """

    candidates = pick_in_stock(items)
    if not candidates:
        return None

    if "*" in sku_pattern:
        regex_source = "^" + re.escape(sku_pattern).replace(r"\*", ".*") + "$"
        regex = re.compile(regex_source, re.IGNORECASE)
        matcher = lambda sku: bool(regex.match(sku))  # noqa: E731
    else:
        needle = sku_pattern.lower()
        matcher = lambda sku: needle in sku.lower()  # noqa: E731

    matching = [item for item in candidates if matcher(item.sku)]
    if not matching:
        return None
    # Ordered by amount_minor ascending; ties broken by SKU lexical
    # order so the function stays deterministic.
    matching.sort(key=lambda item: (item.amount_minor, item.sku))
    return matching[0]


__all__ = [
    "CATALOG_CONTEXT_IRI",
    "CATALOG_TYPE",
    "CATALOG_VERSION",
    "DEFAULT_CATALOG_PAGE_SIZE",
    "DEFAULT_CATALOG_PATH",
    "DEFAULT_CATALOG_TTL_SECONDS",
    "CatalogItem",
    "CatalogPage",
    "VerifiedCatalog",
    "pick_cheapest_matching",
    "pick_in_stock",
    "serve_catalog",
    "verify_catalog",
]
