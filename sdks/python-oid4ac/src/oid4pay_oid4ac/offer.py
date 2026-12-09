"""RFC 9421 HTTP Message Signature verifier for signed offers.

Every signer and verifier in the OID4Pay ecosystem honours one wire
shape for signed offers. The merchant SDK ships the verifier; the
signing side emits the matching headers. The verifier reads these
inputs:

- A schema.org Offer JSON-LD body (the integrity-protected payload).
- The ``Content-Digest`` HTTP header (RFC 9530; SHA-256 digest of
  the body bytes).
- The ``Signature-Input`` HTTP header (RFC 9421 section 2.3; the
  named signature input parameters).
- The ``Signature`` HTTP header (RFC 9421 section 2.3.4; the
  base64-encoded signature).
- The merchant JWKS (per-store JWKS hosted by the merchant; the
  ``keyid`` parameter selects the key inside the JWKS).

Verifier rules:

- (a) ``expires > now``
- (b) ``created < now + 60s`` (skew)
- (b2) ``expires - created`` is at most 300 s for an offer (600 s for a
  catalog), so a signature cannot be minted once and replayed for days
- (c) ``keyid`` in the merchant JWKS
- (d) signature valid against the keyid's public key
- (e) JWKS cache TTL ``min(300s, response Cache-Control max-age)``
- (f) on a ``keyid`` miss, re-fetch JWKS once; if still missing,
  refuse

The signature base components (mandatory): ``@method``,
``@target-uri``, ``@authority``, ``content-type``,
``content-digest``.

The algorithm whitelist for offer signatures is ``ml-dsa-65`` and
nothing else (FIPS 204 ML-DSA-65, JOSE form RFC 9964): pure ML-DSA-65 with
the empty context over the signature base, the ``Signature`` value
being the RFC 8941 byte sequence of the 3309 raw bytes. The ``keyid``
resolves to an AKP JWK whose ``alg`` is ``ML-DSA-65`` (the JOSE
spelling; the RFC 9421 parameter is lowercase, and the two are not
interchangeable). ``ed25519``, ``ecdsa-p256-sha256``, HMAC, RSA PSS and
every other value are refused before the merchant JWKS is read, so an
offer signed with any other algorithm is refused and the merchant must
re-sign it with an ML-DSA-65 key.
"""

from __future__ import annotations

import base64
import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from oid4pay_oid4ac._mldsa import ALG, HTTP_SIG_ALG, MLDSAKey, MLDSAKeyError
from oid4pay_oid4ac.errors import OfferVerifyError

OFFER_SIGNATURE_ALG_ALLOWLIST = frozenset({HTTP_SIG_ALG})
"""Algorithm whitelist for offer signatures: ``ml-dsa-65`` only."""

DEFAULT_OFFER_CREATED_SKEW_SECONDS = 60
"""Tolerated forward clock skew on the ``created`` parameter
(verifier rule (b))."""

MAX_OFFER_SIGNATURE_LIFETIME_SECONDS = 300
"""Longest ``expires - created`` window an offer signature may carry."""

MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS = 600
"""Longest ``expires - created`` window a catalog signature may carry."""

REQUIRED_SIG_INPUT_COMPONENTS = ("@method", "@target-uri", "@authority")
"""The signature input MUST cover the HTTP method, the target URI,
and the authority so a replay against a different host or path is
detected. ``content-digest`` and ``content-type`` are also required
but are checked as part of the body integrity step below."""


def canonical_offer_digest(offer_body: Any) -> str:
    """Compute the canonical SHA-256 digest of an offer body.

    The canonical form is ``json.dumps`` with ``sort_keys=True``, no
    whitespace, and ``ensure_ascii=False``. The last of those is
    load-bearing: the interpreter default escapes every codepoint at or
    above U+0080 as an ASCII escape, while most other JSON encoders
    emit raw UTF-8, so an accented or emoji product name would hash
    differently here than on the other side of the wire. Stable across
    insertion order so a tampered offer with rearranged keys still
    fails the comparison. Returns the unpadded base64url SHA-256
    digest.
    """

    import json

    try:
        canonical = json.dumps(
            offer_body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise OfferVerifyError(
            "offer_body_invalid",
            f"offer body is not canonical JSON: {exc}",
        ) from None
    digest = hashlib.sha256(canonical).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True)
class OfferSignatureHeaders:
    """The HTTP header set the merchant emits on a signed-offer
    response and the verifier consumes."""

    signature_input: str
    """The ``Signature-Input`` HTTP header value. Format per RFC 9421
    section 2.3: ``<label>=(<components>);keyid=...;created=...;
    expires=...;alg=...;nonce=...``."""

    signature: str
    """The ``Signature`` HTTP header value. Format:
    ``<label>=:<base64>:``."""

    content_digest: str
    """The ``Content-Digest`` HTTP header value. Format per RFC 9530
    section 2: ``sha-256=:<base64>:``."""

    content_type: str = "application/json"
    """The ``Content-Type`` HTTP header value (default
    ``application/json`` since the body is JSON-LD)."""

    method: str = "GET"
    """The HTTP method used on the signed response (defaults to GET
    because the agent fetches the offer)."""

    target_uri: str = ""
    """The full request URL the agent dialled (the ``@target-uri``
    derived component)."""


@dataclass(frozen=True, slots=True)
class VerifiedOffer:
    """Successful offer verification result."""

    keyid: str
    alg: str
    created: int
    expires: int
    body_digest: str
    method: str
    target_uri: str
    authority: str


# ---------------------------------------------------------------------------
# Parameter parsing
# ---------------------------------------------------------------------------


def _check_header_set(headers: Any) -> None:
    """Refuse a header set that is not an :class:`OfferSignatureHeaders`
    of strings, so a malformed call surfaces as a typed error."""

    if not isinstance(headers, OfferSignatureHeaders):
        raise OfferVerifyError(
            "offer_signature_malformed",
            "signature_headers must be an OfferSignatureHeaders",
        )
    for name in (
        "signature_input",
        "signature",
        "content_digest",
        "content_type",
        "method",
        "target_uri",
    ):
        if not isinstance(getattr(headers, name), str):
            raise OfferVerifyError(
                "offer_signature_malformed",
                f"signature_headers.{name} must be a string",
            )


def _parse_signature_input(header_value: str) -> tuple[str, list[str], dict[str, str]]:
    """Return ``(label, covered_components, parameters)`` for the
    Signature-Input header.

    The shape is ``<label>=(<components>);<param>=<value>;...``. The
    function parses the first signature definition; multi-signature
    inputs are out of scope (one signature per offer).
    """

    if not isinstance(header_value, str) or "=" not in header_value:
        raise OfferVerifyError(
            "offer_signature_malformed",
            "Signature-Input header is malformed",
        )

    label, _, rhs = header_value.partition("=")
    label = label.strip()
    rhs = rhs.strip()
    if not label or not rhs.startswith("("):
        raise OfferVerifyError(
            "offer_signature_malformed",
            "Signature-Input header missing '(' after label",
        )

    close_idx = rhs.find(")")
    if close_idx == -1:
        raise OfferVerifyError(
            "offer_signature_malformed",
            "Signature-Input header missing ')' for covered components",
        )
    components_blob = rhs[1:close_idx]
    components = [
        item.strip().strip('"') for item in components_blob.split()
    ]
    components = [item for item in components if item]

    params_blob = rhs[close_idx + 1 :].lstrip(";").strip()
    params: dict[str, str] = {}
    if params_blob:
        # RFC 9421 parameters: name=value pairs separated by ';'. The
        # values may be sf-string ("..."), sf-integer, sf-boolean
        # (?0/?1), or sf-token. The OID4Pay shape is constrained
        # enough that a simple parser suffices.
        for pair in params_blob.split(";"):
            pair = pair.strip()
            if not pair or "=" not in pair:
                continue
            key, _, raw = pair.partition("=")
            key = key.strip()
            raw = raw.strip()
            if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
                raw = raw[1:-1]
            params[key] = raw

    return label, components, params


def _parse_signature_header(header_value: str, label: str) -> bytes:
    """Decode the ``Signature: <label>=:<base64>:`` HTTP header to raw
    signature bytes."""

    if not isinstance(header_value, str) or "=" not in header_value:
        raise OfferVerifyError(
            "offer_signature_malformed",
            "Signature header is malformed",
        )
    expected_prefix = f"{label}=:"
    if not header_value.startswith(expected_prefix) or not header_value.endswith(":"):
        raise OfferVerifyError(
            "offer_signature_malformed",
            f"Signature header does not match expected shape "
            f"{label}=:<base64>:",
        )
    blob = header_value[len(expected_prefix) : -1]
    try:
        return base64.b64decode(blob, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise OfferVerifyError(
            "offer_signature_malformed",
            f"Signature header base64 decode failed: {exc}",
        ) from None


def _parse_content_digest(header_value: str) -> bytes:
    """Decode the ``Content-Digest: sha-256=:<base64>:`` header to raw
    digest bytes (RFC 9530 section 2).

    The OID4Pay verifier only accepts ``sha-256``; ``sha-512`` and
    other RFC 9530 values are not supported.
    """

    if not isinstance(header_value, str):
        raise OfferVerifyError(
            "offer_signature_malformed",
            "Content-Digest header missing",
        )
    # Strip any list-form (RFC 9530 allows multiple algorithms in one
    # header); only sha-256 is in scope.
    pieces = [p.strip() for p in header_value.split(",")]
    for piece in pieces:
        if piece.startswith("sha-256=:") and piece.endswith(":"):
            blob = piece[len("sha-256=:") : -1]
            try:
                return base64.b64decode(blob, validate=True)
            except (ValueError, base64.binascii.Error) as exc:
                raise OfferVerifyError(
                    "offer_signature_malformed",
                    f"Content-Digest sha-256 base64 decode failed: {exc}",
                ) from None
    raise OfferVerifyError(
        "offer_signature_malformed",
        "Content-Digest header does not contain a sha-256 entry",
    )


# ---------------------------------------------------------------------------
# Signature base assembly (RFC 9421 section 2.5)
# ---------------------------------------------------------------------------


def _build_signature_base(
    *,
    components: list[str],
    params: dict[str, str],
    method: str,
    target_uri: str,
    content_type: str,
    content_digest_header: str,
) -> bytes:
    """Assemble the RFC 9421 signature base bytes per section 2.5.

    For each covered component the function emits a line of the form
    ``"<name>": <value>\\n``. The trailing line is the
    ``@signature-params`` synthetic component whose value is the
    raw inner-list of the Signature-Input value.
    """

    try:
        parsed = urlparse(target_uri)
    except ValueError:
        raise OfferVerifyError(
            "offer_signature_malformed",
            f"target_uri is not a valid URL: {target_uri!r}",
        ) from None
    if not parsed.scheme or not parsed.netloc:
        raise OfferVerifyError(
            "offer_signature_malformed",
            f"target_uri must be an absolute URL, got {target_uri!r}",
        )
    authority = parsed.netloc.lower()
    # Strip default ports per RFC 9421 section 2.2.3
    if parsed.scheme == "https" and authority.endswith(":443"):
        authority = authority[: -len(":443")]
    if parsed.scheme == "http" and authority.endswith(":80"):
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
            raise OfferVerifyError(
                "offer_signature_malformed",
                f"signature input names an unsupported component "
                f"{component!r}",
            )

    # @signature-params line: re-emit the inner-list and the
    # parameter set in the byte-exact form the signer produced.
    components_serialised = " ".join(f'"{c}"' for c in components)
    param_pieces: list[str] = []
    for key, raw in params.items():
        if key in ("created", "expires"):
            param_pieces.append(f"{key}={raw}")
        elif key in ("nonce", "keyid", "alg", "tag"):
            param_pieces.append(f'{key}="{raw}"')
        else:
            param_pieces.append(f"{key}={raw}")
    params_blob = ";".join(param_pieces)
    sig_params = f"({components_serialised})"
    if params_blob:
        sig_params = f"{sig_params};{params_blob}"
    lines.append(f'"@signature-params": {sig_params}')

    return "\n".join(lines).encode("utf-8")


# ---------------------------------------------------------------------------
# Key resolution + signature verification
# ---------------------------------------------------------------------------


def _select_jwk(jwks: Any, keyid: str) -> dict[str, Any]:
    """Return the signing JWK from ``jwks`` whose ``kid`` matches ``keyid``.

    ``use=enc`` entries are skipped, and nothing else in the JWKS is
    parsed: a merchant JWKS may list other keys besides its signing
    key, and only the one the ``keyid`` names has to be an ML-DSA-65
    key. Raises :class:`OfferVerifyError` with subtype
    ``offer_keyid_unknown`` when no key matches; the caller MAY re-fetch
    the JWKS once (verifier rule (f)) before reporting back.
    """

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    for jwk in keys if isinstance(keys, list) else []:
        if isinstance(jwk, dict) and jwk.get("kid") == keyid and jwk.get("use") != "enc":
            return jwk
    raise OfferVerifyError(
        "offer_keyid_unknown",
        f"merchant JWKS does not contain a key with kid={keyid!r}",
    )


def _verify_signature_bytes(
    *,
    alg: str,
    jwk: dict[str, Any],
    signature_base: bytes,
    signature: bytes,
) -> None:
    """Verify a pure ML-DSA-65 signature (empty context) over the base.

    The JWK must be an AKP ML-DSA-65 public key: an OKP (Ed25519) or EC
    (P-256) key under the ``keyid`` is refused, and so is a JWK that
    carries the private seed.
    """

    if alg != HTTP_SIG_ALG:
        raise OfferVerifyError(
            "offer_alg_rejected",
            f"alg {alg!r} is not in the signed-offer algorithm "
            f"whitelist (allowed: {sorted(OFFER_SIGNATURE_ALG_ALLOWLIST)})",
        )
    try:
        public_key = MLDSAKey.from_jwk(jwk, private=False)
    except MLDSAKeyError as exc:
        raise OfferVerifyError(
            "offer_signature_invalid",
            f"alg={HTTP_SIG_ALG} requires an AKP {ALG} public JWK: {exc}",
        ) from None
    if not public_key.verify(signature, signature_base):
        raise OfferVerifyError(
            "offer_signature_invalid",
            f"{ALG} signature did not verify",
        )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def verify_offer(
    offer_body: Any,
    signature_headers: OfferSignatureHeaders,
    merchant_jwks: dict[str, Any],
    *,
    expected_target_uri: str | None = None,
    now: int | None = None,
    created_skew_seconds: int = DEFAULT_OFFER_CREATED_SKEW_SECONDS,
) -> VerifiedOffer:
    """Verify a signed offer (RFC 9421, ``alg="ml-dsa-65"``).

    Args:
        offer_body: The decoded JSON-LD body. The verifier hashes the
            canonical form and compares to the ``Content-Digest``
            header to defeat body tamper.
        signature_headers: The HTTP header set the merchant emitted.
        merchant_jwks: The merchant's per-store JWKS. The ``keyid``
            parameter in ``Signature-Input`` selects the key inside
            this document; that key must be an AKP ML-DSA-65 public
            JWK, while other entries are ignored. Callers MAY pass a
            pre-fetched JWKS or wire the per-merchant JWKS URL into
            their own fetch pipeline; the SDK does not own the
            merchant JWKS cache because the merchant typically
            self-hosts.
        expected_target_uri: Required. The ``@target-uri`` value in the
            signature base MUST match byte-for-byte. Pass the URL
            the agent dialled to defeat URL-substitution attacks. A
            missing or empty value raises ``invalid_options``.
        now: Override the UNIX wall clock; pass an integer to make
            the test deterministic.
        created_skew_seconds: Acceptable forward clock skew on the
            ``created`` parameter.

    Returns:
        :class:`VerifiedOffer` on success; raises
        :class:`OfferVerifyError` on any failure, including malformed
        input of any kind.
    """

    if not isinstance(expected_target_uri, str) or not expected_target_uri:
        raise OfferVerifyError(
            "invalid_options",
            "expected_target_uri is required (a non-empty string): pass the "
            "URL the offer was fetched from",
        )
    return _verify_offer(
        offer_body,
        signature_headers,
        lambda: merchant_jwks,
        None,
        expected_target_uri=expected_target_uri,
        now=now,
        created_skew_seconds=created_skew_seconds,
    )


JwksLoader = Callable[[], dict[str, Any]]
"""Returns the merchant JWKS; called only once the algorithm and the
other header checks have passed, so a refused offer never causes a
fetch."""


def _verify_offer(
    offer_body: Any,
    signature_headers: OfferSignatureHeaders,
    load_jwks: JwksLoader,
    reload_jwks: Optional[JwksLoader],
    *,
    expected_target_uri: str | None = None,
    now: int | None = None,
    created_skew_seconds: int = DEFAULT_OFFER_CREATED_SKEW_SECONDS,
    max_lifetime_seconds: int = MAX_OFFER_SIGNATURE_LIFETIME_SECONDS,
) -> VerifiedOffer:
    """:func:`verify_offer` with a lazily loaded JWKS.

    ``load_jwks`` runs after the cheap checks (the algorithm gate
    first), ``reload_jwks`` (when set) once more on a ``keyid`` miss
    (verifier rule (f)).
    """

    _check_header_set(signature_headers)
    label, components, params = _parse_signature_input(
        signature_headers.signature_input
    )

    # Mandatory signature-input parameters.
    for required in ("created", "expires", "keyid", "alg"):
        if required not in params:
            raise OfferVerifyError(
                "offer_signature_malformed",
                f"Signature-Input missing required parameter {required!r}",
            )

    try:
        created = int(params["created"])
        expires = int(params["expires"])
    except ValueError as exc:
        raise OfferVerifyError(
            "offer_signature_malformed",
            f"created / expires must be integers: {exc}",
        ) from None

    alg = params["alg"]
    if alg not in OFFER_SIGNATURE_ALG_ALLOWLIST:
        raise OfferVerifyError(
            "offer_alg_rejected",
            f"alg {alg!r} is not in the signed-offer algorithm "
            f"whitelist",
        )

    wall_clock = now if now is not None else int(time.time())
    if expires - created > max_lifetime_seconds:
        raise OfferVerifyError(
            "offer_signature_lifetime_exceeded",
            f"offer signature lives {expires - created}s (created={created}, "
            f"expires={expires}); at most {max_lifetime_seconds}s is accepted",
        )
    if expires <= wall_clock:
        raise OfferVerifyError(
            "offer_signature_expired",
            f"offer signature expired at {expires} (now={wall_clock})",
        )
    if created > wall_clock + created_skew_seconds:
        raise OfferVerifyError(
            "offer_signature_created_in_future",
            f"offer signature created at {created} which is more than "
            f"{created_skew_seconds}s ahead of now={wall_clock}",
        )

    # Required signature-base components (mandatory set).
    component_set = {c.lower() for c in components}
    for required_component in REQUIRED_SIG_INPUT_COMPONENTS:
        if required_component not in component_set:
            raise OfferVerifyError(
                "offer_signature_malformed",
                f"signature input is missing required component "
                f"{required_component!r}",
            )
    if "content-digest" not in component_set or "content-type" not in component_set:
        raise OfferVerifyError(
            "offer_signature_malformed",
            "signature input must cover content-digest and content-type",
        )

    # Body integrity: re-hash the canonical body and compare to the
    # Content-Digest header.
    expected_digest = _parse_content_digest(signature_headers.content_digest)
    digest_b64url = canonical_offer_digest(offer_body)
    expected_digest_b64url = (
        base64.urlsafe_b64encode(expected_digest).rstrip(b"=").decode("ascii")
    )
    if digest_b64url != expected_digest_b64url:
        raise OfferVerifyError(
            "offer_body_digest_mismatch",
            "Content-Digest header does not match the offer body's "
            "canonical SHA-256",
        )

    # Optional URL pinning (defence against URL-substitution).
    if expected_target_uri is not None and expected_target_uri != signature_headers.target_uri:
        raise OfferVerifyError(
            "offer_target_uri_mismatch",
            f"signature target_uri {signature_headers.target_uri!r} does "
            f"not match expected {expected_target_uri!r}",
        )

    # Resolve the merchant signing key (the JWKS is read only now).
    keyid = params["keyid"]
    try:
        jwk = _select_jwk(load_jwks(), keyid)
    except OfferVerifyError as exc:
        if exc.code != "offer_keyid_unknown" or reload_jwks is None:
            raise
        jwk = _select_jwk(reload_jwks(), keyid)

    # JWK alg consistency check (verifier rule "alg matches keyid's
    # alg"). The JWKS names the algorithm in JOSE spelling
    # (``ML-DSA-65``) while the signature names the RFC 9421 value
    # (``ml-dsa-65``); the JWK must carry the JOSE one. A JWK naming
    # another algorithm (``EdDSA``, ``ES256``, the lowercase RFC 9421
    # spelling) is refused here; an AKP JWK without ``alg`` is refused
    # when the key is parsed, since RFC 9964 requires the member.
    jwk_alg = jwk.get("alg")
    if jwk_alg is not None and jwk_alg != ALG:
        raise OfferVerifyError(
            "offer_alg_mismatch",
            f"JWK kid={keyid!r} alg={jwk_alg!r} does not match the "
            f"signature alg {alg!r} (its JWK alg is {ALG!r})",
        )

    # Assemble the signature base.
    signature_base = _build_signature_base(
        components=components,
        params=params,
        method=signature_headers.method,
        target_uri=signature_headers.target_uri,
        content_type=signature_headers.content_type,
        content_digest_header=signature_headers.content_digest,
    )

    signature_bytes = _parse_signature_header(signature_headers.signature, label)
    _verify_signature_bytes(
        alg=alg,
        jwk=jwk,
        signature_base=signature_base,
        signature=signature_bytes,
    )

    authority = urlparse(signature_headers.target_uri).netloc.lower()
    return VerifiedOffer(
        keyid=keyid,
        alg=alg,
        created=created,
        expires=expires,
        body_digest=digest_b64url,
        method=signature_headers.method.upper(),
        target_uri=signature_headers.target_uri,
        authority=authority,
    )


__all__ = [
    "DEFAULT_OFFER_CREATED_SKEW_SECONDS",
    "MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS",
    "MAX_OFFER_SIGNATURE_LIFETIME_SECONDS",
    "OFFER_SIGNATURE_ALG_ALLOWLIST",
    "OfferSignatureHeaders",
    "REQUIRED_SIG_INPUT_COMPONENTS",
    "VerifiedOffer",
    "canonical_offer_digest",
    "verify_offer",
]
