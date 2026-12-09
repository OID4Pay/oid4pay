"""Mandate verification entry point for the OID4Pay merchant SDK.

The public API:

1. Parse the compact presentation into issuer JWS + disclosures +
   KB-JWT.
2. Verify the issuer JWS signature. A mandate the OID4Pay AS issued is
   signed with ML-DSA-65 and nothing else (RFC 9964): the
   ``alg`` gate runs before any key is resolved and before the AS JWKS
   is fetched, so an ``EdDSA``, ``ES256``, ``RS256``, HMAC or ``none``
   mandate is refused without a network call. The key comes from the AS
   JWKS (a pre-fetched dict, a URL the SDK fetches, or a
   :class:`JWKSCache`). When the caller passes ``trusted_issuers``, the
   credential ``iss`` selects the key set: the OID4Pay AS
   (``expected_issuer``) or one configured trusted issuer, whose
   credentials are verified in ``_trusted_issuer``.
   Any other ``iss`` is refused before a key is used.
3. Validate the claims of the selected issuer profile. OID4Pay
   mandates keep every OID4AC claim requirement (``iss``, ``vct``,
   ``oid4ac_version``, ``iat``, ``exp``, holder binding,
   ``mandate_id``, ``agent_client_id``, ``sub``); credentials from a
   trusted issuer are checked for the claims they share with it.
4. Confirm the merchant audience.
5. Unfold the SD-JWT disclosures into a flat claim map.
6. Verify the Key-Binding JWT against the holder key the credential
   binds through ``cnf.jkt`` or ``cnf.jwk`` (ML-DSA-65 for an OID4Pay
   mandate).

The merchant SDK deliberately does NOT keep nonce or offer-digest
replay state, because the merchant SDK runs inside the merchant's own
service where the nonce and offer store is application-private. The
caller therefore MUST pass ``expected_nonce`` (the nonce it minted for
this presentation) and ``expected_issuer`` (or a non-empty
``trusted_issuers`` list); a missing or empty value is refused with
``invalid_options`` before any network or crypto work. Callers MAY pass
``expected_offer_digest`` to enforce the disclosed value.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional, overload

from oid4pay_oid4ac._jwks import JWKSCache, fetch_jwks
from oid4pay_oid4ac._mldsa import (
    JwsVerifyError,
    MLDSAKeyError,
    jwks_key_resolver,
    verify_compact,
)
from oid4pay_oid4ac._sd_jwt import (
    ACCEPTED_MANDATE_TYPS,
    MANDATE_SIGNING_ALGORITHM,
    HolderBinding,
    KBJWTContext,
    check_audience,
    decode_jwt_header,
    is_accepted_mandate_typ,
    parse_presentation,
    resolve_holder_binding,
    split_compact_without_kb,
    unfold_disclosures,
    validate_temporal_claims,
    verify_kb_jwt,
)
from oid4pay_oid4ac._trusted_issuer import (
    PROFILE_TRUSTED_ISSUER,
    TRUSTED_ISSUER_ALGORITHMS,
    ResolvedTrustedIssuer,
    TrustedIssuer,
    VerifiedTrustedCredential,
    check_credential_audience,
    read_unverified_issuer,
    resolve_trusted_issuers,
    validate_transaction_claims,
    validate_trusted_issuer_claims,
    verify_trusted_issuer_jwt,
    verify_trusted_kb_jwt,
)
from oid4pay_oid4ac.errors import MandateVerifyError, NetworkError


DEFAULT_VCT = "https://schema.oid4pay.com/oid4ac/mandate/v1"
"""Default ``vct`` value the AS publishes. Callers MAY override via
``expected_vct`` if running a custom schema URL."""

DEFAULT_OID4AC_VERSION = "1.0"
"""Default ``oid4ac_version`` claim the AS stamps onto every mandate."""

DEFAULT_IAT_TOLERANCE_SECONDS = 60
"""Acceptable skew window for the mandate's ``iat`` (the same
+/-60s window used for DPoP proof ``iat`` values)."""

PROFILE_OID4AC = "oid4ac"
"""Result profile of a mandate issued by the OID4Pay AS."""

_ROUTED_ALGORITHMS: tuple[str, ...] = tuple(
    dict.fromkeys((MANDATE_SIGNING_ALGORITHM, *TRUSTED_ISSUER_ALGORITHMS))
)
"""Issuer JWT algorithms worth reading the ``iss`` of when routing is
on: the OID4AC algorithm and the trusted-issuer row. Which one applies
is decided per issuer after routing."""


@dataclass(frozen=True, slots=True)
class VerifiedMandate:
    """Successful verification of a mandate issued by the OID4Pay AS.

    Carries the unfolded claim set plus the resolved audience and a
    UTC timestamp the caller MAY persist alongside the merchant's
    own audit row. ``cnf_jkt`` is the RFC 7638 thumbprint of the
    holder key (``cnf.jkt``, or computed from ``cnf.jwk``).
    """

    mandate_id: str
    agent_client_id: str
    principal_id: str
    amount_minor: Optional[int]
    currency: Optional[str]
    merchant: Optional[str]
    line_items: Optional[list[Any]]
    cnf_jkt: str
    audience_resolved: str
    offer_digest: Optional[str]
    issued_at: int
    expires_at: int
    verified_at: str
    issuer_claims: dict[str, Any]
    disclosed_claims: dict[str, Any]
    profile: str = PROFILE_OID4AC
    issuer: str = ""
    vct: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dict of the verified mandate."""

        return {
            "profile": self.profile,
            "issuer": self.issuer,
            "vct": self.vct,
            "mandate_id": self.mandate_id,
            "agent_client_id": self.agent_client_id,
            "principal_id": self.principal_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "merchant": self.merchant,
            "line_items": self.line_items,
            "cnf_jkt": self.cnf_jkt,
            "audience_resolved": self.audience_resolved,
            "offer_digest": self.offer_digest,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "verified_at": self.verified_at,
        }


def _resolve_jwks(
    *,
    jwks: Optional[dict[str, Any]],
    jwks_url: Optional[str],
    jwks_cache: Optional[JWKSCache],
    force_refresh: bool,
) -> dict[str, Any]:
    """Pick the JWKS source the caller supplied.

    Resolution order: explicit ``jwks`` dict (no network), cache
    instance (memoised network), URL string (one-off fetch). Returns
    the parsed document; raises ``MandateVerifyError`` on any fetch
    or parse failure.
    """

    if jwks is not None and not force_refresh:
        return jwks
    if jwks_cache is not None and jwks_url is not None:
        try:
            return jwks_cache.get(jwks_url, force_refresh=force_refresh)
        except NetworkError as exc:
            raise MandateVerifyError(
                "jwks_fetch_failed", str(exc)
            ) from exc
    if jwks_url is not None:
        try:
            return fetch_jwks(jwks_url)
        except NetworkError as exc:
            raise MandateVerifyError(
                "jwks_fetch_failed", str(exc)
            ) from exc
    raise MandateVerifyError(
        "jwks_missing",
        "verify_mandate requires one of jwks, jwks_url, or jwks_cache+jwks_url",
    )


def _has_signing_kid(jwks: Any, kid: str) -> bool:
    """True when the JWKS lists a key with ``kid`` that is not an
    encryption key (the AS JWKS also carries an X25519 ``use=enc`` key
    for the audit export)."""

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    return isinstance(keys, list) and any(
        isinstance(k, dict) and k.get("kid") == kid and k.get("use") != "enc"
        for k in keys
    )


def _verify_issuer_jwt(
    issuer_jws: str,
    *,
    jwks: Optional[dict[str, Any]],
    jwks_url: Optional[str],
    jwks_cache: Optional[JWKSCache],
) -> dict[str, Any]:
    """Verify the issuer JWS of an OID4Pay mandate against the AS JWKS.

    The header gates (``alg`` ML-DSA-65 only, ``typ``, no ``b64``, no
    ``crit``) run before the JWKS is resolved, so a mandate signed with
    another algorithm never causes a fetch. Implements the ``kid``-miss
    recovery rule: on a ``kid`` miss, re-fetch the JWKS once; if still
    missing, refuse.
    """

    header = decode_jwt_header(issuer_jws)
    alg = header.get("alg")
    if alg != MANDATE_SIGNING_ALGORITHM:
        raise MandateVerifyError(
            "invalid_mandate_signature",
            f"issuer JWT alg {alg!r} is not in the mandate algorithm whitelist; "
            f"OID4Pay mandates are signed with {MANDATE_SIGNING_ALGORITHM} only",
        )
    if not is_accepted_mandate_typ(header.get("typ")):
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"issuer JWT typ {header.get('typ')!r} is not one of "
            f"{', '.join(ACCEPTED_MANDATE_TYPS)}",
        )
    if "b64" in header:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "issuer JWT must not carry the b64 header parameter",
        )
    if "crit" in header:
        # No JWS extension is understood here, so a critical one cannot
        # be honoured and the JWS is refused.
        raise MandateVerifyError(
            "invalid_mandate_signature",
            "issuer JWT signature failed verification: critical header "
            "parameters are not supported",
        )
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise MandateVerifyError(
            "invalid_mandate_signature",
            f"issuer JWT kid must be a string, got {type(kid).__name__}",
        )

    resolved = _resolve_jwks(
        jwks=jwks, jwks_url=jwks_url, jwks_cache=jwks_cache, force_refresh=False
    )
    if kid and not _has_signing_kid(resolved, kid):
        if jwks_cache is not None and jwks_url is not None:
            resolved = _resolve_jwks(
                jwks=None,
                jwks_url=jwks_url,
                jwks_cache=jwks_cache,
                force_refresh=True,
            )
        if not _has_signing_kid(resolved, kid):
            raise MandateVerifyError(
                "invalid_mandate_signature",
                f"issuer JWT kid {kid!r} is not in the AS JWKS",
            )

    try:
        resolver = jwks_key_resolver(resolved)
    except MLDSAKeyError as exc:
        raise MandateVerifyError(
            "invalid_mandate_signature", f"AS JWKS could not be parsed: {exc}"
        ) from None
    try:
        verified = verify_compact(issuer_jws, resolver)
    except JwsVerifyError as exc:
        if exc.code == "signature_invalid":
            message = f"issuer JWT signature failed verification: {exc.message}"
        elif exc.code == "kid_unresolved":
            message = f"issuer JWT key could not be resolved from the AS JWKS: {exc.message}"
        elif exc.code == "algorithm_disallowed":
            message = f"issuer JWT alg is not in the mandate algorithm whitelist: {exc.message}"
        else:
            message = f"issuer JWT decode failed: {exc.message}"
        raise MandateVerifyError("invalid_mandate_signature", message) from None

    try:
        claims = json.loads(verified.payload)
    except (ValueError, RecursionError) as exc:
        raise MandateVerifyError(
            "invalid_mandate_format",
            f"issuer JWT payload is not JSON: {exc}",
        ) from None
    if not isinstance(claims, dict):
        raise MandateVerifyError(
            "invalid_mandate_format",
            "issuer JWT payload is not a JSON object",
        )
    return claims


def _validate_issuer_claims(
    claims: dict[str, Any],
    *,
    expected_issuer: str,
    expected_vct: str,
    expected_oid4ac_version: str,
    iat_tolerance_seconds: int,
) -> HolderBinding:
    """Check the canonical SD-JWT VC claims of an OID4Pay mandate.

    ``expected_issuer`` is the configured AS issuer URL; an ``iss``
    that differs is refused.
    """

    iss = claims.get("iss")
    if not isinstance(iss, str) or not iss:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            "mandate iss missing or empty",
        )
    if iss != expected_issuer:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate iss {iss!r} does not match expected {expected_issuer!r}",
        )

    vct = claims.get("vct")
    if vct != expected_vct:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate vct {vct!r} does not match {expected_vct!r}",
        )

    oid4ac_version = claims.get("oid4ac_version")
    if oid4ac_version != expected_oid4ac_version:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate oid4ac_version {oid4ac_version!r} does not match "
            f"{expected_oid4ac_version!r}",
        )

    validate_temporal_claims(claims, iat_tolerance_seconds)
    # The OID4AC holder key is an AKP ML-DSA-65 key; a cnf.jwk of any
    # other type is refused by the default thumbprint function.
    binding = resolve_holder_binding(claims)

    mandate_id = claims.get("mandate_id")
    if not isinstance(mandate_id, str) or not mandate_id:
        raise MandateVerifyError(
            "invalid_mandate_claims", "mandate mandate_id missing or empty"
        )

    agent_client_id = claims.get("agent_client_id")
    if not isinstance(agent_client_id, str) or not agent_client_id:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            "mandate agent_client_id missing or empty",
        )

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise MandateVerifyError(
            "invalid_mandate_claims", "mandate sub missing or empty"
        )
    return binding


# ---------------------------------------------------------------------------
# Issuer routing (only with ``trusted_issuers``)
# ---------------------------------------------------------------------------


def _verify_routed_issuer_jwt(
    issuer_jws: str,
    trusted: dict[str, ResolvedTrustedIssuer],
    *,
    jwks: Optional[dict[str, Any]],
    jwks_url: Optional[str],
    jwks_cache: Optional[JWKSCache],
    expected_issuer: Optional[str],
) -> tuple[dict[str, Any], Optional[ResolvedTrustedIssuer]]:
    """Select the issuer profile from the unverified ``iss``, then verify
    the signature with that issuer's keys only. The ``iss`` of the
    verified payload must equal the routed one.

    An ``iss`` equal to ``expected_issuer`` is an OID4Pay mandate and
    goes through :func:`_verify_issuer_jwt`, which accepts ML-DSA-65 only
    even though the routed whitelist also admits the trusted-issuer
    algorithms."""

    header = decode_jwt_header(issuer_jws)
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _ROUTED_ALGORITHMS:
        raise MandateVerifyError(
            "invalid_mandate_signature",
            f"issuer JWT alg {alg!r} is not in the credential algorithm whitelist",
        )
    if not is_accepted_mandate_typ(header.get("typ")):
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"issuer JWT typ {header.get('typ')!r} is not one of "
            f"{', '.join(ACCEPTED_MANDATE_TYPS)}",
        )
    if "b64" in header:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "issuer JWT must not carry the b64 header parameter",
        )

    iss = read_unverified_issuer(issuer_jws)
    as_jwks_configured = jwks is not None or jwks_url is not None
    if as_jwks_configured and iss == expected_issuer:
        claims = _verify_issuer_jwt(
            issuer_jws, jwks=jwks, jwks_url=jwks_url, jwks_cache=jwks_cache
        )
        return claims, None
    entry = trusted.get(iss)
    if entry is None:
        raise MandateVerifyError(
            "untrusted_issuer",
            f"issuer {iss!r} is not in the configured trusted-issuer list",
        )
    claims = verify_trusted_issuer_jwt(issuer_jws, header, alg, entry)
    if claims.get("iss") != iss:
        raise MandateVerifyError(
            "invalid_mandate_signature",
            "verified issuer JWT iss differs from the routed issuer",
        )
    return claims, entry


# ---------------------------------------------------------------------------
# Transaction pins (both profiles)
# ---------------------------------------------------------------------------


def _check_transaction_pins(
    disclosed: dict[str, Any],
    *,
    expected_amount_minor: Optional[int],
    expected_currency: Optional[str],
    expected_payee: Optional[str],
) -> None:
    if expected_amount_minor is not None:
        actual = disclosed.get("amount_minor")
        if not (
            type(actual) is int
            and type(expected_amount_minor) is int
            and actual == expected_amount_minor
        ):
            raise MandateVerifyError(
                "amount_mismatch",
                f"amount_minor {actual!r} does not match expected "
                f"{expected_amount_minor!r}",
            )
    if expected_currency is not None:
        actual = disclosed.get("currency")
        if not (isinstance(actual, str) and actual == expected_currency):
            raise MandateVerifyError(
                "currency_mismatch",
                f"currency {actual!r} does not match expected {expected_currency!r}",
            )
    if expected_payee is not None:
        actual = disclosed.get("merchant")
        if not (isinstance(actual, str) and actual == expected_payee):
            raise MandateVerifyError(
                "payee_mismatch",
                f"merchant {actual!r} does not match expected payee "
                f"{expected_payee!r}",
            )


def _optional_string(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _require_options(
    *,
    expected_issuer: Any,
    expected_nonce: Any,
    trusted_issuers: Any,
    as_jwks_configured: bool,
) -> None:
    """Refuse a call that does not pin the issuer and the KB-JWT nonce.

    Runs before any parsing, network or crypto work. There is no
    opt-out: a verifier that accepts any issuer, or any nonce, is a
    replay and substitution hole.

    The issuer pin is ``expected_issuer``. The one exception is a call
    that configures only ``trusted_issuers`` (at least one entry, and no
    AS JWKS): the list is then the pin. An empty list does not satisfy
    it, and neither does a list next to an AS JWKS, where the AS issuer
    must be named so OID4Pay mandates route to the AS keys.
    """

    has_issuer = isinstance(expected_issuer, str) and bool(expected_issuer)
    has_trusted = isinstance(trusted_issuers, (list, tuple)) and len(trusted_issuers) > 0
    if not has_issuer and (not has_trusted or as_jwks_configured):
        raise MandateVerifyError(
            "invalid_options",
            "expected_issuer is required (a non-empty string), unless "
            "trusted_issuers lists at least one issuer and no AS JWKS is "
            "configured",
        )
    if not isinstance(expected_nonce, str) or not expected_nonce:
        raise MandateVerifyError(
            "invalid_options",
            "expected_nonce is required (a non-empty string): pass the nonce "
            "the merchant issued for this presentation",
        )


@overload
def verify_mandate(
    presentation: str,
    merchant_audience: str,
    *,
    jwks: dict[str, Any] | None = ...,
    jwks_url: str | None = ...,
    jwks_cache: JWKSCache | None = ...,
    expected_issuer: str | None = ...,
    expected_vct: str = ...,
    expected_oid4ac_version: str = ...,
    expected_nonce: str | None = ...,
    expected_offer_digest: str | None = ...,
    expected_amount_minor: int | None = ...,
    expected_currency: str | None = ...,
    expected_payee: str | None = ...,
    iat_tolerance_seconds: int = ...,
    trusted_issuers: None = ...,
) -> VerifiedMandate: ...


@overload
def verify_mandate(
    presentation: str,
    merchant_audience: str,
    *,
    jwks: dict[str, Any] | None = ...,
    jwks_url: str | None = ...,
    jwks_cache: JWKSCache | None = ...,
    expected_issuer: str | None = ...,
    expected_vct: str = ...,
    expected_oid4ac_version: str = ...,
    expected_nonce: str | None = ...,
    expected_offer_digest: str | None = ...,
    expected_amount_minor: int | None = ...,
    expected_currency: str | None = ...,
    expected_payee: str | None = ...,
    iat_tolerance_seconds: int = ...,
    trusted_issuers: Sequence[TrustedIssuer],
) -> VerifiedMandate | VerifiedTrustedCredential: ...


def verify_mandate(
    presentation: str,
    merchant_audience: str,
    *,
    jwks: dict[str, Any] | None = None,
    jwks_url: str | None = None,
    jwks_cache: JWKSCache | None = None,
    expected_issuer: str | None = None,
    expected_vct: str = DEFAULT_VCT,
    expected_oid4ac_version: str = DEFAULT_OID4AC_VERSION,
    expected_nonce: str | None = None,
    expected_offer_digest: str | None = None,
    expected_amount_minor: int | None = None,
    expected_currency: str | None = None,
    expected_payee: str | None = None,
    iat_tolerance_seconds: int = DEFAULT_IAT_TOLERANCE_SECONDS,
    trusted_issuers: Sequence[TrustedIssuer] | None = None,
) -> VerifiedMandate | VerifiedTrustedCredential:
    """Verify an SD-JWT VC mandate presentation.

    Without ``trusted_issuers`` only mandates of the OID4Pay AS are
    accepted, and the result is a :class:`VerifiedMandate`. Such a
    mandate and its KB-JWT are signed with ML-DSA-65; one signed with
    ``EdDSA`` or ``ES256`` is
    refused with ``invalid_mandate_signature`` or
    ``kb_jwt_alg_rejected``, and the principal approves again. With
    ``trusted_issuers``, credentials of those issuers are accepted too,
    under their issuer's own algorithm; the result's
    ``profile`` tells them apart (``"oid4ac"`` or ``"trusted_issuer"``).

    Args:
        presentation: The compact SD-JWT VC + KB-JWT string the agent
            posts to the merchant.
        merchant_audience: The merchant's resource URL. MUST be byte
            identical to the value the AS issued the mandate for
            (RFC 8707 audience binding).
        jwks: Pre-fetched AS JWKS dict. Use this in tests or in
            production deployments that resolve the JWKS out-of-band
            (eg via a config-loaded static document). Mutually
            exclusive with ``jwks_url`` and ``jwks_cache``. The AS
            signs with AKP ML-DSA-65 keys; other entries (the X25519
            ``use=enc`` key of the audit export, for one) are skipped,
            and only the entry the mandate's ``kid`` names is used.
        jwks_url: AS JWKS URL. The SDK fetches the document over
            HTTPS via httpx.
        jwks_cache: Optional :class:`JWKSCache` for repeated
            verifications against the same AS (and the default cache
            for trusted issuers configured with ``jwks_url``).
        expected_issuer: Required, unless the call configures only
            ``trusted_issuers`` (a non-empty list, and no AS JWKS). The
            mandate's ``iss`` claim MUST match byte-for-byte. Also
            required when both the AS JWKS and ``trusted_issuers`` are
            configured, and an empty ``trusted_issuers`` list never
            stands in for it. A missing one is ``invalid_options``.
        expected_vct: SD-JWT VC ``vct`` claim. Defaults to the
            OID4Pay schema URL.
        expected_oid4ac_version: ``oid4ac_version`` claim. Defaults
            to ``"1.0"``.
        expected_nonce: Required. The KB-JWT's ``nonce`` claim MUST
            match byte-for-byte. Pass the nonce the merchant minted
            and persisted for the pending presentation.
        expected_offer_digest: If set, the disclosed
            ``offer_digest`` MUST match byte-for-byte. Pass the
            digest the merchant signed at offer-publication time.
        expected_amount_minor: If set, the credential MUST carry an
            equal integer ``amount_minor`` (plain or disclosed).
        expected_currency: If set, the credential MUST carry an equal
            ``currency``.
        expected_payee: If set, the credential MUST carry an equal
            ``merchant`` claim.
        iat_tolerance_seconds: Acceptable clock skew for the mandate
            and KB-JWT ``iat`` claims.
        trusted_issuers: Issuers other than the OID4Pay AS whose
            credentials are accepted. Passing a list (even an empty
            one) turns on issuer routing: the credential ``iss`` must
            equal ``expected_issuer`` (verified against the AS JWKS
            under the OID4Pay profile) or the ``issuer`` of one entry.
            Any other ``iss`` is rejected with ``untrusted_issuer``.

    Returns:
        :class:`VerifiedMandate` for an OID4Pay mandate, or
        :class:`VerifiedTrustedCredential` for a credential from a
        trusted issuer; raises :class:`MandateVerifyError` on any
        failure. A missing or empty ``expected_nonce`` or
        ``expected_issuer`` raises it with code ``invalid_options``.
    """

    _require_options(
        expected_issuer=expected_issuer,
        expected_nonce=expected_nonce,
        trusted_issuers=trusted_issuers,
        as_jwks_configured=jwks is not None or jwks_url is not None,
    )
    if not isinstance(presentation, str) or not presentation:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "presentation must be a non-empty string",
        )
    if not isinstance(merchant_audience, str) or not merchant_audience:
        raise MandateVerifyError(
            "audience_mismatch",
            "merchant_audience must be a non-empty string",
        )

    trusted: Optional[ResolvedTrustedIssuer] = None
    if trusted_issuers is None:
        if jwks is None and jwks_url is None:
            raise MandateVerifyError(
                "jwks_missing",
                "verify_mandate requires one of jwks, jwks_url, or jwks_cache+jwks_url",
            )
        issuer_jws, disclosures, kb_jwt = parse_presentation(presentation)
        # The AS JWKS is fetched inside, after the alg gate.
        issuer_claims = _verify_issuer_jwt(
            issuer_jws,
            jwks=jwks,
            jwks_url=jwks_url,
            jwks_cache=jwks_cache,
        )
    else:
        resolved_trusted = resolve_trusted_issuers(
            trusted_issuers,
            as_jwks_configured=jwks is not None or jwks_url is not None,
            expected_issuer=expected_issuer,
            jwks_cache=jwks_cache,
        )
        issuer_jws, disclosures, kb_jwt = parse_presentation(presentation)
        issuer_claims, trusted = _verify_routed_issuer_jwt(
            issuer_jws,
            resolved_trusted,
            jwks=jwks,
            jwks_url=jwks_url,
            jwks_cache=jwks_cache,
            expected_issuer=expected_issuer,
        )

    if trusted is None:
        binding = _validate_issuer_claims(
            issuer_claims,
            expected_issuer=expected_issuer,
            expected_vct=expected_vct,
            expected_oid4ac_version=expected_oid4ac_version,
            iat_tolerance_seconds=iat_tolerance_seconds,
        )
        audience_resolved = check_audience(issuer_claims, merchant_audience)
    else:
        binding = validate_trusted_issuer_claims(
            issuer_claims,
            trusted,
            expected_vct=expected_vct,
            iat_tolerance_seconds=iat_tolerance_seconds,
        )
        audience_resolved = check_credential_audience(
            issuer_claims, merchant_audience
        )

    disclosed_claims = unfold_disclosures(issuer_claims, disclosures)
    if trusted is not None:
        validate_transaction_claims(disclosed_claims)

    if expected_offer_digest is not None:
        actual_digest = disclosed_claims.get("offer_digest")
        if actual_digest != expected_offer_digest:
            raise MandateVerifyError(
                "offer_digest_mismatch",
                f"disclosed offer_digest {actual_digest!r} does not match "
                f"expected {expected_offer_digest!r}",
            )
    _check_transaction_pins(
        disclosed_claims,
        expected_amount_minor=expected_amount_minor,
        expected_currency=expected_currency,
        expected_payee=expected_payee,
    )

    sd_jwt_without_kb = split_compact_without_kb(presentation)
    ctx = KBJWTContext(
        expected_aud=audience_resolved,
        expected_nonce=expected_nonce,
        holder_jkt=binding.jkt,
        sd_hash_input=sd_jwt_without_kb,
        iat_tolerance_seconds=iat_tolerance_seconds,
        holder_jwk=binding.jwk,
    )
    if trusted is None:
        verify_kb_jwt(kb_jwt, ctx)
    else:
        verify_trusted_kb_jwt(kb_jwt, ctx)

    verified_at = (
        dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    line_items_value = disclosed_claims.get("line_items")
    if line_items_value is not None and not isinstance(line_items_value, list):
        line_items_value = None
    offer_digest = disclosed_claims.get("offer_digest")
    if not isinstance(offer_digest, str):
        offer_digest = None

    if trusted is None:
        return VerifiedMandate(
            mandate_id=issuer_claims["mandate_id"],
            agent_client_id=issuer_claims["agent_client_id"],
            principal_id=issuer_claims["sub"],
            amount_minor=disclosed_claims.get("amount_minor"),
            currency=disclosed_claims.get("currency"),
            merchant=disclosed_claims.get("merchant"),
            line_items=line_items_value,
            cnf_jkt=binding.jkt,
            audience_resolved=audience_resolved,
            offer_digest=offer_digest,
            issued_at=issuer_claims["iat"],
            expires_at=issuer_claims["exp"],
            verified_at=verified_at,
            issuer_claims=issuer_claims,
            disclosed_claims=disclosed_claims,
            profile=PROFILE_OID4AC,
            issuer=issuer_claims["iss"],
            vct=issuer_claims["vct"],
        )
    return VerifiedTrustedCredential(
        issuer=issuer_claims["iss"],
        vct=issuer_claims["vct"],
        mandate_id=_optional_string(disclosed_claims.get("mandate_id")),
        agent_client_id=_optional_string(disclosed_claims.get("agent_client_id")),
        principal_id=_optional_string(disclosed_claims.get("sub")),
        amount_minor=disclosed_claims.get("amount_minor"),
        currency=disclosed_claims.get("currency"),
        merchant=disclosed_claims.get("merchant"),
        line_items=line_items_value,
        cnf_jkt=binding.jkt,
        audience_resolved=audience_resolved,
        offer_digest=offer_digest,
        issued_at=issuer_claims["iat"],
        expires_at=issuer_claims["exp"],
        verified_at=verified_at,
        issuer_claims=issuer_claims,
        disclosed_claims=disclosed_claims,
    )


__all__ = [
    "DEFAULT_IAT_TOLERANCE_SECONDS",
    "DEFAULT_OID4AC_VERSION",
    "DEFAULT_VCT",
    "PROFILE_OID4AC",
    "PROFILE_TRUSTED_ISSUER",
    "TRUSTED_ISSUER_ALGORITHMS",
    "TrustedIssuer",
    "VerifiedMandate",
    "VerifiedTrustedCredential",
    "verify_mandate",
]
