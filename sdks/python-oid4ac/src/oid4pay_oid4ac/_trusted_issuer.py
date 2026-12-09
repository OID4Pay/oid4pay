"""Credentials from an explicitly trusted third-party issuer.

OID4AC signs with ML-DSA-65 only: a mandate an OID4Pay
AS issued, and its KB-JWT, are verified in ``mandate`` and ``_sd_jwt``
and refuse every other algorithm. A credential whose ``iss`` is on the
verifier's explicit trusted-issuer list, and is not the OID4Pay AS, is
another party's artefact (an AP2-shaped ``dc+sd-jwt`` signed with
``ES256`` and bound through ``cnf.jwk``, for example). Its algorithm is
its issuer's: it and its holder's KB-JWT follow the issuer's own
protocol, so ``ML-DSA-65``, ``EdDSA`` or ``ES256`` verify. ``RS256``
is refused, and so are ``none`` and HMAC.

This module is that path, in one place. It is the only place in the
SDK where a classical signature verifies, and the only module that
imports joserfc. ``verify_mandate`` routes a credential here only when
the caller passes ``trusted_issuers`` and the credential's ``iss`` is
one of the entries; an ``iss`` equal to ``expected_issuer`` always
verifies under the OID4AC profile. Removing the carve-out means
deleting this module, the ``trusted_issuers`` parameter with its
branches in ``mandate.py``, the tests in ``tests/test_trusted_issuers.py``
and the joserfc dependency.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional, Union

from joserfc import jwt as joserfc_jwt
from joserfc.errors import BadSignatureError, DecodeError, InvalidPayloadError, JoseError
from joserfc.jwk import ECKey, OKPKey
from joserfc.jws import JWSRegistry, deserialize_compact

from oid4pay_oid4ac._jwk import b64url_decode, b64url_encode
from oid4pay_oid4ac._jwks import JWKSCache, check_jwks_url, fetch_jwks
from oid4pay_oid4ac._mldsa import ALG as MLDSA65_ALG
from oid4pay_oid4ac._mldsa import KTY as AKP_KTY
from oid4pay_oid4ac._mldsa import JwsVerifyError, MLDSAKey, verify_compact
from oid4pay_oid4ac._mldsa import jwk_thumbprint as akp_thumbprint
from oid4pay_oid4ac._sd_jwt import (
    KB_JWT_TYP,
    HolderBinding,
    KBJWTContext,
    check_audience,
    check_kb_jwt_claims,
    decode_jwt_header,
    has_private_material,
    resolve_holder_binding,
    validate_temporal_claims,
    verify_kb_jwt,
)
from oid4pay_oid4ac.errors import MandateVerifyError, NetworkError

TRUSTED_ISSUER_ALGORITHMS: tuple[str, ...] = ("EdDSA", "ES256", MLDSA65_ALG)
"""Algorithms a trusted issuer, and its holder's KB-JWT, may sign with
(the issuer's own algorithm). A trusted-issuer entry may narrow this
list but never widen it; ``none``, HMAC and RSA are refused."""

PROFILE_TRUSTED_ISSUER = "trusted_issuer"
"""Result profile of a credential from a configured trusted issuer."""

_OID4PAY_MANDATE_VCT_PREFIX = "https://schema.oid4pay.com/oid4ac/mandate/"
"""Every OID4Pay mandate type version lives under this prefix."""

_CURRENCY_CODE = re.compile(r"[A-Z]{3}")

_MAX_SAFE_INTEGER = 2**53 - 1
"""Largest integer JSON readers in every common language read exactly."""

_TRUSTED_ISSUER_MAX_HEADER_BYTES = 65536
"""Header size ceiling for trusted-issuer JWTs. Their headers may carry
an ``x5c`` chain, which the joserfc default of 512 bytes would refuse
even though the chain is never used for key selection."""

ClassicalPublicKey = Union[ECKey, OKPKey]


@dataclass(frozen=True, slots=True)
class TrustedIssuer:
    """An issuer other than the OID4Pay AS whose credentials are accepted.

    Attributes:
        issuer: The exact ``iss`` value (compared case-sensitively)
            this entry accepts.
        jwks: Pre-fetched issuer JWKS. Set exactly one of ``jwks`` and
            ``jwks_url``.
        jwks_url: Issuer JWKS URL. Must be https.
        jwks_cache: Cache for ``jwks_url``. Defaults to the
            ``jwks_cache`` argument of :func:`verify_mandate`.
        algorithms: Algorithms accepted from this issuer. Defaults to
            ``EdDSA``, ``ES256`` and ``ML-DSA-65``; may only narrow that
            list.
        vct: Accepted ``vct`` values (a string or a list of them).
            Unset accepts any ``vct`` the issuer signs.
    """

    issuer: str
    jwks: Optional[dict[str, Any]] = None
    jwks_url: Optional[str] = None
    jwks_cache: Optional[JWKSCache] = None
    algorithms: Optional[Sequence[str]] = None
    vct: Union[str, Sequence[str], None] = None


@dataclass(frozen=True, slots=True)
class VerifiedTrustedCredential:
    """Successful verification of a credential from a trusted issuer.

    The OID4AC-only claims are not required of such a credential, so
    ``mandate_id``, ``agent_client_id`` and ``principal_id`` are
    ``None`` when it does not carry them.
    """

    issuer: str
    vct: str
    mandate_id: Optional[str]
    agent_client_id: Optional[str]
    principal_id: Optional[str]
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
    profile: str = PROFILE_TRUSTED_ISSUER

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dict of the verified credential."""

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


@dataclass(frozen=True, slots=True)
class ResolvedTrustedIssuer:
    issuer: str
    jwks: Optional[dict[str, Any]]
    jwks_url: Optional[str]
    jwks_cache: Optional[JWKSCache]
    algorithms: tuple[str, ...]
    vcts: Optional[tuple[str, ...]]


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _issuer_config_error(message: str) -> MandateVerifyError:
    return MandateVerifyError("issuer_config_invalid", message)


def _validate_https_url(label: str, url: Any) -> None:
    """Hold an issuer ``jwks_url`` to the rule every JWKS fetch follows:
    https, or http for localhost, 127.0.0.1 and ::1 only."""

    try:
        check_jwks_url(url)
    except NetworkError as exc:
        if exc.code == "jwks_url_insecure":
            raise _issuer_config_error(
                f"trusted issuer {label} jwks_url must use https "
                "(http is allowed only for localhost, 127.0.0.1 and ::1)"
            ) from None
        raise _issuer_config_error(
            f"trusted issuer {label} jwks_url is not a valid URL"
        ) from None


def resolve_trusted_issuers(
    entries: Any,
    *,
    as_jwks_configured: bool,
    expected_issuer: Optional[str],
    jwks_cache: Optional[JWKSCache],
) -> dict[str, ResolvedTrustedIssuer]:
    """Validate the trusted-issuer configuration before any input is read."""

    if not isinstance(entries, (list, tuple)):
        raise _issuer_config_error("trusted_issuers must be a list")
    resolved: dict[str, ResolvedTrustedIssuer] = {}
    for entry in entries:
        if not isinstance(entry, TrustedIssuer):
            raise _issuer_config_error("each trusted issuer must be a TrustedIssuer")
        issuer = entry.issuer
        if not isinstance(issuer, str) or not issuer:
            raise _issuer_config_error("each trusted issuer needs a non-empty issuer")
        label = json.dumps(issuer)
        if issuer in resolved:
            raise _issuer_config_error(f"trusted issuer {label} is listed twice")
        if issuer == expected_issuer:
            raise _issuer_config_error(
                f"trusted issuer {label} is the OID4Pay issuer; its mandates "
                "always verify under the OID4Pay profile"
            )
        if (entry.jwks is None) == (entry.jwks_url is None):
            raise _issuer_config_error(
                f"trusted issuer {label} needs exactly one of jwks and jwks_url"
            )
        if entry.jwks is not None and not (
            isinstance(entry.jwks, dict) and isinstance(entry.jwks.get("keys"), list)
        ):
            raise _issuer_config_error(
                f'trusted issuer {label} jwks must be a {{"keys": [...]}} document'
            )
        if entry.jwks_url is not None:
            _validate_https_url(label, entry.jwks_url)

        algorithms = (
            entry.algorithms
            if entry.algorithms is not None
            else TRUSTED_ISSUER_ALGORITHMS
        )
        if (
            not isinstance(algorithms, (list, tuple))
            or not algorithms
            or not all(a in TRUSTED_ISSUER_ALGORITHMS for a in algorithms)
        ):
            raise _issuer_config_error(
                f"trusted issuer {label} algorithms must be a non-empty subset "
                f"of {', '.join(TRUSTED_ISSUER_ALGORITHMS)}"
            )

        vcts: Optional[tuple[str, ...]] = None
        if entry.vct is not None:
            listed = [entry.vct] if isinstance(entry.vct, str) else entry.vct
            if (
                not isinstance(listed, (list, tuple))
                or not listed
                or not all(isinstance(v, str) and v for v in listed)
            ):
                raise _issuer_config_error(
                    f"trusted issuer {label} vct must be a non-empty string or "
                    "a non-empty list of them"
                )
            vcts = tuple(listed)

        resolved[issuer] = ResolvedTrustedIssuer(
            issuer=issuer,
            jwks=entry.jwks,
            jwks_url=entry.jwks_url,
            jwks_cache=entry.jwks_cache if entry.jwks_cache is not None else jwks_cache,
            algorithms=tuple(algorithms),
            vcts=vcts,
        )

    if not resolved and not as_jwks_configured:
        raise MandateVerifyError(
            "jwks_missing",
            "verify_mandate requires the AS JWKS or at least one trusted issuer",
        )
    return resolved


def read_unverified_issuer(issuer_jws: str) -> str:
    """Read ``iss`` from the issuer JWT payload to select the key set.

    Nothing else is read before the signature verifies.
    """

    try:
        payload = json.loads(b64url_decode(issuer_jws.split(".")[1]))
    except (ValueError, IndexError, RecursionError) as exc:
        raise MandateVerifyError(
            "invalid_mandate_format",
            f"issuer JWT payload decode failed: {exc}",
        ) from None
    if not isinstance(payload, dict):
        raise MandateVerifyError(
            "invalid_mandate_format",
            "issuer JWT payload is not a JSON object",
        )
    iss = payload.get("iss")
    if not isinstance(iss, str) or not iss:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            "mandate iss missing or empty",
        )
    return iss


# ---------------------------------------------------------------------------
# Keys of the external row
# ---------------------------------------------------------------------------


def jwk_matches_algorithm(jwk: dict[str, Any], alg: str) -> bool:
    """True when the JWK is the key type the algorithm requires.

    ``EdDSA`` needs an OKP Ed25519 key, ``ES256`` an EC P-256 key,
    ``ML-DSA-65`` an AKP key naming ``ML-DSA-65``. Checked before any
    key import so a key can never be used with an algorithm of another
    family.
    """

    if alg == "EdDSA":
        return jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519"
    if alg == "ES256":
        return jwk.get("kty") == "EC" and jwk.get("crv") == "P-256"
    if alg == MLDSA65_ALG:
        return jwk.get("kty") == AKP_KTY and jwk.get("alg") == MLDSA65_ALG
    return False


def _public_key_members(jwk: dict[str, Any]) -> dict[str, Any]:
    """Copy only the public key members of an OKP or EC JWK, so the key
    import never sees private material or usage metadata."""

    if jwk.get("kty") == "EC":
        return {
            "kty": "EC",
            "crv": jwk.get("crv"),
            "x": jwk.get("x"),
            "y": jwk.get("y"),
        }
    return {"kty": jwk.get("kty"), "crv": jwk.get("crv"), "x": jwk.get("x")}


def _import_classical_key(jwk: dict[str, Any], alg: str) -> ClassicalPublicKey:
    """Import the public members of an OKP or EC ``jwk`` for ``alg``.

    The caller has already checked :func:`jwk_matches_algorithm`. Raises
    ``ValueError``, ``TypeError``, ``KeyError`` or a joserfc error when
    the key material is malformed (for example a point that is not on
    the curve or an Ed25519 key of the wrong length).
    """

    members = _public_key_members(jwk)
    if alg == "ES256":
        return ECKey.import_key(members)  # type: ignore[arg-type]
    return OKPKey.import_key(members)  # type: ignore[arg-type]


def jkt_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 thumbprint of a holder key on this path.

    OKP (Ed25519) and EC (P-256) use the members of RFC 7638 section
    3.2 sorted lexically; AKP (ML-DSA-65) uses ``alg``, ``kty``,
    ``pub``. Raises ``ValueError`` on any other key type.
    """

    kty = jwk.get("kty")
    if kty == AKP_KTY:
        return akp_thumbprint(jwk)
    if kty == "OKP":
        crv = jwk.get("crv")
        x = jwk.get("x")
        if not isinstance(crv, str) or not isinstance(x, str):
            raise ValueError("OKP JWK requires 'crv' and 'x' string members")
        required = {"crv": crv, "kty": "OKP", "x": x}
    elif kty == "EC":
        crv = jwk.get("crv")
        x = jwk.get("x")
        y = jwk.get("y")
        if not isinstance(crv, str) or not isinstance(x, str) or not isinstance(y, str):
            raise ValueError("EC JWK requires 'crv', 'x', and 'y' string members")
        required = {"crv": crv, "kty": "EC", "x": x, "y": y}
    else:
        raise ValueError(f"unsupported kty={kty!r}; expected 'OKP', 'EC' or 'AKP'")
    canonical = json.dumps(required, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


def _holder_thumbprint(jwk: dict[str, Any]) -> str:
    """Thumbprint of a trusted credential's ``cnf.jwk``, after refusing a
    key type the external row does not accept."""

    if not any(jwk_matches_algorithm(jwk, alg) for alg in TRUSTED_ISSUER_ALGORITHMS):
        raise MandateVerifyError(
            "invalid_mandate_claims",
            "mandate cnf.jwk must be an OKP/Ed25519, EC/P-256 or AKP/ML-DSA-65 "
            f"key, got kty={jwk.get('kty')!r} crv={jwk.get('crv')!r} "
            f"alg={jwk.get('alg')!r}",
        )
    try:
        return jkt_thumbprint(jwk)
    except (KeyError, ValueError) as exc:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate cnf.jwk thumbprint failed: {exc}",
        ) from None


# ---------------------------------------------------------------------------
# Issuer JWT
# ---------------------------------------------------------------------------


def _resolve_trusted_jwks(
    entry: ResolvedTrustedIssuer, *, force_refresh: bool
) -> dict[str, Any]:
    if entry.jwks is not None:
        return entry.jwks
    url = entry.jwks_url
    if url is None:
        raise MandateVerifyError(
            "issuer_config_invalid",
            f"trusted issuer {json.dumps(entry.issuer)} has neither jwks nor jwks_url",
        )
    try:
        if entry.jwks_cache is not None:
            return entry.jwks_cache.get(url, force_refresh=force_refresh)
        return fetch_jwks(url)
    except NetworkError as exc:
        raise MandateVerifyError("jwks_fetch_failed", str(exc)) from exc


def _jwks_members(jwks: Any) -> list[Any]:
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    return keys if isinstance(keys, list) else []


def _has_kid(jwks: dict[str, Any], kid: str) -> bool:
    return any(
        isinstance(k, dict) and k.get("kid") == kid for k in _jwks_members(jwks)
    )


def _is_usable_issuer_key(key: Any, alg: str, kid: Optional[str]) -> bool:
    """A JWKS member may verify this JWS only when its key type matches
    the algorithm, it carries no private material, and any ``kid``,
    ``alg``, ``use`` or ``key_ops`` it declares permits the operation."""

    if not isinstance(key, dict):
        return False
    if kid is not None and key.get("kid") != kid:
        return False
    if not jwk_matches_algorithm(key, alg) or has_private_material(key):
        return False
    key_alg = key.get("alg")
    if isinstance(key_alg, str) and key_alg != alg:
        return False
    use = key.get("use")
    if isinstance(use, str) and use != "sig":
        return False
    key_ops = key.get("key_ops")
    if isinstance(key_ops, (list, tuple)) and "verify" not in key_ops:
        return False
    return True


def _verify_with_candidate(issuer_jws: str, candidate: dict[str, Any], alg: str) -> bytes:
    """Verify the compact JWS with exactly ``alg`` under one JWKS member
    and return the payload. Raises on a malformed key or a bad
    signature; the caller tries the next candidate.

    Unknown header parameters are ignored, as JWS allows; the key comes
    from the configured JWKS, never from ``jku``, ``x5c`` or ``jwk``.
    """

    if alg == MLDSA65_ALG:
        key = MLDSAKey.from_jwk(candidate, private=False)
        return verify_compact(issuer_jws, lambda _kid: key).payload
    registry = JWSRegistry(algorithms=[alg], strict_check_header=False)
    registry.max_header_length = _TRUSTED_ISSUER_MAX_HEADER_BYTES
    obj = deserialize_compact(issuer_jws, _import_classical_key(candidate, alg), registry=registry)
    if obj.payload is None:
        raise DecodeError("issuer JWT carries no payload")
    return obj.payload


def verify_trusted_issuer_jwt(
    issuer_jws: str,
    header: dict[str, Any],
    alg: str,
    entry: ResolvedTrustedIssuer,
) -> dict[str, Any]:
    """Verify the issuer JWT of a trusted credential with that issuer's
    keys only. ``alg`` has passed the routed whitelist already; here it
    must also be one the entry accepts."""

    if alg not in entry.algorithms:
        raise MandateVerifyError(
            "invalid_mandate_signature",
            f"issuer {entry.issuer!r} is not configured for alg {alg}",
        )
    raw_kid = header.get("kid")
    kid = raw_kid if isinstance(raw_kid, str) and raw_kid else None
    jwks = _resolve_trusted_jwks(entry, force_refresh=False)
    if (
        kid is not None
        and entry.jwks_url is not None
        and entry.jwks_cache is not None
        and not _has_kid(jwks, kid)
    ):
        jwks = _resolve_trusted_jwks(entry, force_refresh=True)
    candidates = [k for k in _jwks_members(jwks) if _is_usable_issuer_key(k, alg, kid)]
    if not candidates:
        with_kid = "" if kid is None else f" with kid {kid!r}"
        raise MandateVerifyError(
            "invalid_mandate_signature",
            f"JWKS of issuer {entry.issuer!r} has no usable {alg} key{with_kid}",
        )
    if "crit" in header:
        # No JWS extension is understood here, so a critical one cannot
        # be honoured and the JWS is refused.
        raise MandateVerifyError(
            "invalid_mandate_signature",
            "issuer JWT signature failed verification: critical header "
            "parameters are not supported",
        )

    last_error = "no candidate key verified the signature"
    for candidate in candidates:
        try:
            payload = _verify_with_candidate(issuer_jws, candidate, alg)
        except JwsVerifyError as exc:
            last_error = exc.message
            continue
        except (BadSignatureError, JoseError, ValueError, TypeError, KeyError) as exc:
            # MLDSAKeyError is a ValueError: a malformed AKP member is
            # skipped like a malformed classical one.
            last_error = str(exc) or type(exc).__name__
            continue
        try:
            claims = json.loads(payload)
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
    raise MandateVerifyError(
        "invalid_mandate_signature",
        f"issuer JWT signature failed verification: {last_error}",
    )


# ---------------------------------------------------------------------------
# Claims
# ---------------------------------------------------------------------------


def validate_trusted_issuer_claims(
    claims: dict[str, Any],
    entry: ResolvedTrustedIssuer,
    *,
    expected_vct: str,
    iat_tolerance_seconds: int,
) -> HolderBinding:
    vct = claims.get("vct")
    if not isinstance(vct, str) or not vct:
        raise MandateVerifyError(
            "invalid_mandate_claims", "credential vct missing or empty"
        )
    if vct == expected_vct or vct.startswith(_OID4PAY_MANDATE_VCT_PREFIX):
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"vct {vct!r} is an OID4Pay mandate type and is accepted only "
            "from the OID4Pay issuer",
        )
    if entry.vcts is not None and vct not in entry.vcts:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"vct {vct!r} is not accepted from issuer {entry.issuer!r}",
        )
    if "_sd_alg" in claims and claims["_sd_alg"] != "sha-256":
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"_sd_alg {claims['_sd_alg']!r} is not supported; only sha-256 is",
        )
    validate_temporal_claims(claims, iat_tolerance_seconds)
    return resolve_holder_binding(claims, _holder_thumbprint)


def check_credential_audience(
    claims: dict[str, Any], merchant_audience: str
) -> str:
    """RFC 7519 section 4.1.3: an ``aud`` that is present must name
    this merchant."""

    if "aud" not in claims:
        return merchant_audience
    return check_audience(claims, merchant_audience)


def validate_transaction_claims(disclosed: dict[str, Any]) -> None:
    """Amount, currency and payee claims from a trusted issuer must be
    well formed when present, so a malformed value can never read as
    absent."""

    if "amount_minor" in disclosed:
        amount = disclosed["amount_minor"]
        if not (type(amount) is int and 0 <= amount <= _MAX_SAFE_INTEGER):
            raise MandateVerifyError(
                "invalid_mandate_claims",
                "amount_minor must be a non-negative integer when present",
            )
    if "currency" in disclosed:
        currency = disclosed["currency"]
        if not (isinstance(currency, str) and _CURRENCY_CODE.fullmatch(currency)):
            raise MandateVerifyError(
                "invalid_mandate_claims",
                "currency must be a three-letter upper-case code when present",
            )
    if "merchant" in disclosed:
        payee = disclosed["merchant"]
        if not (isinstance(payee, str) and payee):
            raise MandateVerifyError(
                "invalid_mandate_claims",
                "merchant must be a non-empty string when present",
            )


# ---------------------------------------------------------------------------
# KB-JWT of a trusted credential
# ---------------------------------------------------------------------------


def _resolve_classical_kb_jwt_key(
    header: dict[str, Any], alg: str, ctx: KBJWTContext
) -> dict[str, Any]:
    """Select the KB-JWT verification key for ``EdDSA`` or ``ES256``.

    A header ``jwk`` is accepted only when its thumbprint equals the
    credential's holder thumbprint; without one, the issuer-signed
    ``cnf.jwk`` is the key.
    """

    jwk_obj = header.get("jwk")
    if jwk_obj is None:
        holder_jwk = ctx.holder_jwk
        if holder_jwk is None:
            raise MandateVerifyError(
                "kb_jwt_jwk_missing", "KB-JWT header missing jwk"
            )
        if not jwk_matches_algorithm(holder_jwk, alg):
            raise MandateVerifyError(
                "kb_jwt_jwk_kty_or_crv_rejected",
                f"KB-JWT alg {alg} does not match the cnf.jwk key type "
                f"kty={holder_jwk.get('kty')!r} crv={holder_jwk.get('crv')!r}",
            )
        return holder_jwk
    if not isinstance(jwk_obj, dict):
        raise MandateVerifyError("kb_jwt_jwk_missing", "KB-JWT header missing jwk")
    if has_private_material(jwk_obj):
        raise MandateVerifyError(
            "kb_jwt_jwk_has_private_material",
            "KB-JWT embedded JWK must carry public parameters only",
        )
    if not jwk_matches_algorithm(jwk_obj, alg):
        expected = "EC/P-256" if alg == "ES256" else "OKP/Ed25519"
        raise MandateVerifyError(
            "kb_jwt_jwk_kty_or_crv_rejected",
            f"KB-JWT alg {alg} requires {expected}, got "
            f"kty={jwk_obj.get('kty')!r} crv={jwk_obj.get('crv')!r}",
        )

    try:
        embedded_jkt = jkt_thumbprint(jwk_obj)
    except (KeyError, ValueError) as exc:
        raise MandateVerifyError(
            "kb_jwt_thumbprint_failed",
            f"could not compute JWK thumbprint: {exc}",
        ) from None
    if embedded_jkt != ctx.holder_jkt:
        raise MandateVerifyError(
            "kb_jwt_jkt_mismatch",
            "embedded JWK thumbprint does not match the SD-JWT VC holder binding",
        )
    return jwk_obj


def verify_trusted_kb_jwt(kb_jwt_compact: str, ctx: KBJWTContext) -> None:
    """Verify the KB-JWT of a trusted credential.

    Same order and checks as the OID4AC KB-JWT, with the external row's
    algorithms: an ``ML-DSA-65`` KB-JWT goes through the OID4AC
    verifier unchanged; ``EdDSA`` and ``ES256`` are verified here
    against the header ``jwk`` bound by thumbprint, or the ``cnf.jwk``.
    """

    header = decode_jwt_header(kb_jwt_compact)
    if header.get("typ") != KB_JWT_TYP:
        raise MandateVerifyError(
            "kb_jwt_typ_mismatch",
            f"expected typ={KB_JWT_TYP!r}, got {header.get('typ')!r}",
        )
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in TRUSTED_ISSUER_ALGORITHMS:
        raise MandateVerifyError(
            "kb_jwt_alg_rejected",
            f"only {', '.join(TRUSTED_ISSUER_ALGORITHMS)} accepted, got {alg!r}",
        )
    if alg == MLDSA65_ALG:
        verify_kb_jwt(kb_jwt_compact, ctx)
        return

    key_jwk = _resolve_classical_kb_jwt_key(header, alg, ctx)
    try:
        holder_key = _import_classical_key(key_jwk, alg)
    except (JoseError, ValueError, TypeError, KeyError) as exc:
        raise MandateVerifyError(
            "kb_jwt_jwk_import_failed",
            f"KB-JWT JWK import failed: {exc}",
        ) from None

    try:
        token = joserfc_jwt.decode(kb_jwt_compact, holder_key, algorithms=[alg])
    except BadSignatureError as exc:
        raise MandateVerifyError(
            "kb_jwt_signature_invalid",
            f"KB-JWT signature failed verification: {exc}",
        ) from None
    except InvalidPayloadError:
        raise MandateVerifyError(
            "kb_jwt_payload_invalid",
            "KB-JWT payload is not a JSON object",
        ) from None
    except (DecodeError, JoseError, ValueError, RecursionError) as exc:
        raise MandateVerifyError(
            "kb_jwt_signature_invalid",
            f"KB-JWT signature failed verification: {exc}",
        ) from None
    if not isinstance(token.claims, dict):
        raise MandateVerifyError(
            "kb_jwt_payload_invalid",
            "KB-JWT payload is not a JSON object",
        )
    check_kb_jwt_claims(token.claims, ctx)


__all__ = [
    "PROFILE_TRUSTED_ISSUER",
    "TRUSTED_ISSUER_ALGORITHMS",
    "ResolvedTrustedIssuer",
    "TrustedIssuer",
    "VerifiedTrustedCredential",
    "check_credential_audience",
    "jkt_thumbprint",
    "jwk_matches_algorithm",
    "read_unverified_issuer",
    "resolve_trusted_issuers",
    "validate_transaction_claims",
    "validate_trusted_issuer_claims",
    "verify_trusted_issuer_jwt",
    "verify_trusted_kb_jwt",
]
