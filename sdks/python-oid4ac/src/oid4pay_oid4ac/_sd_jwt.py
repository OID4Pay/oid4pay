"""SD-JWT VC parsing, the claim checks both issuer profiles share, and
the OID4AC Key-Binding JWT.

The merchant SDK only needs to read the SD-JWT VC, never to issue
one. The functions here parse the compact form, unfold disclosures,
check the temporal, holder-binding and audience claims, and verify the
Key-Binding JWT against the holder key the credential binds through
``cnf.jkt`` or ``cnf.jwk``.

A mandate the OID4Pay AS issued and its KB-JWT are signed with
ML-DSA-65 only (RFC 9964): :func:`verify_kb_jwt`
refuses every other algorithm before a key is resolved. The KB-JWT of
a credential from a trusted third-party issuer is
verified in ``_trusted_issuer``, which reuses the claim checks here.

References:

- draft-ietf-oauth-sd-jwt-vc section 3.2 (issuer JWT header; the
  media type moved from ``vc+sd-jwt`` to ``dc+sd-jwt``, both accepted)
- draft-ietf-oauth-selective-disclosure-jwt section 4 (disclosure
  format) and section 4.3 (key binding)
- RFC 7800 section 3.2 (``cnf.jwk``), RFC 9449 section 6 (``cnf.jkt``)
- RFC 9964 (ML-DSA in JOSE)
"""

from __future__ import annotations

import datetime as dt
import hmac
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Optional

from oid4pay_oid4ac._jwk import b64url_decode, sha256_b64url
from oid4pay_oid4ac._mldsa import (
    ALG,
    KTY,
    JwsVerifyError,
    MLDSAKey,
    MLDSAKeyError,
    jwk_thumbprint,
    verify_compact,
)
from oid4pay_oid4ac.errors import MandateVerifyError

MANDATE_TYP = "vc+sd-jwt"
"""Header ``typ`` the AS mints on the issuer-signed SD-JWT VC today."""

MANDATE_TYP_DC = "dc+sd-jwt"
"""Header ``typ`` of the renamed SD-JWT VC media type."""

ACCEPTED_MANDATE_TYPS: tuple[str, ...] = (MANDATE_TYP_DC, MANDATE_TYP)
"""Issuer JWT ``typ`` values accepted during the media-type transition."""

KB_JWT_TYP = "kb+jwt"
"""Header ``typ`` for the Key-Binding JWT."""

MANDATE_SIGNING_ALGORITHM = ALG
"""``ML-DSA-65``: the only algorithm accepted on a mandate the OID4Pay
AS issued and on its KB-JWT. ``EdDSA`` and ``ES256`` are refused even
when the ``iss`` is an OID4Pay AS: there is no window in which
both are accepted, so a mandate signed with either is refused and the
principal approves again."""

PRIVATE_JWK_MEMBERS: tuple[str, ...] = ("priv", "d", "k")
"""JWK members that carry private or secret key material: the AKP
seed, the OKP or EC private scalar, a symmetric key. A public key in a
``cnf.jwk``, a KB-JWT header or a published JWKS never carries one."""

ARRAY_DISCLOSURE_DIGEST_KEY = "..."
"""Placeholder key for array-element disclosures (SD-JWT draft
section 4.2.4)."""


def is_accepted_mandate_typ(typ: Any) -> bool:
    """True when ``typ`` is one of the accepted issuer JWT media types."""

    return isinstance(typ, str) and typ in ACCEPTED_MANDATE_TYPS


def has_private_material(jwk: dict[str, Any]) -> bool:
    """True when the JWK carries any private or secret key member."""

    return any(member in jwk for member in PRIVATE_JWK_MEMBERS)


# ---------------------------------------------------------------------------
# Compact-form parsing
# ---------------------------------------------------------------------------


def parse_presentation(compact: str) -> tuple[str, list[str], str]:
    """Split a presented SD-JWT VC + KB-JWT into ``(jws, disclosures, kb_jwt)``.

    Format: ``<issuer-jwt>~<d1>~<d2>~...~<kb-jwt>``. Raises
    :class:`MandateVerifyError` when the compact form lacks a KB-JWT
    or has a malformed shape.
    """

    if not isinstance(compact, str) or "~" not in compact:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "not a '~'-separated SD-JWT VC compact form",
        )
    parts = compact.split("~")
    if len(parts) < 2:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "SD-JWT VC must contain at least one tilde",
        )
    if parts[-1] == "":
        raise MandateVerifyError(
            "invalid_mandate_format",
            "presentation is missing the KB-JWT",
        )
    jws = parts[0]
    if jws.count(".") != 2:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "first SD-JWT VC segment must be a 3-part compact JWS",
        )
    kb_jwt = parts[-1]
    if kb_jwt.count(".") != 2:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "KB-JWT segment must be a 3-part compact JWS",
        )
    disclosures = [d for d in parts[1:-1] if d]
    return jws, disclosures, kb_jwt


def split_compact_without_kb(compact_with_kb: str) -> str:
    """Return the SD-JWT VC presentation truncated at the trailing tilde
    BEFORE the KB-JWT.

    The KB-JWT verifier recomputes ``sd_hash`` over this exact byte
    sequence per draft-ietf-oauth-selective-disclosure-jwt section
    4.3.2.
    """

    last_tilde = compact_with_kb.rfind("~")
    if last_tilde == -1:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "compact form has no tilde; not an SD-JWT VC",
        )
    return compact_with_kb[: last_tilde + 1]


def decode_jwt_header(jwt_compact: str) -> dict[str, Any]:
    """Return the header dict from a 3-part compact JWS.

    Inspecting the header before any key is resolved lets the verifier
    refuse a wrong-algorithm JWS with a targeted error code before it
    touches a key or a JWKS.
    """

    parts = jwt_compact.split(".")
    if len(parts) != 3:
        raise MandateVerifyError(
            "invalid_mandate_format",
            "JWT must be a 3-part compact JWS",
        )
    try:
        header = json.loads(b64url_decode(parts[0]))
    except (ValueError, RecursionError) as exc:
        raise MandateVerifyError(
            "invalid_mandate_format",
            f"JWT header decode failed: {exc}",
        ) from None
    if not isinstance(header, dict):
        raise MandateVerifyError(
            "invalid_mandate_format",
            "JWT header is not a JSON object",
        )
    return header


# ---------------------------------------------------------------------------
# Disclosure unfolding
# ---------------------------------------------------------------------------


def _decode_disclosure(disclosure_b64: str) -> list[Any]:
    """Decode a single disclosure: base64url JSON array."""

    try:
        decoded = json.loads(b64url_decode(disclosure_b64).decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise MandateVerifyError(
            "invalid_mandate_format",
            f"disclosure decode failed: {exc}",
        ) from None
    if not isinstance(decoded, list) or len(decoded) not in (2, 3):
        raise MandateVerifyError(
            "invalid_mandate_format",
            f"disclosure must be a 2- or 3-element JSON array, got {decoded!r}",
        )
    return decoded


def _contains_disclosure_structure(root: Any) -> bool:
    """True when the value holds a selective-disclosure structure.

    That is an object with an ``_sd`` key, or an array element object
    with a ``...`` key. Only top-level disclosures are supported, so
    such a structure inside a claim value (nested or recursive
    disclosure) is refused rather than left in place as an unresolved
    claim. Iterative, so a deeply nested value cannot exhaust the call
    stack.
    """

    pending: list[Any] = [root]
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            for element in value:
                if (
                    isinstance(element, dict)
                    and ARRAY_DISCLOSURE_DIGEST_KEY in element
                ):
                    return True
                pending.append(element)
        elif isinstance(value, dict):
            if "_sd" in value:
                return True
            pending.extend(value.values())
    return False


def _nested_disclosure_error(where: str) -> MandateVerifyError:
    return MandateVerifyError(
        "invalid_mandate_format",
        f"{where} carries a nested selective disclosure (an _sd key or a "
        '"..." array element below the top level); only top-level '
        "disclosures are supported",
    )


def unfold_disclosures(
    issuer_claims: dict[str, Any], disclosures: list[str]
) -> dict[str, Any]:
    """Re-fold the disclosed claims back into a flat dict.

    Object-property disclosures whose digests appear in the issuer
    payload's top-level ``_sd`` array are surfaced as plain key-value
    entries. Array-element disclosures matching ``{"...": digest}``
    placeholders inside top-level arrays are spliced back into the
    array; undisclosed placeholders become ``None``.

    Refused with ``invalid_mandate_format``: an unmatched or repeated
    disclosure, a disclosure named ``_sd`` or ``...`` or like a claim
    already at the top level (including ``_sd_alg``), a digest
    embedded more than once in the issuer payload, a malformed ``_sd``
    or array element digest, and nested or recursive selective
    disclosure anywhere below the top level.
    """

    # Every digest embedded in the issuer payload may appear only once.
    embedded: set[str] = set()

    def register_digest(digest: str) -> None:
        if digest in embedded:
            raise MandateVerifyError(
                "invalid_mandate_format",
                f"digest {digest!r} appears more than once in the issuer payload",
            )
        embedded.add(digest)

    sd_digests: set[str] = set()
    if "_sd" in issuer_claims:
        sd_raw = issuer_claims["_sd"]
        if not isinstance(sd_raw, list) or not all(
            isinstance(d, str) for d in sd_raw
        ):
            raise MandateVerifyError(
                "invalid_mandate_format",
                "issuer _sd must be an array of digest strings",
            )
        for digest in sd_raw:
            register_digest(digest)
            sd_digests.add(digest)

    array_index: dict[str, dict[str, int]] = {}
    for claim_name, value in issuer_claims.items():
        if claim_name in ("_sd", "_sd_alg"):
            continue
        if (
            not isinstance(value, list)
            or claim_name.startswith("_")
            or claim_name == "cnf"
        ):
            if _contains_disclosure_structure(value):
                raise _nested_disclosure_error(f"claim {claim_name!r}")
            continue
        slots: dict[str, int] = {}
        for idx, element in enumerate(value):
            if isinstance(element, dict) and ARRAY_DISCLOSURE_DIGEST_KEY in element:
                digest = element[ARRAY_DISCLOSURE_DIGEST_KEY]
                if not isinstance(digest, str) or len(element) != 1:
                    raise MandateVerifyError(
                        "invalid_mandate_format",
                        f"claim {claim_name!r} has a malformed array element "
                        'digest; expected {"...": "<digest>"}',
                    )
                register_digest(digest)
                slots[digest] = idx
            elif _contains_disclosure_structure(element):
                raise _nested_disclosure_error(f"claim {claim_name!r}")
        if slots:
            array_index[claim_name] = slots

    disclosed: dict[str, Any] = {}
    for key, value in issuer_claims.items():
        if key in ("_sd", "_sd_alg"):
            continue
        disclosed[key] = value

    for name in array_index:
        disclosed[name] = list(disclosed[name])

    consumed_digests: set[str] = set()
    for disclosure in disclosures:
        decoded = _decode_disclosure(disclosure)
        digest = sha256_b64url(disclosure)
        if digest in consumed_digests:
            raise MandateVerifyError(
                "invalid_mandate_format",
                f"duplicate disclosure digest {digest!r}",
            )
        consumed_digests.add(digest)

        if len(decoded) == 3:
            if digest not in sd_digests:
                raise MandateVerifyError(
                    "invalid_mandate_format",
                    f"disclosure digest {digest!r} not present in issuer _sd",
                )
            _, key, value = decoded
            if not isinstance(key, str):
                raise MandateVerifyError(
                    "invalid_mandate_format",
                    "disclosure key must be a string",
                )
            if key in ("_sd", ARRAY_DISCLOSURE_DIGEST_KEY):
                raise MandateVerifyError(
                    "invalid_mandate_format",
                    f"disclosure claim name {json.dumps(key)} is reserved",
                )
            if key in disclosed or key in issuer_claims:
                raise MandateVerifyError(
                    "invalid_mandate_format",
                    f"disclosure collides with existing claim {key}",
                )
            if _contains_disclosure_structure(value):
                raise _nested_disclosure_error(f"disclosure for {key!r}")
            disclosed[key] = value
        else:
            value = decoded[1]
            placed = False
            for name, slots in array_index.items():
                if digest in slots:
                    # The value takes the place of an array element, so
                    # it is checked as one: a placeholder-shaped value is
                    # nested too.
                    if _contains_disclosure_structure([value]):
                        raise _nested_disclosure_error(
                            f"array element disclosure for {name!r}"
                        )
                    disclosed[name][slots[digest]] = value
                    placed = True
                    break
            if not placed:
                raise MandateVerifyError(
                    "invalid_mandate_format",
                    f"array-element disclosure digest {digest!r} not "
                    "found in any issuer payload array",
                )

    for name in array_index:
        cleaned: list[Any] = []
        for element in disclosed[name]:
            if (
                isinstance(element, dict)
                and ARRAY_DISCLOSURE_DIGEST_KEY in element
            ):
                cleaned.append(None)
            else:
                cleaned.append(element)
        disclosed[name] = cleaned

    return disclosed


# ---------------------------------------------------------------------------
# Claim checks shared by both issuer profiles
# ---------------------------------------------------------------------------


def validate_temporal_claims(
    claims: dict[str, Any], iat_tolerance_seconds: int
) -> None:
    """Check ``iat`` and ``exp`` (both required) and ``nbf`` (optional)."""

    now = int(dt.datetime.now(dt.timezone.utc).timestamp())
    # Temporal-claim type guard discipline.
    #
    # Python special-cases booleans as integers (``bool`` is a subclass
    # of ``int``), so ``isinstance(True, int)`` returns True. Without
    # the explicit ``not isinstance(value, bool)`` clause, a mandate
    # whose temporal claim arrived as the JSON literal ``true`` would
    # pass the type check and be compared as ``1`` against ``now``
    # (effectively a past-dated mandate, silently accepted as
    # ``iat = 1`` from the Unix epoch).
    #
    # RFC 7519 section 2 + RFC 8259 section 6 specify these claims as
    # JSON numbers (NumericDate). JSON ``true`` is a Boolean, not a
    # Number, and MUST be rejected. The coercion rule is: accept an
    # integer NumericDate, reject Booleans, and reject non-integer
    # floats so a fractional ``iat`` cannot slip past the bound.
    iat = claims.get("iat")
    if not isinstance(iat, int) or isinstance(iat, bool):
        raise MandateVerifyError(
            "invalid_mandate_claims", "mandate iat missing or non-integer"
        )
    if iat > now + iat_tolerance_seconds:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate iat {iat} is in the future (now={now}, tolerance="
            f"{iat_tolerance_seconds}s)",
        )

    exp = claims.get("exp")
    if not isinstance(exp, int) or isinstance(exp, bool):
        raise MandateVerifyError(
            "invalid_mandate_claims", "mandate exp missing or non-integer"
        )
    if exp <= now:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate has expired (exp={exp}, now={now})",
        )

    # RFC 7519 section 4.1.5 requires verifiers to honor ``nbf`` when
    # present. The OID4Pay AS issuer stamps ``nbf == iat`` on every
    # mandate; this gate provides defence in depth in case a future
    # revision introduces a delayed-nbf use case (eg a mandate issued
    # ahead of a scheduled checkout window).
    # RFC 7519 section 4.1.5 specifies the claim as optional so absence
    # is accepted (back-compat for third-party issuers that omit
    # it).
    #
    # The same ``(int and not bool)`` guard from iat / exp applies:
    # accepting JSON ``true`` here would coerce ``nbf = 1`` and admit
    # any mandate, which is not the wire shape RFC 7519 section 2 or
    # RFC 8259 section 6 permit. The strict ``>`` comparison (rather
    # than ``>=``) is intentional: at ``nbf == now + tolerance`` the
    # mandate is exactly at the boundary of "not yet valid" and MUST
    # be accepted to give legitimate clock skew the full leeway window.
    nbf = claims.get("nbf")
    if nbf is not None:
        if not isinstance(nbf, int) or isinstance(nbf, bool):
            raise MandateVerifyError(
                "invalid_mandate_claims",
                f"mandate nbf must be integer when present; got {type(nbf).__name__}",
            )
        if nbf > now + iat_tolerance_seconds:
            raise MandateVerifyError(
                "invalid_mandate_claims",
                f"mandate not yet valid (nbf={nbf}, now={now}, tolerance="
                f"{iat_tolerance_seconds}s)",
            )


@dataclass(frozen=True, slots=True)
class HolderBinding:
    """The holder key a credential binds: its RFC 7638 thumbprint, and
    the public JWK itself when the credential carries ``cnf.jwk``."""

    jkt: str
    jwk: Optional[dict[str, Any]]


def oid4ac_holder_thumbprint(jwk: dict[str, Any]) -> str:
    """Thumbprint of the ``cnf.jwk`` of an OID4Pay mandate.

    The holder key of an OID4AC mandate is an AKP ML-DSA-65 key; an OKP
    or EC key (or an AKP key of another ``alg``) is refused here, before
    any KB-JWT is looked at.
    """

    if jwk.get("kty") != KTY or jwk.get("alg") != ALG:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate cnf.jwk must be an {KTY} {ALG} key, got "
            f"kty={jwk.get('kty')!r} alg={jwk.get('alg')!r}",
        )
    try:
        return jwk_thumbprint(jwk)
    except MLDSAKeyError as exc:
        raise MandateVerifyError(
            "invalid_mandate_claims",
            f"mandate cnf.jwk thumbprint failed: {exc}",
        ) from None


def resolve_holder_binding(
    claims: dict[str, Any],
    holder_thumbprint: Callable[[dict[str, Any]], str] = oid4ac_holder_thumbprint,
) -> HolderBinding:
    """Resolve the holder key binding from ``cnf``.

    ``cnf.jkt`` (RFC 9449) names the key by its RFC 7638 thumbprint;
    ``cnf.jwk`` (RFC 7800) carries the public key, whose thumbprint
    ``holder_thumbprint`` computes after refusing a key type the issuer
    profile does not accept. A credential that carries both must have
    them agree.
    """

    cnf = claims.get("cnf")
    if not isinstance(cnf, dict):
        raise MandateVerifyError(
            "invalid_mandate_claims",
            "mandate cnf missing; the KB-JWT cannot be bound to a holder "
            "without cnf.jkt or cnf.jwk",
        )
    raw_jkt = cnf.get("jkt")
    if "jkt" in cnf and not isinstance(raw_jkt, str):
        raise MandateVerifyError(
            "invalid_mandate_claims", "mandate cnf.jkt must be a string"
        )
    jkt = raw_jkt if isinstance(raw_jkt, str) else None
    if "jwk" not in cnf:
        if jkt is None:
            raise MandateVerifyError(
                "invalid_mandate_claims",
                "mandate cnf.jkt missing; the KB-JWT cannot be bound to a "
                "holder without it",
            )
        return HolderBinding(jkt=jkt, jwk=None)

    holder_jwk = cnf["jwk"]
    if not isinstance(holder_jwk, dict):
        raise MandateVerifyError(
            "invalid_mandate_claims", "mandate cnf.jwk must be a JSON object"
        )
    if has_private_material(holder_jwk):
        raise MandateVerifyError(
            "invalid_mandate_claims",
            "mandate cnf.jwk must carry public parameters only",
        )
    thumbprint = holder_thumbprint(holder_jwk)
    if jkt is not None and jkt != thumbprint:
        raise MandateVerifyError(
            "holder_binding_mismatch",
            "mandate cnf.jkt does not match the RFC 7638 thumbprint of cnf.jwk",
        )
    return HolderBinding(jkt=thumbprint, jwk=holder_jwk)


def check_audience(claims: dict[str, Any], merchant_audience: str) -> str:
    """Confirm ``merchant_audience`` is in the mandate's ``aud`` claim
    (RFC 8707 audience binding)."""

    aud = claims.get("aud")
    if isinstance(aud, str):
        if aud != merchant_audience:
            raise MandateVerifyError(
                "audience_mismatch",
                f"mandate aud {aud!r} does not match request audience "
                f"{merchant_audience!r}",
            )
        return aud
    if isinstance(aud, list):
        if merchant_audience not in aud:
            raise MandateVerifyError(
                "audience_mismatch",
                f"mandate aud {aud!r} does not include request audience "
                f"{merchant_audience!r}",
            )
        return merchant_audience
    raise MandateVerifyError(
        "invalid_mandate_claims",
        f"mandate aud must be string or array of strings, got {type(aud)!r}",
    )


# ---------------------------------------------------------------------------
# KB-JWT verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class KBJWTContext:
    """Verifier-side inputs to KB-JWT validation.

    ``holder_jkt`` is the RFC 7638 thumbprint of the holder key the
    credential binds. ``holder_jwk`` is the holder public key from the
    credential's ``cnf.jwk`` when it carries one; it verifies a KB-JWT
    whose header has no ``jwk``.
    """

    expected_aud: str
    expected_nonce: str
    holder_jkt: str
    sd_hash_input: str
    iat_tolerance_seconds: int = 60
    holder_jwk: Optional[dict[str, Any]] = None


def _resolve_kb_jwt_key(header: dict[str, Any], ctx: KBJWTContext) -> MLDSAKey:
    """Select the ML-DSA-65 key that verifies the KB-JWT.

    A header ``jwk`` (the agent's DPoP public key: ``kty``, ``alg``,
    ``pub``) is accepted only when it is an AKP ML-DSA-65 public key
    whose thumbprint equals the credential's holder thumbprint; without
    one, the issuer-signed ``cnf.jwk`` is the key.
    """

    jwk_obj = header.get("jwk")
    from_header = jwk_obj is not None
    if jwk_obj is None:
        jwk_obj = ctx.holder_jwk
        if jwk_obj is None:
            raise MandateVerifyError(
                "kb_jwt_jwk_missing", "KB-JWT header missing jwk"
            )
    if not isinstance(jwk_obj, dict):
        raise MandateVerifyError("kb_jwt_jwk_missing", "KB-JWT header missing jwk")
    if has_private_material(jwk_obj):
        raise MandateVerifyError(
            "kb_jwt_jwk_has_private_material",
            "KB-JWT embedded JWK must carry public parameters only",
        )
    if jwk_obj.get("kty") != KTY or jwk_obj.get("alg") != ALG:
        where = "header jwk" if from_header else "cnf.jwk"
        raise MandateVerifyError(
            "kb_jwt_jwk_kty_rejected",
            f"KB-JWT alg {ALG} requires an {KTY} {ALG} key, got a {where} with "
            f"kty={jwk_obj.get('kty')!r} alg={jwk_obj.get('alg')!r}",
        )

    if from_header:
        try:
            embedded_jkt = jwk_thumbprint(jwk_obj)
        except MLDSAKeyError as exc:
            raise MandateVerifyError(
                "kb_jwt_thumbprint_failed",
                f"could not compute JWK thumbprint: {exc}",
            ) from None
        if not hmac.compare_digest(
            embedded_jkt.encode("ascii"), ctx.holder_jkt.encode("utf-8")
        ):
            raise MandateVerifyError(
                "kb_jwt_jkt_mismatch",
                "embedded JWK thumbprint does not match the SD-JWT VC holder binding",
            )
    try:
        return MLDSAKey.from_jwk(jwk_obj, private=False)
    except MLDSAKeyError as exc:
        raise MandateVerifyError(
            "kb_jwt_jwk_import_failed",
            f"KB-JWT JWK import failed: {exc}",
        ) from None


def decode_kb_jwt_claims(payload: bytes) -> dict[str, Any]:
    """Parse a verified KB-JWT payload into its claim set."""

    try:
        claims = json.loads(payload)
    except (ValueError, RecursionError) as exc:
        raise MandateVerifyError(
            "kb_jwt_payload_invalid", f"KB-JWT payload is not valid JSON: {exc}"
        ) from None
    if not isinstance(claims, dict):
        raise MandateVerifyError(
            "kb_jwt_payload_invalid", "KB-JWT payload is not a JSON object"
        )
    return claims


def verify_kb_jwt(kb_jwt_compact: str, ctx: KBJWTContext) -> None:
    """Verify the holder's Key-Binding JWT of an OID4Pay mandate per
    draft section 4.3.

    Order of checks:

    1. Header ``typ == kb+jwt``.
    2. Header ``alg`` is ``ML-DSA-65``; anything else (``EdDSA``,
       ``ES256``, ``none``, HMAC) is refused with
       ``kb_jwt_alg_rejected`` before any key is resolved. A ``crit``
       header is refused too: no JWS extension is understood here.
    3. The verification key: a header ``jwk`` (AKP ML-DSA-65, public
       parameters only) whose RFC 7638 thumbprint equals
       ``ctx.holder_jkt``, or, when the header carries no ``jwk``, the
       credential's ``cnf.jwk`` (``ctx.holder_jwk``). An OKP or EC key
       is refused with ``kb_jwt_jwk_kty_rejected``.
    4. The pure ML-DSA-65 signature verifies under that key.
    5. ``iat`` within tolerance, ``aud == ctx.expected_aud``,
       ``nonce`` equals ``ctx.expected_nonce``, ``sd_hash``
       equals ``base64url(SHA-256(ctx.sd_hash_input))``.

    Raises :class:`MandateVerifyError` on any failure with a code
    field naming the failure subtype.
    """

    header = decode_jwt_header(kb_jwt_compact)

    if header.get("typ") != KB_JWT_TYP:
        raise MandateVerifyError(
            "kb_jwt_typ_mismatch",
            f"expected typ={KB_JWT_TYP!r}, got {header.get('typ')!r}",
        )

    alg = header.get("alg")
    if alg != ALG:
        raise MandateVerifyError(
            "kb_jwt_alg_rejected",
            f"only {ALG} accepted, got {alg!r}",
        )
    if "crit" in header:
        raise MandateVerifyError(
            "kb_jwt_signature_invalid",
            "KB-JWT critical header parameters are not supported",
        )

    holder_key = _resolve_kb_jwt_key(header, ctx)

    try:
        verified = verify_compact(kb_jwt_compact, lambda _kid: holder_key)
    except JwsVerifyError as exc:
        if exc.code == "signature_invalid":
            raise MandateVerifyError(
                "kb_jwt_signature_invalid",
                f"KB-JWT signature failed verification: {exc.message}",
            ) from None
        if exc.code == "algorithm_disallowed":
            raise MandateVerifyError("kb_jwt_alg_rejected", exc.message) from None
        raise MandateVerifyError(
            "kb_jwt_signature_invalid",
            f"KB-JWT signature failed verification: {exc.message}",
        ) from None

    check_kb_jwt_claims(decode_kb_jwt_claims(verified.payload), ctx)


def check_kb_jwt_claims(claims: dict[str, Any], ctx: KBJWTContext) -> None:
    """Check the KB-JWT claims (``iat``, ``aud``, ``nonce``,
    ``sd_hash``) once its signature has verified."""

    iat = claims.get("iat")
    if not isinstance(iat, int):
        raise MandateVerifyError(
            "kb_jwt_iat_missing_or_non_integer",
            "KB-JWT iat missing or non-integer",
        )
    now = int(time.time())
    if iat > now + ctx.iat_tolerance_seconds:
        raise MandateVerifyError(
            "kb_jwt_iat_in_future",
            f"iat={iat} > now={now}+{ctx.iat_tolerance_seconds}s",
        )
    if iat < now - ctx.iat_tolerance_seconds:
        raise MandateVerifyError(
            "kb_jwt_iat_stale",
            f"iat={iat} < now={now}-{ctx.iat_tolerance_seconds}s",
        )

    # Constant-time compares for the attacker-controlled claim
    # equality checks. ``hmac.compare_digest`` rejects unequal-length
    # inputs upstream of the comparison, so the type check below is
    # enough to keep ``compare_digest`` from raising.
    aud_claim = claims.get("aud")
    if not isinstance(aud_claim, str) or not hmac.compare_digest(
        aud_claim.encode("utf-8"), ctx.expected_aud.encode("utf-8")
    ):
        raise MandateVerifyError(
            "kb_jwt_aud_mismatch",
            f"expected aud={ctx.expected_aud!r}, got {aud_claim!r}",
        )

    # The nonce check is unconditional: a KB-JWT is bound to the one
    # presentation the merchant asked for, so an empty expectation can
    # never pass.
    if not isinstance(ctx.expected_nonce, str) or not ctx.expected_nonce:
        raise MandateVerifyError(
            "invalid_options", "expected_nonce is required and must be non-empty"
        )
    nonce_claim = claims.get("nonce")
    if not isinstance(nonce_claim, str) or not hmac.compare_digest(
        nonce_claim.encode("utf-8"), ctx.expected_nonce.encode("utf-8")
    ):
        raise MandateVerifyError(
            "kb_jwt_nonce_mismatch",
            f"expected nonce={ctx.expected_nonce!r}, got {nonce_claim!r}",
        )

    expected_sd_hash = sha256_b64url(ctx.sd_hash_input)
    sd_hash_claim = claims.get("sd_hash")
    if not isinstance(sd_hash_claim, str) or not hmac.compare_digest(
        sd_hash_claim.encode("utf-8"), expected_sd_hash.encode("ascii")
    ):
        raise MandateVerifyError(
            "kb_jwt_sd_hash_mismatch",
            "KB-JWT was not minted against this SD-JWT VC presentation",
        )


__all__ = [
    "ACCEPTED_MANDATE_TYPS",
    "ARRAY_DISCLOSURE_DIGEST_KEY",
    "HolderBinding",
    "KBJWTContext",
    "KB_JWT_TYP",
    "MANDATE_SIGNING_ALGORITHM",
    "MANDATE_TYP",
    "MANDATE_TYP_DC",
    "PRIVATE_JWK_MEMBERS",
    "check_audience",
    "check_kb_jwt_claims",
    "decode_jwt_header",
    "decode_kb_jwt_claims",
    "has_private_material",
    "is_accepted_mandate_typ",
    "oid4ac_holder_thumbprint",
    "parse_presentation",
    "resolve_holder_binding",
    "split_compact_without_kb",
    "unfold_disclosures",
    "validate_temporal_claims",
    "verify_kb_jwt",
]
