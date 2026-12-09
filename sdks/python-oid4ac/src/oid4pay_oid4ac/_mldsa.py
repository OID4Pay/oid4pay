"""ML-DSA-65 keys and compact JWS for OID4AC (RFC 9964, FIPS 204).

OID4AC signs with one algorithm at every end: ML-DSA-65. This module
is the one place the merchant SDK turns a JWK into a key, a key into a
JWK, and bytes into a signature. The tests check it against the RFC
9964 Appendix A vector (the seed of 32 zero bytes).

Wire contract:

- JWS header ``"alg": "ML-DSA-65"``. A verifier accepts exactly this
  value; :func:`verify_compact` refuses every other one before a key
  is resolved.
- Public JWK ``{"kty": "AKP", "alg": "ML-DSA-65", "pub": <b64url of the
  1952-byte public key>}`` plus ``kid`` (and ``use`` in a JWKS). A
  private JWK adds ``"priv"``: b64url of the 32-byte seed. The seed IS
  the private key: it is what is stored and backed up, never an
  expanded key.
- Signature: pure ML-DSA-65 with the EMPTY context string (RFC 9964
  requires it; no HashML-DSA) over ``ASCII(b64url(header) "."
  b64url(payload))``; the JWS signature is b64url of the 3309 raw
  bytes. Signing is hedged (randomised); a verifier never assumes
  determinism.
- JWK thumbprint (RFC 7638) for AKP: members ``alg``, ``kty``, ``pub``
  in that order, no whitespace, SHA-256, b64url. ``cnf.jkt`` is this
  value.
- RFC 9421 signatures (signed offers, catalogs) carry
  ``alg="ml-dsa-65"`` (:data:`HTTP_SIG_ALG`); the JWKS entry their
  ``keyid`` resolves to is the AKP JWK above.

``kty`` OKP (Ed25519) and EC (P-256) are refused wherever a key enters:
:class:`MLDSAKeyError` names the refusal.

Library: ``cryptography`` >= 50 (``hazmat.primitives.asymmetric.mldsa``),
whose wheels bundle an OpenSSL with ML-DSA.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

__all__ = [
    "ALG",
    "HTTP_SIG_ALG",
    "KTY",
    "PUBLIC_KEY_BYTES",
    "REJECTED_ALGORITHMS",
    "SEED_BYTES",
    "SIGNATURE_BYTES",
    "JwsVerifyError",
    "KeyResolver",
    "MLDSAKey",
    "MLDSAKeyError",
    "VerifiedJws",
    "b64url_decode",
    "b64url_encode",
    "encode_jwt",
    "jwk_thumbprint",
    "jwks_key_resolver",
    "sign_compact",
    "verify_compact",
]

ALG = "ML-DSA-65"
"""The JWS ``alg`` value and the JWK ``alg`` member (RFC 9964)."""

KTY = "AKP"
"""The JWK key type for ML-DSA keys (RFC 9964 section 4)."""

HTTP_SIG_ALG = "ml-dsa-65"
"""The RFC 9421 ``alg`` parameter value for ML-DSA-65.

No HTTP Signature Algorithms registry entry exists for ML-DSA yet; the
OID4AC profile names it in the registry's own
lowercase style. The two spellings are not interchangeable: a signature
names ``ml-dsa-65``, the JWK its ``keyid`` resolves to names
``ML-DSA-65``."""

SEED_BYTES = 32
PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class MLDSAKeyError(ValueError):
    """A JWK or raw key is not an ML-DSA-65 key this profile accepts."""


def b64url_encode(data: bytes) -> str:
    """RFC 7515 section 2 base64url, no padding."""

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Strict RFC 7515 base64url decode: no padding, url-safe alphabet only.

    Raises ``ValueError`` on anything else so a key or signature with
    stray characters is refused instead of being silently trimmed.
    """

    # fullmatch, not match: "$" also matches before a trailing newline, and on
    # Python 3.15 urlsafe_b64decode then decodes such a value with the newline
    # dropped, so a pub or priv member would not be strictly checked.
    if not isinstance(value, str) or not _B64URL_RE.fullmatch(value) or len(value) % 4 == 1:
        raise ValueError("value is not unpadded base64url")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"value is not unpadded base64url: {exc}") from None


def _thumbprint_of_pub(pub: bytes) -> str:
    canonical = json.dumps(
        {"alg": ALG, "kty": KTY, "pub": b64url_encode(pub)},
        separators=(",", ":"),
    )
    return b64url_encode(hashlib.sha256(canonical.encode("ascii")).digest())


def _refuse_non_akp(jwk: Mapping[str, Any]) -> None:
    kty = jwk.get("kty")
    if kty != KTY:
        raise MLDSAKeyError(
            f"JWK kty {kty!r} is refused; OID4AC keys are kty=AKP alg=ML-DSA-65 "
            "(Ed25519 OKP and P-256 EC keys are not accepted)"
        )
    alg = jwk.get("alg")
    if alg != ALG:
        raise MLDSAKeyError(f"AKP JWK alg {alg!r} is refused; only {ALG!r} is accepted")


def _decode_member(jwk: Mapping[str, Any], name: str, size: int) -> bytes:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise MLDSAKeyError(f"AKP JWK member {name!r} must be a base64url string")
    try:
        raw = b64url_decode(value)
    except ValueError as exc:
        raise MLDSAKeyError(f"AKP JWK member {name!r}: {exc}") from None
    if len(raw) != size:
        raise MLDSAKeyError(
            f"AKP JWK member {name!r} must decode to {size} bytes; got {len(raw)}"
        )
    return raw


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 thumbprint of an ML-DSA-65 AKP JWK (members alg, kty, pub).

    Refuses any JWK that is not AKP / ML-DSA-65 so a thumbprint is never
    computed over a key the profile would not accept.
    """

    if not isinstance(jwk, Mapping):
        raise MLDSAKeyError("JWK must be a JSON object")
    _refuse_non_akp(jwk)
    return _thumbprint_of_pub(_decode_member(jwk, "pub", PUBLIC_KEY_BYTES))


class MLDSAKey:
    """An ML-DSA-65 key: public-only, or private (backed by its 32-byte seed).

    ``kid`` defaults to the RFC 7638 thumbprint. ``as_dict`` never emits
    an expanded private key.
    """

    __slots__ = ("_private", "_pub", "_public", "kid")

    def __init__(
        self,
        public_key: MLDSA65PublicKey,
        private_key: MLDSA65PrivateKey | None = None,
        kid: str | None = None,
    ) -> None:
        self._public = public_key
        self._private = private_key
        self._pub = public_key.public_bytes_raw()
        if kid is not None and (not isinstance(kid, str) or not kid):
            raise MLDSAKeyError("kid must be a non-empty string when given")
        self.kid: str = kid or _thumbprint_of_pub(self._pub)

    # Construction

    @classmethod
    def generate(cls, kid: str | None = None) -> MLDSAKey:
        """A fresh key from a CSPRNG seed (OpenSSL's)."""

        private_key = MLDSA65PrivateKey.generate()
        return cls(private_key.public_key(), private_key, kid)

    @classmethod
    def from_seed(cls, seed: bytes, kid: str | None = None) -> MLDSAKey:
        """The key FIPS 204 ML-DSA.KeyGen_internal derives from ``seed``."""

        if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_BYTES:
            raise MLDSAKeyError(f"ML-DSA-65 seed must be {SEED_BYTES} bytes")
        private_key = MLDSA65PrivateKey.from_seed_bytes(bytes(seed))
        return cls(private_key.public_key(), private_key, kid)

    @classmethod
    def from_public_bytes(cls, pub: bytes, kid: str | None = None) -> MLDSAKey:
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != PUBLIC_KEY_BYTES:
            raise MLDSAKeyError(f"ML-DSA-65 public key must be {PUBLIC_KEY_BYTES} bytes")
        try:
            public_key = MLDSA65PublicKey.from_public_bytes(bytes(pub))
        except ValueError as exc:
            raise MLDSAKeyError(f"ML-DSA-65 public key rejected: {exc}") from None
        return cls(public_key, None, kid)

    @classmethod
    def from_jwk(cls, jwk: Mapping[str, Any], *, private: bool | None = None) -> MLDSAKey:
        """Parse an AKP JWK.

        ``private=True`` requires ``priv``; ``private=False`` refuses a
        JWK that carries ``priv`` (a published JWKS or a KB-JWT header
        must never hold the private half); ``None`` takes either. A
        private JWK whose ``pub`` differs from the seed's public key is
        refused.
        """

        if not isinstance(jwk, Mapping):
            raise MLDSAKeyError("JWK must be a JSON object")
        _refuse_non_akp(jwk)
        pub = _decode_member(jwk, "pub", PUBLIC_KEY_BYTES)
        kid = jwk.get("kid")
        if kid is not None and (not isinstance(kid, str) or not kid):
            raise MLDSAKeyError("JWK kid must be a non-empty string when present")
        has_priv = "priv" in jwk
        if private is True and not has_priv:
            raise MLDSAKeyError("AKP JWK is missing the private member 'priv' (the seed)")
        if private is False and has_priv:
            raise MLDSAKeyError("AKP JWK carries 'priv'; a public JWK must not hold the seed")
        if has_priv:
            key = cls.from_seed(_decode_member(jwk, "priv", SEED_BYTES), kid)
            if key._pub != pub:
                raise MLDSAKeyError("AKP JWK 'pub' does not match the public key of its 'priv' seed")
            return key
        return cls.from_public_bytes(pub, kid)

    # Accessors

    @property
    def is_private(self) -> bool:
        return self._private is not None

    @property
    def public_key(self) -> MLDSA65PublicKey:
        return self._public

    @property
    def public_bytes(self) -> bytes:
        return self._pub

    @property
    def seed(self) -> bytes:
        if self._private is None:
            raise MLDSAKeyError("public ML-DSA-65 key has no seed")
        return self._private.private_bytes_raw()

    def thumbprint(self) -> str:
        """RFC 7638 thumbprint (alg, kty, pub)."""

        return _thumbprint_of_pub(self._pub)

    def public_jwk(self, *, use: str | None = None) -> dict[str, Any]:
        jwk: dict[str, Any] = {"kty": KTY, "alg": ALG, "pub": b64url_encode(self._pub), "kid": self.kid}
        if use is not None:
            jwk["use"] = use
        return jwk

    def private_jwk(self) -> dict[str, Any]:
        jwk = self.public_jwk()
        jwk["priv"] = b64url_encode(self.seed)
        return jwk

    def as_dict(self, private: bool = False) -> dict[str, Any]:
        return self.private_jwk() if private else self.public_jwk()

    # Signing and verification

    def sign(self, data: bytes) -> bytes:
        """Pure ML-DSA-65, empty context, hedged; 3309 bytes."""

        if self._private is None:
            raise MLDSAKeyError("cannot sign with a public ML-DSA-65 key")
        return self._private.sign(data)

    def verify(self, signature: bytes, data: bytes) -> bool:
        """True when ``signature`` is a valid pure ML-DSA-65 signature over ``data``.

        A signature of the wrong length is refused before any crypto runs.
        """

        if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_BYTES:
            return False
        try:
            self._public.verify(bytes(signature), data)
        except InvalidSignature:
            return False
        return True

    def __repr__(self) -> str:
        kind = "private" if self.is_private else "public"
        return f"MLDSAKey({kind}, kid={self.kid!r})"


def jwks_key_resolver(jwks: Mapping[str, Any]) -> KeyResolver:
    """A :data:`KeyResolver` over a published JWKS.

    A JWKS may hold keys this profile never verifies with: the AS JWKS
    carries an X25519 ``use=enc`` key for the audit export, and a
    merchant JWKS may list other keys besides its signing key. Refusing
    the whole document for one of them would break every verifier the
    day such a key is published, so entries are not parsed up front.
    ``use=enc`` entries are skipped, and only the entry the ``kid``
    names is turned into a key; that entry must be an AKP ML-DSA-65
    public key (an OKP or EC key, another ``alg`` or a ``priv`` member
    under the resolved ``kid`` is refused). Without a ``kid`` the JWKS
    must hold exactly one AKP ML-DSA-65 signing key.
    """

    if not isinstance(jwks, Mapping) or not isinstance(jwks.get("keys"), list):
        raise MLDSAKeyError("JWKS must be a JSON object with a 'keys' array")
    entries = [
        entry
        for entry in jwks["keys"]
        if isinstance(entry, Mapping) and entry.get("use") != "enc"
    ]

    def resolve(kid: str | None) -> MLDSAKey:
        if kid is None:
            named = [e for e in entries if e.get("kty") == KTY and e.get("alg") == ALG]
            if len(named) != 1:
                raise MLDSAKeyError(
                    "JWS header has no kid and the JWKS does not hold exactly one "
                    f"{ALG} signing key"
                )
        else:
            named = [e for e in entries if e.get("kid") == kid]
            if not named:
                raise MLDSAKeyError(f"the JWKS has no signing key with kid {kid!r}")
            if len(named) > 1:
                raise MLDSAKeyError(f"the JWKS lists more than one signing key with kid {kid!r}")
        return MLDSAKey.from_jwk(named[0], private=False)

    return resolve


def _compact_json(obj: Mapping[str, Any]) -> bytes:
    """The JSON form every OID4Pay JOSE object has used: no whitespace,
    insertion order kept, UTF-8 (``ensure_ascii=False``)."""

    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_compact(header: Mapping[str, Any], payload: bytes, key: MLDSAKey) -> str:
    """Compact JWS over ``payload`` with ``alg`` fixed to ML-DSA-65.

    A header that names ``alg`` keeps the caller's member order (the
    mandate and KB-JWT headers have pinned byte forms that other
    implementations reproduce); a header without ``alg`` gets it written
    first. A caller-supplied ``alg`` other than ML-DSA-65 is a
    programming error and raises ``ValueError``.
    """

    if "alg" in header:
        if header["alg"] != ALG:
            raise ValueError(
                f"OID4AC signs with {ALG} only; header asked for {header['alg']!r}"
            )
        full_header = dict(header)
    else:
        full_header = {"alg": ALG, **header}
    header_b64 = b64url_encode(_compact_json(full_header))
    payload_b64 = b64url_encode(payload)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return f"{header_b64}.{payload_b64}.{b64url_encode(key.sign(signing_input))}"


def encode_jwt(header: Mapping[str, Any], claims: Mapping[str, Any], key: MLDSAKey) -> str:
    """Compact JWT: ``claims`` serialised as compact JSON, signed with ML-DSA-65."""

    return sign_compact(header, _compact_json(dict(claims)), key)


# ---------------------------------------------------------------------------
# Verify gate
# ---------------------------------------------------------------------------


REJECTED_ALGORITHMS: frozenset[str] = frozenset(
    {"none", "None", "NONE", "HS256", "HS384", "HS512"}
)
"""Refused unconditionally: ``alg=none`` (RFC 7518 section 3.6 is not
part of this profile) and HMAC, because OID4Pay shares no symmetric
secret across parties. Every other value but ML-DSA-65 is refused too;
these get their own message."""

KeyResolver = Callable[[Optional[str]], Union[MLDSAKey, MLDSA65PublicKey]]
"""``kid -> public key``. ``kid`` is None when the header omits it; the
resolver decides whether that is acceptable and raises to refuse."""


class JwsVerifyError(ValueError):
    """A compact JWS failed verification.

    ``code`` names the step, so a caller maps it onto its own error
    codes: ``malformed`` (structure), ``algorithm_disallowed`` (the alg
    gate), ``kid_unresolved`` (key resolution) or ``signature_invalid``.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class VerifiedJws:
    """A verified compact JWS: the parsed header and the raw payload
    bytes (the payload need not be JSON)."""

    header: dict[str, Any]
    payload: bytes
    alg: str


def _split_compact(jws_compact: str) -> tuple[dict[str, Any], bytes, bytes, bytes]:
    """Split a compact JWS into ``(header, payload, signing_input, signature)``."""

    if not isinstance(jws_compact, str):
        raise JwsVerifyError(
            "malformed",
            f"JWS must be a compact serialised string; got {type(jws_compact).__name__}",
        )
    if jws_compact.count(".") != 2:
        raise JwsVerifyError(
            "malformed",
            f"JWS compact form must have exactly two dots; got {jws_compact.count('.')}",
        )
    header_b64, payload_b64, signature_b64 = jws_compact.split(".")
    # The signature segment MAY be empty (an alg=none proof, refused at
    # the alg gate). Header and payload must be present because the
    # algorithm decision depends on the header.
    if not header_b64 or not payload_b64:
        raise JwsVerifyError("malformed", "JWS header and payload segments must not be empty")
    try:
        header_bytes = b64url_decode(header_b64)
        payload_bytes = b64url_decode(payload_b64)
        signature_bytes = b64url_decode(signature_b64) if signature_b64 else b""
    except ValueError as exc:
        raise JwsVerifyError("malformed", f"JWS segment decode failed: {exc}") from None
    try:
        header = json.loads(header_bytes)
    except (ValueError, RecursionError) as exc:
        # ValueError covers invalid JSON and invalid UTF-8; RecursionError
        # a header nested beyond the decoder limit.
        raise JwsVerifyError("malformed", f"JOSE header JSON decode failed: {exc}") from None
    if not isinstance(header, dict):
        raise JwsVerifyError("malformed", "JOSE header must be a JSON object")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return header, payload_bytes, signing_input, signature_bytes


def verify_compact(jws_compact: str, key_resolver: KeyResolver) -> VerifiedJws:
    """Verify a compact JWS signed with ML-DSA-65.

    Order: structure, then the ``alg`` gate (anything but ML-DSA-65,
    including ``EdDSA``, ``ES256``, ``RS256``, ``HS*`` and ``none``, is
    refused with ``algorithm_disallowed`` and the resolver is never
    called), then key resolution by ``kid``, then the signature. ``typ``
    and claim checks stay with the caller, which owns their error codes.
    """

    header, payload, signing_input, signature = _split_compact(jws_compact)

    # Step 1: the algorithm gate, before any key is resolved or used.
    alg = header.get("alg")
    if not isinstance(alg, str):
        raise JwsVerifyError(
            "algorithm_disallowed", f"JOSE header alg must be a string; got {alg!r}"
        )
    if alg in REJECTED_ALGORITHMS:
        raise JwsVerifyError(
            "algorithm_disallowed",
            f"alg {alg!r} is in the unconditional reject list (none and HMAC)",
        )
    if alg != ALG:
        raise JwsVerifyError(
            "algorithm_disallowed", f"alg {alg!r} is refused; OID4AC accepts {ALG} only"
        )

    # Step 2: resolve the key by kid (None when the header omits it).
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise JwsVerifyError(
            "malformed", f"header kid must be a string when present; got {type(kid).__name__}"
        )
    try:
        key = key_resolver(kid)
    except JwsVerifyError:
        raise
    except Exception as exc:  # noqa: BLE001 - any resolver fault is a verify failure
        raise JwsVerifyError(
            "kid_unresolved", f"key resolution failed for kid {kid!r}: {exc}"
        ) from None
    if key is None:
        raise JwsVerifyError("kid_unresolved", f"no key resolved for kid {kid!r}")
    if isinstance(key, MLDSA65PublicKey):
        key = MLDSAKey(key)
    if not isinstance(key, MLDSAKey):
        # An alg-confusion probe or a misconfigured resolver: an
        # ML-DSA-65 JWS never verifies under a key of another type.
        raise JwsVerifyError(
            "signature_invalid", f"alg={ALG} but the resolved key is {type(key).__name__}"
        )

    # Step 3: the signature (pure ML-DSA-65, empty context).
    if not key.verify(signature, signing_input):
        raise JwsVerifyError("signature_invalid", f"{ALG} signature verification failed")
    return VerifiedJws(header=header, payload=payload, alg=alg)
