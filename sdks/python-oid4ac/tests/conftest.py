"""Pytest fixtures for the Python merchant SDK tests.

These fixtures build a complete SD-JWT VC + KB-JWT presentation and
RFC 9421 signed offer headers from scratch, so the test suite stays
hermetic (no need to run an issuing authority to exercise the
verifier).

The fixtures mint the canonical wire shapes the issuing authority
produces. OID4AC signs with ML-DSA-65 only, so the default AS, holder
and merchant keys are ML-DSA-65 keys. Ed25519 and P-256 keys remain
for two uses: credentials of the trusted-issuer path, and the
classically signed mandates, KB-JWTs and offers the refusal tests
forge with real signatures.

The test-side signer and the RFC 7638 thumbprint here are written
against ``cryptography`` directly rather than the SDK's ``_mldsa``
module, so the verifier is checked against an implementation it does
not share.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Union
from urllib.parse import urlparse

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from oid4pay_oid4ac._jwk import b64url_encode, sha256_b64url

MLDSA65 = "ML-DSA-65"


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


PrivateKey = Union[MLDSA65PrivateKey, Ed25519PrivateKey, ec.EllipticCurvePrivateKey]


@dataclass
class SigningKey:
    """A signing key for the test-side issuers and signers.

    ``alg`` is the JOSE name: ``ML-DSA-65`` (the OID4AC algorithm), or
    ``EdDSA`` (Ed25519) / ``ES256`` (P-256). ``public_jwk`` carries
    ``kid``, ``alg`` and ``use`` the way a JWKS publishes the key.
    """

    kid: str
    alg: str
    raw_private: PrivateKey
    public_jwk: dict[str, Any]

    @property
    def http_sig_alg(self) -> str:
        """The RFC 9421 name of the key's algorithm."""

        return {MLDSA65: "ml-dsa-65", "EdDSA": "ed25519", "ES256": "ecdsa-p256-sha256"}[self.alg]

    def private_jwk(self) -> dict[str, Any]:
        """The private JWK: an AKP key adds ``priv`` (the 32-byte seed),
        an OKP or EC key adds ``d``."""

        jwk = dict(self.public_jwk)
        if isinstance(self.raw_private, MLDSA65PrivateKey):
            jwk["priv"] = b64url_encode(self.raw_private.private_bytes_raw())
        elif isinstance(self.raw_private, Ed25519PrivateKey):
            jwk["d"] = b64url_encode(
                self.raw_private.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
        else:
            jwk["d"] = b64url_encode(
                self.raw_private.private_numbers().private_value.to_bytes(32, "big")
            )
        return jwk


def _ec_coordinates(private: ec.EllipticCurvePrivateKey) -> tuple[str, str]:
    numbers = private.public_key().public_numbers()
    return b64url_encode(numbers.x.to_bytes(32, "big")), b64url_encode(numbers.y.to_bytes(32, "big"))


def make_mldsa_key(kid: str | None = None) -> SigningKey:
    """An ML-DSA-65 key with its public AKP JWK."""

    private = MLDSA65PrivateKey.generate()
    kid = kid or uuid.uuid4().hex
    pub = private.public_key().public_bytes_raw()
    public_jwk = {"kty": "AKP", "alg": MLDSA65, "pub": b64url_encode(pub), "kid": kid, "use": "sig"}
    return SigningKey(kid=kid, alg=MLDSA65, raw_private=private, public_jwk=public_jwk)


def mldsa_key_from_seed(seed: bytes, kid: str | None = None) -> SigningKey:
    """The ML-DSA-65 key FIPS 204 derives from a 32-byte seed."""

    private = MLDSA65PrivateKey.from_seed_bytes(seed)
    pub = private.public_key().public_bytes_raw()
    kid = kid or rfc7638_thumbprint({"kty": "AKP", "alg": MLDSA65, "pub": b64url_encode(pub)})
    public_jwk = {"kty": "AKP", "alg": MLDSA65, "pub": b64url_encode(pub), "kid": kid, "use": "sig"}
    return SigningKey(kid=kid, alg=MLDSA65, raw_private=private, public_jwk=public_jwk)


def make_es256_signing_key(kid: str | None = None) -> SigningKey:
    private = ec.generate_private_key(ec.SECP256R1())
    kid = kid or uuid.uuid4().hex
    x, y = _ec_coordinates(private)
    public_jwk = {"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "alg": "ES256", "use": "sig"}
    return SigningKey(kid=kid, alg="ES256", raw_private=private, public_jwk=public_jwk)


def make_ed25519_signing_key(kid: str | None = None) -> SigningKey:
    private = Ed25519PrivateKey.generate()
    kid = kid or uuid.uuid4().hex
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(raw), "kid": kid, "alg": "EdDSA", "use": "sig"}
    return SigningKey(kid=kid, alg="EdDSA", raw_private=private, public_jwk=public_jwk)


def public_members(jwk: dict[str, Any]) -> dict[str, Any]:
    """The key members of a public JWK, without ``kid`` or ``use``.

    For AKP this is ``kty``, ``alg``, ``pub`` in that order: the KB-JWT
    header ``jwk`` of the profile. For OKP and EC it
    is the RFC 7638 member set.
    """

    if jwk["kty"] == "AKP":
        return {"kty": "AKP", "alg": jwk["alg"], "pub": jwk["pub"]}
    if jwk["kty"] == "EC":
        return {"kty": "EC", "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"]}
    return {"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"]}


def rfc7638_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 thumbprint, written independently of the SDK. For AKP
    the members are ``alg``, ``kty``, ``pub`` (RFC 9964)."""

    if jwk["kty"] == "AKP":
        members = {"alg": jwk["alg"], "kty": "AKP", "pub": jwk["pub"]}
    elif jwk["kty"] == "EC":
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    else:
        members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True)
    return b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


def raw_signature(key: SigningKey, data: bytes) -> bytes:
    """The raw signature JWS and RFC 9421 carry: pure ML-DSA-65 with the
    empty context (3309 bytes), Ed25519, or ECDSA P-256 as ``r || s``."""

    private = key.raw_private
    if isinstance(private, MLDSA65PrivateKey):
        return private.sign(data)
    if isinstance(private, Ed25519PrivateKey):
        return private.sign(data)
    r, s = decode_dss_signature(private.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# Compact JWS
# ---------------------------------------------------------------------------


def compact_json(value: Any) -> bytes:
    """The JSON form OID4Pay JOSE objects use: no whitespace, member
    order kept, UTF-8 (``ensure_ascii=False``)."""

    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64_json(value: Any) -> str:
    return b64url_encode(json.dumps(value).encode("utf-8"))


def sign_compact(header: dict[str, Any], payload: dict[str, Any], key: SigningKey) -> str:
    """Sign a compact JWS with ``key`` exactly as given (any header,
    including one whose ``alg`` does not match the key)."""

    signing_input = f"{b64_json(header)}.{b64_json(payload)}".encode("ascii")
    return f"{signing_input.decode('ascii')}.{b64url_encode(raw_signature(key, signing_input))}"


def sign_jwt(header: dict[str, Any], payload: dict[str, Any], key: SigningKey) -> str:
    """Sign a compact JWS over the compact JSON the AS emits."""

    signing_input = f"{b64url_encode(compact_json(header))}.{b64url_encode(compact_json(payload))}"
    signature = raw_signature(key, signing_input.encode("ascii"))
    return f"{signing_input}.{b64url_encode(signature)}"


# ---------------------------------------------------------------------------
# Mandate fixture defaults
# ---------------------------------------------------------------------------


DEFAULT_AS_ISSUER = "https://as.oid4pay.com"
DEFAULT_VCT = "https://schema.oid4pay.com/oid4ac/mandate/v1"
DEFAULT_OID4AC_VERSION = "1.0"
DEFAULT_MERCHANT_AUDIENCE = "https://shop.example.com"
DEFAULT_PRINCIPAL_ID = "test-principal-default"
DEFAULT_AGENT_CLIENT_ID = "test-agent-client"
DEFAULT_OFFER_BODY: dict[str, Any] = {
    "@context": "https://schema.org",
    "@type": "Offer",
    "merchant": "https://shop.example.com",
    "price": "25.99",
    "priceCurrency": "EUR",
    "itemOffered": {
        "@type": "Product",
        "sku": "demo-tote",
        "name": "Cotton Tote Bag",
    },
}


def canonical_offer_digest_local(offer_body: Any) -> str:
    canonical = json.dumps(
        offer_body, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------
# SD-JWT VC issuance (test-side only; mirrors the Authorization Server's
# issuance behaviour so the verifier can be exercised end to end)
# ---------------------------------------------------------------------------


def _make_property_disclosure(key: str, value: Any) -> tuple[str, str]:
    salt = b64url_encode(secrets.token_bytes(16))
    payload = json.dumps([salt, key, value], separators=(", ", ": "))
    disclosure = b64url_encode(payload.encode("utf-8"))
    digest = sha256_b64url(disclosure)
    return disclosure, digest


def _make_array_element_disclosure(value: Any) -> tuple[str, str]:
    salt = b64url_encode(secrets.token_bytes(16))
    payload = json.dumps([salt, value], separators=(", ", ": "))
    disclosure = b64url_encode(payload.encode("utf-8"))
    digest = sha256_b64url(disclosure)
    return disclosure, digest


def issuer_header(as_key: SigningKey, typ: str = "vc+sd-jwt") -> dict[str, Any]:
    """The issuer JWT header in the profile's member order:
    ``typ``, ``alg``, ``kid``."""

    return {"typ": typ, "alg": as_key.alg, "kid": as_key.kid}


def issue_mandate_fixture(
    *,
    as_key: SigningKey,
    holder_key: SigningKey,
    merchant_audience: str = DEFAULT_MERCHANT_AUDIENCE,
    mandate_id: str | None = None,
    principal_id: str = DEFAULT_PRINCIPAL_ID,
    agent_client_id: str = DEFAULT_AGENT_CLIENT_ID,
    issued_at: int | None = None,
    expires_at: int | None = None,
    issuer_url: str = DEFAULT_AS_ISSUER,
    vct: str = DEFAULT_VCT,
    oid4ac_version: str = DEFAULT_OID4AC_VERSION,
    offer_digest: str | None = None,
    amount_minor: int = 2599,
    currency: str = "EUR",
    merchant: str = "https://shop.example.com",
    line_items: list[Any] | None = None,
    typ: str = "vc+sd-jwt",
    cnf: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any], dict[str, str], str]:
    """Mint an SD-JWT VC compact form (issuance form, no KB-JWT).

    The issuer JWT is signed with ``as_key`` under its own algorithm
    (ML-DSA-65 for the AS; a classical key forges a mandate
    the verifier must refuse). ``typ`` sets the issuer JWT header ``typ``; ``cnf``
    replaces the default ``{"jkt": <holder thumbprint>}`` holder
    binding verbatim.

    Returns ``(compact_sd_jwt, issuer_claims, disclosure_map, mandate_id)``.
    """

    now = issued_at if issued_at is not None else int(time.time())
    exp = expires_at if expires_at is not None else now + 86400
    if mandate_id is None:
        mandate_id = str(uuid.uuid4())
    if line_items is None:
        line_items = [{"sku": "demo-tote", "qty": 1, "amount_minor": amount_minor}]

    sd_digests: list[str] = []
    disclosure_map: dict[str, str] = {}
    d, h = _make_property_disclosure("amount_minor", amount_minor)
    disclosure_map["amount_minor"] = d
    sd_digests.append(h)
    d, h = _make_property_disclosure("currency", currency)
    disclosure_map["currency"] = d
    sd_digests.append(h)
    d, h = _make_property_disclosure("merchant", merchant)
    disclosure_map["merchant"] = d
    sd_digests.append(h)
    if offer_digest is not None:
        d, h = _make_property_disclosure("offer_digest", offer_digest)
        disclosure_map["offer_digest"] = d
        sd_digests.append(h)

    line_items_placeholders: list[dict[str, str]] = []
    for idx, element in enumerate(line_items):
        d, h = _make_array_element_disclosure(element)
        disclosure_map[f"line_items[{idx}]"] = d
        line_items_placeholders.append({"...": h})

    payload: dict[str, Any] = {
        "vct": vct,
        "iss": issuer_url,
        "sub": principal_id,
        "aud": merchant_audience,
        "iat": now,
        "nbf": now,
        "exp": exp,
        "mandate_id": mandate_id,
        "agent_client_id": agent_client_id,
        "oid4ac_version": oid4ac_version,
        "cnf": cnf if cnf is not None else {"jkt": rfc7638_thumbprint(holder_key.public_jwk)},
        "_sd_alg": "sha-256",
    }
    if sd_digests:
        payload["_sd"] = sorted(sd_digests)
    if line_items_placeholders:
        payload["line_items"] = line_items_placeholders

    issuer_jws = sign_jwt(issuer_header(as_key, typ), payload, as_key)
    compact = issuer_jws + "~"
    for d in disclosure_map.values():
        compact += d + "~"
    return compact, payload, disclosure_map, mandate_id


def mint_kb_jwt(
    *,
    sd_jwt_compact_without_kb: str,
    aud: str,
    nonce: str,
    holder_key: SigningKey,
    iat: int | None = None,
    alg: str | None = None,
    omit_header_jwk: bool = False,
    header_jwk: dict[str, Any] | None = None,
) -> str:
    """Mint a KB-JWT signed with ``holder_key``.

    The header is ``{"typ": "kb+jwt", "alg": ..., "jwk": {"kty", "alg",
    "pub"}}`` in that member order for an ML-DSA-65 holder. ``alg`` overrides the header ``alg`` (the key still
    signs), ``header_jwk`` replaces the header ``jwk``, and
    ``omit_header_jwk`` leaves it out (``cnf.jwk`` binding).
    """

    issued_at = iat if iat is not None else int(time.time())
    header: dict[str, Any] = {"typ": "kb+jwt", "alg": alg or holder_key.alg}
    if not omit_header_jwk:
        header["jwk"] = header_jwk if header_jwk is not None else public_members(holder_key.public_jwk)
    payload = {
        "iat": issued_at,
        "aud": aud,
        "nonce": nonce,
        "sd_hash": sha256_b64url(sd_jwt_compact_without_kb),
    }
    return sign_jwt(header, payload, holder_key)


def build_presentation(
    *,
    as_key: SigningKey,
    holder_key: SigningKey,
    nonce: str,
    merchant_audience: str = DEFAULT_MERCHANT_AUDIENCE,
    offer_digest: str | None = None,
    mandate_id: str | None = None,
    issued_at: int | None = None,
    expires_at: int | None = None,
    issuer_url: str = DEFAULT_AS_ISSUER,
    typ: str = "vc+sd-jwt",
    kb_alg: str | None = None,
) -> tuple[str, dict[str, Any], str]:
    """Build a full mandate presentation ready for the SDK verifier.

    Returns ``(presentation, issuer_claims, mandate_id)``.
    """

    compact, issuer_claims, _, m_id = issue_mandate_fixture(
        as_key=as_key,
        holder_key=holder_key,
        merchant_audience=merchant_audience,
        offer_digest=offer_digest,
        mandate_id=mandate_id,
        issued_at=issued_at,
        expires_at=expires_at,
        issuer_url=issuer_url,
        typ=typ,
    )
    kb_jwt = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=merchant_audience,
        nonce=nonce,
        holder_key=holder_key,
        iat=issued_at,
        alg=kb_alg,
    )
    return compact + kb_jwt, issuer_claims, m_id


# ---------------------------------------------------------------------------
# Credentials from other issuers (AP2 and Verifiable Intent shapes)
# ---------------------------------------------------------------------------


AP2_ISSUER = "https://credentials.payments-issuer.example"
AP2_VCT = "mandate.checkout.1"
AP2_NONCE = "ap2-presentation-nonce"
AP2_DEFAULT_DISCLOSED: dict[str, Any] = {
    "amount_minor": 4200,
    "currency": "EUR",
    "merchant": DEFAULT_MERCHANT_AUDIENCE,
}


def make_disclosure(name: str, value: Any) -> tuple[str, str]:
    """An object property disclosure and its digest."""

    disclosure = b64_json([b64url_encode(secrets.token_bytes(16)), name, value])
    return disclosure, sha256_b64url(disclosure)


def make_element_disclosure(value: Any) -> tuple[str, str]:
    """An array element disclosure and its digest."""

    disclosure = b64_json([b64url_encode(secrets.token_bytes(16)), value])
    return disclosure, sha256_b64url(disclosure)


def without_kb(issuer_jws: str, disclosures: list[str]) -> str:
    return issuer_jws + "~" + "".join(f"{d}~" for d in disclosures)


def sign_kb_jwt(
    compact_without_kb: str,
    key: SigningKey,
    *,
    header_jwk: dict[str, Any] | None = None,
    aud: str = DEFAULT_MERCHANT_AUDIENCE,
    nonce: str = AP2_NONCE,
) -> str:
    header: dict[str, Any] = {"alg": key.alg, "typ": "kb+jwt"}
    if header_jwk is not None:
        header["jwk"] = header_jwk
    payload = {
        "iat": int(time.time()),
        "aud": aud,
        "nonce": nonce,
        "sd_hash": sha256_b64url(compact_without_kb),
    }
    return sign_compact(header, payload, key)


@dataclass
class Ap2Vector:
    presentation: str
    issuer_jws: str
    disclosures: list[str]
    kb_jwt: str


def mint_ap2_presentation(
    *,
    issuer_key: SigningKey,
    holder_key: SigningKey,
    iss: str = AP2_ISSUER,
    vct: str = AP2_VCT,
    typ: str = "dc+sd-jwt",
    extra_header: dict[str, Any] | None = None,
    omit_kid: bool = False,
    cnf: dict[str, Any] | None = None,
    disclosed: dict[str, Any] | None = None,
    extra_claims: dict[str, Any] | None = None,
    omit_claims: tuple[str, ...] = (),
    kb_key: SigningKey | None = None,
    kb_header_jwk: dict[str, Any] | None = None,
    kb_aud: str = DEFAULT_MERCHANT_AUDIENCE,
    nonce: str = AP2_NONCE,
) -> Ap2Vector:
    """Mint an AP2-shaped SD-JWT VC presentation.

    Defaults: ``typ: dc+sd-jwt``, the issuer key's algorithm, holder
    binding through ``cnf.jwk``, amount, currency and payee as
    selectively disclosed claims, and a KB-JWT with no header ``jwk``.
    """

    now = int(time.time())
    disclosures: list[str] = []
    digests: list[str] = []
    for name, value in (AP2_DEFAULT_DISCLOSED if disclosed is None else disclosed).items():
        disclosure, digest = make_disclosure(name, value)
        disclosures.append(disclosure)
        digests.append(digest)
    payload: dict[str, Any] = {
        "iss": iss,
        "vct": vct,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "cnf": cnf if cnf is not None else {"jwk": public_members(holder_key.public_jwk)},
        "_sd_alg": "sha-256",
        "_sd": sorted(digests),
    }
    payload.update(extra_claims or {})
    for name in omit_claims:
        payload.pop(name, None)
    header: dict[str, Any] = {"alg": issuer_key.alg, "typ": typ}
    header.update(extra_header or {})
    if not omit_kid:
        header["kid"] = issuer_key.kid
    issuer_jws = sign_compact(header, payload, issuer_key)
    compact = without_kb(issuer_jws, disclosures)
    kb_jwt = sign_kb_jwt(
        compact,
        kb_key or holder_key,
        header_jwk=kb_header_jwk,
        aud=kb_aud,
        nonce=nonce,
    )
    return Ap2Vector(
        presentation=compact + kb_jwt,
        issuer_jws=issuer_jws,
        disclosures=disclosures,
        kb_jwt=kb_jwt,
    )


# ---------------------------------------------------------------------------
# RFC 9421 signing (test-side only, mirrors the merchant-side signer)
# ---------------------------------------------------------------------------


@dataclass
class SignedOfferBundle:
    body: dict[str, Any]
    body_bytes: bytes
    signature_input: str
    signature: str
    content_digest: str
    content_type: str
    method: str
    target_uri: str
    keyid: str
    alg: str


def _content_digest_header(body_bytes: bytes) -> str:
    digest = hashlib.sha256(body_bytes).digest()
    return f"sha-256=:{base64.b64encode(digest).decode('ascii')}:"


def build_signed_offer(
    *,
    key: SigningKey,
    body: dict[str, Any],
    target_uri: str = "https://shop.example.com/oid4ac/offer/demo-tote",
    method: str = "GET",
    content_type: str = "application/json",
    components: list[str] | None = None,
    created: int | None = None,
    expires: int | None = None,
    nonce: str | None = None,
    label: str = "sig1",
    alg: str | None = None,
) -> SignedOfferBundle:
    """Sign an offer the way a merchant does. ``alg`` defaults to the
    key's RFC 9421 name (``ml-dsa-65`` for the merchant key); passing
    another one writes it into ``Signature-Input`` while the key still
    signs, which forges a mislabelled signature."""

    body_canonical = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    content_digest = _content_digest_header(body_canonical)
    now = int(time.time())
    created_val = created if created is not None else now
    expires_val = expires if expires is not None else now + 60
    nonce_val = nonce if nonce is not None else b64url_encode(secrets.token_bytes(16))
    http_alg = alg or key.http_sig_alg
    if components is None:
        components = [
            "@method",
            "@target-uri",
            "@authority",
            "content-type",
            "content-digest",
        ]
    components_serialised = " ".join(f'"{c}"' for c in components)
    params = f'keyid="{key.kid}";created={created_val};expires={expires_val};alg="{http_alg}";nonce="{nonce_val}"'
    signature_input_value = f"({components_serialised});{params}"
    signature_input_header = f"{label}={signature_input_value}"

    parsed = urlparse(target_uri)
    authority = parsed.netloc.lower()
    if parsed.scheme == "https" and authority.endswith(":443"):
        authority = authority[: -len(":443")]
    elif parsed.scheme == "http" and authority.endswith(":80"):
        authority = authority[: -len(":80")]

    lines: list[str] = []
    for component in components:
        c = component.lower()
        if c == "@method":
            lines.append(f'"@method": {method.upper()}')
        elif c == "@target-uri":
            lines.append(f'"@target-uri": {target_uri}')
        elif c == "@authority":
            lines.append(f'"@authority": {authority}')
        elif c == "content-type":
            lines.append(f'"content-type": {content_type}')
        elif c == "content-digest":
            lines.append(f'"content-digest": {content_digest}')
    lines.append(f'"@signature-params": {signature_input_value}')
    signature_base = "\n".join(lines).encode("utf-8")

    signature = raw_signature(key, signature_base)
    signature_header = f"{label}=:{base64.b64encode(signature).decode('ascii')}:"
    return SignedOfferBundle(
        body=body,
        body_bytes=body_canonical,
        signature_input=signature_input_header,
        signature=signature_header,
        content_digest=content_digest,
        content_type=content_type,
        method=method.upper(),
        target_uri=target_uri,
        keyid=key.kid,
        alg=http_alg,
    )


# ---------------------------------------------------------------------------
# Pytest fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def as_signing_key() -> SigningKey:
    return make_mldsa_key(kid="as-test-kid")


@pytest.fixture
def as_jwks(as_signing_key: SigningKey) -> dict[str, Any]:
    return {"keys": [dict(as_signing_key.public_jwk)]}


@pytest.fixture
def merchant_signing_key() -> SigningKey:
    # The JWKS names the algorithm in JOSE spelling (``ML-DSA-65``);
    # the RFC 9421 signature names ``ml-dsa-65``.
    return make_mldsa_key(kid="merchant-test-kid")


@pytest.fixture
def merchant_jwks(merchant_signing_key: SigningKey) -> dict[str, Any]:
    return {"keys": [dict(merchant_signing_key.public_jwk)]}


@pytest.fixture
def holder_key() -> SigningKey:
    return make_mldsa_key(kid="holder-test-kid")


@pytest.fixture
def offer_body() -> dict[str, Any]:
    return dict(DEFAULT_OFFER_BODY)


@pytest.fixture
def offer_digest(offer_body: dict[str, Any]) -> str:
    return canonical_offer_digest_local(offer_body)


__all__ = [
    "AP2_DEFAULT_DISCLOSED",
    "AP2_ISSUER",
    "AP2_NONCE",
    "AP2_VCT",
    "Ap2Vector",
    "DEFAULT_AGENT_CLIENT_ID",
    "DEFAULT_AS_ISSUER",
    "DEFAULT_MERCHANT_AUDIENCE",
    "DEFAULT_OFFER_BODY",
    "DEFAULT_OID4AC_VERSION",
    "DEFAULT_PRINCIPAL_ID",
    "DEFAULT_VCT",
    "MLDSA65",
    "SignedOfferBundle",
    "SigningKey",
    "b64_json",
    "build_presentation",
    "build_signed_offer",
    "canonical_offer_digest_local",
    "compact_json",
    "issue_mandate_fixture",
    "issuer_header",
    "make_disclosure",
    "make_ed25519_signing_key",
    "make_element_disclosure",
    "make_es256_signing_key",
    "make_mldsa_key",
    "mint_ap2_presentation",
    "mint_kb_jwt",
    "mldsa_key_from_seed",
    "public_members",
    "raw_signature",
    "rfc7638_thumbprint",
    "sign_compact",
    "sign_jwt",
    "sign_kb_jwt",
    "without_kb",
]


def patch_jwks_http(monkeypatch: Any, handler: Callable[..., Any]) -> None:
    """Route the SDK's JWKS fetch to ``handler(url, **kwargs)``, which
    returns an ``httpx.Response`` (or raises an ``httpx`` error)."""

    @contextmanager
    def fake_stream(method: str, url: str, **kwargs: Any) -> Iterator[Any]:
        assert method == "GET"
        yield handler(url, **kwargs)

    monkeypatch.setattr("oid4pay_oid4ac._jwks.httpx.stream", fake_stream)
