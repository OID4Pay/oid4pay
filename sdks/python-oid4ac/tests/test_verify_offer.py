"""Tests for ``oid4pay_oid4ac.verify_offer``.

The SDK ships its own test-side signer (see
``conftest.build_signed_offer``) so the verifier can be exercised
without a live signing service. The signer round-trips through the
verifier; a regression in either layer fails the test. Offers are
signed with RFC 9421 ``alg="ml-dsa-65"``, the only algorithm OID4AC
accepts; the refusal tests forge ``ed25519`` and ``ecdsa-p256-sha256``
offers with real signatures, so a refusal can only come from the
algorithm gate.
"""

from __future__ import annotations

import base64
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from oid4pay_oid4ac import (
    OfferSignatureHeaders,
    OfferVerifyError,
)
from oid4pay_oid4ac import verify_offer as _verify_offer
from oid4pay_oid4ac._jwk import b64url_encode

from tests.conftest import (
    SignedOfferBundle,
    build_signed_offer,
    make_ed25519_signing_key,
    make_es256_signing_key,
    make_mldsa_key,
)


def verify_offer(body: Any, headers: OfferSignatureHeaders, jwks: Any, **kwargs: Any):
    """``verify_offer`` pinned to the URL the test just signed for, unless
    the test passes its own ``expected_target_uri``."""

    kwargs.setdefault("expected_target_uri", headers.target_uri)
    return _verify_offer(body, headers, jwks, **kwargs)


def _headers(bundle: SignedOfferBundle, **override: str) -> OfferSignatureHeaders:
    fields = {
        "signature_input": bundle.signature_input,
        "signature": bundle.signature,
        "content_digest": bundle.content_digest,
        "content_type": bundle.content_type,
        "method": bundle.method,
        "target_uri": bundle.target_uri,
    }
    fields.update(override)
    return OfferSignatureHeaders(**fields)


class _WatchedJwks(dict):
    """A JWKS that counts how often the verifier reads it."""

    reads = 0

    def get(self, *args: Any, **kwargs: Any) -> Any:
        self.reads += 1
        return super().get(*args, **kwargs)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_verify_offer_happy_path(merchant_signing_key, merchant_jwks, offer_body):
    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    assert 'alg="ml-dsa-65"' in bundle.signature_input
    label, _, blob = bundle.signature.partition("=:")
    assert label == "sig1"
    assert len(base64.b64decode(blob.rstrip(":"))) == 3309

    result = verify_offer(bundle.body, _headers(bundle), merchant_jwks)
    assert result.keyid == merchant_signing_key.kid
    assert result.alg == "ml-dsa-65"
    assert result.method == "GET"
    assert result.target_uri == bundle.target_uri
    assert result.authority == "shop.example.com"


def test_verify_offer_accepts_the_jose_alg_name(
    merchant_signing_key, merchant_jwks, offer_body
):
    """A JWKS follows JOSE naming (``ML-DSA-65``); the signature names
    ``ml-dsa-65``. The two spellings are not interchangeable, and a JWK
    that names another algorithm is refused."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    assert verify_offer(bundle.body, _headers(bundle), merchant_jwks).alg == "ml-dsa-65"
    for jwk_alg in ("ml-dsa-65", "EdDSA", "ES256", "RS256"):
        jwks = {"keys": [{**merchant_jwks["keys"][0], "alg": jwk_alg}]}
        with pytest.raises(OfferVerifyError) as err:
            verify_offer(bundle.body, _headers(bundle), jwks)
        assert err.value.code == "offer_alg_mismatch", jwk_alg

    # RFC 9964 requires alg on an AKP JWK.
    without_alg = {k: v for k, v in merchant_jwks["keys"][0].items() if k != "alg"}
    with pytest.raises(OfferVerifyError) as err:
        verify_offer(bundle.body, _headers(bundle), {"keys": [without_alg]})
    assert err.value.code == "offer_signature_invalid"


# ---------------------------------------------------------------------------
# ML-DSA-65 only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "classical_key",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["ed25519", "ecdsa-p256-sha256"],
)
def test_classically_signed_offer_refused_before_the_jwks_is_read(offer_body, classical_key):
    """An offer signed with a classical algorithm (``ed25519`` or
    ``ecdsa-p256-sha256``) is refused even though the merchant JWKS
    publishes the very key that signed it."""

    key = classical_key("merchant-classical-kid")
    bundle = build_signed_offer(key=key, body=offer_body)
    assert f'alg="{key.http_sig_alg}"' in bundle.signature_input
    jwks = _WatchedJwks(keys=[key.public_jwk])
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle), jwks)
    assert exc_info.value.code == "offer_alg_rejected"
    assert jwks.reads == 0


@pytest.mark.parametrize(
    "alg",
    ["ed25519", "ecdsa-p256-sha256", "rsa-pss-sha512", "ML-DSA-65", "none"],
)
def test_offer_naming_another_alg_refused(merchant_signing_key, merchant_jwks, offer_body, alg):
    """The whitelist is ``ml-dsa-65`` alone: an ML-DSA-65 signature
    relabelled with another algorithm (the JOSE spelling is not the RFC
    9421 one) is refused at the gate."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body, alg=alg)
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle), merchant_jwks)
    assert exc_info.value.code == "offer_alg_rejected"


def test_verify_offer_alg_hmac_rejected(merchant_signing_key, merchant_jwks, offer_body):
    """``alg=hmac-sha256`` is refused by the algorithm whitelist (no
    shared-secret model across organisations)."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    sig_input = bundle.signature_input.replace('alg="ml-dsa-65"', 'alg="hmac-sha256"')
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle, signature_input=sig_input), merchant_jwks)
    assert exc_info.value.code == "offer_alg_rejected"


@pytest.mark.parametrize(
    "classical_key",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["OKP", "EC"],
)
def test_okp_or_ec_jwk_under_the_keyid_refused(merchant_signing_key, offer_body, classical_key):
    """An ML-DSA-65 offer whose keyid resolves to an OKP or EC key is
    refused: the JWK named by the keyid must be an AKP ML-DSA-65 key."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    classical = dict(classical_key(merchant_signing_key.kid).public_jwk)
    classical.pop("alg")
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle), {"keys": [classical]})
    assert exc_info.value.code == "offer_signature_invalid"
    assert "AKP ML-DSA-65" in exc_info.value.message


def test_merchant_jwks_with_an_x25519_enc_key_and_other_keys_verifies(
    merchant_signing_key, offer_body
):
    """A merchant JWKS may list other keys besides the signing key: an
    X25519 ``use=enc`` key (even one sharing the kid) and an extra
    Ed25519 key are skipped, not parsed."""

    x25519 = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    enc = {"kty": "OKP", "crv": "X25519", "x": b64url_encode(x25519), "use": "enc"}
    jwks = {
        "keys": [
            {**enc, "kid": "merchant-enc-1"},
            {**enc, "kid": merchant_signing_key.kid},
            make_ed25519_signing_key("merchant-legacy").public_jwk,
            merchant_signing_key.public_jwk,
        ]
    }
    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    assert verify_offer(bundle.body, _headers(bundle), jwks).keyid == merchant_signing_key.kid

    legacy = make_ed25519_signing_key("merchant-legacy")
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(
            bundle.body,
            _headers(bundle),
            {"keys": [{**enc, "kid": merchant_signing_key.kid}, legacy.public_jwk]},
        )
    assert exc_info.value.code == "offer_keyid_unknown"


def test_verify_offer_signature_by_another_mldsa_key_rejected(merchant_jwks, offer_body):
    other = make_mldsa_key(kid="merchant-test-kid")
    bundle = build_signed_offer(key=other, body=offer_body)
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle), merchant_jwks)
    assert exc_info.value.code == "offer_signature_invalid"


# ---------------------------------------------------------------------------
# Failure modes
# ---------------------------------------------------------------------------


def test_verify_offer_body_tampered_rejected(
    merchant_signing_key, merchant_jwks, offer_body
):
    """A body modified after signing fails the content-digest check."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    tampered = dict(offer_body)
    tampered["price"] = "999.99"  # post-sign modification
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(tampered, _headers(bundle), merchant_jwks)
    assert exc_info.value.code == "offer_body_digest_mismatch"


def test_verify_offer_signature_invalid_when_byte_flipped(
    merchant_signing_key, merchant_jwks, offer_body
):
    """A flipped byte in the Signature header fails verification."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    label, _, blob = bundle.signature.partition("=:")
    raw = blob.rstrip(":")
    swap = "A" if raw[0] != "A" else "B"
    tampered_sig = f"{label}=:{swap}{raw[1:]}:"
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle, signature=tampered_sig), merchant_jwks)
    assert exc_info.value.code == "offer_signature_invalid"


def test_verify_offer_truncated_signature_rejected(
    merchant_signing_key, merchant_jwks, offer_body
):
    """A signature of the wrong length is refused, never a crash."""

    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    label, _, blob = bundle.signature.partition("=:")
    short = base64.b64decode(blob.rstrip(":"))[:-1]
    signature = f"{label}=:{base64.b64encode(short).decode('ascii')}:"
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle, signature=signature), merchant_jwks)
    assert exc_info.value.code == "offer_signature_invalid"


def test_verify_offer_expired_rejected(
    merchant_signing_key, merchant_jwks, offer_body
):
    """An offer whose ``expires`` parameter is in the past is
    refused by the signature-expiry verifier rule."""

    now = int(time.time())
    bundle = build_signed_offer(
        key=merchant_signing_key,
        body=offer_body,
        created=now - 600,
        expires=now - 300,
    )
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle), merchant_jwks)
    assert exc_info.value.code == "offer_signature_expired"


def test_verify_offer_unknown_keyid_rejected(merchant_jwks, offer_body):
    """The signer uses a kid not in the merchant JWKS; refused by the
    unknown-key-id verifier rule."""

    foreign_key = make_mldsa_key(kid="foreign-kid")
    bundle = build_signed_offer(key=foreign_key, body=offer_body)
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(bundle.body, _headers(bundle), merchant_jwks)
    assert exc_info.value.code == "offer_keyid_unknown"


def test_verify_offer_target_uri_pin_enforced(
    merchant_signing_key, merchant_jwks, offer_body
):
    """When the caller pins ``expected_target_uri``, a mismatch
    raises ``offer_target_uri_mismatch``."""

    bundle = build_signed_offer(
        key=merchant_signing_key,
        body=offer_body,
        target_uri="https://shop.example.com/oid4ac/offer/demo-tote",
    )
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_offer(
            bundle.body,
            _headers(bundle),
            merchant_jwks,
            expected_target_uri="https://shop.example.com/oid4ac/offer/DIFFERENT",
        )
    assert exc_info.value.code == "offer_target_uri_mismatch"


# ---------------------------------------------------------------------------
# Canonical-digest vector for non-ASCII text
# ---------------------------------------------------------------------------

# A product name outside plain ASCII is the case
# where a serialiser that escapes non-ASCII silently disagrees with one
# that does not, so it is the case worth pinning.
NON_ASCII_OFFER_BODY = {
    "@context": "https://schema.org",
    "@type": "Offer",
    "merchant": "https://shop.example.com",
    "sku": "test-pinata",
    "name": "Test Piñata 🎉",
    "amount_minor": 1299,
    "currency": "EUR",
    "price": "12.99",
    "priceCurrency": "EUR",
    "line_items": [
        {
            "sku": "test-pinata",
            "qty": 1,
            "unit_price_minor": 1299,
            "currency": "EUR",
        }
    ],
}

NON_ASCII_OFFER_DIGEST = "WCanB8xzyyAjQOVHSLDpwNA-8o2a1ADt_P7vGwEn798"


def test_offer_digest_matches_non_ascii_vector() -> None:
    from oid4pay_oid4ac.offer import canonical_offer_digest

    assert canonical_offer_digest(NON_ASCII_OFFER_BODY) == (
        NON_ASCII_OFFER_DIGEST
    )
