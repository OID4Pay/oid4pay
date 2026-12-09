"""Trusted-issuer acceptance of AP2 and Verifiable Intent shaped
credentials.

Every vector is minted here: an ES256 issuer key, an ES256 holder key,
``typ: dc+sd-jwt``, holder binding through ``cnf.jwk``, and amount,
currency and payee carried as selectively disclosed claims. The OID4Pay
mandate vectors come from the common fixtures so the OID4Pay shape is
exercised next to the trusted-issuer one.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from joserfc.jwk import ECKey, RSAKey

from oid4pay_oid4ac import (
    JWKSCache,
    MandateVerifyError,
    TrustedIssuer,
    VerifiedMandate,
    VerifiedTrustedCredential,
    verify_mandate,
)
from oid4pay_oid4ac._jwk import b64url_encode, sha256_b64url
from oid4pay_oid4ac._trusted_issuer import jkt_thumbprint

from tests.conftest import (
    patch_jwks_http,
    AP2_DEFAULT_DISCLOSED,
    AP2_ISSUER,
    AP2_NONCE,
    AP2_VCT,
    DEFAULT_AS_ISSUER,
    DEFAULT_MERCHANT_AUDIENCE,
    DEFAULT_VCT,
    SigningKey,
    b64_json,
    build_presentation,
    issue_mandate_fixture,
    make_ed25519_signing_key,
    make_es256_signing_key,
    make_mldsa_key,
    mint_ap2_presentation,
    mint_kb_jwt,
    public_members,
    sign_kb_jwt,
    without_kb,
)

PAYEE = DEFAULT_MERCHANT_AUDIENCE


def _keys() -> tuple[SigningKey, SigningKey]:
    return make_es256_signing_key("ap2-issuer-1"), make_es256_signing_key("ap2-holder-1")


def _trusted(issuer_key: SigningKey, **extra: Any) -> TrustedIssuer:
    fields: dict[str, Any] = {"issuer": AP2_ISSUER, "jwks": {"keys": [issuer_key.public_jwk]}}
    fields.update(extra)
    return TrustedIssuer(**fields)


def _routing(issuer_key: SigningKey, **extra: Any) -> dict[str, Any]:
    options: dict[str, Any] = {
        "trusted_issuers": [_trusted(issuer_key)],
        "expected_nonce": AP2_NONCE,
    }
    options.update(extra)
    return options


def _represent(issuer_jws: str, disclosures: list[str], holder_key: SigningKey) -> str:
    """Re-present a (forged) issuer JWS with a KB-JWT minted over it."""

    compact = without_kb(issuer_jws, disclosures)
    return compact + sign_kb_jwt(compact, holder_key)


def _rejects(presentation: str, code: str, fragment: str | None = None, **options: Any) -> None:
    with pytest.raises(MandateVerifyError) as info:
        verify_mandate(presentation, DEFAULT_MERCHANT_AUDIENCE, **options)
    assert info.value.code == code, info.value.message
    if fragment is not None:
        assert fragment in info.value.message, info.value.message


# ---------------------------------------------------------------------------
# AP2-shaped credentials
# ---------------------------------------------------------------------------


def test_ap2_credential_accepted_under_trusted_issuer() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    result = verify_mandate(
        vector.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key),
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert isinstance(result, VerifiedTrustedCredential)
    assert result.profile == "trusted_issuer"
    assert result.issuer == AP2_ISSUER
    assert result.vct == AP2_VCT
    assert result.amount_minor == 4200
    assert result.currency == "EUR"
    assert result.merchant == PAYEE
    assert result.cnf_jkt == jkt_thumbprint(holder_key.public_jwk)
    assert result.audience_resolved == DEFAULT_MERCHANT_AUDIENCE
    assert result.mandate_id is None
    assert result.agent_client_id is None
    assert result.principal_id is None
    assert result.offer_digest is None
    assert result.to_dict()["profile"] == "trusted_issuer"


def test_same_credential_with_untrusted_iss_rejected() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, iss="https://rogue-issuer.example"
    )
    _rejects(vector.presentation, "untrusted_issuer", **_routing(issuer_key))


def test_verifier_configured_only_for_oid4pay_refuses_ap2_credential() -> None:
    issuer_key, holder_key = _keys()
    as_key = make_mldsa_key("as-only-kid")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    # Without trusted_issuers only the OID4Pay profile applies: ML-DSA-65 only.
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "mandate algorithm whitelist",
        jwks={"keys": [as_key.public_jwk]},
        expected_issuer=DEFAULT_AS_ISSUER,
        expected_nonce=AP2_NONCE,
    )
    # With routing on and no trusted issuer listed, the iss is refused.
    _rejects(
        vector.presentation,
        "untrusted_issuer",
        jwks={"keys": [as_key.public_jwk]},
        expected_issuer=DEFAULT_AS_ISSUER,
        trusted_issuers=[],
        expected_nonce=AP2_NONCE,
    )


def test_cnf_jkt_and_cnf_jwk_that_disagree_rejected_agreeing_pair_accepted() -> None:
    issuer_key, holder_key = _keys()
    other_key = make_es256_signing_key("ap2-other-holder")
    conflicting = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        cnf={
            "jwk": public_members(holder_key.public_jwk),
            "jkt": jkt_thumbprint(other_key.public_jwk),
        },
    )
    _rejects(conflicting.presentation, "holder_binding_mismatch", **_routing(issuer_key))

    agreeing = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        cnf={
            "jwk": public_members(holder_key.public_jwk),
            "jkt": jkt_thumbprint(holder_key.public_jwk),
        },
    )
    result = verify_mandate(
        agreeing.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key),
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.cnf_jkt == jkt_thumbprint(holder_key.public_jwk)


def test_dc_and_vc_typ_both_accepted_any_other_typ_rejected() -> None:
    issuer_key, holder_key = _keys()
    legacy = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, typ="vc+sd-jwt")
    result = verify_mandate(legacy.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert result.profile == "trusted_issuer"
    plain = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, typ="JWT")
    _rejects(plain.presentation, "invalid_mandate_claims", "typ", **_routing(issuer_key))


def test_eddsa_credential_from_trusted_issuer_accepted() -> None:
    issuer_key = make_ed25519_signing_key("ap2-issuer-ed")
    holder_key = make_ed25519_signing_key("ap2-holder-ed")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    result = verify_mandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert result.profile == "trusted_issuer"


def test_jku_x5c_and_jwk_issuer_headers_are_never_used_for_the_key() -> None:
    issuer_key, holder_key = _keys()
    rogue = make_es256_signing_key("ap2-issuer-1")
    # The header names an attacker key three ways; the JWKS key still
    # verifies the genuine signature, and a rogue signature is refused.
    header = {
        "jku": "https://rogue-issuer.example/jwks.json",
        "x5c": [b64url_encode(secrets.token_bytes(700)).replace("-", "+").replace("_", "/")] * 4,
        "jwk": public_members(rogue.public_jwk),
    }
    genuine = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, extra_header=header)
    result = verify_mandate(genuine.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert result.profile == "trusted_issuer"
    forged = mint_ap2_presentation(issuer_key=rogue, holder_key=holder_key, extra_header=header)
    _rejects(
        forged.presentation,
        "invalid_mandate_signature",
        "signature failed verification",
        **_routing(issuer_key),
    )


# ---------------------------------------------------------------------------
# Algorithm whitelist
# ---------------------------------------------------------------------------


def test_alg_none_issuer_jwt_rejected() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    payload_segment = vector.issuer_jws.split(".")[1]
    unsigned = f"{b64_json({'alg': 'none', 'typ': 'dc+sd-jwt'})}.{payload_segment}."
    presentation = _represent(unsigned, vector.disclosures, holder_key)
    _rejects(
        presentation,
        "invalid_mandate_signature",
        "credential algorithm whitelist",
        **_routing(issuer_key),
    )


def test_hmac_issuer_jwt_rejected_including_public_key_as_secret() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    payload_segment = vector.issuer_jws.split(".")[1]
    secrets_to_try = [
        secrets.token_bytes(32),
        json.dumps(issuer_key.public_jwk).encode("utf-8"),
    ]
    for secret in secrets_to_try:
        signing_input = (
            f"{b64_json({'alg': 'HS256', 'typ': 'dc+sd-jwt', 'kid': issuer_key.kid})}"
            f".{payload_segment}"
        )
        mac = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
        presentation = _represent(
            f"{signing_input}.{b64url_encode(mac)}", vector.disclosures, holder_key
        )
        _rejects(
            presentation,
            "invalid_mandate_signature",
            "credential algorithm whitelist",
            **_routing(issuer_key),
        )


def _pem(private_key: Any) -> bytes:
    """PKCS#8 PEM of a ``cryptography`` private key: the one input every
    supported ``joserfc`` version imports."""

    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def test_rs256_issuer_jwt_rejected_even_when_jwks_lists_the_rsa_key() -> None:
    issuer_key, holder_key = _keys()
    rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_jwk = RSAKey.import_key(_pem(rsa_private)).as_dict(private=False)
    rsa_jwk.update({"kid": "ap2-rsa", "alg": "RS256"})
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    payload_segment = vector.issuer_jws.split(".")[1]
    # A real RS256 signature over the same payload by the listed RSA key.
    signing_input = f"{b64_json({'alg': 'RS256', 'typ': 'dc+sd-jwt', 'kid': 'ap2-rsa'})}.{payload_segment}"
    signature = rsa_private.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    presentation = _represent(
        f"{signing_input}.{b64url_encode(signature)}", vector.disclosures, holder_key
    )
    _rejects(
        presentation,
        "invalid_mandate_signature",
        "credential algorithm whitelist",
        trusted_issuers=[
            TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": [issuer_key.public_jwk, rsa_jwk]})
        ],
        expected_nonce=AP2_NONCE,
    )


def test_alg_none_and_hmac_kb_jwt_rejected() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    compact = without_kb(vector.issuer_jws, vector.disclosures)
    kb_payload = b64_json(
        {
            "iat": int(time.time()),
            "aud": DEFAULT_MERCHANT_AUDIENCE,
            "nonce": AP2_NONCE,
            "sd_hash": sha256_b64url(compact),
        }
    )
    none_kb = f"{b64_json({'alg': 'none', 'typ': 'kb+jwt'})}.{kb_payload}."
    _rejects(compact + none_kb, "kb_jwt_alg_rejected", **_routing(issuer_key))

    hmac_input = f"{b64_json({'alg': 'HS256', 'typ': 'kb+jwt'})}.{kb_payload}"
    mac = hmac.new(secrets.token_bytes(32), hmac_input.encode("ascii"), hashlib.sha256).digest()
    _rejects(
        f"{compact}{hmac_input}.{b64url_encode(mac)}",
        "kb_jwt_alg_rejected",
        **_routing(issuer_key),
    )


def test_trusted_issuer_narrowed_to_eddsa_refuses_es256() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "not configured for alg ES256",
        trusted_issuers=[_trusted(issuer_key, algorithms=["EdDSA"])],
        expected_nonce=AP2_NONCE,
    )


@pytest.mark.parametrize("alg", ["HS256", "RS256", "none"])
def test_trusted_issuer_config_cannot_widen_the_algorithm_list(alg: str) -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "issuer_config_invalid",
        "non-empty subset of EdDSA, ES256",
        trusted_issuers=[_trusted(issuer_key, algorithms=[alg])],
        expected_nonce=AP2_NONCE,
    )


# ---------------------------------------------------------------------------
# Issuer keys
# ---------------------------------------------------------------------------


def test_credential_signed_by_key_outside_issuer_jwks_rejected() -> None:
    issuer_key, holder_key = _keys()
    rogue = make_es256_signing_key(issuer_key.kid)
    vector = mint_ap2_presentation(issuer_key=rogue, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "signature failed verification",
        **_routing(issuer_key),
    )


def test_jwks_members_with_private_material_enc_use_or_other_alg_never_used() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    assert isinstance(issuer_key.raw_private, ec.EllipticCurvePrivateKey)
    private_jwk = ECKey.import_key(_pem(issuer_key.raw_private)).as_dict(private=True)
    private_jwk["kid"] = issuer_key.kid
    unusable = [
        private_jwk,
        {**issuer_key.public_jwk, "use": "enc"},
        {**issuer_key.public_jwk, "alg": "ES384"},
        {**issuer_key.public_jwk, "key_ops": ["encrypt"]},
    ]
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "no usable ES256 key",
        trusted_issuers=[TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": unusable})],
        expected_nonce=AP2_NONCE,
    )


def test_without_a_kid_every_usable_issuer_key_is_tried() -> None:
    issuer_key, holder_key = _keys()
    unrelated = make_es256_signing_key("ap2-issuer-old")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, omit_kid=True)
    result = verify_mandate(
        vector.presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        trusted_issuers=[
            TrustedIssuer(
                issuer=AP2_ISSUER,
                jwks={"keys": [unrelated.public_jwk, issuer_key.public_jwk]},
            )
        ],
        expected_nonce=AP2_NONCE,
    )
    assert result.profile == "trusted_issuer"


def test_issuer_jwt_carrying_the_b64_header_rejected() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, extra_header={"b64": True}
    )
    _rejects(vector.presentation, "invalid_mandate_format", **_routing(issuer_key))


@pytest.mark.parametrize("crit", [["exp"], ["kid"], ["b64"]])
def test_issuer_jwt_carrying_critical_header_parameters_rejected(crit: list[str]) -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, extra_header={"crit": crit, "exp": 1}
    )
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "critical header",
        **_routing(issuer_key),
    )


def test_malformed_issuer_key_is_skipped_not_fatal() -> None:
    issuer_key = make_ed25519_signing_key("ap2-issuer-ed")
    holder_key = make_ed25519_signing_key("ap2-holder-ed")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    short = {**issuer_key.public_jwk, "x": b64url_encode(b"\x01" * 31)}
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "signature failed verification",
        trusted_issuers=[TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": [short]})],
        expected_nonce=AP2_NONCE,
    )


def test_jwks_url_is_cached_and_refreshed_once_on_kid_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    issuer_key, holder_key = _keys()
    served: dict[str, Any] = {"keys": [issuer_key.public_jwk]}
    calls = {"count": 0}

    def fake_get(url: str, **_: Any) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json=served)

    patch_jwks_http(monkeypatch, fake_get)
    jwks_cache = JWKSCache()
    options: dict[str, Any] = {
        "trusted_issuers": [
            TrustedIssuer(
                issuer=AP2_ISSUER,
                jwks_url="https://credentials.payments-issuer.example/jwks.json",
            )
        ],
        "jwks_cache": jwks_cache,
        "expected_nonce": AP2_NONCE,
    }
    for _ in range(2):
        vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
        result = verify_mandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, **options)
        assert result.profile == "trusted_issuer"
    assert calls["count"] == 1

    rotated = make_es256_signing_key("ap2-issuer-2")
    served["keys"] = [issuer_key.public_jwk, rotated.public_jwk]
    vector = mint_ap2_presentation(issuer_key=rotated, holder_key=holder_key)
    result = verify_mandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, **options)
    assert result.profile == "trusted_issuer"
    assert calls["count"] == 2


# ---------------------------------------------------------------------------
# Key binding JWT
# ---------------------------------------------------------------------------


def test_kb_jwt_signed_by_another_key_rejected() -> None:
    issuer_key, holder_key = _keys()
    other = make_es256_signing_key("ap2-other")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, kb_key=other)
    _rejects(vector.presentation, "kb_jwt_signature_invalid", **_routing(issuer_key))


def test_kb_jwt_header_jwk_must_be_the_bound_holder_key() -> None:
    issuer_key, holder_key = _keys()
    other = make_es256_signing_key("ap2-other")
    foreign = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        kb_key=other,
        kb_header_jwk=public_members(other.public_jwk),
    )
    _rejects(foreign.presentation, "kb_jwt_jkt_mismatch", **_routing(issuer_key))

    own = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        kb_header_jwk=public_members(holder_key.public_jwk),
    )
    result = verify_mandate(own.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert result.profile == "trusted_issuer"


def test_kb_jwt_aud_nonce_and_sd_hash_enforced() -> None:
    issuer_key, holder_key = _keys()
    wrong_aud = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, kb_aud="https://other.example.com"
    )
    _rejects(wrong_aud.presentation, "kb_jwt_aud_mismatch", **_routing(issuer_key))

    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "kb_jwt_nonce_mismatch",
        **_routing(issuer_key, expected_nonce="fresh-nonce-for-this-presentation"),
    )

    # Dropping a disclosure after the KB-JWT was minted breaks sd_hash.
    trimmed = without_kb(vector.issuer_jws, vector.disclosures[1:]) + vector.kb_jwt
    _rejects(trimmed, "kb_jwt_sd_hash_mismatch", **_routing(issuer_key))


# ---------------------------------------------------------------------------
# Claims
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "overrides", "fragment"),
    [
        ("expired", {"extra_claims": {"exp": int(time.time()) - 10}}, "has expired"),
        ("exp missing", {"omit_claims": ("exp",)}, "exp missing"),
        ("iat missing", {"omit_claims": ("iat",)}, "iat missing"),
        ("nbf in the future", {"extra_claims": {"nbf": int(time.time()) + 3600}}, "not yet valid"),
        ("vct missing", {"omit_claims": ("vct",)}, "vct missing"),
        ("cnf missing", {"omit_claims": ("cnf",)}, "cnf missing"),
        ("unsupported _sd_alg", {"extra_claims": {"_sd_alg": "sha-512"}}, "_sd_alg"),
        ("OID4Pay mandate vct", {"vct": DEFAULT_VCT}, "OID4Pay mandate type"),
        (
            "malformed amount",
            {"disclosed": {**AP2_DEFAULT_DISCLOSED, "amount_minor": "4200"}},
            "amount_minor must be",
        ),
        (
            "boolean amount",
            {"disclosed": {**AP2_DEFAULT_DISCLOSED, "amount_minor": True}},
            "amount_minor must be",
        ),
        (
            "malformed currency",
            {"disclosed": {**AP2_DEFAULT_DISCLOSED, "currency": "eur"}},
            "currency must be",
        ),
    ],
)
def test_trusted_issuer_claim_violations_rejected(
    label: str, overrides: dict[str, Any], fragment: str
) -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, **overrides)
    _rejects(vector.presentation, "invalid_mandate_claims", fragment, **_routing(issuer_key))


def test_credential_aud_when_present_must_name_the_merchant() -> None:
    issuer_key, holder_key = _keys()
    elsewhere = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        extra_claims={"aud": "https://other.example.com"},
    )
    _rejects(elsewhere.presentation, "audience_mismatch", **_routing(issuer_key))

    here = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        extra_claims={"aud": ["https://other.example.com", DEFAULT_MERCHANT_AUDIENCE]},
    )
    result = verify_mandate(here.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert result.audience_resolved == DEFAULT_MERCHANT_AUDIENCE


def test_per_issuer_vct_pin_enforced() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "invalid_mandate_claims",
        "is not accepted from issuer",
        trusted_issuers=[_trusted(issuer_key, vct=["mandate.cart.1"])],
        expected_nonce=AP2_NONCE,
    )
    result = verify_mandate(
        vector.presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        trusted_issuers=[_trusted(issuer_key, vct=AP2_VCT)],
        expected_nonce=AP2_NONCE,
    )
    assert result.vct == AP2_VCT


def test_sub_is_returned_when_the_credential_carries_it() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        extra_claims={"sub": "principal-at-issuer"},
    )
    result = verify_mandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert result.principal_id == "principal-at-issuer"


def test_pinned_amount_currency_and_payee_accepted_when_equal() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    result = verify_mandate(
        vector.presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        **_routing(
            issuer_key,
            expected_amount_minor=4200,
            expected_currency="EUR",
            expected_payee=PAYEE,
        ),
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.amount_minor == 4200


@pytest.mark.parametrize(
    ("pins", "disclosed", "code"),
    [
        ({"expected_amount_minor": 4300}, AP2_DEFAULT_DISCLOSED, "amount_mismatch"),
        ({"expected_currency": "USD"}, AP2_DEFAULT_DISCLOSED, "currency_mismatch"),
        ({"expected_payee": "https://other.example.com"}, AP2_DEFAULT_DISCLOSED, "payee_mismatch"),
        ({"expected_amount_minor": 4200}, {"currency": "EUR", "merchant": PAYEE}, "amount_mismatch"),
    ],
)
def test_pinned_transaction_value_that_differs_rejected(
    pins: dict[str, Any], disclosed: dict[str, Any], code: str
) -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, disclosed=disclosed)
    _rejects(vector.presentation, code, **_routing(issuer_key, **pins))


# ---------------------------------------------------------------------------
# The OID4Pay profile is not loosened
# ---------------------------------------------------------------------------


def test_oid4pay_mandates_still_verify_under_oid4ac_profile_next_to_trusted_issuer() -> None:
    issuer_key, _ = _keys()
    as_key = make_mldsa_key("as-routing-kid")
    as_holder = make_mldsa_key()
    presentation, _claims, mandate_id = build_presentation(
        as_key=as_key, holder_key=as_holder, nonce=AP2_NONCE, typ="dc+sd-jwt"
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks={"keys": [as_key.public_jwk]},
        expected_issuer=DEFAULT_AS_ISSUER,
        trusted_issuers=[_trusted(issuer_key)],
        expected_nonce=AP2_NONCE,
    )
    assert isinstance(result, VerifiedMandate)
    assert result.profile == "oid4ac"
    assert result.mandate_id == mandate_id


def test_es256_credential_claiming_the_oid4pay_issuer_rejected() -> None:
    issuer_key, holder_key = _keys()
    as_key = make_mldsa_key("as-routing-kid")
    vector = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, iss=DEFAULT_AS_ISSUER, vct=DEFAULT_VCT
    )
    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "mandate algorithm whitelist",
        jwks={"keys": [as_key.public_jwk]},
        expected_issuer=DEFAULT_AS_ISSUER,
        trusted_issuers=[_trusted(issuer_key)],
        expected_nonce=AP2_NONCE,
    )


def test_oid4ac_claim_requirements_still_apply_to_oid4pay_mandates() -> None:
    issuer_key, _ = _keys()
    as_key = make_mldsa_key("as-routing-kid")
    as_holder = make_mldsa_key()
    compact, _claims, _, _ = issue_mandate_fixture(
        as_key=as_key, holder_key=as_holder, oid4ac_version="0.9"
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce=AP2_NONCE,
        holder_key=as_holder,
    )
    _rejects(
        compact + kb,
        "invalid_mandate_claims",
        "oid4ac_version",
        jwks={"keys": [as_key.public_jwk]},
        expected_issuer=DEFAULT_AS_ISSUER,
        trusted_issuers=[_trusted(issuer_key)],
        expected_nonce=AP2_NONCE,
    )


@pytest.mark.parametrize(
    "classical_as",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["EdDSA", "ES256"],
)
def test_classically_signed_oid4pay_mandate_refused_even_with_routing_on(classical_as) -> None:
    """An OID4Pay mandate (``vc+sd-jwt``, ``cnf.jkt``, the AS
    ``iss``) signed with EdDSA or ES256 is refused under routing too:
    the routed whitelist admits those algorithms for trusted issuers
    only, never for the OID4Pay issuer."""

    issuer_key, _ = _keys()
    as_key = classical_as("as-routing-kid")
    presentation, _claims, _ = build_presentation(
        as_key=as_key, holder_key=make_mldsa_key(), nonce=AP2_NONCE
    )
    _rejects(
        presentation,
        "invalid_mandate_signature",
        "mandate algorithm whitelist",
        jwks={"keys": [as_key.public_jwk]},
        expected_issuer=DEFAULT_AS_ISSUER,
        trusted_issuers=[_trusted(issuer_key)],
        expected_nonce=AP2_NONCE,
    )


def test_mldsa_credential_from_trusted_issuer_accepted() -> None:
    """The external row includes ML-DSA-65: a trusted issuer that signs
    with it, and a holder bound through an AKP ``cnf.jwk``, verify."""

    issuer_key = make_mldsa_key("ap2-issuer-pq")
    holder_key = make_mldsa_key("ap2-holder-pq")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    result = verify_mandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key))
    assert isinstance(result, VerifiedTrustedCredential)
    assert result.cnf_jkt == jkt_thumbprint(holder_key.public_jwk)

    with_header_jwk = mint_ap2_presentation(
        issuer_key=issuer_key,
        holder_key=holder_key,
        kb_header_jwk=public_members(holder_key.public_jwk),
    )
    result = verify_mandate(
        with_header_jwk.presentation, DEFAULT_MERCHANT_AUDIENCE, **_routing(issuer_key),
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.profile == "trusted_issuer"

    _rejects(
        vector.presentation,
        "invalid_mandate_signature",
        "not configured for alg ML-DSA-65",
        trusted_issuers=[_trusted(issuer_key, algorithms=["ES256"])],
        expected_nonce=AP2_NONCE,
    )


def test_malformed_ed25519_holder_key_is_an_import_error_not_a_crash() -> None:
    issuer_key = make_ed25519_signing_key("ap2-issuer-ed")
    holder_key = make_ed25519_signing_key("ap2-holder-ed")
    bad = dict(public_members(holder_key.public_jwk))
    bad["x"] = b64url_encode(b"\x01" * 31)
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key, cnf={"jwk": bad})
    _rejects(vector.presentation, "kb_jwt_jwk_import_failed", **_routing(issuer_key))


@pytest.mark.parametrize(
    ("label", "extra", "variant", "fragment"),
    [
        (
            "the OID4Pay issuer listed as trusted",
            {"expected_issuer": AP2_ISSUER, "jwks": {"keys": []}},
            None,
            "is the OID4Pay issuer",
        ),
        ("a duplicate issuer", {}, "duplicate", "listed twice"),
        ("both jwks and jwks_url", {}, "both", "exactly one of jwks and jwks_url"),
        ("an http jwks_url", {}, "http", "must use https"),
        ("a jwks_url that is not a URL", {}, "not-a-url", "is not a valid URL"),
        ("a jwks that is not a key set", {}, "bad-jwks", "jwks must be"),
        ("an empty vct list", {}, "empty-vct", "vct must be"),
        ("a dict instead of a TrustedIssuer", {}, "dict", "must be a TrustedIssuer"),
    ],
)
def test_issuer_config_invalid(
    label: str, extra: dict[str, Any], variant: str | None, fragment: str
) -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    entries: list[Any] = [_trusted(issuer_key)]
    if variant == "duplicate":
        entries = [_trusted(issuer_key), _trusted(issuer_key)]
    elif variant == "both":
        entries = [
            _trusted(issuer_key, jwks_url="https://credentials.payments-issuer.example/jwks.json")
        ]
    elif variant == "http":
        entries = [
            TrustedIssuer(
                issuer=AP2_ISSUER,
                jwks_url="http://credentials.payments-issuer.example/jwks.json",
            )
        ]
    elif variant == "not-a-url":
        entries = [TrustedIssuer(issuer=AP2_ISSUER, jwks_url="jwks.json")]
    elif variant == "bad-jwks":
        entries = [TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": "none"})]
    elif variant == "empty-vct":
        entries = [_trusted(issuer_key, vct=[])]
    elif variant == "dict":
        entries = [{"issuer": AP2_ISSUER, "jwks": {"keys": [issuer_key.public_jwk]}}]
    _rejects(
        vector.presentation,
        "issuer_config_invalid",
        fragment,
        trusted_issuers=entries,
        expected_nonce=AP2_NONCE,
        **extra,
    )


def test_as_jwks_with_trusted_issuers_needs_expected_issuer() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    for extra in ({"jwks": {"keys": []}}, {"jwks_url": "https://as.oid4pay.com/jwks.json"}):
        _rejects(
            vector.presentation,
            "invalid_options",
            "expected_issuer is required",
            trusted_issuers=[_trusted(issuer_key)],
            expected_nonce=AP2_NONCE,
            **extra,
        )


def test_an_empty_trusted_issuer_list_is_not_an_issuer_pin() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "invalid_options",
        "expected_issuer is required",
        trusted_issuers=[],
        expected_nonce=AP2_NONCE,
    )
    _rejects(
        vector.presentation,
        "invalid_options",
        "expected_issuer is required",
        jwks={"keys": []},
        trusted_issuers=[],
        expected_nonce=AP2_NONCE,
    )


def test_a_loopback_http_jwks_url_is_a_valid_issuer_url() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    with pytest.raises(MandateVerifyError) as info:
        verify_mandate(
            vector.presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            trusted_issuers=[
                TrustedIssuer(issuer=AP2_ISSUER, jwks_url="http://127.0.0.1:1/jwks.json")
            ],
            expected_nonce=AP2_NONCE,
        )
    assert info.value.code == "jwks_fetch_failed"


def test_routing_with_nothing_configured_reports_jwks_missing() -> None:
    issuer_key, holder_key = _keys()
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    _rejects(
        vector.presentation,
        "jwks_missing",
        trusted_issuers=[],
        expected_issuer=DEFAULT_AS_ISSUER,
        expected_nonce=AP2_NONCE,
    )


# ---------------------------------------------------------------------------
# RFC 7638 thumbprint known answers
# ---------------------------------------------------------------------------

# Published vectors: RFC 8037 appendix A.3 (Ed25519) and the RFC 9449
# section 6.1 example DPoP key (P-256).
ED25519_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
}
ED25519_JKT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
P256_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
    "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
}
P256_JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"


def test_published_thumbprints_reproduce() -> None:
    assert jkt_thumbprint(ED25519_JWK) == ED25519_JKT
    assert jkt_thumbprint(P256_JWK) == P256_JKT


def test_cnf_jwk_agrees_with_its_published_jkt_and_a_changed_jkt_does_not() -> None:
    issuer_key, holder_key = _keys()
    # The binding agrees, so verification reaches the KB-JWT, which the
    # test holder cannot sign for the published key.
    agreeing = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, cnf={"jwk": P256_JWK, "jkt": P256_JKT}
    )
    _rejects(agreeing.presentation, "kb_jwt_signature_invalid", **_routing(issuer_key))

    changed = P256_JKT[:-1] + ("J" if P256_JKT.endswith("I") else "I")
    conflicting = mint_ap2_presentation(
        issuer_key=issuer_key, holder_key=holder_key, cnf={"jwk": P256_JWK, "jkt": changed}
    )
    _rejects(conflicting.presentation, "holder_binding_mismatch", **_routing(issuer_key))
