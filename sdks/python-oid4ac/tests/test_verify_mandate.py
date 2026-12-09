"""Tests for ``oid4pay_oid4ac.verify_mandate``.

Covers the verification checks that are independent of any
server-side nonce or offer store. The fixtures in ``conftest.py``
mint a fresh SD-JWT VC + KB-JWT per test so each failure mode is
isolated. Mandates and KB-JWTs are signed with ML-DSA-65, the only
algorithm OID4AC accepts; the refusal tests at the end forge EdDSA and
ES256 artefacts with real signatures so a refusal can only come from
the algorithm gate.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from oid4pay_oid4ac import MandateVerifyError, TrustedIssuer, verify_mandate
from oid4pay_oid4ac._jwk import b64url_decode, b64url_encode, jkt_thumbprint
from oid4pay_oid4ac.mandate import DEFAULT_IAT_TOLERANCE_SECONDS

from tests.conftest import (
    patch_jwks_http,
    AP2_ISSUER,
    DEFAULT_AGENT_CLIENT_ID,
    DEFAULT_AS_ISSUER,
    DEFAULT_MERCHANT_AUDIENCE,
    DEFAULT_PRINCIPAL_ID,
    SigningKey,
    b64_json,
    build_presentation,
    issue_mandate_fixture,
    issuer_header,
    make_ed25519_signing_key,
    make_es256_signing_key,
    make_mldsa_key,
    mint_kb_jwt,
    public_members,
    rfc7638_thumbprint,
    sign_jwt,
)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_verify_mandate_happy_path(as_signing_key, as_jwks, holder_key, offer_digest):
    nonce = b64url_encode(b"\x42" * 16)
    presentation, _claims, mandate_id = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=offer_digest,
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_issuer=DEFAULT_AS_ISSUER,
        expected_nonce=nonce,
        expected_offer_digest=offer_digest,
    )
    assert result.mandate_id == mandate_id
    assert result.agent_client_id == DEFAULT_AGENT_CLIENT_ID
    assert result.principal_id == DEFAULT_PRINCIPAL_ID
    assert result.audience_resolved == DEFAULT_MERCHANT_AUDIENCE
    assert result.offer_digest == offer_digest
    assert result.amount_minor == 2599
    assert result.currency == "EUR"
    assert result.merchant == "https://shop.example.com"
    assert isinstance(result.line_items, list) and len(result.line_items) == 1
    assert result.line_items[0]["qty"] == 1
    assert result.verified_at.endswith("Z")
    # The dict shape carries every documented field.
    body = result.to_dict()
    assert set(body.keys()) >= {
        "mandate_id",
        "agent_client_id",
        "principal_id",
        "amount_minor",
        "currency",
        "merchant",
        "line_items",
        "cnf_jkt",
        "audience_resolved",
        "offer_digest",
        "verified_at",
        "profile",
        "issuer",
        "vct",
    }
    assert result.profile == "oid4ac"
    assert result.issuer == DEFAULT_AS_ISSUER
    assert result.cnf_jkt == jkt_thumbprint(holder_key.public_jwk)


def test_verify_mandate_happy_path_without_offer_digest_when_not_pinned(
    as_signing_key, as_jwks, holder_key
):
    """When the caller does not pin ``expected_offer_digest``, the SDK
    accepts a mandate that omits the disclosure (the disclosure is
    optional in the SD-JWT VC; the merchant decides whether to require
    it via the dispute trail)."""

    nonce = b64url_encode(b"\x05" * 16)
    presentation, _claims, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=None,
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_nonce=nonce,
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.offer_digest is None


# ---------------------------------------------------------------------------
# Tampered issuer JWT rejected
# ---------------------------------------------------------------------------


def test_verify_mandate_tampered_issuer_jwt_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """Flip a byte inside the issuer JWT's payload segment so the
    signature no longer verifies."""

    nonce = b64url_encode(b"\x99" * 16)
    presentation, _claims, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=offer_digest,
    )

    # Modify a single byte in the issuer JWT's payload segment. The
    # base64url alphabet contains '-' so the swap stays inside the
    # alphabet.
    issuer_jwt, _, rest = presentation.partition("~")
    header_b64, payload_b64, sig_b64 = issuer_jwt.split(".")
    payload_bytes = bytearray(payload_b64.encode("ascii"))
    # Flip a meaningful byte: turn the first 'A' or first base64url
    # character into a different valid one.
    swap_table = {ord("A"): ord("B"), ord("B"): ord("A"), ord("e"): ord("f"), ord("f"): ord("e")}
    for idx, ch in enumerate(payload_bytes):
        if ch in swap_table:
            payload_bytes[idx] = swap_table[ch]
            break
    tampered_payload = payload_bytes.decode("ascii")
    tampered = f"{header_b64}.{tampered_payload}.{sig_b64}~{rest}"

    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            tampered,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    # The verifier rejects either at the signature-check layer or the
    # claim-validation layer depending on whether the flipped byte
    # made the base64 invalid. Both are acceptable; the contract is
    # "tampered presentation rejected".
    assert exc_info.value.code in {
        "invalid_mandate_signature",
        "invalid_mandate_claims",
        "invalid_mandate_format",
    }


def test_verify_mandate_signed_by_wrong_key_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate signed by a key not in the AS JWKS is refused."""

    foreign_as = make_mldsa_key(kid="foreign-as")
    nonce = b64url_encode(b"\x77" * 16)
    presentation, _claims, _ = build_presentation(
        as_key=foreign_as,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=offer_digest,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_signature"


def test_verify_mandate_alg_none_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A hand-built ``alg=none`` JWT is refused at the header-alg
    check (the algorithm whitelist)."""

    nonce = b64url_encode(b"\x33" * 16)
    presentation, _claims, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=offer_digest,
    )
    issuer_jwt, _, rest = presentation.partition("~")
    _header_b64, payload_b64, _sig_b64 = issuer_jwt.split(".")
    none_header = b64url_encode(
        json.dumps({"alg": "none", "typ": "vc+sd-jwt"}).encode()
    )
    # Per RFC 7515 alg=none has empty signature; we leave a single byte
    # so the 3-part split still works.
    forged = f"{none_header}.{payload_b64}.x~{rest}"
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            forged,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_signature"


# ---------------------------------------------------------------------------
# Audience mismatch rejected
# ---------------------------------------------------------------------------


def test_verify_mandate_audience_mismatch_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate issued for shop.example.com is rejected when the
    merchant verifier passes store.example.com as its
    audience."""

    nonce = b64url_encode(b"\x11" * 16)
    presentation, _, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        merchant_audience="https://shop.example.com",
        offer_digest=offer_digest,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            "https://store.example.com",
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "audience_mismatch"


def test_verify_mandate_multi_audience_match_accepted(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A multi-audience mandate ``aud=[a, b]`` accepts either entry
    on verification (audience binding)."""

    # The fixture only supports a single string audience; mint the
    # mandate manually with a list aud to exercise the array branch.
    from tests.conftest import issue_mandate_fixture, mint_kb_jwt

    nonce = b64url_encode(b"\x22" * 16)
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
        merchant_audience=[
            "https://shop.example.com",
            "https://store.example.com",
        ],
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud="https://store.example.com",
        nonce=nonce,
        holder_key=holder_key,
    )
    presentation = compact + kb
    result = verify_mandate(
        presentation,
        "https://store.example.com",
        jwks=as_jwks,
        expected_nonce=nonce,
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.audience_resolved == "https://store.example.com"


# ---------------------------------------------------------------------------
# KB-JWT replay rejected
# ---------------------------------------------------------------------------


def test_verify_mandate_kb_jwt_replay_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """The verifier refuses a presentation whose KB-JWT carries a
    nonce different from the one the merchant pinned for this
    presentation.

    Replay scenario: the merchant minted nonce ``N1`` for the agent's
    pre-flight, but the attacker presents a KB-JWT signed against an
    older nonce ``N0`` (which the attacker captured from a previous
    transaction). The verifier MUST refuse because ``expected_nonce``
    is the merchant's anti-replay anchor for this presentation.
    """

    old_nonce = b64url_encode(b"\x00" * 16)
    fresh_nonce = b64url_encode(b"\xff" * 16)
    presentation, _, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=old_nonce,  # KB-JWT signed against the OLD nonce.
        offer_digest=offer_digest,
    )
    # The merchant pinned the FRESH nonce for this presentation. The
    # replayed KB-JWT must fail.
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=fresh_nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "kb_jwt_nonce_mismatch"


def test_verify_mandate_kb_jwt_jkt_mismatch_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """An attacker presenting a KB-JWT signed by a different key
    (not the one bound in ``cnf.jkt``) fails the jkt-mismatch
    check."""

    foreign_holder = make_mldsa_key()
    nonce = b64url_encode(b"\xab" * 16)
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    # Attacker swaps the KB-JWT for one signed by a foreign key.
    forged_kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce=nonce,
        holder_key=foreign_holder,
    )
    forged_presentation = compact + forged_kb
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            forged_presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "kb_jwt_jkt_mismatch"


def test_verify_mandate_expired_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """An expired mandate is refused at the canonical-claims layer."""

    nonce = b64url_encode(b"\x55" * 16)
    past = int(time.time()) - 1000
    presentation, _, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=offer_digest,
        issued_at=past,
        expires_at=past + 60,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"


def test_verify_mandate_offer_digest_mismatch_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """The merchant pinned offer_digest ``D1``; the mandate carries
    ``D2``. Refused."""

    nonce = b64url_encode(b"\x70" * 16)
    presentation, _, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest="OTHER-DIGEST-VALUE",
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_offer_digest=offer_digest,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "offer_digest_mismatch"


def test_verify_mandate_constant_time_nonce_compare(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """The KB-JWT nonce compare uses ``hmac.compare_digest`` so both
    same-length and different-length wrong nonces surface as
    ``kb_jwt_nonce_mismatch`` rather than crashing inside the
    constant-time primitive.
    """

    # Same-length wrong nonce.
    same_len_presentation, _, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce="aaaaaaaaaaaaaaaa",
        offer_digest=offer_digest,
    )
    with pytest.raises(MandateVerifyError) as exc_a:
        verify_mandate(
            same_len_presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="bbbbbbbbbbbbbbbb",
            expected_offer_digest=offer_digest,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_a.value.code == "kb_jwt_nonce_mismatch"

    # Different-length wrong nonce.
    diff_len_presentation, _, _ = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce="short",
        offer_digest=offer_digest,
    )
    with pytest.raises(MandateVerifyError) as exc_b:
        verify_mandate(
            diff_len_presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="much-longer-expected-nonce-value",
            expected_offer_digest=offer_digest,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_b.value.code == "kb_jwt_nonce_mismatch"


# ---------------------------------------------------------------------------
# RFC 7519 sec 4.1.5 "nbf" enforcement
# ---------------------------------------------------------------------------
#
# The conftest mints every mandate with ``nbf = now`` (see
# ``issue_mandate_fixture``), so the existing tests trivially pass
# through the check. These four tests cover the security envelope:
# future-dated rejected, past accepted, absent accepted (back-compat
# for issuers that omit the optional claim), and the leeway-window
# contract.
#
# Tactic: mint via ``issue_mandate_fixture``, mutate (or delete) the
# inner JWS payload's ``nbf``, re-encode the issuer JWS with the
# signing key, then reassemble the compact SD-JWT VC + a freshly
# minted KB-JWT. This reuses the JWS-payload-mutation pattern already
# used in the tampered-issuer and ``alg=none`` tests rather than
# widening the fixture API.


def _rebuild_presentation_with_payload(
    *,
    as_signing_key,
    holder_key,
    payload: dict[str, Any],
    disclosure_map: dict[str, str],
    nonce: str,
    merchant_audience: str = DEFAULT_MERCHANT_AUDIENCE,
) -> str:
    """Re-sign the issuer JWS with the supplied (mutated) payload and
    return a fresh KB-JWT-bearing presentation.

    The disclosure salts inside ``disclosure_map`` are byte-identical
    to the ones whose digests are already inside ``payload['_sd']`` and
    inside the ``line_items`` placeholders, so the unfolded view stays
    consistent."""

    issuer_jws = sign_jwt(issuer_header(as_signing_key), payload, as_signing_key)
    compact = issuer_jws + "~"
    for d in disclosure_map.values():
        compact += d + "~"
    kb_jwt = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=merchant_audience,
        nonce=nonce,
        holder_key=holder_key,
    )
    return compact + kb_jwt


def test_mandate_with_future_nbf_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate whose ``nbf`` is far beyond ``now + tolerance`` is
    refused at the canonical-claims layer (RFC 7519 sec 4.1.5)."""

    nonce = b64url_encode(b"\xa1" * 16)
    _, payload, disclosure_map, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    payload["nbf"] = int(time.time()) + 3600
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"
    assert "not yet valid" in exc_info.value.message


def test_mandate_with_past_nbf_accepted(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate whose ``nbf`` is in the past verifies normally."""

    nonce = b64url_encode(b"\xa2" * 16)
    _, payload, disclosure_map, mandate_id = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    payload["nbf"] = int(time.time()) - 60
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_nonce=nonce,
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.mandate_id == mandate_id


def test_mandate_without_nbf_accepted(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate that omits ``nbf`` entirely still verifies
    (back-compat: RFC 7519 sec 4.1.5 specifies the claim as optional;
    the AS today stamps ``nbf`` but legacy or external issuers MAY
    omit it)."""

    nonce = b64url_encode(b"\xa3" * 16)
    _, payload, disclosure_map, mandate_id = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    payload.pop("nbf", None)
    assert "nbf" not in payload
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_nonce=nonce,
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.mandate_id == mandate_id


def test_mandate_nbf_within_tolerance_accepted(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate whose ``nbf`` falls inside the
    ``iat_tolerance_seconds`` leeway window is accepted; the verifier
    MUST be lenient enough that legitimate clock skew does not break
    valid mandates."""

    nonce = b64url_encode(b"\xa4" * 16)
    _, payload, disclosure_map, mandate_id = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    payload["nbf"] = int(time.time()) + (DEFAULT_IAT_TOLERANCE_SECONDS // 2)
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_nonce=nonce,
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.mandate_id == mandate_id


# ---------------------------------------------------------------------------
# nbf boundary hardening
# ---------------------------------------------------------------------------
#
# Three follow-on tests pin the nbf comparison-boundary behavior:
#
# 1. The strict ``>`` comparison MUST accept ``nbf == now + tolerance``
#    exactly. A ``>=`` misread would land here and the test would fail.
#    The leeway window is half-open: the boundary value itself is accepted.
# 2. The strict ``>`` comparison MUST reject ``nbf == now + tolerance
#    + 1`` (one second past the leeway window). This is the lowest
#    rejected value and confirms the boundary is closed on the right.
# 3. ``isinstance(nbf, int) and not isinstance(nbf, bool)`` rejects
#    ``nbf=True``. Python's ``bool`` is a subclass of ``int`` so a
#    naive ``isinstance(nbf, int)`` admits ``True`` (which then
#    compares as ``1 > now + tolerance``, always False, silently
#    accepted). The explicit guard rejects a Boolean masquerading as a
#    NumericDate.
#
# All three reuse the JWS-payload-mutation tactic to keep the test
# closely scoped to the code path without widening the fixture API.


def test_mandate_nbf_at_exact_tolerance_boundary_accepted(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """``nbf == now + tolerance`` exactly: the strict ``>`` comparison
    in the verifier means this MUST be accepted. Boundary pin so a
    future ``>`` vs ``>=`` regression is caught at the
    most-failure-prone edge of the leeway window."""

    nonce = b64url_encode(b"\xa5" * 16)
    _, payload, disclosure_map, mandate_id = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    # Pin "now" once and re-use it to construct nbf so the assertion
    # is not racing the real wall clock. The verifier reads its own
    # ``now`` from ``datetime.now(timezone.utc).timestamp()`` so this
    # value MAY be a few sub-seconds behind by the time the verifier
    # sees it; that bias goes in the safe direction (the verifier's
    # ``now`` is greater than or equal to the fixture's ``now``, so
    # ``nbf <= verifier_now + tolerance`` still holds at the boundary).
    fixture_now = int(time.time())
    payload["nbf"] = fixture_now + DEFAULT_IAT_TOLERANCE_SECONDS
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_nonce=nonce,
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.mandate_id == mandate_id


def test_mandate_nbf_one_second_past_tolerance_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """``nbf == now + tolerance + 1``: the lowest value the verifier
    MUST refuse. Pair with the boundary-accepted test above so the
    closed-on-the-right interval is pinned."""

    nonce = b64url_encode(b"\xa6" * 16)
    _, payload, disclosure_map, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    # Add an extra +2 seconds of buffer so a sub-second wall-clock
    # advance between fixture-now and verifier-now cannot flip the
    # comparison back into the accepted half-open interval. The check
    # we want to enforce is "one second past the boundary IS rejected";
    # widening the gap to +2 makes the test deterministic across
    # noisy schedulers.
    fixture_now = int(time.time())
    payload["nbf"] = fixture_now + DEFAULT_IAT_TOLERANCE_SECONDS + 2
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"
    assert "not yet valid" in exc_info.value.message


def test_mandate_nbf_as_bool_rejected(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    """A mandate with ``nbf=True`` (JSON Boolean coerced into Python
    ``bool``) MUST be rejected. Python's ``bool`` is an ``int``
    subclass so the type guard needs the explicit
    ``not isinstance(nbf, bool)`` clause; without it the verifier
    would compare ``1 > now + tolerance`` (always False) and silently
    accept the mandate. RFC 7519 section 2 + RFC 8259 section 6
    specify temporal claims as JSON Numbers; ``true`` is a Boolean and
    is not a Number, so it is refused."""

    nonce = b64url_encode(b"\xa7" * 16)
    _, payload, disclosure_map, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        offer_digest=offer_digest,
    )
    payload["nbf"] = True
    presentation = _rebuild_presentation_with_payload(
        as_signing_key=as_signing_key,
        holder_key=holder_key,
        payload=payload,
        disclosure_map=disclosure_map,
        nonce=nonce,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"
    assert "nbf" in exc_info.value.message



# ---------------------------------------------------------------------------
# Media-type transition: the SD-JWT VC media type moved from
# ``vc+sd-jwt`` to ``dc+sd-jwt``. An OID4Pay mandate carrying the new
# ``typ`` verifies exactly like the old one; any other ``typ`` is still
# refused.
# ---------------------------------------------------------------------------


def test_dc_sd_jwt_variant_of_an_oid4pay_mandate_accepted(
    as_signing_key, as_jwks, holder_key, offer_digest
):
    nonce = "dc-sd-jwt-nonce"
    presentation, _claims, mandate_id = build_presentation(
        as_key=as_signing_key,
        holder_key=holder_key,
        nonce=nonce,
        offer_digest=offer_digest,
        typ="dc+sd-jwt",
    )
    header = json.loads(b64url_decode(presentation.split(".")[0]))
    assert header["typ"] == "dc+sd-jwt"
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_issuer=DEFAULT_AS_ISSUER,
        expected_nonce=nonce,
        expected_offer_digest=offer_digest,
    )
    assert result.mandate_id == mandate_id
    assert result.profile == "oid4ac"
    assert result.agent_client_id == DEFAULT_AGENT_CLIENT_ID


def test_issuer_jwt_typ_outside_dc_and_vc_sd_jwt_rejected(
    as_signing_key, as_jwks, holder_key
):
    presentation, _, _ = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="typ-nonce", typ="JWT"
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_nonce="typ-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"


# ---------------------------------------------------------------------------
# The holder key, like the mandate, is ML-DSA-65. An EdDSA or ES256
# KB-JWT is refused at the algorithm gate, and an OKP or EC key in the
# KB-JWT header is refused before it is used. Each refusal also runs
# with trusted-issuer routing on: the trusted-issuer path accepts
# classical holder keys, and an AS-issued mandate must never reach it.
# ---------------------------------------------------------------------------


def _routing_options(mode: str) -> dict[str, Any]:
    if mode == "as-only":
        return {"expected_issuer": DEFAULT_AS_ISSUER}
    trusted = make_es256_signing_key("ap2-issuer-routing")
    return {
        "expected_issuer": DEFAULT_AS_ISSUER,
        "trusted_issuers": [TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": [trusted.public_jwk]})],
    }


ROUTING = pytest.mark.parametrize("routing", ["as-only", "routing-on"])


@ROUTING
@pytest.mark.parametrize(
    "classical_holder",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["EdDSA", "ES256"],
)
def test_classically_signed_kb_jwt_refused_at_the_alg_gate(
    as_signing_key, as_jwks, classical_holder, routing
):
    holder = classical_holder("holder-classical")
    nonce = f"{holder.alg}-holder-nonce"
    # cnf.jkt names the classical key and the KB-JWT carries a real
    # signature by it, so only the algorithm gate can refuse it.
    presentation, _, _ = build_presentation(as_key=as_signing_key, holder_key=holder, nonce=nonce)
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            **_routing_options(routing),
        )
    assert exc_info.value.code == "kb_jwt_alg_rejected"
    assert "ML-DSA-65" in exc_info.value.message


@pytest.mark.parametrize("alg", ["none", "HS256", "RS256", "ml-dsa-65"])
def test_kb_jwt_with_another_alg_name_refused(as_signing_key, as_jwks, holder_key, alg):
    compact, _, _, _ = issue_mandate_fixture(as_key=as_signing_key, holder_key=holder_key)
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="alg-name-nonce",
        holder_key=holder_key,
        alg=alg,
    )
    if alg == "none":
        kb = kb.rsplit(".", 1)[0] + "."
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_nonce="alg-name-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "kb_jwt_alg_rejected"


@ROUTING
@pytest.mark.parametrize(
    "classical_key",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["OKP", "EC"],
)
def test_kb_jwt_alg_that_does_not_match_the_holder_key_type_rejected(
    as_signing_key, as_jwks, holder_key, classical_key, routing
):
    compact, _, _, _ = issue_mandate_fixture(as_key=as_signing_key, holder_key=holder_key)
    # An ML-DSA-65 KB-JWT whose header jwk is a classical key: the key
    # type check fires before any thumbprint or import.
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="kty-nonce",
        holder_key=holder_key,
        header_jwk=public_members(classical_key().public_jwk),
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="kty-nonce",
            **_routing_options(routing),
        )
    assert exc_info.value.code == "kb_jwt_jwk_kty_rejected"


def test_kb_jwt_header_and_holder_binding_use_the_pinned_wire_shape(
    as_signing_key, as_jwks, holder_key
):
    """The KB-JWT header the agent sends is ``{"typ", "alg", "jwk":
    {"kty", "alg", "pub"}}`` in that order;
    the holder binding is the AKP thumbprint over ``alg``, ``kty``,
    ``pub``."""

    presentation, _, _ = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="shape-nonce"
    )
    issuer_jws, kb = presentation.split("~")[0], presentation.split("~")[-1]
    issuer_header_bytes = b64url_decode(issuer_jws.split(".")[0])
    assert issuer_header_bytes == (
        b'{"typ":"vc+sd-jwt","alg":"ML-DSA-65","kid":"as-test-kid"}'
    )
    kb_header = b64url_decode(kb.split(".")[0])
    assert kb_header == (
        b'{"typ":"kb+jwt","alg":"ML-DSA-65","jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"'
        + holder_key.public_jwk["pub"].encode("ascii")
        + b'"}}'
    )
    assert len(b64url_decode(kb.split(".")[2])) == 3309
    result = verify_mandate(
        presentation, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_nonce="shape-nonce",
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.cnf_jkt == rfc7638_thumbprint(holder_key.public_jwk)


# ---------------------------------------------------------------------------
# Holder binding through cnf.jwk: the verifier computes the RFC 7638
# thumbprint itself; a KB-JWT without a header jwk is verified with the
# issuer-signed key. cnf.jkt and cnf.jwk that disagree are refused.
# ---------------------------------------------------------------------------


def test_oid4pay_mandate_bound_through_cnf_jwk_accepted_without_header_jwk(
    as_signing_key, as_jwks, holder_key
):
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        cnf={"jwk": public_members(holder_key.public_jwk)},
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="cnf-jwk-nonce",
        holder_key=holder_key,
        omit_header_jwk=True,
    )
    result = verify_mandate(
        compact + kb, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_nonce="cnf-jwk-nonce",
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.cnf_jkt == jkt_thumbprint(holder_key.public_jwk)


def test_kb_jwt_signed_by_another_key_rejected_under_cnf_jwk_binding(
    as_signing_key, as_jwks, holder_key
):
    other = make_mldsa_key()
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        cnf={"jwk": public_members(holder_key.public_jwk)},
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="cnf-jwk-other-nonce",
        holder_key=other,
        omit_header_jwk=True,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="cnf-jwk-other-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "kb_jwt_signature_invalid"


def test_cnf_jkt_and_cnf_jwk_that_disagree_rejected(as_signing_key, as_jwks, holder_key):
    other = make_mldsa_key()
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        cnf={
            "jkt": jkt_thumbprint(other.public_jwk),
            "jwk": public_members(holder_key.public_jwk),
        },
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="cnf-conflict-nonce",
        holder_key=holder_key,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="cnf-conflict-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "holder_binding_mismatch"


def test_cnf_jwk_carrying_private_key_material_rejected(as_signing_key, as_jwks, holder_key):
    private_jwk = holder_key.private_jwk()
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key, holder_key=holder_key, cnf={"jwk": private_jwk}
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="cnf-private-nonce",
        holder_key=holder_key,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="cnf-private-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"


# ---------------------------------------------------------------------------
# Transaction pins: a caller-pinned amount, currency or payee must be
# carried by the mandate and equal.
# ---------------------------------------------------------------------------


def test_pinned_amount_currency_and_payee_accepted_when_equal(
    as_signing_key, as_jwks, holder_key
):
    presentation, _, _ = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="pins-nonce"
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks=as_jwks,
        expected_nonce="pins-nonce",
        expected_amount_minor=2599,
        expected_currency="EUR",
        expected_payee="https://shop.example.com",
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.amount_minor == 2599


@pytest.mark.parametrize(
    ("pin", "code"),
    [
        ({"expected_amount_minor": 2600}, "amount_mismatch"),
        ({"expected_currency": "USD"}, "currency_mismatch"),
        ({"expected_payee": "https://other.example.com"}, "payee_mismatch"),
    ],
)
def test_pinned_transaction_value_that_differs_rejected(
    as_signing_key, as_jwks, holder_key, pin, code
):
    presentation, _, _ = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="pin-nonce"
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="pin-nonce",
            **pin,
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == code


@ROUTING
@pytest.mark.parametrize(
    "classical_key",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["OKP", "EC"],
)
def test_okp_or_ec_cnf_jwk_refused_for_an_oid4pay_mandate(
    as_signing_key, as_jwks, holder_key, classical_key, routing
):
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key,
        holder_key=holder_key,
        cnf={"jwk": public_members(classical_key().public_jwk)},
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="cnf-classical-nonce",
        holder_key=holder_key,
        omit_header_jwk=True,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce="cnf-classical-nonce",
            **_routing_options(routing),
        )
    assert exc_info.value.code == "invalid_mandate_claims"
    assert "AKP ML-DSA-65" in exc_info.value.message


def test_malformed_akp_holder_key_is_refused_not_a_crash(as_signing_key, as_jwks, holder_key):
    short = dict(public_members(holder_key.public_jwk))
    short["pub"] = b64url_encode(b"\x01" * 1951)

    # In cnf.jwk the key is checked when the binding is resolved.
    compact, _, _, _ = issue_mandate_fixture(
        as_key=as_signing_key, holder_key=holder_key, cnf={"jwk": short}
    )
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="bad-key-nonce",
        holder_key=holder_key,
        omit_header_jwk=True,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_nonce="bad-key-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_claims"

    # In the KB-JWT header it fails the thumbprint.
    compact, _, _, _ = issue_mandate_fixture(as_key=as_signing_key, holder_key=holder_key)
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="bad-key-nonce",
        holder_key=holder_key,
        header_jwk=short,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            compact + kb, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_nonce="bad-key-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "kb_jwt_thumbprint_failed"


# ---------------------------------------------------------------------------
# ML-DSA-65 only: a mandate signed with EdDSA or ES256 is refused at the algorithm gate, before the AS
# JWKS is fetched, even when the AS JWKS lists the classical key.
# ---------------------------------------------------------------------------


def _count_jwks_fetches(monkeypatch: pytest.MonkeyPatch, served: dict[str, Any]) -> dict[str, int]:
    calls = {"count": 0}

    def fake_get(url: str, **_: Any) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json=served)

    patch_jwks_http(monkeypatch, fake_get)
    return calls


@pytest.mark.parametrize(
    "classical_as",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["EdDSA", "ES256"],
)
def test_classically_signed_oid4pay_mandate_refused_before_any_jwks_fetch(
    monkeypatch: pytest.MonkeyPatch, holder_key, classical_as
):
    as_key = classical_as("as-test-kid")
    nonce = "classical-mandate-nonce"
    presentation, _, _ = build_presentation(as_key=as_key, holder_key=holder_key, nonce=nonce)
    assert json.loads(b64url_decode(presentation.split(".")[0]))["alg"] == as_key.alg
    calls = _count_jwks_fetches(monkeypatch, {"keys": [as_key.public_jwk]})

    for options in (
        {"jwks": {"keys": [as_key.public_jwk]}, "expected_issuer": DEFAULT_AS_ISSUER},
        {
            "jwks_url": "https://as.oid4pay.com/.well-known/jwks.json",
            "expected_issuer": DEFAULT_AS_ISSUER,
        },
        {
            "jwks_url": "https://as.oid4pay.com/.well-known/jwks.json",
            "expected_issuer": DEFAULT_AS_ISSUER,
            "trusted_issuers": [TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": []})],
        },
    ):
        with pytest.raises(MandateVerifyError) as exc_info:
            verify_mandate(
                presentation, DEFAULT_MERCHANT_AUDIENCE, expected_nonce=nonce, **options,
            )
        assert exc_info.value.code == "invalid_mandate_signature"
        assert "mandate algorithm whitelist" in exc_info.value.message
    assert calls["count"] == 0


@pytest.mark.parametrize("alg", ["none", "HS256", "RS256", "ml-dsa-65"])
def test_issuer_jwt_with_another_alg_name_refused(
    monkeypatch: pytest.MonkeyPatch, as_signing_key, holder_key, alg
):
    presentation, _, _ = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="issuer-alg-nonce"
    )
    issuer_jwt, _, rest = presentation.partition("~")
    _, payload_b64, sig_b64 = issuer_jwt.split(".")
    forged_header = b64_json({"typ": "vc+sd-jwt", "alg": alg, "kid": "as-test-kid"})
    forged = f"{forged_header}.{payload_b64}.{'' if alg == 'none' else sig_b64}~{rest}"
    calls = _count_jwks_fetches(monkeypatch, {"keys": [as_signing_key.public_jwk]})
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            forged,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks_url="https://as.oid4pay.com/.well-known/jwks.json",
            expected_nonce="issuer-alg-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_signature"
    assert "mandate algorithm whitelist" in exc_info.value.message
    assert calls["count"] == 0


def test_mldsa_mandate_fetches_the_as_jwks_once(monkeypatch: pytest.MonkeyPatch, as_signing_key, as_jwks, holder_key):
    calls = _count_jwks_fetches(monkeypatch, as_jwks)
    presentation, _, mandate_id = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="fetch-nonce"
    )
    result = verify_mandate(
        presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        jwks_url="https://as.oid4pay.com/.well-known/jwks.json",
        expected_nonce="fetch-nonce",
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.mandate_id == mandate_id
    assert calls["count"] == 1


def _x25519_enc_jwk(kid: str) -> dict[str, Any]:
    raw = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {"kty": "OKP", "crv": "X25519", "x": b64url_encode(raw), "use": "enc", "kid": kid}


def test_as_jwks_mixing_an_x25519_enc_key_and_other_keys_still_verifies(
    as_signing_key, holder_key
):
    """The AS JWKS also carries the X25519 ``use=enc`` key of the audit
    export, and may list other keys: they are skipped, never parsed, so
    the AKP signing key still verifies, with or without a header kid."""

    legacy = make_ed25519_signing_key("as-legacy-kid")
    jwks = {
        "keys": [
            _x25519_enc_jwk("audit-export-1"),
            # An enc key sharing the signing kid must not shadow it.
            _x25519_enc_jwk(as_signing_key.kid),
            legacy.public_jwk,
            as_signing_key.public_jwk,
        ]
    }
    presentation, _, mandate_id = build_presentation(
        as_key=as_signing_key, holder_key=holder_key, nonce="mixed-jwks-nonce"
    )
    result = verify_mandate(
        presentation, DEFAULT_MERCHANT_AUDIENCE, jwks=jwks, expected_nonce="mixed-jwks-nonce",
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.mandate_id == mandate_id

    # Without a kid, the one AKP ML-DSA-65 signing key is the key.
    compact, payload, disclosure_map, _ = issue_mandate_fixture(
        as_key=as_signing_key, holder_key=holder_key
    )
    kidless = sign_jwt({"typ": "vc+sd-jwt", "alg": "ML-DSA-65"}, payload, as_signing_key)
    compact = kidless + "~" + "".join(f"{d}~" for d in disclosure_map.values())
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="mixed-jwks-nonce",
        holder_key=holder_key,
    )
    result = verify_mandate(
        compact + kb, DEFAULT_MERCHANT_AUDIENCE, jwks=jwks, expected_nonce="mixed-jwks-nonce",
        expected_issuer=DEFAULT_AS_ISSUER,
    )
    assert result.profile == "oid4ac"


@pytest.mark.parametrize("named", ["okp-signing-kid", "audit-export-1"])
def test_mldsa_mandate_naming_a_non_akp_kid_refused(as_signing_key, holder_key, named):
    """Only the entry the kid names has to be an AKP ML-DSA-65 key, and
    that one does: an OKP signing key or an ``enc`` key under the kid is
    refused."""

    okp = make_ed25519_signing_key("okp-signing-kid")
    jwks = {"keys": [_x25519_enc_jwk("audit-export-1"), okp.public_jwk, as_signing_key.public_jwk]}
    renamed = SigningKey(
        kid=named,
        alg=as_signing_key.alg,
        raw_private=as_signing_key.raw_private,
        public_jwk=as_signing_key.public_jwk,
    )
    presentation, _, _ = build_presentation(as_key=renamed, holder_key=holder_key, nonce="kid-nonce")
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(presentation, DEFAULT_MERCHANT_AUDIENCE, jwks=jwks, expected_issuer=DEFAULT_AS_ISSUER, expected_nonce="kid-nonce")
    assert exc_info.value.code == "invalid_mandate_signature"


def test_issuer_jwt_carrying_critical_header_parameters_refused(as_signing_key, as_jwks, holder_key):
    compact, payload, disclosure_map, _ = issue_mandate_fixture(
        as_key=as_signing_key, holder_key=holder_key
    )
    header = {**issuer_header(as_signing_key), "crit": ["exp"], "exp": 1}
    issuer_jws = sign_jwt(header, payload, as_signing_key)
    compact = issuer_jws + "~" + "".join(f"{d}~" for d in disclosure_map.values())
    kb = mint_kb_jwt(
        sd_jwt_compact_without_kb=compact,
        aud=DEFAULT_MERCHANT_AUDIENCE,
        nonce="crit-nonce",
        holder_key=holder_key,
    )
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(compact + kb, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_issuer=DEFAULT_AS_ISSUER, expected_nonce="crit-nonce")
    assert exc_info.value.code == "invalid_mandate_signature"
    assert "critical header" in exc_info.value.message


@pytest.mark.parametrize(
    "classical_key",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["OKP", "EC"],
)
def test_as_jwks_entry_of_a_classical_key_type_cannot_verify_an_mldsa_mandate(
    holder_key, classical_key
):
    """An OKP or EC key published under the AS kid is refused when the
    kid resolves to it, so a JWKS can never hand a classical key to the
    ML-DSA-65 verifier."""

    as_key = make_mldsa_key("as-test-kid")
    classical = classical_key("as-test-kid")
    presentation, _, _ = build_presentation(as_key=as_key, holder_key=holder_key, nonce="jwks-kty-nonce")
    with pytest.raises(MandateVerifyError) as exc_info:
        verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks={"keys": [classical.public_jwk]},
            expected_nonce="jwks-kty-nonce",
            expected_issuer=DEFAULT_AS_ISSUER,
        )
    assert exc_info.value.code == "invalid_mandate_signature"
    assert "refused" in exc_info.value.message
