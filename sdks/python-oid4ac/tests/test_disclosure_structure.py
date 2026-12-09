"""Selective-disclosure structure rules, enforced for OID4Pay mandates
and for trusted-issuer credentials alike: reserved disclosure claim
names, digests embedded more than once, and nested or recursive
disclosure, which is not supported and is refused rather than left in
place as an unresolved claim.

Every vector is minted here so each case changes exactly one thing
against a profile-valid payload.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from oid4pay_oid4ac import MandateVerifyError, TrustedIssuer, verify_mandate
from oid4pay_oid4ac._jwk import b64url_encode, jkt_thumbprint

from tests.conftest import (
    DEFAULT_AS_ISSUER,
    DEFAULT_MERCHANT_AUDIENCE,
    DEFAULT_VCT,
    SigningKey,
    make_disclosure,
    make_element_disclosure,
    make_es256_signing_key,
    make_mldsa_key,
    public_members,
    sign_compact,
    sign_kb_jwt,
    without_kb,
)

NONCE = "disclosure-structure-nonce"
TRUSTED_ISSUER = "https://credentials.payments-issuer.example"

Disclosure = tuple[str, str]
"""``(disclosure, digest)``."""


@dataclass
class Harness:
    """Sign claims over the profile's required claims, present the
    disclosures, and verify under that profile."""

    present: Callable[[dict[str, Any], list[Disclosure]], str]
    verify: Callable[[str], Any]


def _with_key_binding(
    issuer_jws: str, disclosures: list[Disclosure], holder: SigningKey, header_jwk: bool
) -> str:
    compact = without_kb(issuer_jws, [d for d, _ in disclosures])
    jwk = public_members(holder.public_jwk) if header_jwk else None
    return compact + sign_kb_jwt(compact, holder, header_jwk=jwk, nonce=NONCE)


def _oid4pay_mandate() -> Harness:
    as_key = make_mldsa_key("as-structure-kid")
    holder = make_mldsa_key("holder-structure-kid")

    def present(claims: dict[str, Any], disclosures: list[Disclosure]) -> str:
        now = int(time.time())
        payload = {
            "vct": DEFAULT_VCT,
            "iss": DEFAULT_AS_ISSUER,
            "sub": "principal-structure",
            "aud": DEFAULT_MERCHANT_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 600,
            "mandate_id": "mandate-structure",
            "agent_client_id": "agent-structure",
            "oid4ac_version": "1.0",
            "cnf": {"jkt": jkt_thumbprint(holder.public_jwk)},
            "_sd_alg": "sha-256",
            **claims,
        }
        header = {"typ": "vc+sd-jwt", "alg": as_key.alg, "kid": as_key.kid}
        return _with_key_binding(sign_compact(header, payload, as_key), disclosures, holder, True)

    def verify(presentation: str) -> Any:
        return verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks={"keys": [as_key.public_jwk]},
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=NONCE,
        )

    return Harness(present=present, verify=verify)


def _trusted_issuer_credential() -> Harness:
    issuer_key = make_es256_signing_key("issuer-structure-kid")
    holder = make_es256_signing_key("holder-structure-kid")

    def present(claims: dict[str, Any], disclosures: list[Disclosure]) -> str:
        now = int(time.time())
        payload = {
            "iss": TRUSTED_ISSUER,
            "vct": "mandate.checkout.1",
            "iat": now,
            "nbf": now,
            "exp": now + 600,
            "cnf": {"jwk": public_members(holder.public_jwk)},
            "_sd_alg": "sha-256",
            **claims,
        }
        header = {"alg": "ES256", "typ": "dc+sd-jwt", "kid": issuer_key.kid}
        return _with_key_binding(
            sign_compact(header, payload, issuer_key), disclosures, holder, False
        )

    def verify(presentation: str) -> Any:
        return verify_mandate(
            presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            trusted_issuers=[
                TrustedIssuer(issuer=TRUSTED_ISSUER, jwks={"keys": [issuer_key.public_jwk]})
            ],
            expected_nonce=NONCE,
        )

    return Harness(present=present, verify=verify)


HARNESSES = [
    pytest.param(_oid4pay_mandate, id="OID4Pay mandate"),
    pytest.param(_trusted_issuer_credential, id="trusted-issuer credential"),
]


def _reserved_sd() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("_sd", ["not-a-digest"])
    return {"_sd": [d[1]]}, [d]


def _reserved_ellipsis() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("...", "value")
    return {"_sd": [d[1]]}, [d]


def _named_like_sd_alg() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("_sd_alg", "sha-256")
    return {"_sd": [d[1]]}, [d]


def _twice_in_sd_nothing_disclosed() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("currency", "EUR")
    return {"_sd": [d[1], d[1]]}, []


def _twice_in_sd_disclosed_once() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("currency", "EUR")
    return {"_sd": [d[1], d[1]]}, [d]


def _in_sd_and_in_array() -> tuple[dict[str, Any], list[Disclosure]]:
    e = make_element_disclosure({"sku": "demo", "qty": 1})
    return {"_sd": [e[1]], "line_items": [{"...": e[1]}]}, []


def _twice_in_one_array() -> tuple[dict[str, Any], list[Disclosure]]:
    e = make_element_disclosure({"sku": "demo", "qty": 1})
    return {"line_items": [{"...": e[1]}, {"...": e[1]}]}, [e]


def _nested_sd_nothing_disclosed() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("ip", "203.0.113.7")
    return {"consent_evidence": {"_sd": [d[1]]}}, []


def _nested_sd_disclosure_presented() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("ip", "203.0.113.7")
    return {"consent_evidence": {"_sd": [d[1]]}}, [d]


def _nested_array_element_digest() -> tuple[dict[str, Any], list[Disclosure]]:
    e = make_element_disclosure("tag")
    return {"consent_evidence": {"tags": [{"...": e[1]}]}}, []


def _sd_inside_top_level_array_element() -> tuple[dict[str, Any], list[Disclosure]]:
    d = make_disclosure("qty", 1)
    return {"line_items": [{"sku": "demo", "_sd": [d[1]]}]}, []


def _sd_inside_disclosed_value() -> tuple[dict[str, Any], list[Disclosure]]:
    inner = make_disclosure("ip", "203.0.113.7")
    outer = make_disclosure("consent_evidence", {"_sd": [inner[1]]})
    return {"_sd": [outer[1]]}, [outer]


def _element_disclosure_value_is_placeholder() -> tuple[dict[str, Any], list[Disclosure]]:
    inner = make_element_disclosure("tag")
    outer = make_element_disclosure({"...": inner[1]})
    return {"line_items": [{"...": outer[1]}]}, [outer]


def _element_digest_with_extra_members() -> tuple[dict[str, Any], list[Disclosure]]:
    e = make_element_disclosure("tag")
    return {"line_items": [{"...": e[1], "sku": "demo"}]}, []


def _sd_not_an_array() -> tuple[dict[str, Any], list[Disclosure]]:
    return {"_sd": "not-an-array"}, []


def _deeply_nested_sd() -> tuple[dict[str, Any], list[Disclosure]]:
    value: Any = {"_sd": ["digest"]}
    for _ in range(400):
        value = {"next": [value]}
    return {"consent_evidence": value}, []


REJECTED_CASES = [
    pytest.param(_reserved_sd, 'disclosure claim name "_sd" is reserved', id="a disclosure named _sd"),
    pytest.param(_reserved_ellipsis, 'disclosure claim name "..." is reserved', id='a disclosure named "..."'),
    pytest.param(
        _named_like_sd_alg,
        "collides with existing claim _sd_alg",
        id="a disclosure named like a claim at the _sd level (_sd_alg)",
    ),
    pytest.param(
        _twice_in_sd_nothing_disclosed,
        "appears more than once in the issuer payload",
        id="a digest listed twice in _sd, nothing disclosed",
    ),
    pytest.param(
        _twice_in_sd_disclosed_once,
        "appears more than once in the issuer payload",
        id="a digest listed twice in _sd, disclosed once",
    ),
    pytest.param(
        _in_sd_and_in_array,
        "appears more than once in the issuer payload",
        id="a digest both in _sd and in an array",
    ),
    pytest.param(
        _twice_in_one_array,
        "appears more than once in the issuer payload",
        id="a digest twice in one array",
    ),
    pytest.param(
        _nested_sd_nothing_disclosed,
        "nested selective disclosure",
        id="a nested _sd in an always-disclosed claim, nothing disclosed",
    ),
    pytest.param(
        _nested_sd_disclosure_presented,
        "nested selective disclosure",
        id="a nested _sd whose disclosure is presented",
    ),
    pytest.param(
        _nested_array_element_digest,
        "nested selective disclosure",
        id="a nested array element digest",
    ),
    pytest.param(
        _sd_inside_top_level_array_element,
        "nested selective disclosure",
        id="an _sd inside an array element of a top-level array",
    ),
    pytest.param(
        _sd_inside_disclosed_value,
        "nested selective disclosure",
        id="an _sd inside a disclosed claim value",
    ),
    pytest.param(
        _element_disclosure_value_is_placeholder,
        "nested selective disclosure",
        id="an array element disclosure whose value is a digest placeholder",
    ),
    pytest.param(
        _element_digest_with_extra_members,
        "malformed array element digest",
        id="an array element digest with extra members",
    ),
    pytest.param(
        _sd_not_an_array,
        "_sd must be an array of digest strings",
        id="an _sd that is not an array of digest strings",
    ),
    pytest.param(
        _deeply_nested_sd,
        "nested selective disclosure",
        id="an _sd nested hundreds of levels deep (iterative walk)",
    ),
]


@pytest.mark.parametrize("make_harness", HARNESSES)
def test_well_formed_top_level_disclosures_and_array_elements_accepted(
    make_harness: Callable[[], Harness],
) -> None:
    harness = make_harness()
    amount = make_disclosure("amount_minor", 2599)
    currency = make_disclosure("currency", "EUR")
    merchant = make_disclosure("merchant", DEFAULT_MERCHANT_AUDIENCE)
    item = make_element_disclosure({"sku": "demo", "qty": 1})
    undisclosed = make_element_disclosure({"sku": "other", "qty": 2})
    presentation = harness.present(
        {
            "_sd": sorted([amount[1], currency[1], merchant[1]]),
            "line_items": [{"...": item[1]}, {"...": undisclosed[1]}],
        },
        [amount, currency, merchant, item],
    )
    result = harness.verify(presentation)
    assert result.amount_minor == 2599
    assert result.line_items == [{"sku": "demo", "qty": 1}, None]


@pytest.mark.parametrize("make_harness", HARNESSES)
def test_ellipsis_key_outside_an_array_is_an_ordinary_claim(
    make_harness: Callable[[], Harness],
) -> None:
    harness = make_harness()
    presentation = harness.present({"note": {"...": "literal"}}, [])
    result = harness.verify(presentation)
    assert result.disclosed_claims["note"] == {"...": "literal"}


@pytest.mark.parametrize("make_harness", HARNESSES)
@pytest.mark.parametrize(("build", "fragment"), REJECTED_CASES)
def test_disclosure_structure_rejected(
    make_harness: Callable[[], Harness],
    build: Callable[[], tuple[dict[str, Any], list[Disclosure]]],
    fragment: str,
) -> None:
    harness = make_harness()
    claims, disclosures = build()
    presentation = harness.present(claims, disclosures)
    with pytest.raises(MandateVerifyError) as info:
        harness.verify(presentation)
    assert info.value.code == "invalid_mandate_format", info.value.message
    assert fragment in info.value.message, info.value.message


@pytest.mark.parametrize("make_harness", HARNESSES)
@pytest.mark.parametrize("segment", ["header", "payload", "disclosure"])
def test_json_nested_beyond_the_decoder_limit_is_a_format_error(
    make_harness: Callable[[], Harness], segment: str
) -> None:
    harness = make_harness()
    presentation = harness.present({}, [])
    issuer_jws, rest = presentation.split("~", 1)
    header, payload, signature = issuer_jws.split(".")
    deep = b64url_encode(("[" * 100000 + "]" * 100000).encode("ascii"))
    if segment == "header":
        header = deep
    elif segment == "payload":
        payload = deep
    else:
        rest = deep + "~" + rest
    with pytest.raises(MandateVerifyError) as info:
        harness.verify(f"{header}.{payload}.{signature}~{rest}")
    assert info.value.code in ("invalid_mandate_format", "invalid_mandate_signature")
