"""Tests for ``oid4pay_oid4ac.catalog``.

These exercise the serve / verify round trip plus four acceptance
tests: signature round trip, pagination, ``pick_cheapest_matching``,
and expiration enforcement.

The signer in :func:`serve_catalog` reuses the same RFC 9421 base
assembly the Offer signer uses, so the round trip also exercises the
existing ``verify_offer`` machinery. The merchant key is an ML-DSA-65
key, passed as a private AKP JWK (the seed in ``priv``); catalogs are
signed with RFC 9421 ``alg="ml-dsa-65"`` and nothing else verifies.
"""

from __future__ import annotations

import base64
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from oid4pay_oid4ac import (
    CATALOG_CONTEXT_IRI,
    CATALOG_TYPE,
    CATALOG_VERSION,
    CatalogItem,
    OfferVerifyError,
    pick_cheapest_matching,
    pick_in_stock,
    serve_catalog,
)
from oid4pay_oid4ac import verify_catalog as _verify_catalog
from oid4pay_oid4ac.offer import _build_signature_base, _parse_signature_input

def verify_catalog(response: Any, jwks: Any, **kwargs: Any):
    """``verify_catalog`` pinned to the merchant the catalog names, unless
    the test passes its own ``expected_merchant``."""

    kwargs.setdefault("expected_merchant", response["merchant"])
    return _verify_catalog(response, jwks, **kwargs)


from tests.conftest import (
    patch_jwks_http,
    SigningKey,
    make_ed25519_signing_key,
    make_es256_signing_key,
    make_mldsa_key,
    raw_signature,
)


def _sample_items() -> list[CatalogItem]:
    return [
        CatalogItem(
            sku="demo-tote",
            name="Cotton Tote Bag",
            amount_minor=8999,
            currency="EUR",
            in_stock=True,
            offer_url="/products/demo-tote",
            description="Durable everyday cotton tote.",
        ),
        CatalogItem(
            sku="demo-mug-cream",
            name="Ceramic Mug (Cream)",
            amount_minor=1250,
            currency="EUR",
            in_stock=True,
            offer_url="/products/demo-mug-cream",
        ),
        CatalogItem(
            sku="demo-mug-cobalt",
            name="Ceramic Mug (Cobalt)",
            amount_minor=1450,
            currency="EUR",
            in_stock=False,
            offer_url="/products/demo-mug-cobalt",
        ),
        CatalogItem(
            sku="demo-backpack",
            name="Canvas Backpack",
            amount_minor=1299,
            currency="EUR",
            in_stock=True,
            offer_url="/products/demo-backpack",
        ),
    ]


def _merchant_jwks(merchant_signing_key) -> dict[str, Any]:
    return {"keys": [dict(merchant_signing_key.public_jwk)]}


# ---------------------------------------------------------------------------
# Acceptance test 1: signature round trip
# ---------------------------------------------------------------------------


def test_catalog_signature_round_trip(merchant_signing_key):
    """The merchant-side ``serve_catalog`` emits a body that
    ``verify_catalog`` accepts. This is the gold-path test."""

    items = _sample_items()
    response = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=items,
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
    )

    assert response["@context"] == CATALOG_CONTEXT_IRI
    assert response["@type"] == CATALOG_TYPE
    assert response["version"] == CATALOG_VERSION
    assert response["merchant"] == "https://shop.example.com"
    assert isinstance(response["signature"], str)
    assert isinstance(response["signature_input"], str)
    assert response["content_digest"].startswith("sha-256=:")

    verified = verify_catalog(
        response,
        _merchant_jwks(merchant_signing_key),
        expected_merchant="https://shop.example.com",
    )
    assert verified.merchant == "https://shop.example.com"
    assert verified.version == CATALOG_VERSION
    assert verified.page.number == 1
    assert verified.page.total_items == len(items)
    assert verified.page.total_pages == 1
    assert verified.next is None
    assert verified.alg == "ml-dsa-65"
    assert verified.keyid == merchant_signing_key.kid
    assert {item.sku for item in verified.items} == {
        "demo-tote",
        "demo-mug-cream",
        "demo-mug-cobalt",
        "demo-backpack",
    }


def test_catalog_signature_tampered_body_rejected(merchant_signing_key):
    """A post-sign mutation to any items field invalidates the
    body-digest claim and the verifier reports the failure with the
    catalog-prefixed code."""

    items = _sample_items()
    response = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=items,
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
    )
    # Modify the first item's price after signing.
    response["items"][0]["amount_minor"] = 1
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_catalog(response, _merchant_jwks(merchant_signing_key))
    assert exc_info.value.code == "catalog_body_digest_mismatch"


def test_catalog_signature_invalid_alg_rejected(merchant_signing_key):
    """``alg`` substitution in the signature input fails the
    algorithm whitelist check."""

    items = _sample_items()
    response = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=items,
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
    )
    response["signature_input"] = response["signature_input"].replace(
        'alg="ml-dsa-65"', 'alg="hmac-sha256"'
    )
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_catalog(response, _merchant_jwks(merchant_signing_key))
    assert exc_info.value.code == "catalog_alg_rejected"


# ---------------------------------------------------------------------------
# Acceptance test 2: pagination
# ---------------------------------------------------------------------------


def test_catalog_pagination(merchant_signing_key):
    """Pagination splits an item set across pages and the ``next``
    pointer threads the pages together."""

    items = _sample_items()
    page1 = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=items,
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
        page=1,
        page_size=2,
    )
    assert page1["page"]["total_pages"] == 2
    assert page1["page"]["total_items"] == 4
    assert page1["next"] == "/.well-known/oid4ac-catalog?page=2"
    assert len(page1["items"]) == 2

    v1 = verify_catalog(page1, _merchant_jwks(merchant_signing_key))
    assert v1.page.number == 1
    assert v1.page.total_pages == 2
    assert [item.sku for item in v1.items] == [
        "demo-tote",
        "demo-mug-cream",
    ]

    page2 = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=items,
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
        page=2,
        page_size=2,
    )
    assert page2["next"] is None
    v2 = verify_catalog(page2, _merchant_jwks(merchant_signing_key))
    assert v2.page.number == 2
    assert [item.sku for item in v2.items] == [
        "demo-mug-cobalt",
        "demo-backpack",
    ]


# ---------------------------------------------------------------------------
# Acceptance test 3: pick_cheapest_matching
# ---------------------------------------------------------------------------


def test_catalog_pick_cheapest_matching(merchant_signing_key):
    """The selection helper returns the cheapest in-stock match,
    skips out-of-stock items, and returns ``None`` on no match."""

    items = _sample_items()
    cheapest_mug = pick_cheapest_matching(items, "mug")
    assert cheapest_mug is not None
    # The cream mug is cheaper than the cobalt one, but the cobalt mug
    # is out of stock; the filter must skip the cheaper out-of-stock
    # item.
    assert cheapest_mug.sku == "demo-mug-cream"
    assert cheapest_mug.amount_minor == 1250

    # Glob pattern.
    glob_match = pick_cheapest_matching(items, "demo-back*")
    assert glob_match is not None
    assert glob_match.sku == "demo-backpack"

    no_match = pick_cheapest_matching(items, "nonexistent")
    assert no_match is None

    in_stock = pick_in_stock(items)
    assert len(in_stock) == 3
    assert all(item.in_stock for item in in_stock)


# ---------------------------------------------------------------------------
# Acceptance test 4: expired catalog rejected
# ---------------------------------------------------------------------------


def test_catalog_expired_rejected(merchant_signing_key):
    """A catalog whose ``expires_at`` is in the past raises
    ``catalog_expired``. The verifier consults its own ``now``
    parameter so the test stays hermetic against the wall clock."""

    items = _sample_items()
    issued_at = int(time.time()) - 3600
    response = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=items,
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
        ttl_seconds=300,
        now=issued_at,
    )
    # Verifier is in the present; the body's expires_at is well in
    # the past.
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_catalog(
            response,
            _merchant_jwks(merchant_signing_key),
        )
    assert exc_info.value.code == "catalog_expired"


# ---------------------------------------------------------------------------
# ML-DSA-65 only
# ---------------------------------------------------------------------------


def _serve(signing_key: Any, keyid: str = "merchant-test-kid") -> dict[str, Any]:
    return serve_catalog(
        merchant_audience="https://shop.example.com",
        items=_sample_items(),
        merchant_signing_key=signing_key,
        keyid=keyid,
    )


def test_catalog_signed_with_the_cryptography_key_object(merchant_signing_key):
    """``serve_catalog`` also takes an ``MLDSA65PrivateKey``, and the
    signature it writes is the 3309-byte ML-DSA-65 one."""

    response = _serve(merchant_signing_key.raw_private)
    assert 'alg="ml-dsa-65"' in response["signature_input"]
    blob = response["signature"].partition("=:")[2].rstrip(":")
    assert len(base64.b64decode(blob)) == 3309
    verified = verify_catalog(response, _merchant_jwks(merchant_signing_key))
    assert verified.alg == "ml-dsa-65"


def test_serve_catalog_refuses_classical_and_malformed_keys(merchant_signing_key):
    ed = make_ed25519_signing_key("merchant-ed")
    public_only = merchant_signing_key.public_jwk
    wrong_pub = {**merchant_signing_key.private_jwk(), "pub": make_mldsa_key().public_jwk["pub"]}
    for key in (
        Ed25519PrivateKey.generate(),
        ec.generate_private_key(ec.SECP256R1()),
        ed.private_jwk(),
        make_es256_signing_key("merchant-ec").private_jwk(),
        public_only,
        wrong_pub,
        "not-a-key",
    ):
        with pytest.raises(ValueError):
            _serve(key)


def _resign(response: dict[str, Any], key: SigningKey) -> dict[str, Any]:
    """Re-sign a served catalog with ``key`` under its own RFC 9421
    algorithm: what a merchant that has not re-keyed would serve."""

    forged = dict(response)
    forged["signature_input"] = response["signature_input"].replace(
        'alg="ml-dsa-65"', f'alg="{key.http_sig_alg}"'
    )
    label, components, params = _parse_signature_input(forged["signature_input"])
    base = _build_signature_base(
        components=components,
        params=params,
        method="GET",
        target_uri=forged["catalog_url"],
        content_type="application/json",
        content_digest_header=forged["content_digest"],
    )
    signature = base64.b64encode(raw_signature(key, base)).decode("ascii")
    forged["signature"] = f"{label}=:{signature}:"
    return forged


@pytest.mark.parametrize(
    "classical_key",
    [make_ed25519_signing_key, make_es256_signing_key],
    ids=["ed25519", "ecdsa-p256-sha256"],
)
def test_classically_signed_catalog_refused_before_the_jwks_is_fetched(
    monkeypatch: pytest.MonkeyPatch, merchant_signing_key, classical_key
):
    key = classical_key("merchant-test-kid")
    forged = _resign(_serve(merchant_signing_key.private_jwk()), key)
    calls = {"count": 0}

    def fake_get(url: str, **_: Any) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json={"keys": [key.public_jwk]})

    patch_jwks_http(monkeypatch, fake_get)
    with pytest.raises(OfferVerifyError) as exc_info:
        verify_catalog(forged, "https://shop.example.com/.well-known/jwks.json")
    assert exc_info.value.code == "catalog_alg_rejected"
    assert calls["count"] == 0

    # The ML-DSA-65 catalog from the same merchant fetches the JWKS once.
    patch_jwks_http(
        monkeypatch,
        lambda url, **_: (
            calls.__setitem__("count", calls["count"] + 1)
            or httpx.Response(200, json=_merchant_jwks(merchant_signing_key))
        ),
    )
    verified = verify_catalog(
        _serve(merchant_signing_key.private_jwk()),
        "https://shop.example.com/.well-known/jwks.json",
    )
    assert verified.alg == "ml-dsa-65"
    assert calls["count"] == 1
