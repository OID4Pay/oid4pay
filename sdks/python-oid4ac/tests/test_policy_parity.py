"""Behaviour the merchant SDKs share, pinned so the Python, Node, Go and
CDN packages do not drift: the JWKS cache honours ``Cache-Control``,
a failed JWKS fetch reaches the caller as ``jwks_fetch_failed`` with the
specific network code behind it, and a malformed KB-JWT payload has one
code.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import pytest

from oid4pay_oid4ac import (
    JWKSCache,
    MandateVerifyError,
    NetworkError,
    OfferVerifyError,
    verify_catalog,
    verify_mandate,
)
from oid4pay_oid4ac._jwk import b64url_encode
from oid4pay_oid4ac._jwks import DEFAULT_JWKS_TTL_SECONDS, _cache_control_meta

from tests.conftest import (
    DEFAULT_AS_ISSUER,
    DEFAULT_MERCHANT_AUDIENCE,
    build_presentation,
    compact_json,
    issue_mandate_fixture,
    patch_jwks_http,
    public_members,
    raw_signature,
)
from oid4pay_oid4ac import CatalogItem, serve_catalog

JWKS_URL = "https://as.oid4pay.com/.well-known/jwks.json"


# ---------------------------------------------------------------------------
# JWKS cache lifetime
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "max_age", "no_store"),
    [
        (None, None, False),
        ("", None, False),
        ("max-age=60", 60, False),
        ("public, max-age=60", 60, False),
        ("max-age=99999", DEFAULT_JWKS_TTL_SECONDS, False),
        ("max-age=\"30\"", 30, False),
        ("MAX-AGE=45", 45, False),
        ("no-store", None, True),
        ("no-store, max-age=60", 60, True),
        ("max-age=abc", None, False),
        ("max-age=-5", None, False),
    ],
)
def test_cache_control_is_read_and_capped(header, max_age, no_store) -> None:
    meta = _cache_control_meta(header)
    assert meta.max_age == max_age
    assert meta.no_store is no_store


def _counting_cache(monkeypatch, cache_control: str | None) -> dict[str, int]:
    calls = {"count": 0}

    def handler(url: str, **_: Any) -> httpx.Response:
        calls["count"] += 1
        headers = {"cache-control": cache_control} if cache_control else {}
        return httpx.Response(200, json={"keys": []}, headers=headers)

    patch_jwks_http(monkeypatch, handler)
    return calls


def test_no_header_caches_for_the_default_window(monkeypatch) -> None:
    calls = _counting_cache(monkeypatch, None)
    cache = JWKSCache()
    cache.get(JWKS_URL)
    cache.get(JWKS_URL)
    assert calls["count"] == 1
    entry = cache._entries[JWKS_URL]
    assert entry.expires_at - time.time() <= DEFAULT_JWKS_TTL_SECONDS


def test_no_store_is_not_cached(monkeypatch) -> None:
    calls = _counting_cache(monkeypatch, "no-store")
    cache = JWKSCache()
    cache.get(JWKS_URL)
    cache.get(JWKS_URL)
    assert calls["count"] == 2


def test_max_age_zero_is_not_cached(monkeypatch) -> None:
    calls = _counting_cache(monkeypatch, "max-age=0")
    cache = JWKSCache()
    cache.get(JWKS_URL)
    cache.get(JWKS_URL)
    assert calls["count"] == 2


def test_a_shorter_max_age_shortens_the_entry(monkeypatch) -> None:
    _counting_cache(monkeypatch, "max-age=30")
    cache = JWKSCache()
    cache.get(JWKS_URL)
    assert cache._entries[JWKS_URL].expires_at - time.time() <= 30


def test_a_longer_max_age_or_ttl_is_clamped_to_the_ceiling(monkeypatch) -> None:
    _counting_cache(monkeypatch, "max-age=99999")
    cache = JWKSCache(ttl_seconds=99999)
    cache.get(JWKS_URL)
    assert cache._entries[JWKS_URL].expires_at - time.time() <= DEFAULT_JWKS_TTL_SECONDS


# ---------------------------------------------------------------------------
# A failed fetch reaches the caller with its specific code behind it
# ---------------------------------------------------------------------------


def _mandate(as_signing_key, holder_key) -> tuple[str, str]:
    nonce = b64url_encode(b"\x09" * 16)
    value, _, _ = build_presentation(as_key=as_signing_key, holder_key=holder_key, nonce=nonce)
    return value, nonce


@pytest.mark.parametrize(
    ("url", "handler", "cause"),
    [
        ("http://jwks.example.invalid/jwks.json", None, "jwks_url_insecure"),
        ("ftp://127.0.0.1/jwks.json", None, "jwks_url_insecure"),
        ("not a url", None, "jwks_url_invalid"),
        (
            JWKS_URL,
            lambda u, **_: httpx.Response(302, headers={"location": "https://other.example/"}),
            "jwks_redirect_refused",
        ),
        (
            JWKS_URL,
            lambda u, **_: httpx.Response(200, content=b"x" * (1024 * 1024 + 1)),
            "jwks_body_too_large",
        ),
    ],
)
def test_verify_mandate_reports_jwks_fetch_failed_with_the_cause(
    monkeypatch, as_signing_key, holder_key, url, handler, cause
) -> None:
    calls = {"count": 0}

    def counted(u: str, **kwargs: Any) -> httpx.Response:
        calls["count"] += 1
        if handler is None:
            raise AssertionError("no request is expected")
        return handler(u, **kwargs)

    patch_jwks_http(monkeypatch, counted)
    value, nonce = _mandate(as_signing_key, holder_key)
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks_url=url,
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=nonce,
        )
    assert err.value.code == "jwks_fetch_failed"
    assert isinstance(err.value.__cause__, NetworkError)
    assert err.value.__cause__.code == cause
    assert err.value.__cause__.retryable is False
    assert calls["count"] == (0 if handler is None else 1)


@pytest.mark.parametrize(
    ("url", "handler", "cause"),
    [
        ("http://jwks.example.invalid/jwks.json", None, "jwks_url_insecure"),
        (
            JWKS_URL,
            lambda u, **_: httpx.Response(307, headers={"location": "https://other.example/"}),
            "jwks_redirect_refused",
        ),
        (
            JWKS_URL,
            lambda u, **_: httpx.Response(200, content=b"x" * (1024 * 1024 + 1)),
            "jwks_body_too_large",
        ),
    ],
)
def test_verify_catalog_reports_jwks_fetch_failed_with_the_cause(
    monkeypatch, merchant_signing_key, url, handler, cause
) -> None:
    def counted(u: str, **kwargs: Any) -> httpx.Response:
        if handler is None:
            raise AssertionError("no request is expected")
        return handler(u, **kwargs)

    patch_jwks_http(monkeypatch, counted)
    catalog = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=[
            CatalogItem(
                sku="sku-1",
                name="One",
                amount_minor=100,
                currency="EUR",
                in_stock=True,
                offer_url="/products/one",
            )
        ],
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
    )
    with pytest.raises(OfferVerifyError) as err:
        verify_catalog(catalog, url, expected_merchant="https://shop.example.com")
    assert err.value.code == "jwks_fetch_failed"
    assert isinstance(err.value.__cause__, NetworkError)
    assert err.value.__cause__.code == cause


# ---------------------------------------------------------------------------
# A malformed KB-JWT payload
# ---------------------------------------------------------------------------


def _presentation_with_kb_payload(as_signing_key, holder_key, nonce: str, payload: bytes) -> str:
    base, _, _, _ = issue_mandate_fixture(as_key=as_signing_key, holder_key=holder_key)
    # A really signed KB-JWT whose payload is the given bytes: the payload
    # is the only thing wrong with it.
    header = {"typ": "kb+jwt", "alg": holder_key.alg, "jwk": public_members(holder_key.public_jwk)}
    signing_input = f"{b64url_encode(compact_json(header))}.{b64url_encode(payload)}"
    signature = raw_signature(holder_key, signing_input.encode("ascii"))
    return base + f"{signing_input}.{b64url_encode(signature)}"


@pytest.mark.parametrize("payload", [b"null", b"[]", b"7", b'"text"', b"not json"])
def test_a_malformed_kb_jwt_payload_is_kb_jwt_payload_invalid(
    as_signing_key, as_jwks, holder_key, payload
) -> None:
    nonce = b64url_encode(b"\x0a" * 16)
    value = _presentation_with_kb_payload(as_signing_key, holder_key, nonce, payload)
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=nonce,
        )
    assert err.value.code == "kb_jwt_payload_invalid"
