"""Required options, JWKS fetch limits, the error base class and typed
errors for malformed input.

The verifier never guesses a pin: a missing issuer, nonce, target URI
or merchant is refused before any network or crypto work, and a JWKS
is fetched only over https (plain http only for loopback), inside a
size and time budget.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Any, Iterator

import httpx
import pytest

import oid4pay_oid4ac
from oid4pay_oid4ac import (
    CatalogItem,
    JWKSCache,
    MandateVerifyError,
    NetworkError,
    OfferSignatureHeaders,
    OfferVerifyError,
    OID4PayError,
    TrustedIssuer,
    canonical_offer_digest,
    fetch_jwks,
    serve_catalog,
    verify_catalog,
    verify_mandate,
    verify_offer,
)
from oid4pay_oid4ac._jwk import b64url_encode
from oid4pay_oid4ac._jwks import DEFAULT_MAX_RESPONSE_BYTES
from oid4pay_oid4ac.offer import (
    MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
    MAX_OFFER_SIGNATURE_LIFETIME_SECONDS,
)

from tests.conftest import (
    AP2_ISSUER,
    AP2_NONCE,
    DEFAULT_AS_ISSUER,
    DEFAULT_MERCHANT_AUDIENCE,
    build_presentation,
    build_signed_offer,
    make_es256_signing_key,
    mint_ap2_presentation,
    patch_jwks_http,
)

JWKS_URL = "https://as.oid4pay.com/.well-known/jwks.json"


def _no_network(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    calls = {"count": 0}

    def handler(url: str, **_: Any) -> httpx.Response:
        calls["count"] += 1
        raise AssertionError("no network call is expected")

    patch_jwks_http(monkeypatch, handler)
    return calls


# ---------------------------------------------------------------------------
# Error base class
# ---------------------------------------------------------------------------


def test_every_sdk_error_derives_from_the_common_base() -> None:
    assert issubclass(MandateVerifyError, OID4PayError)
    assert issubclass(OfferVerifyError, OID4PayError)
    assert issubclass(NetworkError, OID4PayError)
    # The older bases stay for callers that already catch them.
    assert issubclass(MandateVerifyError, ValueError)
    assert issubclass(OfferVerifyError, ValueError)
    assert issubclass(NetworkError, RuntimeError)
    assert "OID4PayError" in oid4pay_oid4ac.__all__
    assert OID4PayError.__mro__[1] is Exception


# ---------------------------------------------------------------------------
# verify_mandate: required options
# ---------------------------------------------------------------------------


@pytest.fixture
def presentation(as_signing_key, holder_key) -> tuple[str, str]:
    nonce = b64url_encode(b"\x07" * 16)
    value, _, _ = build_presentation(as_key=as_signing_key, holder_key=holder_key, nonce=nonce)
    return value, nonce


@pytest.mark.parametrize("bad_nonce", [None, "", 7, b"nonce"])
def test_missing_or_empty_nonce_is_invalid_options(
    monkeypatch, presentation, as_jwks, bad_nonce
) -> None:
    calls = _no_network(monkeypatch)
    value, _ = presentation
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks_url=JWKS_URL,
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=bad_nonce,
        )
    assert err.value.code == "invalid_options"
    assert "expected_nonce" in err.value.message
    assert calls["count"] == 0


def test_omitted_nonce_is_invalid_options(presentation, as_jwks) -> None:
    value, _ = presentation
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value, DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks, expected_issuer=DEFAULT_AS_ISSUER
        )
    assert err.value.code == "invalid_options"
    assert "expected_nonce" in err.value.message


@pytest.mark.parametrize("bad_issuer", [None, "", 5])
def test_missing_or_empty_issuer_is_invalid_options(
    monkeypatch, presentation, as_jwks, bad_issuer
) -> None:
    calls = _no_network(monkeypatch)
    value, nonce = presentation
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks_url=JWKS_URL,
            expected_issuer=bad_issuer,
            expected_nonce=nonce,
        )
    assert err.value.code == "invalid_options"
    assert "expected_issuer" in err.value.message
    assert calls["count"] == 0


def test_options_are_checked_before_the_presentation_is_read(as_jwks) -> None:
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate("not-a-presentation", DEFAULT_MERCHANT_AUDIENCE, jwks=as_jwks)
    assert err.value.code == "invalid_options"


def test_an_empty_trusted_issuer_list_does_not_stand_in_for_the_issuer(
    presentation, as_jwks
) -> None:
    value, nonce = presentation
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_nonce=nonce,
            trusted_issuers=[],
        )
    assert err.value.code == "invalid_options"
    assert "expected_issuer" in err.value.message


def test_a_trusted_issuer_list_stands_in_for_expected_issuer() -> None:
    issuer_key = make_es256_signing_key("ap2-issuer-1")
    holder_key = make_es256_signing_key("ap2-holder-1")
    vector = mint_ap2_presentation(issuer_key=issuer_key, holder_key=holder_key)
    result = verify_mandate(
        vector.presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        trusted_issuers=[TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": [issuer_key.public_jwk]})],
        expected_nonce=AP2_NONCE,
    )
    assert result.issuer == AP2_ISSUER
    # The nonce stays required on the trusted-issuer path.
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            vector.presentation,
            DEFAULT_MERCHANT_AUDIENCE,
            trusted_issuers=[
                TrustedIssuer(issuer=AP2_ISSUER, jwks={"keys": [issuer_key.public_jwk]})
            ],
        )
    assert err.value.code == "invalid_options"
    assert "expected_nonce" in err.value.message


def test_a_mandate_from_another_issuer_is_refused(presentation, as_jwks) -> None:
    value, nonce = presentation
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_issuer="https://other-as.example.com",
            expected_nonce=nonce,
        )
    assert err.value.code == "invalid_mandate_claims"


# ---------------------------------------------------------------------------
# verify_offer and verify_catalog: required options
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [None, "", 3])
def test_verify_offer_requires_the_target_uri(
    merchant_signing_key, merchant_jwks, offer_body, bad
) -> None:
    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    headers = OfferSignatureHeaders(
        signature_input=bundle.signature_input,
        signature=bundle.signature,
        content_digest=bundle.content_digest,
        target_uri=bundle.target_uri,
    )
    with pytest.raises(OfferVerifyError) as err:
        verify_offer(bundle.body, headers, merchant_jwks, expected_target_uri=bad)
    assert err.value.code == "invalid_options"
    assert "expected_target_uri" in err.value.message
    with pytest.raises(OfferVerifyError) as err:
        verify_offer(bundle.body, headers, merchant_jwks)
    assert err.value.code == "invalid_options"
    assert verify_offer(
        bundle.body, headers, merchant_jwks, expected_target_uri=bundle.target_uri
    ).keyid == merchant_signing_key.kid


def _catalog(key) -> dict[str, Any]:
    return serve_catalog(
        merchant_audience="https://shop.example.com",
        items=[
            CatalogItem(
                sku="demo-tote",
                name="Tote",
                amount_minor=8999,
                currency="EUR",
                in_stock=True,
                offer_url="/products/demo-tote",
            )
        ],
        merchant_signing_key=key.private_jwk(),
        keyid=key.kid,
    )


@pytest.mark.parametrize("bad", [None, "", 3])
def test_verify_catalog_requires_the_merchant(monkeypatch, merchant_signing_key, bad) -> None:
    calls = _no_network(monkeypatch)
    with pytest.raises(OfferVerifyError) as err:
        verify_catalog(_catalog(merchant_signing_key), JWKS_URL, expected_merchant=bad)
    assert err.value.code == "invalid_options"
    assert "expected_merchant" in err.value.message
    with pytest.raises(OfferVerifyError) as err:
        verify_catalog(_catalog(merchant_signing_key), JWKS_URL)
    assert err.value.code == "invalid_options"
    assert calls["count"] == 0


# ---------------------------------------------------------------------------
# JWKS fetch: scheme, size, timeout
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://as.oid4pay.com/jwks.json",
        "http://localhost.evil.example/jwks.json",
        "http://127.0.0.2/jwks.json",
        "ftp://as.oid4pay.com/jwks.json",
        "file:///etc/passwd",
        "//as.oid4pay.com/jwks.json",
        "https:///jwks.json",
        "",
        None,
        42,
    ],
)
def test_jwks_url_must_be_https(monkeypatch, url) -> None:
    calls = _no_network(monkeypatch)
    with pytest.raises(NetworkError) as err:
        fetch_jwks(url)
    assert err.value.retryable is False
    assert err.value.code in {"jwks_url_insecure", "jwks_url_invalid"}
    assert calls["count"] == 0


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/jwks.json",
        "http://localhost:8080/jwks.json",
        "http://127.0.0.1:9000/jwks.json",
        "http://[::1]:9000/jwks.json",
        "https://as.oid4pay.com/jwks.json",
    ],
)
def test_jwks_url_https_or_loopback_http_is_fetched(monkeypatch, url) -> None:
    patch_jwks_http(monkeypatch, lambda u, **_: httpx.Response(200, json={"keys": []}))
    assert fetch_jwks(url) == {"keys": []}


def test_the_cache_and_verify_mandate_refuse_an_insecure_url(
    monkeypatch, presentation
) -> None:
    calls = _no_network(monkeypatch)
    value, nonce = presentation
    with pytest.raises(NetworkError):
        JWKSCache().get("http://as.oid4pay.com/jwks.json")
    with pytest.raises(MandateVerifyError) as err:
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks_url="http://as.oid4pay.com/jwks.json",
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=nonce,
        )
    assert err.value.code == "jwks_fetch_failed"
    assert calls["count"] == 0


def test_a_response_over_one_mebibyte_is_refused(monkeypatch) -> None:
    body = b'{"keys": [], "pad": "' + b"a" * DEFAULT_MAX_RESPONSE_BYTES + b'"}'
    patch_jwks_http(monkeypatch, lambda u, **_: httpx.Response(200, content=body))
    with pytest.raises(NetworkError) as err:
        fetch_jwks(JWKS_URL, sleep=lambda _: None)
    assert err.value.code == "jwks_body_too_large"
    assert err.value.retryable is False


def test_the_declared_length_refuses_before_reading(monkeypatch) -> None:
    read = {"chunks": 0}

    class _Stream(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            read["chunks"] += 1
            yield b"{}"

    response = httpx.Response(
        200,
        headers={"content-length": str(DEFAULT_MAX_RESPONSE_BYTES + 1)},
        stream=_Stream(),
    )
    patch_jwks_http(monkeypatch, lambda u, **_: response)
    with pytest.raises(NetworkError) as err:
        fetch_jwks(JWKS_URL)
    assert err.value.code == "jwks_body_too_large"
    assert read["chunks"] == 0


def test_an_endless_body_is_cut_off_at_the_cap(monkeypatch) -> None:
    read = {"bytes": 0}
    chunk = b"a" * 65536

    class _Endless(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            while True:
                read["bytes"] += len(chunk)
                yield chunk

    patch_jwks_http(
        monkeypatch, lambda u, **_: httpx.Response(200, stream=_Endless())
    )
    with pytest.raises(NetworkError) as err:
        fetch_jwks(JWKS_URL)
    assert err.value.code == "jwks_body_too_large"
    assert read["bytes"] <= DEFAULT_MAX_RESPONSE_BYTES + len(chunk)


def test_a_response_at_the_cap_is_accepted(monkeypatch) -> None:
    prefix = b'{"keys": [], "pad": "'
    suffix = b'"}'
    body = prefix + b"a" * (DEFAULT_MAX_RESPONSE_BYTES - len(prefix) - len(suffix)) + suffix
    assert len(body) == DEFAULT_MAX_RESPONSE_BYTES
    patch_jwks_http(monkeypatch, lambda u, **_: httpx.Response(200, content=body))
    assert fetch_jwks(JWKS_URL)["keys"] == []


def test_the_timeout_is_passed_to_the_transport_and_redirects_are_not_followed(
    monkeypatch,
) -> None:
    seen: dict[str, Any] = {}

    def handler(url: str, **kwargs: Any) -> httpx.Response:
        seen.update(kwargs)
        return httpx.Response(200, json={"keys": []})

    patch_jwks_http(monkeypatch, handler)
    fetch_jwks(JWKS_URL, timeout=2.5)
    assert seen["timeout"] == 2.5
    assert seen["follow_redirects"] is False


def test_a_redirect_is_a_failure_not_a_follow(monkeypatch) -> None:
    patch_jwks_http(
        monkeypatch,
        lambda u, **_: httpx.Response(302, headers={"location": "http://evil.example/"}),
    )
    with pytest.raises(NetworkError) as err:
        fetch_jwks(JWKS_URL)
    assert err.value.code == "jwks_redirect_refused"
    assert err.value.retryable is False


def test_running_out_of_attempts_raises_a_network_error_not_an_assertion() -> None:
    with pytest.raises(NetworkError) as err:
        fetch_jwks(JWKS_URL, max_retries=-1)
    assert err.value.code == "jwks_fetch_failed"


# ---------------------------------------------------------------------------
# Signature lifetime
# ---------------------------------------------------------------------------


def _offer_with_lifetime(key, body, lifetime: int):
    now = int(time.time())
    return build_signed_offer(key=key, body=body, created=now, expires=now + lifetime)


def _headers(bundle) -> OfferSignatureHeaders:
    return OfferSignatureHeaders(
        signature_input=bundle.signature_input,
        signature=bundle.signature,
        content_digest=bundle.content_digest,
        target_uri=bundle.target_uri,
    )


def test_an_offer_signature_lives_at_most_300_seconds(
    merchant_signing_key, merchant_jwks, offer_body
) -> None:
    assert MAX_OFFER_SIGNATURE_LIFETIME_SECONDS == 300
    ok = _offer_with_lifetime(merchant_signing_key, offer_body, 300)
    verify_offer(ok.body, _headers(ok), merchant_jwks, expected_target_uri=ok.target_uri)
    long = _offer_with_lifetime(merchant_signing_key, offer_body, 301)
    with pytest.raises(OfferVerifyError) as err:
        verify_offer(long.body, _headers(long), merchant_jwks, expected_target_uri=long.target_uri)
    assert err.value.code == "offer_signature_lifetime_exceeded"


def test_an_offer_valid_for_days_is_refused(
    merchant_signing_key, merchant_jwks, offer_body
) -> None:
    long = _offer_with_lifetime(merchant_signing_key, offer_body, 7 * 86400)
    with pytest.raises(OfferVerifyError) as err:
        verify_offer(long.body, _headers(long), merchant_jwks, expected_target_uri=long.target_uri)
    assert err.value.code == "offer_signature_lifetime_exceeded"


def _reforge(response: dict[str, Any], key, mutate) -> dict[str, Any]:
    """Change the signed body and re-sign it with the same key, so a
    check after the signature is what refuses it."""

    from tests.test_catalog import _resign

    body = {
        k: v
        for k, v in response.items()
        if k not in ("signature", "signature_input", "content_digest")
    }
    mutate(body)
    canonical = json.dumps(
        body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode("utf-8")
    digest = base64.b64encode(hashlib.sha256(canonical).digest()).decode("ascii")
    body["content_digest"] = f"sha-256=:{digest}:"
    body["signature_input"] = response["signature_input"]
    body["signature"] = response["signature"]
    return _resign(body, key)


def test_a_catalog_signature_lives_at_most_600_seconds(merchant_signing_key) -> None:
    assert MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS == 600
    now = int(time.time())
    jwks = {"keys": [merchant_signing_key.public_jwk]}
    response = serve_catalog(
        merchant_audience="https://shop.example.com",
        items=[],
        merchant_signing_key=merchant_signing_key.private_jwk(),
        keyid=merchant_signing_key.kid,
        ttl_seconds=600,
        now=now,
    )
    verify_catalog(response, jwks, expected_merchant="https://shop.example.com", now=now)

    from tests.test_catalog import _resign

    longer = dict(response)
    longer["signature_input"] = re.sub(
        r"expires=(\d+)", lambda m: f"expires={int(m.group(1)) + 1}", response["signature_input"]
    )
    longer = _resign(longer, merchant_signing_key)
    with pytest.raises(OfferVerifyError) as err:
        verify_catalog(longer, jwks, expected_merchant="https://shop.example.com", now=now)
    assert err.value.code == "catalog_signature_lifetime_exceeded"


# ---------------------------------------------------------------------------
# Malformed input raises the SDK's typed errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        None,
        "Signature-Input: x",
        {"signature_input": "x"},
        OfferSignatureHeaders(signature_input=None, signature="s", content_digest="d"),  # type: ignore[arg-type]
        OfferSignatureHeaders(signature_input="a=(\"@method\")", signature=7, content_digest="d"),  # type: ignore[arg-type]
        OfferSignatureHeaders(
            signature_input="a=()", signature="s", content_digest="d", method=None  # type: ignore[arg-type]
        ),
        OfferSignatureHeaders(
            signature_input="a=()", signature="s", content_digest="d", target_uri=None  # type: ignore[arg-type]
        ),
    ],
)
def test_malformed_signature_headers_raise_a_typed_error(merchant_jwks, headers) -> None:
    with pytest.raises(OfferVerifyError):
        verify_offer({}, headers, merchant_jwks, expected_target_uri="https://shop.example.com/o")


@pytest.mark.parametrize("body", [object(), {1, 2}, float("nan"), {"a": b"bytes"}])
def test_an_offer_body_that_is_not_json_raises_a_typed_error(
    merchant_signing_key, merchant_jwks, offer_body, body
) -> None:
    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    with pytest.raises(OfferVerifyError) as err:
        verify_offer(body, _headers(bundle), merchant_jwks, expected_target_uri=bundle.target_uri)
    assert isinstance(err.value, OID4PayError)
    with pytest.raises(OfferVerifyError):
        canonical_offer_digest(object())


@pytest.mark.parametrize(
    "target",
    ["not a url", "https://[bad/offer", "/relative/path"],
)
def test_a_malformed_target_uri_raises_a_typed_error(
    merchant_signing_key, merchant_jwks, offer_body, target
) -> None:
    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    headers = OfferSignatureHeaders(
        signature_input=bundle.signature_input,
        signature=bundle.signature,
        content_digest=bundle.content_digest,
        target_uri=target,
    )
    with pytest.raises(OfferVerifyError):
        verify_offer(bundle.body, headers, merchant_jwks, expected_target_uri=target)


@pytest.mark.parametrize(
    "jwks", [None, [], "keys", {"keys": "x"}, {"keys": [None, 3, "k"]}, {"keys": [{"kid": 5}]}]
)
def test_a_malformed_jwks_raises_a_typed_error(
    merchant_signing_key, offer_body, jwks
) -> None:
    bundle = build_signed_offer(key=merchant_signing_key, body=offer_body)
    with pytest.raises(OfferVerifyError):
        verify_offer(
            bundle.body, _headers(bundle), jwks, expected_target_uri=bundle.target_uri
        )


@pytest.mark.parametrize(
    "catalog",
    [None, [], "catalog", 7, {}, {"@context": 1}],
)
def test_a_malformed_catalog_raises_a_typed_error(catalog) -> None:
    with pytest.raises(OfferVerifyError):
        verify_catalog(catalog, {"keys": []}, expected_merchant="https://shop.example.com")


def test_catalog_members_of_the_wrong_type_raise_a_typed_error(merchant_signing_key) -> None:
    jwks = {"keys": [merchant_signing_key.public_jwk]}
    base = _catalog(merchant_signing_key)

    def check(mutate) -> None:
        forged = _reforge(base, merchant_signing_key, mutate)
        with pytest.raises(OfferVerifyError) as err:
            verify_catalog(forged, jwks, expected_merchant="https://shop.example.com")
        assert err.value.code == "catalog_signature_malformed"

    check(lambda b: b.update(generated_at=5))
    check(lambda b: b.update(expires_at=None))
    check(lambda b: b.update(page={"number": "x"}))
    check(lambda b: b.update(page={"size": [1]}))
    check(lambda b: b["items"][0].update(amount_minor="abc"))
    check(lambda b: b["items"][0].update(amount_minor=[1]))
    check(lambda b: b.update(items="nope"))
    check(lambda b: b.update(items=[7]))


@pytest.mark.parametrize(
    "value",
    [None, 5, [], {}, "x", "a" * 10_000, "a.b", "a.b.c", ".", "..", "~", "a~b~", "\x00"],
)
def test_garbage_presentations_raise_a_typed_error(value, as_jwks) -> None:
    with pytest.raises(MandateVerifyError):
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=as_jwks,
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce="n",
        )


@pytest.mark.parametrize("audience", [None, "", 5, [], b"aud"])
def test_a_malformed_audience_raises_a_typed_error(presentation, as_jwks, audience) -> None:
    value, nonce = presentation
    with pytest.raises(MandateVerifyError):
        verify_mandate(
            value,
            audience,
            jwks=as_jwks,
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=nonce,
        )


@pytest.mark.parametrize(
    "jwks", [[], "keys", {"keys": "x"}, {"keys": [None]}, {"keys": [{"kid": 1}]}, {}]
)
def test_a_malformed_mandate_jwks_raises_a_typed_error(presentation, jwks) -> None:
    value, nonce = presentation
    with pytest.raises(MandateVerifyError):
        verify_mandate(
            value,
            DEFAULT_MERCHANT_AUDIENCE,
            jwks=jwks,
            expected_issuer=DEFAULT_AS_ISSUER,
            expected_nonce=nonce,
        )


def test_a_mutated_presentation_never_raises_a_bare_exception(
    presentation, as_jwks
) -> None:
    value, nonce = presentation
    for i in range(0, len(value), 7):
        mutated = value[:i] + ("A" if value[i] != "A" else "B") + value[i + 1 :]
        for candidate in (mutated, value[:i], value[i:]):
            try:
                verify_mandate(
                    candidate,
                    DEFAULT_MERCHANT_AUDIENCE,
                    jwks=as_jwks,
                    expected_issuer=DEFAULT_AS_ISSUER,
                    expected_nonce=nonce,
                )
            except OID4PayError:
                pass
