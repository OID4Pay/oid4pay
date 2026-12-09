"""JWKS retry policy tests.

SDK fetch hardening contract:

- JWKS fetch retries with exponential backoff + jitter (max 3 retries,
  base 100ms, max 5s).
- 5xx server errors retry.
- 4xx errors do not retry; surface immediately.
- Transport errors retry (treated as 5xx-equivalent).
- After the retry budget is exhausted, the SDK raises NetworkError.

These tests do not hit the network: they pass a synthetic
``transport`` to httpx via ``httpx.MockTransport`` and a
no-op ``sleep`` so the suite stays sub-millisecond.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from tests.conftest import patch_jwks_http

from oid4pay_oid4ac import NetworkError
from oid4pay_oid4ac._jwks import fetch_jwks


class _Calls:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = responses
        self.count = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        idx = min(self.count, len(self.responses) - 1)
        self.count += 1
        item = self.responses[idx]
        if isinstance(item, Exception):
            raise item
        return item


def _patch_httpx(monkeypatch: pytest.MonkeyPatch, calls: _Calls) -> None:
    """Replace the module-level ``httpx.stream`` with a transport-backed
    client so the retry loop hits ``calls`` for every attempt."""

    def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        transport = httpx.MockTransport(calls)
        with httpx.Client(transport=transport) as client:
            return client.get(url)

    patch_jwks_http(monkeypatch, fake_get)


def _noop_sleep(_: float) -> None:
    return None


def test_jwks_fetch_retries_on_5xx_then_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """5xx response triggers a retry; second-attempt 200 succeeds."""

    calls = _Calls(
        [
            httpx.Response(503, json={"error": "unavailable"}),
            httpx.Response(200, json={"keys": [{"kid": "k1"}]}),
        ]
    )
    _patch_httpx(monkeypatch, calls)
    result = fetch_jwks(
        "https://example.com/.well-known/jwks.json", sleep=_noop_sleep
    )
    assert result == {"keys": [{"kid": "k1"}]}
    assert calls.count == 2


def test_jwks_fetch_does_not_retry_on_4xx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 401 / 403 / 404 surfaces immediately with no retry."""

    calls = _Calls(
        [
            httpx.Response(404, json={"error": "not found"}),
            # Sentinel: if the SDK retries we'd see this 200.
            httpx.Response(200, json={"keys": []}),
        ]
    )
    _patch_httpx(monkeypatch, calls)
    with pytest.raises(NetworkError) as ctx:
        fetch_jwks(
            "https://example.com/.well-known/jwks.json", sleep=_noop_sleep
        )
    assert ctx.value.code == "jwks_fetch_4xx"
    assert ctx.value.status_code == 404
    assert ctx.value.retryable is False
    assert calls.count == 1  # no retry


def test_jwks_fetch_exhausts_retry_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Three retries -> total 4 attempts; final 5xx raises NetworkError."""

    calls = _Calls(
        [
            httpx.Response(500, json={}),
            httpx.Response(502, json={}),
            httpx.Response(503, json={}),
            httpx.Response(504, json={}),
        ]
    )
    _patch_httpx(monkeypatch, calls)
    with pytest.raises(NetworkError) as ctx:
        fetch_jwks(
            "https://example.com/.well-known/jwks.json", sleep=_noop_sleep
        )
    assert ctx.value.code == "jwks_fetch_5xx"
    assert ctx.value.retryable is True
    assert calls.count == 4  # 1 initial + 3 retries


def test_jwks_fetch_retries_on_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Transport errors retry too (treated as transient)."""

    calls = _Calls(
        [
            httpx.ConnectError("connection refused"),
            httpx.Response(200, json={"keys": []}),
        ]
    )
    _patch_httpx(monkeypatch, calls)
    result = fetch_jwks(
        "https://example.com/.well-known/jwks.json", sleep=_noop_sleep
    )
    assert result == {"keys": []}
    assert calls.count == 2


def test_jwks_fetch_invalid_json_does_not_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 200 with garbage body fails fast: a JSON-shape error is not
    a transient condition."""

    calls = _Calls(
        [
            httpx.Response(200, content=b"not json"),
            httpx.Response(200, json={"keys": []}),
        ]
    )
    _patch_httpx(monkeypatch, calls)
    with pytest.raises(NetworkError) as ctx:
        fetch_jwks(
            "https://example.com/.well-known/jwks.json", sleep=_noop_sleep
        )
    assert ctx.value.code == "jwks_invalid_json"
    assert ctx.value.retryable is False
    assert calls.count == 1


def test_jwks_fetch_invalid_shape_does_not_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 200 with a body missing ``keys`` is a permanent error."""

    calls = _Calls(
        [
            httpx.Response(200, json={"not_jwks": True}),
        ]
    )
    _patch_httpx(monkeypatch, calls)
    with pytest.raises(NetworkError) as ctx:
        fetch_jwks(
            "https://example.com/.well-known/jwks.json", sleep=_noop_sleep
        )
    assert ctx.value.code == "jwks_invalid_shape"
    assert ctx.value.retryable is False


def test_observer_receives_retry_and_ok_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Observer protocol surfaces retry attempts and success."""

    calls = _Calls(
        [
            httpx.Response(503, json={}),
            httpx.Response(200, json={"keys": []}),
        ]
    )
    _patch_httpx(monkeypatch, calls)

    events: list[tuple[str, ...]] = []

    class TrackingObserver:
        def on_jwks_fetch_start(self, url: str, attempt: int) -> None:
            events.append(("start", url, str(attempt)))

        def on_jwks_fetch_ok(self, url: str, attempt: int) -> None:
            events.append(("ok", url, str(attempt)))

        def on_jwks_fetch_error(
            self, url: str, attempt: int, err: str
        ) -> None:
            events.append(("error", url, str(attempt)))

        def on_jwks_retry(
            self, url: str, attempt: int, delay_ms: int
        ) -> None:
            events.append(("retry", url, str(attempt)))

        def on_verify_start(self, name: str) -> None:
            return None

        def on_verify_ok(self, name: str) -> None:
            return None

        def on_verify_error(self, name: str, code: str) -> None:
            return None

    fetch_jwks(
        "https://example.com/jwks.json",
        sleep=_noop_sleep,
        observer=TrackingObserver(),
    )
    kinds = [evt[0] for evt in events]
    assert kinds == ["start", "error", "retry", "start", "ok"]
