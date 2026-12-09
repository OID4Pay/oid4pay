"""Tests for the OpenTelemetry adapter (Python SDK).

OpenTelemetry adapter smoke suite:

1. Default-off: a SDK client constructed without OTelAdapter emits
   zero spans + zero metrics for a JWKS fetch.
2. With the adapter wired, a JWKS fetch produces one span with the
   expected attributes.
3. ``record_dpop_proof`` bumps the DPoP counter.
4. ``record_status_list_check`` bumps the status-list counter under
   the right ``outcome`` label.
5. ``event_hooks`` on an httpx client inject W3C ``traceparent`` on
   the outbound request.
6. The constructor refuses to build without both providers.

Every test uses an in-memory span exporter + ``InMemoryMetricReader``
so the suite stays hermetic and runs in well under a second.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from tests.conftest import patch_jwks_http

pytest.importorskip("opentelemetry.sdk")

from oid4pay_oid4ac._jwks import fetch_jwks


# ---------------------------------------------------------------------------
# Harness helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def otel_harness() -> dict[str, Any]:
    """Provider + in-memory exporter harness shared across tests."""

    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    span_exporter = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))

    metric_reader = InMemoryMetricReader()
    meter_provider = MeterProvider(metric_readers=[metric_reader])

    yield {
        "span_exporter": span_exporter,
        "tracer_provider": tracer_provider,
        "metric_reader": metric_reader,
        "meter_provider": meter_provider,
    }

    tracer_provider.shutdown()
    meter_provider.shutdown()


def _collect_metric_points(
    metric_reader: Any, name: str
) -> list[Any]:
    """Return the data points for an instrument by name, or an empty list."""

    data = metric_reader.get_metrics_data()
    if data is None:
        return []
    points: list[Any] = []
    for resource_metrics in data.resource_metrics:
        for scope_metrics in resource_metrics.scope_metrics:
            for metric in scope_metrics.metrics:
                if metric.name != name:
                    continue
                points.extend(metric.data.data_points)
    return points


def _attr(point: Any, key: str) -> Any:
    """Resolve a metric data-point attribute to its raw value or None."""

    return point.attributes.get(key)


class _MockTransport:
    """Tiny ``httpx.MockTransport``-compatible callable that returns
    a fixed sequence of responses (test-only)."""

    def __init__(self, responses: list[httpx.Response]) -> None:
        self.responses = responses
        self.count = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        idx = min(self.count, len(self.responses) - 1)
        self.count += 1
        return self.responses[idx]


# ---------------------------------------------------------------------------
# Test 1: default-off
# ---------------------------------------------------------------------------


def test_otel_default_off_zero_emission(
    otel_harness: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A SDK client used WITHOUT OTelAdapter emits zero spans + zero
    metrics. The OTel harness providers are constructed but never
    wired into the SDK."""

    calls = _MockTransport(
        [httpx.Response(200, json={"keys": [{"kid": "k1"}]})]
    )

    def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        transport = httpx.MockTransport(calls)
        with httpx.Client(transport=transport) as client:
            return client.get(url)

    patch_jwks_http(monkeypatch, fake_get)

    # Drive a real JWKS fetch with the default NoopObserver: the SDK
    # core never touches OpenTelemetry.
    result = fetch_jwks(
        "https://example.com/.well-known/jwks.json",
        sleep=lambda _s: None,
    )
    assert result == {"keys": [{"kid": "k1"}]}

    # Zero spans escaped into the harness exporter.
    spans = otel_harness["span_exporter"].get_finished_spans()
    assert len(spans) == 0, (
        f"expected 0 spans without OTelAdapter, got {len(spans)}"
    )

    # Zero oid4pay_sdk_* metrics fired.
    data = otel_harness["metric_reader"].get_metrics_data()
    if data is not None:
        for rm in data.resource_metrics:
            for sm in rm.scope_metrics:
                for metric in sm.metrics:
                    assert not metric.name.startswith("oid4pay_sdk_"), (
                        "expected zero oid4pay_sdk_* metrics off by "
                        f"default, found {metric.name}"
                    )


# ---------------------------------------------------------------------------
# Test 2: JWKS fetch produces a span with the expected attributes
# ---------------------------------------------------------------------------


def test_otel_jwks_fetch_emits_span(
    otel_harness: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the adapter wired, FetchJWKS emits one span + one
    duration sample under endpoint=jwks outcome=ok."""

    from oid4pay_oid4ac.otel import (
        ATTR_ENDPOINT,
        ATTR_JWKS_URL,
        ATTR_OUTCOME,
        ENDPOINT_JWKS,
        METRIC_REQUEST_DURATION,
        OUTCOME_OK,
        SPAN_PREFIX,
        OTelAdapter,
    )

    adapter = OTelAdapter(
        tracer_provider=otel_harness["tracer_provider"],
        meter_provider=otel_harness["meter_provider"],
    )

    calls = _MockTransport(
        [httpx.Response(200, json={"keys": [{"kid": "k1"}]})]
    )

    def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        transport = httpx.MockTransport(calls)
        with httpx.Client(transport=transport) as client:
            return client.get(url)

    patch_jwks_http(monkeypatch, fake_get)

    jwks_url = "https://example.com/.well-known/jwks.json"
    result = fetch_jwks(
        jwks_url, sleep=lambda _s: None, observer=adapter.observer
    )
    assert result == {"keys": [{"kid": "k1"}]}

    spans = otel_harness["span_exporter"].get_finished_spans()
    assert len(spans) == 1, f"expected 1 span, got {len(spans)}"
    span = spans[0]
    assert span.name == SPAN_PREFIX + ENDPOINT_JWKS
    assert span.attributes[ATTR_ENDPOINT] == ENDPOINT_JWKS
    assert span.attributes[ATTR_JWKS_URL] == jwks_url

    points = _collect_metric_points(
        otel_harness["metric_reader"], METRIC_REQUEST_DURATION
    )
    matching = [
        p
        for p in points
        if _attr(p, ATTR_ENDPOINT) == ENDPOINT_JWKS
        and _attr(p, ATTR_OUTCOME) == OUTCOME_OK
    ]
    assert len(matching) == 1, (
        f"expected one ok histogram sample, got {len(matching)}"
    )
    assert matching[0].count == 1


# ---------------------------------------------------------------------------
# Test 3: DPoP counter increments
# ---------------------------------------------------------------------------


def test_otel_record_dpop_proof_increments_counter(
    otel_harness: dict[str, Any],
) -> None:
    """``record_dpop_proof`` bumps ``oid4pay_sdk_dpop_proof_total`` once
    per call (no labels)."""

    from oid4pay_oid4ac.otel import (
        METRIC_DPOP_PROOF_TOTAL,
        OTelAdapter,
    )

    adapter = OTelAdapter(
        tracer_provider=otel_harness["tracer_provider"],
        meter_provider=otel_harness["meter_provider"],
    )
    adapter.record_dpop_proof(alg="ML-DSA-65", jti="jti-1")
    adapter.record_dpop_proof(alg="ML-DSA-65", jti="jti-2")
    adapter.record_dpop_proof()  # no labels supplied; counter still bumps

    points = _collect_metric_points(
        otel_harness["metric_reader"], METRIC_DPOP_PROOF_TOTAL
    )
    assert len(points) == 1, (
        f"expected 1 dpop counter point, got {len(points)}"
    )
    assert points[0].value == 3, (
        f"expected dpop counter total 3, got {points[0].value}"
    )


# ---------------------------------------------------------------------------
# Test 4: Status-list counter increments with outcome label
# ---------------------------------------------------------------------------


def test_otel_record_status_list_check_increments_counter(
    otel_harness: dict[str, Any],
) -> None:
    """``record_status_list_check`` bumps
    ``oid4pay_sdk_status_list_check_total{outcome=...}``."""

    from oid4pay_oid4ac.otel import (
        ATTR_OUTCOME,
        METRIC_STATUS_LIST_TOTAL,
        OUTCOME_ERROR,
        OUTCOME_OK,
        OTelAdapter,
    )

    adapter = OTelAdapter(
        tracer_provider=otel_harness["tracer_provider"],
        meter_provider=otel_harness["meter_provider"],
    )
    adapter.record_status_list_check(OUTCOME_OK, mandate_id="m-abc")
    adapter.record_status_list_check(OUTCOME_OK, mandate_id="m-def")
    adapter.record_status_list_check(OUTCOME_ERROR, mandate_id="m-ghi")

    points = _collect_metric_points(
        otel_harness["metric_reader"], METRIC_STATUS_LIST_TOTAL
    )
    ok_total = sum(
        p.value for p in points if _attr(p, ATTR_OUTCOME) == OUTCOME_OK
    )
    err_total = sum(
        p.value
        for p in points
        if _attr(p, ATTR_OUTCOME) == OUTCOME_ERROR
    )
    assert ok_total == 2, f"expected status_list ok=2, got {ok_total}"
    assert err_total == 1, (
        f"expected status_list error=1, got {err_total}"
    )


# ---------------------------------------------------------------------------
# Test 5: W3C traceparent header injection on outbound httpx requests
# ---------------------------------------------------------------------------


def test_otel_traceparent_propagation_injects_header(
    otel_harness: dict[str, Any],
) -> None:
    """The ``event_hooks`` mapping installs request + response
    callbacks that wrap each outbound request in a CLIENT-kind span
    and inject W3C ``traceparent`` into the request headers."""

    from oid4pay_oid4ac.otel import (
        ATTR_ENDPOINT,
        ATTR_OUTCOME,
        ATTR_STATUS_CODE,
        ENDPOINT_HEADER,
        ENDPOINT_PAR,
        METRIC_REQUEST_DURATION,
        OUTCOME_OK,
        SPAN_PREFIX,
        OTelAdapter,
    )

    adapter = OTelAdapter(
        tracer_provider=otel_harness["tracer_provider"],
        meter_provider=otel_harness["meter_provider"],
    )

    seen_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        # Capture the headers the wire saw so the test can assert
        # the propagator injection took effect AND the marker
        # endpoint header was stripped before transport.
        for key, value in request.headers.items():
            seen_headers[key.lower()] = value
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    client = httpx.Client(
        transport=transport, event_hooks=adapter.event_hooks()
    )

    # Tag this request as a PAR call.
    resp = client.post(
        "https://as.example.com/oauth/par",
        headers={ENDPOINT_HEADER: ENDPOINT_PAR},
        content=b"body",
    )
    assert resp.status_code == 200

    # traceparent injected into the outbound headers.
    assert "traceparent" in seen_headers, (
        "expected traceparent header on outbound request, "
        f"got {sorted(seen_headers)}"
    )
    # Marker header was stripped before transport.
    assert ENDPOINT_HEADER.lower() not in seen_headers, (
        f"{ENDPOINT_HEADER} marker leaked to the wire"
    )

    client.close()

    spans = otel_harness["span_exporter"].get_finished_spans()
    assert len(spans) == 1, (
        f"expected 1 transport span, got {len(spans)}"
    )
    assert spans[0].name == SPAN_PREFIX + ENDPOINT_PAR
    assert spans[0].attributes[ATTR_STATUS_CODE] == 200

    points = _collect_metric_points(
        otel_harness["metric_reader"], METRIC_REQUEST_DURATION
    )
    matching = [
        p
        for p in points
        if _attr(p, ATTR_ENDPOINT) == ENDPOINT_PAR
        and _attr(p, ATTR_OUTCOME) == OUTCOME_OK
    ]
    assert len(matching) == 1, (
        f"expected 1 ok histogram sample for endpoint=par, "
        f"got {len(matching)}"
    )


# ---------------------------------------------------------------------------
# Test 6: Constructor refuses to build without both providers
# ---------------------------------------------------------------------------


def test_otel_constructor_requires_both_providers(
    otel_harness: dict[str, Any],
) -> None:
    """``OTelAdapter`` keeps the "OFF by default" guarantee at the
    type-system level: omitting either provider raises ``ValueError``
    so the consumer cannot accidentally wire a half-configured
    adapter."""

    from oid4pay_oid4ac.otel import OTelAdapter

    with pytest.raises(ValueError) as ctx:
        OTelAdapter(
            tracer_provider=None,
            meter_provider=otel_harness["meter_provider"],
        )
    assert "tracer_provider" in str(ctx.value)

    with pytest.raises(ValueError) as ctx:
        OTelAdapter(
            tracer_provider=otel_harness["tracer_provider"],
            meter_provider=None,
        )
    assert "meter_provider" in str(ctx.value)

    with pytest.raises(ValueError):
        OTelAdapter(tracer_provider=None, meter_provider=None)
