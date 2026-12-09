"""OpenTelemetry adapter for the OID4Pay merchant SDK (Python).

The adapter is OFF by default. Consumers opt in by constructing
:class:`OTelAdapter` and wiring it explicitly into the SDK surfaces
that emit telemetry:

- :attr:`OTelAdapter.observer` slots into the existing
  :class:`oid4pay_oid4ac.observability.Observer` protocol surface
  (``JWKSCache(observer=adapter.observer)`` and
  ``fetch_jwks(..., observer=adapter.observer)``).
- :meth:`OTelAdapter.event_hooks` returns the ``httpx`` event-hook
  mapping (``{"request": [...], "response": [...]}``) consumers
  install on their ``httpx.Client`` so every AS round-trip surfaces
  as a CLIENT-kind span tagged with ``oid4pay.endpoint``.
- :meth:`OTelAdapter.record_dpop_proof` / :meth:`OTelAdapter.record_status_list_check`
  are consumer-driven recorder methods called from the proof-creation
  and status-list-check code paths the verifier SDK does not own.

Span shape (one span per AS round-trip):

    name: oid4pay.sdk.<endpoint>
    attrs:
        oid4pay.mandate_id        (string, when known)
        oid4pay.agent_client_id   (string, when known)
        oid4pay.endpoint          (string, e.g. "par", "token",
                                   "jwks", "status_list",
                                   "verify_mandate", "verify_offer")
        oid4pay.status_code       (int,    HTTP status when known)
        oid4pay.alg               (string, JWT/JWS alg when known)
        oid4pay.dpop_jti          (string, DPoP proof jti when known)

Metrics (instrument names follow OpenMetrics; histogram unit s):

    oid4pay_sdk_request_duration_seconds   histogram f64  {endpoint, outcome}
    oid4pay_sdk_dpop_proof_total           counter   i64  (no labels)
    oid4pay_sdk_status_list_check_total    counter   i64  {outcome}

Hot-path discipline:

- Zero allocations when the SDK core is used without constructing
  :class:`OTelAdapter`. The OpenTelemetry import is local to this
  module; importing :mod:`oid4pay_oid4ac` does not import OTel.
- One span per round-trip; attributes use stable string keys.
- DPoP / status-list recording is consumer-driven via
  :meth:`record_dpop_proof` / :meth:`record_status_list_check`
  because the verifier SDK does not itself mint DPoP proofs or
  query the W3C VC Status List endpoint.

Known limitation: the adapter does not currently expose hook
points inside the request layer of :func:`verify_mandate` /
:func:`verify_offer`, so detailed per-step spans (issuer JWT verify,
KB-JWT verify, disclosure unfold) are not yet emitted. The adapter
ships as a thin wrapper around the existing Observer hook surface
and the ``httpx`` event-hook composition surface. Callers who need
per-step spans wrap :func:`verify_mandate` themselves and use the
consumer-driven recorder helpers below.
"""

from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Callable, Iterator, Mapping

if TYPE_CHECKING:  # pragma: no cover - import-time only
    import httpx
    from opentelemetry.metrics import (
        Counter,
        Histogram,
        MeterProvider,
    )
    from opentelemetry.propagators.textmap import (
        TextMapPropagator,
    )
    from opentelemetry.trace import Span, TracerProvider


# Stable span / attribute / metric names. Pinning these here keeps
# dashboards and alerts stable across SDK minor versions.
TRACER_NAME = "oid4pay.sdk.python"
METER_NAME = "oid4pay.sdk.python"

# Span name prefix; concrete spans append the endpoint.
SPAN_PREFIX = "oid4pay.sdk."

# Attribute keys (correlation IDs).
ATTR_MANDATE_ID = "oid4pay.mandate_id"
ATTR_AGENT_CLIENT_ID = "oid4pay.agent_client_id"
ATTR_ENDPOINT = "oid4pay.endpoint"
ATTR_STATUS_CODE = "oid4pay.status_code"
ATTR_ALG = "oid4pay.alg"
ATTR_DPOP_JTI = "oid4pay.dpop_jti"
ATTR_OUTCOME = "oid4pay.outcome"
ATTR_JWKS_URL = "oid4pay.jwks_url"
ATTR_ATTEMPT = "oid4pay.attempt"
ATTR_ERROR_CODE = "oid4pay.error_code"

# Endpoint labels carried on metrics + spans.
ENDPOINT_PAR = "par"
ENDPOINT_TOKEN = "token"
ENDPOINT_JWKS = "jwks"
ENDPOINT_STATUS_LIST = "status_list"
ENDPOINT_INTROSPECT = "introspect"
ENDPOINT_REVOKE = "revoke"
ENDPOINT_VERIFY_MANDATE = "verify_mandate"
ENDPOINT_VERIFY_OFFER = "verify_offer"
ENDPOINT_VERIFY_CATALOG = "verify_catalog"

# Metric names. Follow OpenMetrics: snake_case, unit suffix.
METRIC_REQUEST_DURATION = "oid4pay_sdk_request_duration_seconds"
METRIC_DPOP_PROOF_TOTAL = "oid4pay_sdk_dpop_proof_total"
METRIC_STATUS_LIST_TOTAL = "oid4pay_sdk_status_list_check_total"

OUTCOME_OK = "ok"
OUTCOME_ERROR = "error"
OUTCOME_RETRY = "retry"

# Context-key header used to tag an outbound httpx request with an
# OID4Pay endpoint label. Consumers either set the header on the
# request directly or set the ``extensions`` mapping equivalent. The
# wrapper strips the marker header before the request leaves the
# httpx transport so it never reaches the wire.
ENDPOINT_HEADER = "X-Oid4Pay-Endpoint"

_logger = logging.getLogger("oid4pay.sdk.otel")


def _endpoint_from_path(path: str) -> str:
    """Map an AS path to a canonical endpoint label.

    Returns the raw path when no match is found so the span name
    stays useful for ad-hoc debugging.
    """

    if not path or path == "/":
        return "unknown"
    if path in ("/oauth/par", "/par"):
        return ENDPOINT_PAR
    if path in ("/oauth/token", "/token"):
        return ENDPOINT_TOKEN
    if path == "/oauth/introspect":
        return ENDPOINT_INTROSPECT
    if path == "/oauth/revoke":
        return ENDPOINT_REVOKE
    if path in (
        "/oauth/jwks.json",
        "/.well-known/jwks.json",
        "/jwks.json",
    ):
        return ENDPOINT_JWKS
    if (
        path in ("/oauth/status-list", "/status-list")
        or path.startswith("/oauth/status-list/")
        or path.startswith("/status-list/")
    ):
        return ENDPOINT_STATUS_LIST
    return path


class OTelAdapter:
    """OpenTelemetry adapter for the OID4Pay merchant SDK.

    Constructor-injection surface: both ``tracer_provider`` and
    ``meter_provider`` are required. Pass
    ``opentelemetry.trace.get_tracer_provider()`` and
    ``opentelemetry.metrics.get_meter_provider()`` for the global
    OpenTelemetry SDK, or your own SDK-backed providers (typical
    for tests, which wire a manual reader against an in-memory
    metric exporter and an in-memory span exporter).

    The adapter exposes three composition surfaces:

    1. :attr:`observer` is an :class:`Observer`-shaped object the
       SDK's existing :class:`JWKSCache` / :func:`fetch_jwks`
       Observer hook surface accepts directly.
    2. :meth:`event_hooks` returns the ``httpx``-compatible
       request / response event-hook mapping. Install on the
       caller's ``httpx.Client(event_hooks=...)`` so every
       outbound AS round-trip becomes a CLIENT-kind span with
       W3C Trace Context injection.
    3. :meth:`record_dpop_proof` and
       :meth:`record_status_list_check` are recorder methods the
       consumer code calls from the proof-creation and status-list
       check paths the verifier SDK does not own.

    The adapter does not install itself globally; consumers wire it
    explicitly. This keeps the "OFF by default" guarantee
    enforceable at the API surface.

    Raises ``ValueError`` when either provider is missing.
    """

    def __init__(
        self,
        tracer_provider: "TracerProvider | None",
        meter_provider: "MeterProvider | None",
        *,
        propagators: "TextMapPropagator | None" = None,
    ) -> None:
        if tracer_provider is None:
            raise ValueError(
                "OTelAdapter requires a non-None tracer_provider"
            )
        if meter_provider is None:
            raise ValueError(
                "OTelAdapter requires a non-None meter_provider"
            )

        # Lazy import keeps the OTel dependency optional. Importing
        # this module is cheap; constructing OTelAdapter triggers
        # the OpenTelemetry import (only when the consumer opts in).
        from opentelemetry import propagate
        from opentelemetry.baggage.propagation import (
            W3CBaggagePropagator,
        )
        from opentelemetry.propagators.composite import (
            CompositePropagator,
        )
        from opentelemetry.trace.propagation.tracecontext import (
            TraceContextTextMapPropagator,
        )

        self._tracer_provider = tracer_provider
        self._meter_provider = meter_provider
        self._tracer = tracer_provider.get_tracer(TRACER_NAME)
        meter = meter_provider.get_meter(METER_NAME)

        # Three pinned instruments.
        self._request_duration: "Histogram" = meter.create_histogram(
            name=METRIC_REQUEST_DURATION,
            unit="s",
            description=(
                "Duration of OID4Pay SDK AS round-trips and "
                "verification calls in seconds."
            ),
        )
        self._dpop_proof: "Counter" = meter.create_counter(
            name=METRIC_DPOP_PROOF_TOTAL,
            description=(
                "Count of DPoP proofs the SDK has been asked to "
                "record (consumer-driven)."
            ),
        )
        self._status_list: "Counter" = meter.create_counter(
            name=METRIC_STATUS_LIST_TOTAL,
            description=(
                "Count of W3C Status List checks the SDK has been "
                "asked to record."
            ),
        )

        # W3C TraceContext + Baggage composite propagator (per the
        # OTel SDK default; explicit so test harnesses see the same
        # shape regardless of the global propagator state).
        self._propagators = propagators or CompositePropagator(
            [
                TraceContextTextMapPropagator(),
                W3CBaggagePropagator(),
            ]
        )

        # Keep a handle to the propagate module so the httpx
        # request hook can inject without re-importing on every
        # call.
        self._propagate = propagate

        # The Observer slot is a stable reference: consumers store it
        # once and pass it to JWKSCache / fetch_jwks repeatedly.
        self._observer = _OTelObserver(self)

    # ------------------------------------------------------------------
    # Composition surfaces
    # ------------------------------------------------------------------

    @property
    def observer(self) -> "_OTelObserver":
        """The :class:`Observer`-compatible adapter for the SDK's
        existing JWKS / verify hook surface.

        Wire as::

            cache = JWKSCache(observer=adapter.observer)
            # or
            fetch_jwks(url, observer=adapter.observer)
        """

        return self._observer

    def event_hooks(
        self,
    ) -> "dict[str, list[Callable[[Any], None]]]":
        """``httpx``-compatible event-hook mapping for the consumer's
        ``httpx.Client`` (or ``httpx.AsyncClient``).

        Returns a mapping::

            {
                "request":  [self._on_httpx_request],
                "response": [self._on_httpx_response],
            }

        Install via ``httpx.Client(event_hooks=adapter.event_hooks())``.
        Every request becomes a CLIENT-kind span tagged with
        ``oid4pay.endpoint``; W3C Trace Context (``traceparent``
        + ``tracestate``) and Baggage are injected into the outbound
        headers.

        Endpoint resolution checks (in order):

        1. The ``X-Oid4Pay-Endpoint`` request header (stripped from
           the wire before the request leaves the transport).
        2. A URL path heuristic (`/oauth/par` -> `par`, etc.).
        """

        return {
            "request": [self._on_httpx_request],
            "response": [self._on_httpx_response],
        }

    @contextmanager
    def span(
        self,
        endpoint: str,
        *,
        attributes: "Mapping[str, Any] | None" = None,
    ) -> "Iterator[Span]":
        """Open a CLIENT-kind span for an arbitrary OID4Pay endpoint.

        Use this from consumer code that does not run through the
        ``httpx`` event-hook surface (for example, a worker that
        calls into ``verify_mandate`` and wants a per-call span).
        The histogram fires on context exit with the appropriate
        outcome label (``ok`` on a clean exit, ``error`` if the
        context body raised).
        """

        from opentelemetry.trace import SpanKind

        attrs: dict[str, Any] = {ATTR_ENDPOINT: endpoint}
        if attributes:
            for key, value in attributes.items():
                attrs[key] = value
        start = time.perf_counter()
        outcome = OUTCOME_OK
        with self._tracer.start_as_current_span(
            SPAN_PREFIX + endpoint,
            kind=SpanKind.CLIENT,
            attributes=attrs,
        ) as span:
            try:
                yield span
            except Exception as exc:  # noqa: BLE001
                outcome = OUTCOME_ERROR
                span.set_attribute(ATTR_ERROR_CODE, type(exc).__name__)
                from opentelemetry.trace import StatusCode

                span.set_status(StatusCode.ERROR, str(exc))
                raise
            finally:
                self._record_duration(endpoint, outcome, start)

    def record_dpop_proof(
        self, alg: str | None = None, *, jti: str | None = None
    ) -> None:
        """Increment ``oid4pay_sdk_dpop_proof_total``.

        Consumers that mint DPoP proofs (the verifier SDK does not)
        call this once per proof. When ``alg`` or ``jti`` is supplied
        a one-shot synthetic span captures the proof for tracing.
        """

        self._dpop_proof.add(1)
        if alg or jti:
            from opentelemetry.trace import SpanKind

            attrs: dict[str, Any] = {ATTR_ENDPOINT: "dpop_proof"}
            if alg:
                attrs[ATTR_ALG] = alg
            if jti:
                attrs[ATTR_DPOP_JTI] = jti
            with self._tracer.start_as_current_span(
                SPAN_PREFIX + "dpop_proof",
                kind=SpanKind.INTERNAL,
                attributes=attrs,
            ):
                pass

    def record_status_list_check(
        self,
        outcome: str = OUTCOME_OK,
        *,
        mandate_id: str | None = None,
    ) -> None:
        """Increment ``oid4pay_sdk_status_list_check_total{outcome}``.

        The W3C VC Status List endpoint is queried in consumer code,
        so the SDK exposes this as a consumer hook rather than wiring
        into :func:`verify_mandate`.
        ``mandate_id`` and ``outcome`` are attached as span
        attributes when set.
        """

        if not outcome:
            outcome = OUTCOME_OK
        self._status_list.add(
            1, attributes={ATTR_OUTCOME: outcome}
        )
        from opentelemetry.trace import SpanKind, StatusCode

        attrs: dict[str, Any] = {
            ATTR_ENDPOINT: ENDPOINT_STATUS_LIST,
            ATTR_OUTCOME: outcome,
        }
        if mandate_id:
            attrs[ATTR_MANDATE_ID] = mandate_id
        with self._tracer.start_as_current_span(
            SPAN_PREFIX + ENDPOINT_STATUS_LIST,
            kind=SpanKind.CLIENT,
            attributes=attrs,
        ) as span:
            if outcome == OUTCOME_ERROR:
                span.set_status(
                    StatusCode.ERROR, "status_list_check_failed"
                )

    # ------------------------------------------------------------------
    # Internal helpers (Observer + httpx hooks)
    # ------------------------------------------------------------------

    def _record_duration(
        self, endpoint: str, outcome: str, start: float
    ) -> None:
        elapsed = time.perf_counter() - start
        self._request_duration.record(
            elapsed,
            attributes={
                ATTR_ENDPOINT: endpoint,
                ATTR_OUTCOME: outcome,
            },
        )

    # httpx event hooks: signatures match
    # https://www.python-httpx.org/advanced/event-hooks/
    def _on_httpx_request(self, request: "httpx.Request") -> None:
        """Open a CLIENT-kind span for an outbound request and inject
        W3C Trace Context into the request headers."""

        # Resolve the endpoint label.
        endpoint = request.headers.get(ENDPOINT_HEADER, "")
        if endpoint:
            # Strip the marker so it never leaves the transport.
            del request.headers[ENDPOINT_HEADER]
        if not endpoint:
            endpoint = _endpoint_from_path(request.url.path)

        from opentelemetry.trace import SpanKind

        span = self._tracer.start_span(
            SPAN_PREFIX + endpoint,
            kind=SpanKind.CLIENT,
            attributes={
                ATTR_ENDPOINT: endpoint,
                "http.method": request.method,
                "http.url": str(request.url),
            },
        )

        # Activate the span so the propagator picks up the right
        # context and injects traceparent into the outbound
        # headers.
        from opentelemetry import context as otel_context
        from opentelemetry.trace import set_span_in_context

        ctx = set_span_in_context(span)
        token = otel_context.attach(ctx)

        # Inject W3C Trace Context (+ Baggage) into the outbound
        # request headers. The headers carrier is a mutable mapping;
        # httpx.Headers satisfies the TextMap setter contract.
        self._propagators.inject(request.headers, context=ctx)

        # Stash the span + ctx + start clock on the request for the
        # response hook. ``request.extensions`` is the httpx-blessed
        # per-request bag; the underscore key avoids collisions with
        # the httpx-reserved keys.
        request.extensions["_oid4pay_otel"] = {
            "span": span,
            "endpoint": endpoint,
            "context_token": token,
            "start": time.perf_counter(),
        }

    def _on_httpx_response(self, response: "httpx.Response") -> None:
        """Close the span opened in ``_on_httpx_request`` and record
        the duration histogram with the right outcome label."""

        request = response.request
        state = request.extensions.pop("_oid4pay_otel", None)
        if state is None:
            return

        span = state["span"]
        endpoint = state["endpoint"]
        start = state["start"]
        token = state["context_token"]

        from opentelemetry import context as otel_context
        from opentelemetry.trace import StatusCode

        status_code = response.status_code
        span.set_attribute(ATTR_STATUS_CODE, status_code)
        outcome = OUTCOME_OK
        if status_code >= 500:
            outcome = OUTCOME_ERROR
            span.set_status(StatusCode.ERROR, "server_error")
        elif status_code >= 400:
            outcome = OUTCOME_ERROR
            span.set_status(StatusCode.ERROR, "client_error")
        else:
            span.set_status(StatusCode.OK)

        try:
            span.end()
        finally:
            otel_context.detach(token)

        self._record_duration(endpoint, outcome, start)


class _OTelObserver:
    """Internal Observer adapter wired to an OTelAdapter.

    Bridges the existing :class:`oid4pay_oid4ac.observability.Observer`
    Protocol surface (JWKS fetch start/ok/error/retry and verify
    start/ok/error) onto OpenTelemetry spans and the request-duration
    histogram. Constructed by :class:`OTelAdapter`; consumers do not
    instantiate this class directly.

    Every method is best-effort: a raising hook MUST NOT break the
    verifier path. Exceptions are caught, logged at debug, and
    swallowed.
    """

    def __init__(self, parent: "OTelAdapter") -> None:
        self._parent = parent
        # url -> {"span", "start", "context_token"}; the SDK does
        # not race two fetches against the same URL inside the
        # JWKSCache critical section, so a plain dict is enough.
        self._active: dict[str, dict[str, Any]] = {}

    # ----- JWKS fetch hooks -----

    def on_jwks_fetch_start(self, jwks_url: str, attempt: int) -> None:
        try:
            from opentelemetry import context as otel_context
            from opentelemetry.trace import (
                SpanKind,
                set_span_in_context,
            )

            span = self._parent._tracer.start_span(
                SPAN_PREFIX + ENDPOINT_JWKS,
                kind=SpanKind.CLIENT,
                attributes={
                    ATTR_ENDPOINT: ENDPOINT_JWKS,
                    ATTR_JWKS_URL: jwks_url,
                    ATTR_ATTEMPT: attempt,
                },
            )
            ctx = set_span_in_context(span)
            token = otel_context.attach(ctx)
            self._active[jwks_url] = {
                "span": span,
                "start": time.perf_counter(),
                "context_token": token,
            }
        except Exception:  # noqa: BLE001
            _logger.debug(
                "oid4pay otel: on_jwks_fetch_start hook failed",
                exc_info=True,
            )

    def on_jwks_fetch_ok(self, jwks_url: str, attempt: int) -> None:
        try:
            state = self._active.pop(jwks_url, None)
            if state is None:
                return
            from opentelemetry import context as otel_context
            from opentelemetry.trace import StatusCode

            span = state["span"]
            span.set_attribute(ATTR_ATTEMPT, attempt)
            span.set_status(StatusCode.OK)
            try:
                span.end()
            finally:
                otel_context.detach(state["context_token"])
            self._parent._record_duration(
                ENDPOINT_JWKS, OUTCOME_OK, state["start"]
            )
        except Exception:  # noqa: BLE001
            _logger.debug(
                "oid4pay otel: on_jwks_fetch_ok hook failed",
                exc_info=True,
            )

    def on_jwks_fetch_error(
        self, jwks_url: str, attempt: int, error: str
    ) -> None:
        try:
            state = self._active.pop(jwks_url, None)
            if state is None:
                return
            from opentelemetry import context as otel_context
            from opentelemetry.trace import StatusCode

            span = state["span"]
            span.set_attribute(ATTR_ATTEMPT, attempt)
            span.set_attribute(ATTR_ERROR_CODE, error)
            span.set_status(StatusCode.ERROR, error)
            try:
                span.end()
            finally:
                otel_context.detach(state["context_token"])
            self._parent._record_duration(
                ENDPOINT_JWKS, OUTCOME_ERROR, state["start"]
            )
        except Exception:  # noqa: BLE001
            _logger.debug(
                "oid4pay otel: on_jwks_fetch_error hook failed",
                exc_info=True,
            )

    def on_jwks_retry(
        self, jwks_url: str, attempt: int, delay_ms: int
    ) -> None:
        try:
            # Synthetic retry sample so dashboards can plot retry
            # density without inferring it from gaps in the span
            # series. Recorded with elapsed=0.
            self._parent._request_duration.record(
                0.0,
                attributes={
                    ATTR_ENDPOINT: ENDPOINT_JWKS,
                    ATTR_OUTCOME: OUTCOME_RETRY,
                },
            )
        except Exception:  # noqa: BLE001
            _logger.debug(
                "oid4pay otel: on_jwks_retry hook failed",
                exc_info=True,
            )

    # ----- Verify hooks (reserved for per-step instrumentation) -----

    def on_verify_start(self, name: str) -> None:
        # The SDK does not call this hook today; a later per-step
        # instrumentation pass can wire it. Leaving the method here
        # keeps the adapter Observer-Protocol-shaped.
        return None

    def on_verify_ok(self, name: str) -> None:
        return None

    def on_verify_error(self, name: str, code: str) -> None:
        return None


__all__ = [
    "ATTR_AGENT_CLIENT_ID",
    "ATTR_ALG",
    "ATTR_ATTEMPT",
    "ATTR_DPOP_JTI",
    "ATTR_ENDPOINT",
    "ATTR_ERROR_CODE",
    "ATTR_JWKS_URL",
    "ATTR_MANDATE_ID",
    "ATTR_OUTCOME",
    "ATTR_STATUS_CODE",
    "ENDPOINT_HEADER",
    "ENDPOINT_INTROSPECT",
    "ENDPOINT_JWKS",
    "ENDPOINT_PAR",
    "ENDPOINT_REVOKE",
    "ENDPOINT_STATUS_LIST",
    "ENDPOINT_TOKEN",
    "ENDPOINT_VERIFY_CATALOG",
    "ENDPOINT_VERIFY_MANDATE",
    "ENDPOINT_VERIFY_OFFER",
    "METER_NAME",
    "METRIC_DPOP_PROOF_TOTAL",
    "METRIC_REQUEST_DURATION",
    "METRIC_STATUS_LIST_TOTAL",
    "OTelAdapter",
    "OUTCOME_ERROR",
    "OUTCOME_OK",
    "OUTCOME_RETRY",
    "SPAN_PREFIX",
    "TRACER_NAME",
]
