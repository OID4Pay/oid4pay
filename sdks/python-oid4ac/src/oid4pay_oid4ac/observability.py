"""Observability hooks for the OID4Pay merchant SDK.

A merchant SHOULD wire an :class:`Observer` to surface latency,
retry attempts, and verification outcomes into their telemetry
stack. The default :class:`NoopObserver` adds zero overhead when
the SDK is used without instrumentation.

The :class:`OpenTelemetryObserver` adapter shapes the calls into
standard ``opentelemetry.trace.Tracer`` spans so the SDK does not
depend on an OpenTelemetry import at runtime (the import is local
to the adapter constructor).

Logging discipline:

- Never log the ``Authorization`` header.
- Never log the raw signature bytes.
- Never log JWS / SD-JWT VC compact strings beyond their first 12
  characters (the kid; the rest is sensitive).
"""

from __future__ import annotations

from typing import Any, Protocol


class Observer(Protocol):
    """Pluggable observer protocol.

    Every method is best-effort; a raising observer MUST NOT break
    the verifier. The SDK swallows observer exceptions at the call
    site.
    """

    def on_jwks_fetch_start(self, jwks_url: str, attempt: int) -> None: ...

    def on_jwks_fetch_ok(self, jwks_url: str, attempt: int) -> None: ...

    def on_jwks_fetch_error(
        self, jwks_url: str, attempt: int, error: str
    ) -> None: ...

    def on_jwks_retry(
        self, jwks_url: str, attempt: int, delay_ms: int
    ) -> None: ...

    def on_verify_start(self, name: str) -> None: ...

    def on_verify_ok(self, name: str) -> None: ...

    def on_verify_error(self, name: str, code: str) -> None: ...


class NoopObserver:
    """Default observer: every method is a no-op. Zero overhead."""

    def on_jwks_fetch_start(self, jwks_url: str, attempt: int) -> None:
        return None

    def on_jwks_fetch_ok(self, jwks_url: str, attempt: int) -> None:
        return None

    def on_jwks_fetch_error(
        self, jwks_url: str, attempt: int, error: str
    ) -> None:
        return None

    def on_jwks_retry(
        self, jwks_url: str, attempt: int, delay_ms: int
    ) -> None:
        return None

    def on_verify_start(self, name: str) -> None:
        return None

    def on_verify_ok(self, name: str) -> None:
        return None

    def on_verify_error(self, name: str, code: str) -> None:
        return None


class OpenTelemetryObserver:
    """Adapter that maps Observer calls onto an OpenTelemetry tracer.

    Pass an ``opentelemetry.trace.Tracer`` instance (or anything that
    satisfies the same interface). The adapter records JWKS fetch
    spans and verify spans without coupling the SDK to a hard
    OpenTelemetry dependency at install time.

    Example:

    >>> from opentelemetry import trace
    >>> tracer = trace.get_tracer("oid4pay.sdk")
    >>> observer = OpenTelemetryObserver(tracer)
    >>> cache = JWKSCache(observer=observer)
    """

    def __init__(self, tracer: Any) -> None:
        # The tracer MUST expose ``start_as_current_span`` per the
        # opentelemetry.trace.Tracer protocol. We do not import
        # opentelemetry here so the SDK stays free of the dep.
        self._tracer = tracer

    def _safe_span(self, name: str, **attrs: Any) -> None:
        try:
            with self._tracer.start_as_current_span(name) as span:
                for key, value in attrs.items():
                    try:
                        span.set_attribute(key, value)
                    except Exception:  # noqa: BLE001
                        pass
        except Exception:  # noqa: BLE001
            # An observer MUST NOT break the verifier path.
            return None

    def on_jwks_fetch_start(self, jwks_url: str, attempt: int) -> None:
        self._safe_span(
            "oid4pay.jwks_fetch.start",
            **{"oid4pay.jwks_url": jwks_url, "oid4pay.attempt": attempt},
        )

    def on_jwks_fetch_ok(self, jwks_url: str, attempt: int) -> None:
        self._safe_span(
            "oid4pay.jwks_fetch.ok",
            **{"oid4pay.jwks_url": jwks_url, "oid4pay.attempt": attempt},
        )

    def on_jwks_fetch_error(
        self, jwks_url: str, attempt: int, error: str
    ) -> None:
        self._safe_span(
            "oid4pay.jwks_fetch.error",
            **{
                "oid4pay.jwks_url": jwks_url,
                "oid4pay.attempt": attempt,
                # The error string is the SDK-rendered NetworkError code +
                # message; we never include the raw response body or
                # Authorization header bytes.
                "oid4pay.error": error,
            },
        )

    def on_jwks_retry(
        self, jwks_url: str, attempt: int, delay_ms: int
    ) -> None:
        self._safe_span(
            "oid4pay.jwks_fetch.retry",
            **{
                "oid4pay.jwks_url": jwks_url,
                "oid4pay.attempt": attempt,
                "oid4pay.delay_ms": delay_ms,
            },
        )

    def on_verify_start(self, name: str) -> None:
        self._safe_span(f"oid4pay.verify.{name}.start")

    def on_verify_ok(self, name: str) -> None:
        self._safe_span(f"oid4pay.verify.{name}.ok")

    def on_verify_error(self, name: str, code: str) -> None:
        self._safe_span(
            f"oid4pay.verify.{name}.error",
            **{"oid4pay.code": code},
        )


__all__ = [
    "NoopObserver",
    "Observer",
    "OpenTelemetryObserver",
]
