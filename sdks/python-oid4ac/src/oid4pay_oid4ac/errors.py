"""Structured error types for the OID4Pay merchant SDK.

Each error carries a stable ``code`` field naming the failure subtype
so the caller can branch on the failure mode without parsing a
free-text message. The ``code`` strings are part of the OID4Pay
protocol contract and are stable across releases, so a caller can
match on them without depending on the message text.

:class:`NetworkError` covers JWKS-fetch failures (transport, 5xx,
4xx, malformed body). The verifier-side error classes
:class:`MandateVerifyError` and :class:`OfferVerifyError` remain the
protocol-level surfaces with stable ``code`` strings.

Every error the SDK raises on purpose derives from
:class:`OID4PayError`, so one ``except OID4PayError`` covers them all.
The older secondary bases (``ValueError``, ``RuntimeError``) stay for
compatibility with callers that already catch those.
"""

from __future__ import annotations


class OID4PayError(Exception):
    """Common base of every error this SDK raises on purpose.

    Catch it to handle any verification or fetch failure in one place;
    catch a subclass to branch on the failure family.
    """


class MandateVerifyError(OID4PayError, ValueError):
    """Raised on any SD-JWT VC mandate verification failure.

    Carries a ``code`` field naming the failure subtype (eg
    ``invalid_mandate_signature``, ``audience_mismatch``,
    ``kb_jwt_aud_mismatch``). The string carries an operator-facing
    message useful for structured logging.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class OfferVerifyError(OID4PayError, ValueError):
    """Raised on any RFC 9421 signed-offer verification failure.

    Carries a ``code`` field naming the failure subtype (eg
    ``offer_signature_invalid``, ``offer_signature_expired``).
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class NetworkError(OID4PayError, RuntimeError):
    """Raised on JWKS-fetch transport / HTTP failures.

    Distinct from :class:`MandateVerifyError` / :class:`OfferVerifyError`
    so a caller can apply network-aware policy (circuit breaker,
    fallback to a cached JWKS document) without conflating with a
    protocol-level signature failure.

    ``retryable`` is True for 5xx and transport errors (the SDK has
    already exhausted its retry budget) and False for 4xx and
    malformed bodies (no point retrying).
    ``status_code`` carries the HTTP status when applicable; ``None``
    for transport failures and JSON-shape errors.
    """

    def __init__(
        self,
        *,
        code: str,
        message: str,
        retryable: bool = False,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.status_code = status_code


__all__ = [
    "MandateVerifyError",
    "NetworkError",
    "OID4PayError",
    "OfferVerifyError",
]
