"""JWKS resolution for the OID4Pay merchant SDK.

The AS publishes a JWKS at ``/oauth/jwks.json``. The SDK fetches the
document on first use, caches it in memory per process, and looks up
keys by ``kid``. A ``kid`` miss triggers a single re-fetch; a
still-missing key is refused.

Two surfaces:

- :func:`fetch_jwks` performs a blocking HTTPS GET and returns the
  parsed document. Used by tests that supply a fresh URL on every
  call. The fetch retries with exponential backoff + jitter on
  5xx responses and connection errors; 4xx responses are surfaced
  immediately.
- :class:`JWKSCache` wraps :func:`fetch_jwks` with a TTL-bounded cache
  so production callers get amortised cost across requests.

A caller MAY bypass the network entirely by passing a pre-fetched
JWKS dict to :func:`oid4pay_oid4ac.verify_mandate` via the ``jwks``
parameter; this is the path the tests use to keep the suite offline.
"""

from __future__ import annotations

import json
import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from oid4pay_oid4ac.errors import NetworkError
from oid4pay_oid4ac.observability import Observer, NoopObserver

DEFAULT_JWKS_TTL_SECONDS = 300
"""JWKS cache lifetime: ``min(300s, response Cache-Control
max-age)``. 300 s is both the default and the ceiling: a response
without ``Cache-Control`` is cached for 300 s, one that names a shorter
``max-age`` for that long, and one marked ``no-store`` is not cached.
A longer ``max-age``, or a longer ``ttl_seconds`` on the cache, is
clamped to 300 s."""

DEFAULT_FETCH_TIMEOUT_SECONDS = 5.0
"""Hard upper bound on the blocking HTTPS GET; an unreachable JWKS
must surface as a verifier error inside the SDK call rather than
hanging the merchant request indefinitely."""

DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024
"""Largest JWKS response body the SDK reads (1 MiB). A longer body is
refused without being buffered whole, so a hostile or broken endpoint
cannot exhaust memory."""

_LOCAL_HTTP_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
"""The only hosts a JWKS may be fetched from over plain ``http``."""

DEFAULT_MAX_RETRIES = 3
"""Up to 3 retries on 5xx / connection errors."""

DEFAULT_RETRY_BASE_MS = 100
"""Base delay for the exponential-backoff schedule (milliseconds)."""

DEFAULT_RETRY_MAX_MS = 5000
"""Ceiling on a single backoff sleep (milliseconds)."""


def _compute_backoff_ms(attempt: int, base_ms: int, max_ms: int) -> int:
    """Return the next backoff delay in milliseconds.

    Exponential ``base * 2**attempt`` with full jitter, clamped at
    ``max_ms``. ``attempt`` is zero-indexed (the delay BEFORE the
    first retry).
    """

    exp = min(base_ms * (2 ** attempt), max_ms)
    return random.randint(0, exp)


def check_jwks_url(jwks_url: Any) -> None:
    """Refuse a JWKS URL that is not ``https`` (``http`` is allowed for
    ``localhost``, ``127.0.0.1`` and ``::1`` only)."""

    if not isinstance(jwks_url, str) or not jwks_url:
        raise NetworkError(
            code="jwks_url_invalid",
            message="JWKS URL must be a non-empty string",
        )
    try:
        parts = urlsplit(jwks_url)
        host = parts.hostname
    except ValueError:
        raise NetworkError(
            code="jwks_url_invalid",
            message="JWKS URL is not a valid URL",
        ) from None
    scheme = parts.scheme.lower()
    if not scheme:
        raise NetworkError(
            code="jwks_url_invalid",
            message=f"JWKS URL {jwks_url!r} is not an absolute URL",
        )
    if scheme not in ("http", "https"):
        raise NetworkError(
            code="jwks_url_insecure",
            message=(
                f"JWKS URL {jwks_url!r} must use https (http is allowed only for "
                "localhost, 127.0.0.1 and ::1)"
            ),
        )
    if not host:
        raise NetworkError(
            code="jwks_url_invalid",
            message=f"JWKS URL {jwks_url!r} has no host",
        )
    if scheme == "https":
        return
    if host.lower() in _LOCAL_HTTP_HOSTS:
        return
    raise NetworkError(
        code="jwks_url_insecure",
        message=(
            f"JWKS URL {jwks_url!r} must use https (http is allowed only for "
            "localhost, 127.0.0.1 and ::1)"
        ),
    )


@dataclass(frozen=True)
class _FetchMeta:
    """What the cache reads from a response besides the document."""

    max_age: int | None = None
    no_store: bool = False


def _cache_control_meta(header: str | None) -> _FetchMeta:
    """Read ``max-age`` and ``no-store`` from a ``Cache-Control`` value.
    ``max-age`` is capped at :data:`DEFAULT_JWKS_TTL_SECONDS`."""

    max_age: int | None = None
    no_store = False
    for directive in (header or "").split(","):
        directive = directive.strip().lower()
        if directive == "no-store":
            no_store = True
        elif directive.startswith("max-age="):
            raw = directive[len("max-age="):].strip('"')
            if raw.isascii() and raw.isdigit():
                max_age = min(int(raw), DEFAULT_JWKS_TTL_SECONDS)
    return _FetchMeta(max_age=max_age, no_store=no_store)


def _read_capped(response: httpx.Response, jwks_url: str, deadline: float) -> bytes:
    """Read the body of ``response`` up to the size cap, inside the
    overall deadline. Raises a non-retryable :class:`NetworkError` when
    either is exceeded."""

    declared = response.headers.get("content-length")
    if declared is not None:
        try:
            too_big = int(declared) > DEFAULT_MAX_RESPONSE_BYTES
        except ValueError:
            too_big = False
        if too_big:
            raise NetworkError(
                code="jwks_body_too_large",
                message=(
                    f"JWKS response for {jwks_url!r} exceeds "
                    f"{DEFAULT_MAX_RESPONSE_BYTES} bytes"
                ),
            )
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > DEFAULT_MAX_RESPONSE_BYTES:
            raise NetworkError(
                code="jwks_body_too_large",
                message=(
                    f"JWKS response for {jwks_url!r} exceeds "
                    f"{DEFAULT_MAX_RESPONSE_BYTES} bytes"
                ),
            )
        if time.monotonic() > deadline:
            raise NetworkError(
                code="jwks_fetch_transport_error",
                message=f"JWKS fetch for {jwks_url!r} timed out while reading",
                retryable=True,
            )
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_jwks(
    jwks_url: str,
    *,
    timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    base_ms: int = DEFAULT_RETRY_BASE_MS,
    max_ms: int = DEFAULT_RETRY_MAX_MS,
    sleep: Callable[[float], None] = time.sleep,
    observer: Observer | None = None,
) -> dict[str, Any]:
    """Blocking HTTPS GET of a JWKS document.

    See :func:`_fetch_jwks_with_meta` for the rules; this returns the
    parsed document only.
    """

    payload, _ = _fetch_jwks_with_meta(
        jwks_url,
        timeout=timeout,
        max_retries=max_retries,
        base_ms=base_ms,
        max_ms=max_ms,
        sleep=sleep,
        observer=observer,
    )
    return payload


def _fetch_jwks_with_meta(
    jwks_url: str,
    *,
    timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    base_ms: int = DEFAULT_RETRY_BASE_MS,
    max_ms: int = DEFAULT_RETRY_MAX_MS,
    sleep: Callable[[float], None] = time.sleep,
    observer: Observer | None = None,
) -> tuple[dict[str, Any], _FetchMeta]:
    """Blocking HTTPS GET of a JWKS document, with the response's
    caching directives.

    The URL must be ``https`` (``http`` is accepted for ``localhost``,
    ``127.0.0.1`` and ``::1`` only); anything else raises
    :class:`NetworkError` before a request is made. The response body is
    capped at 1 MiB and the whole read runs inside ``timeout``
    seconds. A redirect is never followed: any 3xx fails with
    ``jwks_redirect_refused``. The call blocks on httpx: from async code,
    run it with ``asyncio.to_thread``.

    Retries with exponential backoff + jitter on 5xx responses and
    httpx transport errors (max ``max_retries`` retries; default 3).
    4xx responses surface immediately as :class:`NetworkError`
    (client-side errors are not retried).

    Returns the parsed JSON; raises :class:`NetworkError` on a
    non-200 response or a malformed body. The function never trusts
    the server-supplied ``Content-Type``; it parses the body as JSON
    regardless because every spec-conformant JWKS endpoint serves
    JSON.
    """

    check_jwks_url(jwks_url)
    obs = observer or NoopObserver()
    last_err: NetworkError | None = None
    for attempt in range(max_retries + 1):
        if attempt > 0:
            delay_ms = _compute_backoff_ms(attempt - 1, base_ms, max_ms)
            obs.on_jwks_retry(jwks_url, attempt, delay_ms)
            sleep(delay_ms / 1000.0)
        deadline = time.monotonic() + timeout
        try:
            obs.on_jwks_fetch_start(jwks_url, attempt)
            with httpx.stream(
                "GET", jwks_url, timeout=timeout, follow_redirects=False
            ) as response:
                status = response.status_code
                body = b""
                meta = _cache_control_meta(response.headers.get("cache-control"))
                if status == 200:
                    body = _read_capped(response, jwks_url, deadline)
        except httpx.HTTPError as exc:
            last_err = NetworkError(
                code="jwks_fetch_transport_error",
                message=f"JWKS fetch failed for {jwks_url!r}: {exc}",
                retryable=True,
            )
            obs.on_jwks_fetch_error(jwks_url, attempt, str(last_err))
            continue
        except NetworkError as exc:
            if exc.retryable:
                last_err = exc
                obs.on_jwks_fetch_error(jwks_url, attempt, str(exc))
                continue
            raise
        if status >= 500:
            last_err = NetworkError(
                code="jwks_fetch_5xx",
                message=f"JWKS fetch returned HTTP {status} for {jwks_url!r}",
                retryable=True,
                status_code=status,
            )
            obs.on_jwks_fetch_error(jwks_url, attempt, str(last_err))
            continue
        if 300 <= status < 400:
            raise NetworkError(
                code="jwks_redirect_refused",
                message=(
                    f"JWKS fetch for {jwks_url!r} answered with a redirect "
                    f"(HTTP {status}); redirects are not followed"
                ),
                retryable=False,
                status_code=status,
            )
        if status != 200:
            # 4xx: no retry, surface immediately.
            raise NetworkError(
                code="jwks_fetch_4xx",
                message=f"JWKS fetch returned HTTP {status} for {jwks_url!r}",
                retryable=False,
                status_code=status,
            )
        try:
            payload = json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise NetworkError(
                code="jwks_invalid_json",
                message=f"JWKS body for {jwks_url!r} is not valid JSON: {exc}",
                retryable=False,
            ) from None
        if not isinstance(payload, dict) or not isinstance(
            payload.get("keys"), list
        ):
            raise NetworkError(
                code="jwks_invalid_shape",
                message=(
                    f"JWKS body for {jwks_url!r} does not match "
                    "{'keys': [...]} shape"
                ),
                retryable=False,
            )
        obs.on_jwks_fetch_ok(jwks_url, attempt)
        return payload, meta
    # Out of retries.
    if last_err is None:
        raise NetworkError(
            code="jwks_fetch_failed",
            message=f"JWKS fetch for {jwks_url!r} made no attempt",
            retryable=False,
        )
    raise last_err


@dataclass
class _CacheEntry:
    expires_at: float
    jwks: dict[str, Any]


class JWKSCache:
    """Thread-safe in-process JWKS cache.

    The cache key is the JWKS URL. An entry lives for ``min(300 s,
    ttl_seconds, the response's Cache-Control max-age)``; a response
    marked ``no-store`` (or ``max-age=0``) is returned but not kept.
    Each entry carries an explicit ``expires_at`` deadline; on a cache miss or an expired entry the
    cache triggers a single blocking refetch. Two callers racing the
    same refetch serialise on the per-URL lock so only one HTTP
    request goes out per refresh window.
    """

    def __init__(
        self,
        *,
        ttl_seconds: int = DEFAULT_JWKS_TTL_SECONDS,
        timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        observer: Observer | None = None,
    ) -> None:
        self._ttl = min(ttl_seconds, DEFAULT_JWKS_TTL_SECONDS)
        self._timeout = timeout
        self._max_retries = max_retries
        self._observer: Observer = observer or NoopObserver()
        self._entries: dict[str, _CacheEntry] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._global_lock = threading.Lock()

    def _lock_for(self, jwks_url: str) -> threading.Lock:
        with self._global_lock:
            lock = self._locks.get(jwks_url)
            if lock is None:
                lock = threading.Lock()
                self._locks[jwks_url] = lock
            return lock

    def get(self, jwks_url: str, *, force_refresh: bool = False) -> dict[str, Any]:
        """Return the cached JWKS document; refetch if stale or missing.

        ``force_refresh=True`` is the recovery path for a ``kid``
        miss: the caller re-fetches once; a still-missing key is
        refused.
        """

        check_jwks_url(jwks_url)
        entry = self._entries.get(jwks_url)
        now = time.time()
        if entry is not None and not force_refresh and entry.expires_at > now:
            return entry.jwks

        lock = self._lock_for(jwks_url)
        with lock:
            entry = self._entries.get(jwks_url)
            now = time.time()
            if entry is not None and not force_refresh and entry.expires_at > now:
                return entry.jwks
            fresh, meta = _fetch_jwks_with_meta(
                jwks_url,
                timeout=self._timeout,
                max_retries=self._max_retries,
                observer=self._observer,
            )
            ttl = self._ttl
            if meta.max_age is not None:
                ttl = min(ttl, meta.max_age)
            if meta.no_store or ttl <= 0:
                self._entries.pop(jwks_url, None)
            else:
                self._entries[jwks_url] = _CacheEntry(
                    expires_at=time.time() + ttl, jwks=fresh
                )
            return fresh

    def invalidate(self, jwks_url: str | None = None) -> None:
        """Drop the cached entry for ``jwks_url`` (or all entries)."""

        if jwks_url is None:
            self._entries.clear()
            return
        self._entries.pop(jwks_url, None)


__all__ = [
    "DEFAULT_FETCH_TIMEOUT_SECONDS",
    "DEFAULT_JWKS_TTL_SECONDS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_RETRY_BASE_MS",
    "DEFAULT_RETRY_MAX_MS",
    "JWKSCache",
    "fetch_jwks",
]
