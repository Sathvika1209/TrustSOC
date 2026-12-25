"""Lightweight authentication rate limiting, security logging, and ASGI guardrails.

Designed for TrustSOC's single-tenant, single-instance self-hosted deployment.
In-process rate-limit state is per application instance and does not provide
distributed enforcement across multiple replicas.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import re
from threading import BoundedSemaphore, Lock
import time
from typing import Any
from uuid import uuid4


DEFAULT_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB (aligned with Nginx)
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60.0
DEFAULT_RATE_LIMIT_BLOCK_SECONDS = 60.0
DEFAULT_MAX_IP_FAILURES = 20
DEFAULT_MAX_IP_USER_FAILURES = 5
DEFAULT_MAX_RATE_LIMIT_ENTRIES = 10_000
DEFAULT_LOG_THROTTLE_SECONDS = 10.0
DEFAULT_MAX_CONCURRENT_AUTH_VERIFICATIONS = 4
DEFAULT_AUTH_VERIFICATION_ACQUIRE_TIMEOUT_SECONDS = 0.25

BASELINE_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
)

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_TRUE_BOOL_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_BOOL_VALUES = frozenset({"", "0", "false", "no", "off"})

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
security_logger = logging.getLogger("trustsoc.security")


def parse_bool_env(raw_value: str | None, *, default: bool = False) -> bool:
    """Parse an explicit boolean environment variable value."""
    if raw_value is None:
        return default
    normalized = raw_value.strip().lower()
    if normalized in _TRUE_BOOL_VALUES:
        return True
    if normalized in _FALSE_BOOL_VALUES:
        return False
    raise ValueError(
        f"Invalid boolean configuration value {raw_value!r}; "
        "expected true/false, 1/0, yes/no, or on/off."
    )


def parse_max_request_body_bytes(raw_value: str | None) -> int:
    """Parse TRUSTSOC_MAX_REQUEST_BODY_BYTES with a 10 MiB default."""
    if raw_value is None or raw_value.strip() == "":
        return DEFAULT_MAX_REQUEST_BODY_BYTES
    value = int(raw_value.strip())
    if value < 1:
        raise ValueError("TRUSTSOC_MAX_REQUEST_BODY_BYTES must be a positive integer.")
    return value


def parse_trusted_proxies(raw_value: str | None) -> tuple[IPNetwork, ...]:
    """Parse comma-separated trusted proxy IPs or CIDRs. Empty trusts none."""
    if raw_value is None or not raw_value.strip():
        return ()
    networks: list[IPNetwork] = []
    for part in raw_value.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        networks.append(ipaddress.ip_network(candidate, strict=False))
    return tuple(networks)


def _normalize_ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_trusted_proxy(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    trusted_proxies: tuple[IPNetwork, ...],
) -> bool:
    return any(addr in network for network in trusted_proxies)


def resolve_client_ip(
    direct_ip: str | None,
    headers: Mapping[str, str],
    trusted_proxies: tuple[IPNetwork, ...] = (),
) -> str:
    """Derive a safe client IP without trusting arbitrary forwarded headers.

    Forwarded headers (`X-Forwarded-For`, `X-Real-IP`) are consulted only when
    the immediate peer address belongs to `trusted_proxies`.
    """
    direct_addr = _normalize_ip(direct_ip)
    if direct_addr is None:
        return "unknown"
    if not trusted_proxies or not _is_trusted_proxy(direct_addr, trusted_proxies):
        return str(direct_addr)

    forwarded_for = headers.get("x-forwarded-for", "")
    if forwarded_for:
        hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
        for hop in reversed(hops):
            hop_addr = _normalize_ip(hop)
            if hop_addr is None:
                # Stop trusting malformed forwarded chains; fall back to peer.
                return str(direct_addr)
            if not _is_trusted_proxy(hop_addr, trusted_proxies):
                return str(hop_addr)
        return str(direct_addr)

    real_ip_addr = _normalize_ip(headers.get("x-real-ip", ""))
    if real_ip_addr is not None:
        return str(real_ip_addr)
    return str(direct_addr)


def sanitize_request_id(raw_value: str | None) -> str:
    """Accept a bounded, safe caller X-Request-ID or generate a fresh UUID4."""
    if isinstance(raw_value, str):
        candidate = raw_value.strip()
        if _SAFE_REQUEST_ID_RE.match(candidate):
            return candidate
    return str(uuid4())


def _username_digest(username: str) -> str:
    return hashlib.sha256(username.encode("utf-8", errors="ignore")).hexdigest()[:16]


class _Bucket:
    __slots__ = ("timestamps", "blocked_until")

    def __init__(self) -> None:
        self.timestamps: list[float] = []
        self.blocked_until: float = 0.0


class AuthFailureRateLimiter:
    """Bounded, thread-safe in-memory rate limiter for failed Basic Auth attempts.

    Tracks two independent keys:
    - `("ip", client_ip)` to cap brute-force / scrypt CPU amplification per IP.
    - `("ip_user", client_ip, sha256(username)[:16])` to cap targeted guessing
      without allowing one IP to lock out a legitimate analyst on another IP.
    """

    def __init__(
        self,
        *,
        max_ip_failures: int = DEFAULT_MAX_IP_FAILURES,
        max_ip_user_failures: int = DEFAULT_MAX_IP_USER_FAILURES,
        window_seconds: float = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
        block_seconds: float = DEFAULT_RATE_LIMIT_BLOCK_SECONDS,
        max_entries: int = DEFAULT_MAX_RATE_LIMIT_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_ip_failures < 1 or max_ip_user_failures < 1:
            raise ValueError("Rate limit failure thresholds must be at least 1.")
        if window_seconds <= 0 or block_seconds <= 0:
            raise ValueError("Rate limit window and block durations must be positive.")
        if max_entries < 2:
            raise ValueError("max_entries must be at least 2.")
        self._max_ip_failures = max_ip_failures
        self._max_ip_user_failures = max_ip_user_failures
        self._window_seconds = window_seconds
        self._block_seconds = block_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = Lock()
        self._buckets: OrderedDict[tuple[str, ...], _Bucket] = OrderedDict()

    def _keys(self, client_ip: str, username: str | None) -> tuple[tuple[str, ...], tuple[str, ...] | None]:
        safe_ip = client_ip if isinstance(client_ip, str) and client_ip else "unknown"
        ip_key = ("ip", safe_ip)
        if isinstance(username, str) and username:
            return ip_key, ("ip_user", safe_ip, _username_digest(username))
        return ip_key, None

    def _prune_bucket_locked(self, bucket: _Bucket, now: float) -> bool:
        cutoff = now - self._window_seconds
        if bucket.timestamps:
            bucket.timestamps = [ts for ts in bucket.timestamps if ts > cutoff]
        return not bucket.timestamps and bucket.blocked_until <= now

    def _evict_expired_or_overflow_locked(self, now: float) -> None:
        expired_keys = [
            key
            for key, bucket in self._buckets.items()
            if self._prune_bucket_locked(bucket, now)
        ]
        for key in expired_keys:
            self._buckets.pop(key, None)
        while len(self._buckets) > self._max_entries:
            self._buckets.popitem(last=False)

    def _retry_after_locked(self, bucket: _Bucket | None, now: float) -> int | None:
        if bucket is None:
            return None
        remaining = bucket.blocked_until - now
        if remaining > 0:
            return max(1, math.ceil(remaining))
        return None

    def check(self, client_ip: str, username: str | None = None) -> tuple[int, str] | None:
        """Return `(retry_after_seconds, scope)` if blocked, else `None`."""
        ip_key, user_key = self._keys(client_ip, username)
        now = self._clock()
        with self._lock:
            ip_retry = self._retry_after_locked(self._buckets.get(ip_key), now)
            user_retry = (
                self._retry_after_locked(self._buckets.get(user_key), now)
                if user_key is not None
                else None
            )
            if ip_retry is None and user_retry is None:
                return None
            if (ip_retry or 0) >= (user_retry or 0):
                return int(ip_retry), "ip"
            return int(user_retry), "ip_user"

    def _touch_failure_locked(self, key: tuple[str, ...], limit: int, now: float) -> int | None:
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket()
            self._buckets[key] = bucket
        else:
            self._buckets.move_to_end(key)
            self._prune_bucket_locked(bucket, now)
        bucket.timestamps.append(now)
        if len(bucket.timestamps) >= limit:
            bucket.blocked_until = max(bucket.blocked_until, now + self._block_seconds)
            return max(1, math.ceil(bucket.blocked_until - now))
        return None

    def record_failure(self, client_ip: str, username: str | None = None) -> tuple[int, str] | None:
        """Record a failed auth attempt; return `(retry_after_seconds, scope)` if newly blocked."""
        ip_key, user_key = self._keys(client_ip, username)
        now = self._clock()
        with self._lock:
            ip_retry = self._touch_failure_locked(ip_key, self._max_ip_failures, now)
            user_retry = (
                self._touch_failure_locked(user_key, self._max_ip_user_failures, now)
                if user_key is not None
                else None
            )
            if len(self._buckets) > self._max_entries:
                self._evict_expired_or_overflow_locked(now)
            if ip_retry is not None and (user_retry is None or ip_retry >= user_retry):
                return ip_retry, "ip"
            if user_retry is not None:
                return user_retry, "ip_user"
            return None

    def record_success(self, client_ip: str, username: str | None = None) -> None:
        """Clear only the per-(IP, username) bucket on successful login."""
        _, user_key = self._keys(client_ip, username)
        if user_key is None:
            return
        with self._lock:
            self._buckets.pop(user_key, None)

    @property
    def entry_count(self) -> int:
        with self._lock:
            return len(self._buckets)


class SecurityEventLogger:
    """Throttled structured security logger that never emits credential material."""

    def __init__(
        self,
        *,
        logger: logging.Logger | None = None,
        throttle_seconds: float = DEFAULT_LOG_THROTTLE_SECONDS,
        max_entries: int = 5_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._logger = logger if logger is not None else security_logger
        self._throttle_seconds = throttle_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = Lock()
        self._state: OrderedDict[tuple[str, str], tuple[float, int]] = OrderedDict()

    def log_event(
        self,
        event_type: str,
        *,
        client_ip: str,
        request_id: str | None = None,
        scope: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> bool:
        """Emit a structured warning unless throttled for `(event_type, client_ip)`."""
        safe_ip = client_ip if isinstance(client_ip, str) and client_ip else "unknown"
        key = (event_type, safe_ip)
        now = self._clock()
        suppressed = 0
        with self._lock:
            prev = self._state.get(key)
            if prev is not None:
                last_logged, prev_suppressed = prev
                if now - last_logged < self._throttle_seconds:
                    self._state[key] = (last_logged, prev_suppressed + 1)
                    self._state.move_to_end(key)
                    return False
                suppressed = prev_suppressed
            self._state[key] = (now, 0)
            self._state.move_to_end(key)
            while len(self._state) > self._max_entries:
                self._state.popitem(last=False)

        payload: dict[str, Any] = {
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "client_ip": safe_ip,
        }
        if request_id:
            payload["request_id"] = request_id
        if scope:
            payload["limit_scope"] = scope
        if retry_after_seconds is not None:
            payload["retry_after_seconds"] = retry_after_seconds
        if suppressed:
            payload["suppressed_count"] = suppressed
        self._logger.warning("%s", json.dumps(payload, sort_keys=True, separators=(",", ":")))
        return True


class AuthConcurrencyLimiter:
    """Bounds concurrent scrypt password verifications using a BoundedSemaphore.

    Prevents pre-threshold request bursts from running unbounded simultaneous
    memory-hard scrypt computations. Permits are always released in finally blocks.
    """

    def __init__(
        self,
        *,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT_AUTH_VERIFICATIONS,
        acquire_timeout_seconds: float = DEFAULT_AUTH_VERIFICATION_ACQUIRE_TIMEOUT_SECONDS,
    ) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be at least 1.")
        if acquire_timeout_seconds < 0:
            raise ValueError("acquire_timeout_seconds must be non-negative.")
        self._max_concurrent = max_concurrent
        self._acquire_timeout_seconds = acquire_timeout_seconds
        self._semaphore = BoundedSemaphore(max_concurrent)

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    def acquire(self) -> bool:
        """Acquire a verification slot within acquire_timeout_seconds."""
        return self._semaphore.acquire(timeout=self._acquire_timeout_seconds)

    def release(self) -> None:
        """Release a previously acquired verification slot."""
        self._semaphore.release()


class _RequestBodyTooLarge(Exception):
    """Internal signal raised when streamed body bytes exceed max_body_bytes."""


def build_security_headers_dict(request_id: str) -> dict[str, str]:
    """Return baseline security headers plus X-Request-ID as a string dict."""
    headers = {
        k.decode("latin-1"): v.decode("latin-1")
        for k, v in BASELINE_SECURITY_HEADERS
    }
    headers["x-request-id"] = request_id
    return headers


def build_error_response_parts(
    exc: Exception,
    *,
    request_id: str,
    max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
) -> tuple[int, dict[str, str], dict[str, str]]:
    """Return `(status_code, json_body, headers)` for unhandled exceptions.

    Never leaks stack traces, internal exception messages, or credentials.
    If an inner Starlette handler forwards `_RequestBodyTooLarge`, returns 413.
    """
    headers = build_security_headers_dict(request_id)
    if isinstance(exc, _RequestBodyTooLarge):
        return (
            413,
            {"detail": f"Request body exceeds maximum allowed size ({max_body_bytes} bytes)."},
            headers,
        )
    return (500, {"detail": "Internal server error."}, headers)


def _header_map(raw_headers: list[tuple[bytes, bytes]]) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for raw_name, raw_value in raw_headers:
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        if name in mapped:
            mapped[name] = f"{mapped[name]}, {value}"
        else:
            mapped[name] = value
    return mapped


async def _send_json_error(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    detail: str,
    *,
    request_id: str,
) -> None:
    body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-request-id", request_id.encode("latin-1")),
        *BASELINE_SECURITY_HEADERS,
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class RequestGuardrailMiddleware:
    """Pure ASGI middleware enforcing body size limit, request ID, and security headers.

    Avoids Starlette's BaseHTTPMiddleware so request bodies are never pre-buffered
    or altered on valid requests.
    """

    def __init__(
        self,
        app: Callable[..., Awaitable[Any]],
        *,
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
        trusted_proxies: tuple[IPNetwork, ...] = (),
    ) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive.")
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.trusted_proxies = trusted_proxies

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_headers = list(scope.get("headers") or ())
        headers = _header_map(raw_headers)
        request_id = sanitize_request_id(headers.get("x-request-id"))
        client = scope.get("client")
        direct_ip = client[0] if isinstance(client, (list, tuple)) and client else None
        client_ip = resolve_client_ip(direct_ip, headers, self.trusted_proxies)

        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["client_ip"] = client_ip

        # Inspect Content-Length before calling downstream or reading any body bytes.
        content_length_values = [
            v.decode("latin-1").strip()
            for k, v in raw_headers
            if k.lower() == b"content-length"
        ]
        if content_length_values:
            if len(set(content_length_values)) > 1:
                await _send_json_error(
                    send, 400, "Conflicting Content-Length headers.", request_id=request_id
                )
                return
            raw_len = content_length_values[0]
            if not _ASCII_DIGITS_RE.fullmatch(raw_len):
                await _send_json_error(
                    send, 400, "Invalid Content-Length header.", request_id=request_id
                )
                return
            normalized_len = raw_len.lstrip("0") or "0"
            max_len_str = str(self.max_body_bytes)
            if (
                len(normalized_len) > len(max_len_str)
                or int(normalized_len) > self.max_body_bytes
            ):
                await _send_json_error(
                    send,
                    413,
                    f"Request body exceeds maximum allowed size ({self.max_body_bytes} bytes).",
                    request_id=request_id,
                )
                return

        response_started = False
        body_too_large = False
        suppress_oversized_body = False
        bytes_seen = 0

        async def guarded_receive() -> dict[str, Any]:
            nonlocal bytes_seen, body_too_large
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                bytes_seen += len(chunk)
                if bytes_seen > self.max_body_bytes:
                    body_too_large = True
                    raise _RequestBodyTooLarge()
            return message

        async def guarded_send(message: dict[str, Any]) -> None:
            nonlocal response_started, suppress_oversized_body
            if body_too_large and not response_started:
                # If an inner exception handler (e.g., Starlette ServerErrorMiddleware)
                # converted _RequestBodyTooLarge into a 500, replace it with 413.
                if message.get("type") == "http.response.start":
                    suppress_oversized_body = True
                    response_started = True
                    await _send_json_error(
                        send,
                        413,
                        f"Request body exceeds maximum allowed size ({self.max_body_bytes} bytes).",
                        request_id=request_id,
                    )
                return
            if suppress_oversized_body:
                return
            if message.get("type") == "http.response.start":
                response_started = True
                existing = list(message.get("headers") or ())
                existing_names = {k.lower() for k, _ in existing}
                if b"x-request-id" not in existing_names:
                    existing.append((b"x-request-id", request_id.encode("latin-1")))
                for header_name, header_val in BASELINE_SECURITY_HEADERS:
                    if header_name not in existing_names:
                        existing.append((header_name, header_val))
                message = {**message, "headers": existing}
            await send(message)

        try:
            await self.app(scope, guarded_receive, guarded_send)
        except _RequestBodyTooLarge:
            if not response_started:
                await _send_json_error(
                    send,
                    413,
                    f"Request body exceeds maximum allowed size ({self.max_body_bytes} bytes).",
                    request_id=request_id,
                )


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


class IntegrationTokenAuthenticator:
    """Constant-time multi-token authenticator for machine-to-machine ingestion.

    Configured independently of analyst Basic Auth via a mapping of:
        { "<organization_id>": ["<token1>", "<token2>"] }
    or:
        { "<organization_id>": { "tokens": ["<token1>"], "integration_name": "wazuh-prod" } }

    Multiple tokens per organization enable zero-downtime secret rotation.
    Raw token values are hashed immediately on load and never logged or retained.
    """

    _MIN_TOKEN_LEN = 16

    def __init__(self, entries: Mapping[str, Any] | None = None) -> None:
        self._records: list[tuple[bytes, str, str]] = []
        if not entries:
            return
        if not isinstance(entries, Mapping):
            raise ValueError("Integration token configuration must be a JSON object.")
        for org_id, spec in entries.items():
            clean_org = str(org_id or "").strip()
            if not clean_org:
                raise ValueError("Integration token organization_id must not be empty.")
            integration_name = "wazuh"
            if isinstance(spec, list):
                raw_tokens = spec
            elif isinstance(spec, Mapping):
                raw_tokens = spec.get("tokens")
                if not isinstance(raw_tokens, list):
                    raise ValueError(
                        f"Integration config for {clean_org!r} must include a 'tokens' list."
                    )
                if spec.get("integration_name"):
                    integration_name = str(spec["integration_name"]).strip() or "wazuh"
            elif isinstance(spec, str):
                raw_tokens = [spec]
            else:
                raise ValueError(
                    f"Invalid integration token entry for organization {clean_org!r}."
                )
            for token in raw_tokens:
                if not isinstance(token, str) or not token.strip():
                    raise ValueError(
                        f"Integration token for {clean_org!r} must be a non-empty string."
                    )
                clean_token = token.strip()
                if len(clean_token) < self._MIN_TOKEN_LEN:
                    raise ValueError(
                        f"Integration token for {clean_org!r} must be at least "
                        f"{self._MIN_TOKEN_LEN} characters long."
                    )
                self._records.append((_token_digest(clean_token), clean_org, integration_name))

    @classmethod
    def from_env(cls, raw_value: str | None) -> "IntegrationTokenAuthenticator":
        if raw_value is None or raw_value.strip() == "":
            return cls({})
        try:
            parsed = json.loads(raw_value)
        except json.JSONDecodeError as error:
            raise ValueError("TRUSTSOC_WAZUH_TOKENS must contain a valid JSON object.") from error
        return cls(parsed)

    @property
    def configured(self) -> bool:
        return bool(self._records)

    def authenticate(self, presented_token: str | None) -> tuple[str, str] | None:
        """Return `(organization_id, integration_name)` on match, else `None`."""
        if not isinstance(presented_token, str):
            return None
        candidate = presented_token.strip()
        if not candidate or not self._records:
            return None
        candidate_digest = _token_digest(candidate)
        matched: tuple[str, str] | None = None
        # Compare against every digest without early exit to reduce timing signal.
        for stored_digest, org_id, integration_name in self._records:
            if hmac.compare_digest(candidate_digest, stored_digest):
                matched = (org_id, integration_name)
        return matched


def extract_integration_token(headers: Mapping[str, str]) -> str | None:
    """Extract an integration credential from X-TrustSOC-Token or Bearer Authorization."""
    direct = headers.get("x-trustsoc-token")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    auth_header = headers.get("authorization")
    if isinstance(auth_header, str):
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None
