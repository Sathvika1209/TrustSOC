"""Focused security tests for Phase 8D.1: auth hardening and request guardrails."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

import yaml

from api.security import (
    AuthConcurrencyLimiter,
    AuthFailureRateLimiter,
    RequestGuardrailMiddleware,
    SecurityEventLogger,
    _RequestBodyTooLarge,
    build_error_response_parts,
    parse_bool_env,
    parse_max_request_body_bytes,
    parse_trusted_proxies,
    resolve_client_ip,
    sanitize_request_id,
)
from feedback.admin import (
    AdminService,
    authenticate_analyst_credentials,
    bootstrap_default_org_analysts,
)
from feedback.store import FeedbackStore
from policy.models import DEFAULT_ORG_ID

REPO_ROOT = Path(__file__).resolve().parent.parent
NGINX_CONF_PATH = REPO_ROOT / "frontend" / "nginx.conf"
COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"
HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


async def _call_asgi(
    *,
    max_body_bytes: int = 64,
    headers: list[tuple[bytes, bytes]] | None = None,
    chunks: list[bytes] | None = None,
    client: tuple[str, int] | None = ("198.51.100.10", 54321),
    downstream_status: int = 200,
    downstream_body: bytes = b'{"ok":true}',
    read_body: bool = False,
    swallow_exception_with_500: bool = False,
) -> tuple[int, dict[str, str], bytes, bytes]:
    body_chunks = list(chunks or [b""])
    idx = 0
    received_bytes = bytearray()

    async def receive() -> dict[str, object]:
        nonlocal idx
        if idx >= len(body_chunks):
            return {"type": "http.request", "body": b"", "more_body": False}
        chunk = body_chunks[idx]
        idx += 1
        return {
            "type": "http.request",
            "body": chunk,
            "more_body": idx < len(body_chunks),
        }

    sent: list[dict[str, object]] = []

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    async def app(scope, app_receive, app_send) -> None:
        if read_body:
            try:
                while True:
                    msg = await app_receive()
                    received_bytes.extend(msg.get("body") or b"")
                    if not msg.get("more_body"):
                        break
            except Exception:
                if swallow_exception_with_500:
                    await app_send({
                        "type": "http.response.start",
                        "status": 500,
                        "headers": [(b"content-type", b"text/plain")],
                    })
                    await app_send({
                        "type": "http.response.body",
                        "body": b"Internal Server Error",
                        "more_body": False,
                    })
                    return
                raise
        await app_send({
            "type": "http.response.start",
            "status": downstream_status,
            "headers": [(b"content-type", b"application/json")],
        })
        await app_send({
            "type": "http.response.body",
            "body": downstream_body,
            "more_body": False,
        })

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/alerts",
        "headers": headers or [],
        "client": client,
    }
    middleware = RequestGuardrailMiddleware(app, max_body_bytes=max_body_bytes)
    await middleware(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    resp_headers: dict[str, str] = {}
    for k, v in start["headers"]:
        resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
    resp_body = b"".join(m.get("body") or b"" for m in sent if m["type"] == "http.response.body")
    return int(start["status"]), resp_headers, resp_body, bytes(received_bytes)


class TestBootstrapPasswordAndRevocation(unittest.TestCase):
    """SEC-8D-02 & regression check for immediate rotation/deactivation."""

    def test_bootstrap_rejects_short_passwords(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FeedbackStore(Path(tmp) / "boot.sqlite3")
            try:
                for bad_pw in ("", "a", "1234567"):
                    with self.assertRaisesRegex(ValueError, ">= 8 characters"):
                        bootstrap_default_org_analysts(
                            store,
                            {"admin": {"password": bad_pw, "role": "admin"}},
                        )
                self.assertIsNone(store.get_analyst_for_org(DEFAULT_ORG_ID, "admin"))
            finally:
                store.close()

    def test_bootstrap_accepts_valid_passwords_and_rotation_deactivation_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FeedbackStore(Path(tmp) / "boot.sqlite3")
            try:
                bootstrap_default_org_analysts(
                    store,
                    {
                        "plat-admin": {"password": "admin-password-1", "role": "admin"},
                        "rev-1": {"password": "initial-pass-8", "role": "reviewer"},
                    },
                )
                admin_actor = authenticate_analyst_credentials(
                    store, "plat-admin", "admin-password-1"
                )
                self.assertIsNotNone(admin_actor)
                self.assertIsNotNone(
                    authenticate_analyst_credentials(store, "rev-1", "initial-pass-8")
                )

                # Rotate password -> old password fails immediately, new succeeds.
                svc = AdminService(store)
                svc.update_analyst(
                    admin_actor, DEFAULT_ORG_ID, "rev-1", password="rotated-password-9"
                )
                self.assertIsNone(
                    authenticate_analyst_credentials(store, "rev-1", "initial-pass-8")
                )
                self.assertIsNotNone(
                    authenticate_analyst_credentials(store, "rev-1", "rotated-password-9")
                )

                # Deactivate account -> even new password fails immediately.
                svc.update_analyst(
                    admin_actor, DEFAULT_ORG_ID, "rev-1", enabled=False
                )
                self.assertIsNone(
                    authenticate_analyst_credentials(store, "rev-1", "rotated-password-9")
                )
            finally:
                store.close()


class TestAuthRateLimiterAndProxySafety(unittest.TestCase):
    """SEC-8D-01: bounded rate limiting, expiry, IP isolation, and proxy safety."""

    def test_rate_limit_triggers_recovers_and_clears_on_success(self) -> None:
        clock = _FakeClock()
        limiter = AuthFailureRateLimiter(
            max_ip_failures=20,
            max_ip_user_failures=3,
            window_seconds=60.0,
            block_seconds=45.0,
            clock=clock,
        )
        self.assertIsNone(limiter.check("203.0.113.5", "analyst-a"))
        self.assertIsNone(limiter.record_failure("203.0.113.5", "analyst-a"))
        self.assertIsNone(limiter.record_failure("203.0.113.5", "analyst-a"))
        blocked = limiter.record_failure("203.0.113.5", "analyst-a")
        self.assertIsNotNone(blocked)
        self.assertEqual(blocked[1], "ip_user")
        self.assertEqual(blocked[0], 45)

        # Still blocked before expiry.
        clock.advance(20.0)
        still = limiter.check("203.0.113.5", "analyst-a")
        self.assertIsNotNone(still)
        self.assertEqual(still[0], 25)

        # Recovers after block expiry.
        clock.advance(26.0)
        self.assertIsNone(limiter.check("203.0.113.5", "analyst-a"))

        # Successful auth clears only (ip, user) bucket.
        limiter.record_failure("203.0.113.5", "analyst-a")
        limiter.record_success("203.0.113.5", "analyst-a")
        self.assertIsNone(limiter.check("203.0.113.5", "analyst-a"))

    def test_different_clients_do_not_share_limits_or_lock_out_other_analysts(self) -> None:
        clock = _FakeClock()
        limiter = AuthFailureRateLimiter(
            max_ip_failures=4,
            max_ip_user_failures=2,
            window_seconds=60.0,
            block_seconds=60.0,
            clock=clock,
        )
        # Attacker on IP A targets "admin" repeatedly.
        limiter.record_failure("198.51.100.1", "admin")
        self.assertIsNotNone(limiter.record_failure("198.51.100.1", "admin"))
        self.assertIsNotNone(limiter.check("198.51.100.1", "admin"))

        # Legitimate admin on IP B is NOT locked out.
        self.assertIsNone(limiter.check("198.51.100.2", "admin"))

        # Trigger IP-wide block on IP A via spraying different usernames.
        limiter.record_failure("198.51.100.1", "user-2")
        self.assertEqual(limiter.record_failure("198.51.100.1", "user-3")[1], "ip")
        self.assertIsNotNone(limiter.check("198.51.100.1", "user-99"))
        # IP B remains unaffected.
        self.assertIsNone(limiter.check("198.51.100.2", "user-99"))

    def test_rate_limit_state_remains_bounded_with_eviction(self) -> None:
        clock = _FakeClock()
        limiter = AuthFailureRateLimiter(
            max_ip_failures=5,
            max_ip_user_failures=5,
            window_seconds=30.0,
            block_seconds=30.0,
            max_entries=10,
            clock=clock,
        )
        for i in range(50):
            limiter.record_failure(f"192.0.2.{i}", f"user-{i}")
        self.assertLessEqual(limiter.entry_count, 10)

        clock.advance(60.0)
        limiter.record_failure("192.0.2.200", "fresh")
        self.assertLessEqual(limiter.entry_count, 10)

    def test_forwarded_headers_ignored_unless_peer_is_trusted_proxy(self) -> None:
        self.assertEqual(
            resolve_client_ip(
                "203.0.113.9",
                {"x-forwarded-for": "10.0.0.1", "x-real-ip": "10.0.0.2"},
                trusted_proxies=(),
            ),
            "203.0.113.9",
        )
        trusted = parse_trusted_proxies("172.18.0.0/16")
        self.assertEqual(
            resolve_client_ip(
                "172.18.0.5",
                {"x-forwarded-for": "198.51.100.77, 172.18.0.2"},
                trusted_proxies=trusted,
            ),
            "198.51.100.77",
        )
        # Malformed forwarded chain falls back safely to direct peer.
        self.assertEqual(
            resolve_client_ip(
                "172.18.0.5",
                {"x-forwarded-for": "not-an-ip"},
                trusted_proxies=trusted,
            ),
            "172.18.0.5",
        )
        self.assertEqual(resolve_client_ip(None, {}, trusted_proxies=trusted), "unknown")

    def test_compose_pinned_nginx_proxy_isolates_analysts_and_blocks_gateway_spoofing(self) -> None:
        compose_data = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        backend_env = compose_data["services"]["backend"]["environment"]
        self.assertEqual(
            backend_env["TRUSTSOC_TRUSTED_PROXIES"],
            "${TRUSTSOC_TRUSTED_PROXIES:-172.30.10.2/32}",
        )
        frontend_ip = compose_data["services"]["frontend"]["networks"]["trustsoc_proxy"]["ipv4_address"]
        backend_ip = compose_data["services"]["backend"]["networks"]["trustsoc_proxy"]["ipv4_address"]
        self.assertEqual(frontend_ip, "172.30.10.2")
        self.assertEqual(backend_ip, "172.30.10.3")
        self.assertEqual(
            compose_data["networks"]["trustsoc_proxy"]["ipam"]["config"][0]["subnet"],
            "172.30.10.0/29",
        )
        nginx_conf = NGINX_CONF_PATH.read_text(encoding="utf-8")
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;", nginx_conf)
        self.assertNotIn("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", nginx_conf)

        trusted = parse_trusted_proxies("172.30.10.2/32")
        # Two analysts behind pinned Nginx resolve to distinct IPs and buckets.
        ip_a = resolve_client_ip("172.30.10.2", {"x-forwarded-for": "198.51.100.11"}, trusted)
        ip_b = resolve_client_ip("172.30.10.2", {"x-forwarded-for": "198.51.100.12"}, trusted)
        self.assertEqual(ip_a, "198.51.100.11")
        self.assertEqual(ip_b, "198.51.100.12")
        limiter = AuthFailureRateLimiter(max_ip_failures=2, max_ip_user_failures=2)
        limiter.record_failure(ip_a, "alice")
        self.assertIsNotNone(limiter.record_failure(ip_a, "alice"))
        self.assertIsNotNone(limiter.check(ip_a, "alice"))
        self.assertIsNone(limiter.check(ip_b, "alice"))
        self.assertIsNone(limiter.check(ip_b, "bob"))

        # Direct host->:8000 caller arriving via bridge gateway (172.30.10.1)
        # cannot spoof X-Forwarded-For or X-Real-IP to bypass rate limiting.
        spoofed = resolve_client_ip(
            "172.30.10.1",
            {"x-forwarded-for": "203.0.113.99", "x-real-ip": "203.0.113.88"},
            trusted,
        )
        self.assertEqual(spoofed, "172.30.10.1")

    def test_auth_concurrency_limiter_caps_simultaneous_verifications_and_releases_on_error(self) -> None:
        guard = AuthConcurrencyLimiter(max_concurrent=2, acquire_timeout_seconds=0.05)
        lock = threading.Lock()
        active = 0
        peak_active = 0
        succeeded = 0
        rejected = 0

        def worker(should_fail: bool) -> None:
            nonlocal active, peak_active, succeeded, rejected
            if not guard.acquire():
                with lock:
                    rejected += 1
                return
            try:
                with lock:
                    active += 1
                    peak_active = max(peak_active, active)
                time.sleep(0.15)
                if should_fail:
                    raise RuntimeError("simulated verification error")
                with lock:
                    succeeded += 1
            except RuntimeError:
                pass
            finally:
                with lock:
                    active -= 1
                guard.release()

        threads = [threading.Thread(target=worker, args=(i == 0,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertLessEqual(peak_active, 2)
        self.assertGreaterEqual(rejected, 1)
        self.assertEqual(active, 0)
        # All permits must be released (including after exception): acquire both slots cleanly.
        self.assertTrue(guard.acquire())
        self.assertTrue(guard.acquire())
        guard.release()
        guard.release()

    def test_security_logger_is_structured_throttled_and_redacts_secrets(self) -> None:
        clock = _FakeClock()
        handler = _ListHandler()
        test_logger = logging.getLogger("trustsoc.security.test")
        test_logger.handlers = [handler]
        test_logger.propagate = False
        sec_log = SecurityEventLogger(logger=test_logger, throttle_seconds=10.0, clock=clock)

        self.assertTrue(
            sec_log.log_event("auth_failure", client_ip="203.0.113.10", request_id="req-1")
        )
        # Flood within throttle window is suppressed.
        for _ in range(5):
            self.assertFalse(
                sec_log.log_event("auth_failure", client_ip="203.0.113.10", request_id="req-2")
            )
        self.assertEqual(len(handler.messages), 1)
        payload = json.loads(handler.messages[0])
        self.assertEqual(payload["event_type"], "auth_failure")
        self.assertEqual(payload["client_ip"], "203.0.113.10")
        self.assertEqual(payload["request_id"], "req-1")
        for forbidden in ("password", "authorization", "salt", "hash"):
            self.assertNotIn(forbidden, handler.messages[0].lower())

        # After throttle window, suppressed count is reported.
        clock.advance(11.0)
        self.assertTrue(
            sec_log.log_event("auth_failure", client_ip="203.0.113.10", request_id="req-3")
        )
        second = json.loads(handler.messages[1])
        self.assertEqual(second["suppressed_count"], 5)

    def test_sanitize_request_id_rejects_crlf_injection(self) -> None:
        self.assertEqual(sanitize_request_id("req-abc_123:4"), "req-abc_123:4")
        safe = sanitize_request_id("bad\r\nInjected-Header: x")
        self.assertNotIn("\r", safe)
        self.assertNotIn("\n", safe)


class TestAsgiGuardrailsAndDocsConfig(unittest.TestCase):
    """SEC-8D-04 & SEC-8D-05: body limits, security headers, and docs flag."""

    def test_parse_bool_and_body_size_env(self) -> None:
        self.assertFalse(parse_bool_env(None, default=False))
        self.assertFalse(parse_bool_env("false"))
        self.assertFalse(parse_bool_env("0"))
        self.assertTrue(parse_bool_env("true"))
        self.assertTrue(parse_bool_env("1"))
        self.assertTrue(parse_bool_env("YES"))
        with self.assertRaises(ValueError):
            parse_bool_env("maybe")
        self.assertEqual(parse_max_request_body_bytes(None), 10 * 1024 * 1024)
        self.assertEqual(parse_max_request_body_bytes("1024"), 1024)
        with self.assertRaises(ValueError):
            parse_max_request_body_bytes("0")

    def test_normal_request_passes_untruncated_with_security_headers(self) -> None:
        payload = b'{"alert":{"id":"a1"}}'
        status, headers, body, received = asyncio.run(
            _call_asgi(
                max_body_bytes=64,
                headers=[(b"content-length", str(len(payload)).encode("ascii"))],
                chunks=[payload],
                read_body=True,
            )
        )
        self.assertEqual(status, 200)
        self.assertEqual(received, payload)
        self.assertEqual(body, b'{"ok":true}')
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "strict-origin-when-cross-origin")
        self.assertNotIn("strict-transport-security", headers)
        self.assertIn("x-request-id", headers)

    def test_oversized_content_length_returns_413_with_headers(self) -> None:
        status, headers, _, received = asyncio.run(
            _call_asgi(
                max_body_bytes=32,
                headers=[(b"content-length", b"100")],
                chunks=[b"x" * 100],
                read_body=True,
            )
        )
        self.assertEqual(status, 413)
        self.assertEqual(received, b"")  # rejected before reading body
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "strict-origin-when-cross-origin")

    def test_oversized_streamed_body_without_content_length_returns_413(self) -> None:
        status, headers, _, _ = asyncio.run(
            _call_asgi(
                max_body_bytes=16,
                headers=[],
                chunks=[b"a" * 10, b"b" * 10],
                read_body=True,
                swallow_exception_with_500=True,
            )
        )
        self.assertEqual(status, 413)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")

    def test_malformed_or_conflicting_content_length_returns_400(self) -> None:
        bad_values = [
            b"",
            b"-5",
            b"+10",
            b"abc",
            b"\xb2",  # Latin-1 superscript '²' (isdigit() == True, int() raises ValueError)
            "\u0661\u0662".encode("utf-8"),  # Arabic-Indic digits
            "\uff11\uff12".encode("utf-8"),  # Fullwidth digits
        ]
        for raw_bad in bad_values:
            with self.subTest(raw_bad=raw_bad):
                status, headers, _, _ = asyncio.run(
                    _call_asgi(max_body_bytes=64, headers=[(b"content-length", raw_bad)])
                )
                self.assertEqual(status, 400)
                self.assertEqual(headers["x-content-type-options"], "nosniff")
                self.assertIn("x-request-id", headers)

        # Duplicate conflicting Content-Length headers.
        s2, h2, _, _ = asyncio.run(
            _call_asgi(
                max_body_bytes=64,
                headers=[(b"content-length", b"10"), (b"content-length", b"20")],
            )
        )
        self.assertEqual(s2, 400)
        self.assertEqual(h2["x-frame-options"], "DENY")

        # Extremely large ASCII numeric Content-Length (>4300 digits) must return
        # 413 safely without hitting Python's int-string conversion ValueError.
        s3, h3, _, received3 = asyncio.run(
            _call_asgi(
                max_body_bytes=64,
                headers=[(b"content-length", b"9" * 5000)],
                read_body=True,
            )
        )
        self.assertEqual(s3, 413)
        self.assertEqual(received3, b"")
        self.assertEqual(h3["x-content-type-options"], "nosniff")

        # Leading zeros in valid ASCII numeric Content-Length work safely.
        payload = b'{"ok":1}'
        s4, _, _, received4 = asyncio.run(
            _call_asgi(
                max_body_bytes=64,
                headers=[(b"content-length", f"000{len(payload)}".encode("ascii"))],
                chunks=[payload],
                read_body=True,
            )
        )
        self.assertEqual(s4, 200)
        self.assertEqual(received4, payload)

    def test_unhandled_500_error_parts_and_request_id_propagation(self) -> None:
        status, body, headers = build_error_response_parts(
            RuntimeError("sensitive /data/secret path"),
            request_id="req-trace-42",
        )
        self.assertEqual(status, 500)
        self.assertEqual(body, {"detail": "Internal server error."})
        self.assertNotIn("secret", json.dumps(body))
        self.assertEqual(headers["x-request-id"], "req-trace-42")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "strict-origin-when-cross-origin")
        self.assertNotIn("strict-transport-security", headers)

        s_too_large, b_too_large, h_too_large = build_error_response_parts(
            _RequestBodyTooLarge(),
            request_id="req-large-1",
            max_body_bytes=64,
        )
        self.assertEqual(s_too_large, 413)
        self.assertIn("64 bytes", b_too_large["detail"])
        self.assertEqual(h_too_large["x-request-id"], "req-large-1")

    def test_request_id_propagation_sanitization_and_header_uniqueness(self) -> None:
        # Valid incoming X-Request-ID is preserved.
        _, h_valid, _, _ = asyncio.run(
            _call_asgi(headers=[(b"x-request-id", b"valid-req_01:ok")])
        )
        self.assertEqual(h_valid["x-request-id"], "valid-req_01:ok")

        # Invalid incoming X-Request-ID (CRLF / overlong) is replaced.
        _, h_bad, _, _ = asyncio.run(
            _call_asgi(headers=[(b"x-request-id", b"a" * 100)])
        )
        self.assertNotEqual(h_bad["x-request-id"], "a" * 100)
        self.assertLessEqual(len(h_bad["x-request-id"]), 64)

        # Verify zero duplicate security headers or X-Request-ID even if downstream sets them.
        raw_sent: list[dict[str, object]] = []

        async def dup_app(scope, receive, send) -> None:
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"x-request-id", b"downstream-id"),
                ],
            })
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        async def run_dup() -> None:
            mw = RequestGuardrailMiddleware(dup_app, max_body_bytes=64)
            async def recv():
                return {"type": "http.request", "body": b"", "more_body": False}
            async def snd(msg):
                raw_sent.append(msg)
            await mw({"type": "http", "method": "GET", "path": "/", "headers": []}, recv, snd)

        asyncio.run(run_dup())
        start = next(m for m in raw_sent if m["type"] == "http.response.start")
        names = [k.lower() for k, _ in start["headers"]]
        for expected in (
            b"x-content-type-options",
            b"x-frame-options",
            b"referrer-policy",
            b"x-request-id",
        ):
            self.assertEqual(names.count(expected), 1)

    def test_security_headers_present_on_error_responses(self) -> None:
        status, headers, _, _ = asyncio.run(_call_asgi(max_body_bytes=64, downstream_status=401))
        self.assertEqual(status, 401)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "strict-origin-when-cross-origin")

    def test_nginx_rate_limits_api_only_and_hides_duplicate_headers(self) -> None:
        conf = NGINX_CONF_PATH.read_text(encoding="utf-8")
        self.assertIn("limit_req_zone $binary_remote_addr zone=trustsoc_api:10m rate=10r/s;", conf)
        self.assertIn("limit_req zone=trustsoc_api burst=30 nodelay;", conf)
        self.assertIn("limit_req_status 429;", conf)
        for h in ("X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
            self.assertIn(f"proxy_hide_header {h};", conf)
        compose = COMPOSE_PATH.read_text(encoding="utf-8")
        for var in (
            "TRUSTSOC_ENABLE_DOCS",
            "TRUSTSOC_MAX_REQUEST_BODY_BYTES",
            "TRUSTSOC_TRUSTED_PROXIES",
        ):
            self.assertIn(var, compose)


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed in this environment")
class TestFastApiSecurityIntegration(unittest.TestCase):
    """End-to-end FastAPI TestClient checks (runs in CI Python 3.12 env)."""

    def _auth_header(self, user: str, password: str) -> dict[str, str]:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def test_docs_disabled_by_default_and_enabled_when_opted_in(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "docs.sqlite3"
            with mock.patch.dict(os.environ, {"TRUSTSOC_ENABLE_DOCS": "false"}, clear=False):
                client = TestClient(create_app(database_path=db))
                for path in ("/docs", "/redoc", "/openapi.json"):
                    resp = client.get(path)
                    self.assertEqual(resp.status_code, 404)
                    self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
                client.close()

            with mock.patch.dict(os.environ, {"TRUSTSOC_ENABLE_DOCS": "true"}, clear=False):
                client = TestClient(create_app(database_path=db))
                self.assertEqual(client.get("/docs").status_code, 200)
                self.assertEqual(client.get("/redoc").status_code, 200)
                self.assertEqual(client.get("/openapi.json").status_code, 200)
                client.close()

    def test_rate_limiting_and_oversized_body_end_to_end(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        clock = _FakeClock()
        limiter = AuthFailureRateLimiter(
            max_ip_failures=10,
            max_ip_user_failures=2,
            window_seconds=60.0,
            block_seconds=30.0,
            clock=clock,
        )
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "rl.sqlite3"
            with mock.patch.dict(os.environ, {"TRUSTSOC_MAX_REQUEST_BODY_BYTES": "64"}, clear=False):
                client = TestClient(
                    create_app(
                        database_path=db,
                        analyst_config={"alice": {"password": "alice-password-1", "role": "reviewer"}},
                        auth_rate_limiter=limiter,
                    )
                )
                try:
                    self.assertEqual(
                        client.get("/auth/me", headers=self._auth_header("alice", "wrong-pass")).status_code,
                        401,
                    )
                    limited = client.get("/auth/me", headers=self._auth_header("alice", "wrong-pass"))
                    self.assertEqual(limited.status_code, 429)
                    self.assertIn("retry-after", limited.headers)

                    oversized = client.post(
                        "/alerts",
                        headers={**self._auth_header("alice", "alice-password-1"), "Content-Type": "application/json"},
                        content=b'{"payload":"' + b"x" * 200 + b'"}',
                    )
                    self.assertEqual(oversized.status_code, 413)
                    self.assertEqual(oversized.headers["x-frame-options"], "DENY")
                finally:
                    client.close()

    def test_unhandled_500_returns_security_headers_and_request_id(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(database_path=Path(tmp) / "err500.sqlite3")

            @app.get("/_test_boom")
            def _boom() -> None:
                raise RuntimeError("internal secret path /data/private")

            client = TestClient(app, raise_server_exceptions=False)
            try:
                resp = client.get("/_test_boom", headers={"X-Request-ID": "trace-500-ok"})
                self.assertEqual(resp.status_code, 500)
                self.assertEqual(resp.json(), {"detail": "Internal server error."})
                self.assertEqual(resp.headers["x-request-id"], "trace-500-ok")
                self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
                self.assertEqual(resp.headers["x-frame-options"], "DENY")
                self.assertEqual(resp.headers["referrer-policy"], "strict-origin-when-cross-origin")
                self.assertNotIn("private", resp.text)
            finally:
                client.close()


if __name__ == "__main__":
    unittest.main()
