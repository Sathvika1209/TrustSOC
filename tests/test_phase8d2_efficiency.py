"""Focused tests for Phase 8D.2: database and authentication efficiency."""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from feedback.admin import (
    AdminService,
    authenticate_analyst_credentials,
    bootstrap_default_org_analysts,
    hash_password,
    verify_password,
)
from feedback.store import (
    CURRENT_SCHEMA_VERSION,
    FeedbackStore,
    database_file_identity,
)
from policy.models import DEFAULT_ORG_ID

REPO_ROOT = Path(__file__).resolve().parent.parent
API_MAIN_PATH = REPO_ROOT / "api" / "main.py"
HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None


def _load_request_store_provider_cls():
    """Extract _RequestStoreProvider from api/main.py without importing FastAPI."""
    source = API_MAIN_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(API_MAIN_PATH))
    cls_node = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "_RequestStoreProvider"
    )
    mod = ast.Module(body=[cls_node], type_ignores=[])
    ast.fix_missing_locations(mod)
    ns: dict[str, object] = {}
    exec(compile(mod, str(API_MAIN_PATH), "exec"), ns)
    return ns["_RequestStoreProvider"]


class TestDatabaseEfficiencyAndLifecycle(unittest.TestCase):
    """Database initialization skipping, identity guards, cleanup, rollback, and concurrency."""

    def test_initialize_false_skips_schema_init_and_preserves_foreign_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "efficiency.sqlite3"
            with FeedbackStore(db_path, initialize=True) as init_store:
                init_store.ping()
                self.assertEqual(
                    init_store._read_schema_version(init_store._connection),
                    CURRENT_SCHEMA_VERSION,
                )

            with (
                mock.patch.object(FeedbackStore, "_initialize") as mock_init,
                mock.patch.object(FeedbackStore, "_secure_sqlite_files") as mock_secure,
            ):
                with FeedbackStore(db_path, initialize=False) as fast_store:
                    fast_store.ping()
                    fk_on = fast_store._connection.execute(
                        "PRAGMA foreign_keys"
                    ).fetchone()[0]
                    self.assertEqual(fk_on, 1)
                    self.assertIsNotNone(fast_store.get_organization(DEFAULT_ORG_ID))
                mock_init.assert_not_called()
                mock_secure.assert_not_called()

    def test_database_file_identity_tracks_missing_empty_and_replaced_files(self) -> None:
        self.assertIsNone(database_file_identity(":memory:"))
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "id.sqlite3"
            self.assertIsNone(database_file_identity(db_path))

            db_path.write_bytes(b"")
            self.assertIsNone(database_file_identity(db_path))

            with FeedbackStore(db_path, initialize=True):
                pass
            first_id = database_file_identity(db_path)
            self.assertIsNotNone(first_id)
            self.assertEqual(database_file_identity(db_path), first_id)

            # Replacing with a new file clears/invalidates prior identity check safely.
            other = Path(tmp) / "replacement.sqlite3"
            with FeedbackStore(other, initialize=True):
                pass
            db_path.unlink()
            other.replace(db_path)
            second_id = database_file_identity(db_path)
            self.assertIsNotNone(second_id)
            self.assertEqual(second_id[0], first_id[0])
            self.assertNotEqual(second_id, first_id)

    def test_in_memory_always_initializes_even_when_initialize_false(self) -> None:
        with FeedbackStore(":memory:", initialize=False) as store:
            store.ping()
            self.assertIsNotNone(store.get_organization(DEFAULT_ORG_ID))

    def test_context_manager_and_close_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ctx.sqlite3"
            captured: list[FeedbackStore] = []
            with self.assertRaisesRegex(RuntimeError, "boom"):
                with FeedbackStore(db_path) as store:
                    captured.append(store)
                    store.ping()
                    raise RuntimeError("boom")
            with self.assertRaises(sqlite3.ProgrammingError):
                captured[0].ping()
            # Calling close() again is a safe no-op.
            captured[0].close()

    def test_request_store_provider_opens_lazily_reuses_and_closes_once(self) -> None:
        Provider = _load_request_store_provider_cls()
        opens = 0
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "req.sqlite3"
            with FeedbackStore(db_path, initialize=True):
                pass

            def opener() -> FeedbackStore:
                nonlocal opens
                opens += 1
                return FeedbackStore(db_path, initialize=False, check_same_thread=False)

            # Unused provider opens zero connections (e.g., 429/401 rejected before DB).
            unused = Provider(opener)
            unused.close()
            self.assertEqual(opens, 0)

            # Reused provider opens exactly once and closes cleanly.
            provider = Provider(opener)
            s1 = provider.get()
            s2 = provider.get()
            self.assertIs(s1, s2)
            self.assertEqual(opens, 1)
            s1.ping()
            provider.close()
            with self.assertRaises(sqlite3.ProgrammingError):
                s1.ping()

    def test_transaction_rollback_and_nested_savepoint_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "tx.sqlite3"
            with FeedbackStore(db_path) as store:
                # Top-level failure rolls back cleanly.
                with self.assertRaisesRegex(RuntimeError, "abort outer"):
                    with store.transaction():
                        store.create_organization(
                            "org-rollback",
                            name="Should Rollback",
                            status="active",
                        )
                        raise RuntimeError("abort outer")
                self.assertIsNone(store.get_organization("org-rollback"))

                # Nested savepoint failure rolls back only inner work.
                with store.transaction():
                    store.create_organization(
                        "org-outer", name="Outer Kept", status="active"
                    )
                    with self.assertRaisesRegex(RuntimeError, "abort inner"):
                        with store.transaction():
                            store.create_organization(
                                "org-inner", name="Inner Dropped", status="active"
                            )
                            raise RuntimeError("abort inner")
                self.assertIsNotNone(store.get_organization("org-outer"))
                self.assertIsNone(store.get_organization("org-inner"))

    def test_concurrent_reads_and_writes_under_wal_with_fast_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "concurrent.sqlite3"
            with FeedbackStore(db_path, initialize=True) as init_store:
                mode = init_store._connection.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(str(mode).lower(), "wal")

            errors: list[Exception] = []
            lock = threading.Lock()

            def writer(worker_id: int) -> None:
                try:
                    with FeedbackStore(db_path, initialize=False) as store:
                        for i in range(5):
                            store.create_organization(
                                f"org-w{worker_id}-{i}",
                                name=f"Worker {worker_id} Org {i}",
                                status="active",
                            )
                except Exception as exc:
                    with lock:
                        errors.append(exc)

            def reader() -> None:
                try:
                    with FeedbackStore(db_path, initialize=False) as store:
                        for _ in range(10):
                            store.get_organization(DEFAULT_ORG_ID)
                except Exception as exc:
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=writer, args=(w,)) for w in range(3)]
            threads.extend(threading.Thread(target=reader) for _ in range(3))
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)

            self.assertEqual(errors, [])
            with FeedbackStore(db_path, initialize=False) as store:
                orgs = store.list_organizations()
                self.assertEqual(len(orgs), 1 + 15)  # default-org + 3*5 created


class TestAuthEfficiencyAndRevocation(unittest.TestCase):
    """Bootstrap scrypt elimination, compatibility, immediate revocation, and AST checks."""

    def test_bootstrap_skips_scrypt_for_existing_accounts_and_validates_all(self) -> None:
        real_scrypt = hashlib.scrypt
        call_count = 0

        def counting_scrypt(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            return real_scrypt(*args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "boot_eff.sqlite3"
            cfg = {
                "admin-1": {"password": "admin-password-1", "role": "admin"},
                "rev-1": {"password": "reviewer-password-1", "role": "reviewer"},
            }
            with FeedbackStore(db_path) as store:
                with mock.patch("feedback.admin.hashlib.scrypt", side_effect=counting_scrypt):
                    bootstrap_default_org_analysts(store, cfg)
                self.assertEqual(call_count, 2)

                # Restart with identical config: ZERO scrypt calls.
                call_count = 0
                with mock.patch("feedback.admin.hashlib.scrypt", side_effect=counting_scrypt):
                    bootstrap_default_org_analysts(store, cfg)
                self.assertEqual(call_count, 0)

                # Mixed config (2 existing + 1 new): EXACTLY 1 scrypt call.
                cfg_mixed = {
                    **cfg,
                    "rev-2": {"password": "reviewer-password-2", "role": "reviewer"},
                }
                call_count = 0
                with mock.patch("feedback.admin.hashlib.scrypt", side_effect=counting_scrypt):
                    bootstrap_default_org_analysts(store, cfg_mixed)
                self.assertEqual(call_count, 1)

                # Invalid short password on an existing ID still fails validation.
                with self.assertRaisesRegex(ValueError, ">= 8 characters"):
                    bootstrap_default_org_analysts(
                        store,
                        {"admin-1": {"password": "short", "role": "admin"}},
                    )

    def test_password_verification_compatibility_and_immediate_revocation(self) -> None:
        salt_hex, hash_hex = hash_password("valid-pass-123")
        self.assertTrue(verify_password("valid-pass-123", salt_hex, hash_hex))
        self.assertFalse(verify_password("wrong-pass-123", salt_hex, hash_hex))
        self.assertFalse(verify_password("", salt_hex, hash_hex))
        self.assertFalse(verify_password("valid-pass-123", "not-hex", hash_hex))

        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "rev.sqlite3") as store:
                bootstrap_default_org_analysts(
                    store,
                    {
                        "admin-1": {"password": "admin-password-1", "role": "admin"},
                        "rev-1": {"password": "initial-pass-1", "role": "reviewer"},
                    },
                )
                admin = authenticate_analyst_credentials(
                    store, "admin-1", "admin-password-1"
                )
                self.assertIsNotNone(admin)
                self.assertIsNotNone(
                    authenticate_analyst_credentials(store, "rev-1", "initial-pass-1")
                )
                # Unknown user / invalid org return None safely.
                self.assertIsNone(
                    authenticate_analyst_credentials(store, "no-such-user", "initial-pass-1")
                )
                self.assertIsNone(
                    authenticate_analyst_credentials(
                        store, "rev-1", "initial-pass-1", organization_id="bad org!"
                    )
                )

                svc = AdminService(store)
                svc.update_analyst(
                    admin, DEFAULT_ORG_ID, "rev-1", password="rotated-pass-2"
                )
                self.assertIsNone(
                    authenticate_analyst_credentials(store, "rev-1", "initial-pass-1")
                )
                self.assertIsNotNone(
                    authenticate_analyst_credentials(store, "rev-1", "rotated-pass-2")
                )
                svc.update_analyst(admin, DEFAULT_ORG_ID, "rev-1", enabled=False)
                self.assertIsNone(
                    authenticate_analyst_credentials(store, "rev-1", "rotated-pass-2")
                )

    def test_api_main_uses_request_store_provider_and_preserves_security_guards(self) -> None:
        source = API_MAIN_PATH.read_text(encoding="utf-8")
        # No route handler or auth dependency should bypass _open_store/store_provider.
        self.assertNotIn("FeedbackStore(app.state.database_path)", source)
        self.assertIn("limiter.check(client_ip, username)", source)
        self.assertIn("auth_guard.acquire()", source)
        self.assertIn("auth_guard.release()", source)
        self.assertIn("store_provider.get()", source)
        ast.parse(source, filename=str(API_MAIN_PATH))


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed in this environment")
class TestFastApiEfficiencyIntegration(unittest.TestCase):
    """End-to-end FastAPI checks for DB reuse and immediate revocation (runs in CI)."""

    def _auth_header(self, user: str, password: str) -> dict[str, str]:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def test_single_store_per_request_single_init_and_immediate_revocation(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        init_calls = 0
        open_calls = 0
        real_init = FeedbackStore._initialize
        real_store_init = FeedbackStore.__init__

        def counting_init(self):
            nonlocal init_calls
            init_calls += 1
            return real_init(self)

        def counting_store_init(self, *args, **kwargs):
            nonlocal open_calls
            open_calls += 1
            return real_store_init(self, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "api_eff.sqlite3"
            with (
                mock.patch.object(FeedbackStore, "_initialize", counting_init),
                mock.patch.object(FeedbackStore, "__init__", counting_store_init),
            ):
                app = create_app(
                    database_path=db_path,
                    analyst_config={
                        "admin-1": {"password": "admin-password-1", "role": "admin"},
                        "rev-1": {"password": "reviewer-password-1", "role": "reviewer"},
                    },
                )
                client = TestClient(app)
                try:
                    self.assertEqual(init_calls, 1)
                    # Multiple /health calls must not re-run _initialize().
                    for _ in range(3):
                        self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(init_calls, 1)

                    # One authenticated route request opens exactly 1 FeedbackStore.
                    open_calls = 0
                    resp = client.get(
                        "/decisions",
                        headers=self._auth_header("rev-1", "reviewer-password-1"),
                    )
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(open_calls, 1)
                    self.assertEqual(init_calls, 1)

                    # Deactivating analyst revokes access immediately on next request.
                    deact = client.post(
                        "/admin/organizations/default-org/analysts/rev-1/deactivate",
                        headers=self._auth_header("admin-1", "admin-password-1"),
                    )
                    self.assertEqual(deact.status_code, 200)
                    self.assertEqual(
                        client.get(
                            "/decisions",
                            headers=self._auth_header("rev-1", "reviewer-password-1"),
                        ).status_code,
                        401,
                    )
                finally:
                    client.close()

    def test_app_reinitializes_when_database_file_is_replaced(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        init_calls = 0
        real_init = FeedbackStore._initialize

        def counting_init(self):
            nonlocal init_calls
            init_calls += 1
            return real_init(self)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "replace.sqlite3"
            with mock.patch.object(FeedbackStore, "_initialize", counting_init):
                app = create_app(database_path=db_path)
                client = TestClient(app)
                try:
                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(init_calls, 1)
                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(init_calls, 1)

                    # Create replacement before removing original so it gets a distinct inode.
                    replacement = Path(tmp) / "new_empty.sqlite3"
                    conn = sqlite3.connect(replacement)
                    conn.execute("CREATE TABLE sentinel (id INTEGER PRIMARY KEY)")
                    conn.commit()
                    conn.close()
                    for suffix in ("", "-wal", "-shm", "-journal"):
                        candidate = Path(f"{db_path}{suffix}")
                        if candidate.exists():
                            candidate.unlink()
                    replacement.replace(db_path)

                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(init_calls, 2)
                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(init_calls, 2)
                    with FeedbackStore(db_path, initialize=False) as verify_store:
                        verify_store.ping()
                        self.assertIsNotNone(
                            verify_store.get_organization(DEFAULT_ORG_ID)
                        )
                finally:
                    client.close()


if __name__ == "__main__":
    unittest.main()
