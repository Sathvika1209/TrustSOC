"""Focused tests for Phase 8D.3C: API pagination and workflow store reuse."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from agents.context_analysis import ContextAnalysisAgent
from agents.decision_intelligence import DecisionIntelligenceAgent
from agents.risk_assessment import RiskAssessmentAgent
from feedback.admin import bootstrap_default_org_analysts
from feedback.reviews import ReviewService
from feedback.store import FeedbackStore
from policy.models import DEFAULT_ORG_ID, build_default_policy
from scripts.run_trustsoc import persist_workflow_decision, run_full_workflow
from tests.test_phase8d3b_query_optimization import _make_record

HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
NOW = datetime(2026, 12, 24, 14, 0, tzinfo=timezone.utc)


class _StubThreatAgent:
    def analyze_alert(self, alert, top_k=5):
        return {
            "alert_id": alert["alert_id"],
            "agent": "Threat Intelligence Agent",
            "overall_assessment": "insufficient_information",
            "observed_telemetry": {"network_flow": alert.get("service", {})},
            "evidence_provenance": alert.get("evidence_provenance", {}),
            "missing_context": [
                "endpoint_telemetry",
                "identity_telemetry",
                "asset_and_vulnerability_context",
                "security_event_context",
            ],
            "limitations": ["Reference candidates only."],
            "mitre_candidates": [],
        }


def _sample_alert(alert_id: str) -> dict:
    return {
        "alert_id": alert_id,
        "source_type": "generic_siem_json",
        "timestamp": NOW.isoformat(),
        "event_type": "network_connection",
        "src_ip": "10.0.0.5",
        "dst_ip": "198.51.100.10",
        "dst_port": 443,
        "host": "ws-01",
    }


def _seed_notifications(
    store: FeedbackStore,
    recipient_id: str,
    count: int,
    *,
    read_count: int = 0,
    org_id: str = DEFAULT_ORG_ID,
) -> list[str]:
    if org_id != DEFAULT_ORG_ID and store.get_organization(org_id) is None:
        store.create_organization(org_id, name=f"Org {org_id}", status="active")
    if store.get_analyst_for_org(org_id, recipient_id) is None:
        store.create_analyst_for_org(
            org_id, recipient_id, "reviewer", "00" * 16, "11" * 32, NOW.isoformat(), enabled=True
        )
    scoped = store.for_organization(org_id)
    policy = build_default_policy(organization_id=org_id)
    rec = _make_record(f"notif-dec-{org_id}-{recipient_id}", timestamp=NOW, policy=policy)
    scoped.record_decision(rec)
    ids: list[str] = []
    for idx in range(count):
        nid = f"n-{org_id}-{recipient_id}-{idx:04d}"
        created = (NOW + timedelta(seconds=idx)).isoformat().replace("+00:00", "Z")
        scoped.add_notification({
            "notification_id": nid,
            "dedupe_key": f"dedupe-{nid}",
            "recipient_id": recipient_id,
            "decision_id": rec.decision_id,
            "event": "review_assigned",
            "payload": {"investigation_id": rec.context.investigation_id, "idx": idx},
            "created_at": created,
            "delivery_status": "delivered",
            "delivery_error": None,
        })
        if idx < read_count:
            scoped.mark_notification_read(nid, recipient_id, created)
        ids.append(nid)
    return ids


class TestNotificationPaginationAndStoreReuse(unittest.TestCase):
    """F-18 SQL pagination/unread counts and F-03 workflow store reuse."""

    def test_notifications_pagination_over_100_with_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "notif.sqlite3") as store:
                # 125 notifications for rev-1: 50 oldest read, 75 newest unread.
                _seed_notifications(store, "rev-1", 125, read_count=50)
                # Noise for another analyst and another org must not leak into counts.
                _seed_notifications(store, "rev-2", 20, read_count=0)
                _seed_notifications(store, "rev-1", 15, read_count=0, org_id="org-b")

                scoped = store.for_organization(DEFAULT_ORG_ID)
                svc = ReviewService(scoped)

                p1, total, unread = svc.notifications_page("rev-1", limit=25, offset=0)
                self.assertEqual(len(p1), 25)
                self.assertEqual(total, 125)
                self.assertEqual(unread, 75)

                p4, total4, unread4 = svc.notifications_page("rev-1", limit=25, offset=75)
                # Items 0..49 are read (oldest); newest 75..124 (offset 0..49) are unread.
                # Offset 75..99 are ALL read, yet unread_count MUST still be 75.
                self.assertEqual(len(p4), 25)
                self.assertTrue(all(item["read_at"] is not None for item in p4))
                self.assertEqual(total4, 125)
                self.assertEqual(unread4, 75)

                # Out-of-range page returns empty list with accurate totals.
                empty, total_e, unread_e = svc.notifications_page("rev-1", limit=25, offset=500)
                self.assertEqual(empty, ())
                self.assertEqual(total_e, 125)
                self.assertEqual(unread_e, 75)

                # Legacy notifications() without limit preserves full history.
                self.assertEqual(len(svc.notifications("rev-1")), 125)

                # Org B sees only its own 15 unread notifications.
                b_items, b_total, b_unread = ReviewService(
                    store.for_organization("org-b")
                ).notifications_page("rev-1", limit=100, offset=0)
                self.assertEqual(len(b_items), 15)
                self.assertEqual(b_total, 15)
                self.assertEqual(b_unread, 15)

                # Invalid pagination bounds fail loudly.
                for bad_limit, bad_offset in ((0, 0), (-5, 0), (True, 0), (10, -1)):
                    with self.assertRaises(ValueError):
                        scoped.list_notifications_page(
                            "rev-1", limit=bad_limit, offset=bad_offset
                        )

    def test_workflow_reuses_store_and_preserves_path_and_tenant_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wf.sqlite3"
            with FeedbackStore(db_path) as store:
                store.create_organization("org-b", name="Org B", status="active")
                init_calls = 0
                real_init = FeedbackStore.__init__

                def counting_init(self_store, *args, **kwargs):
                    nonlocal init_calls
                    init_calls += 1
                    return real_init(self_store, *args, **kwargs)

                with mock.patch.object(FeedbackStore, "__init__", counting_init):
                    result = run_full_workflow(
                        alert=_sample_alert("WF-REUSE-1"),
                        top_k=3,
                        feedback_database_path=db_path,
                        organization_id=DEFAULT_ORG_ID,
                        store=store,
                        threat_agent=_StubThreatAgent(),
                        context_agent=ContextAnalysisAgent(),
                        risk_agent=RiskAssessmentAgent(),
                        decision_agent=DecisionIntelligenceAgent(),
                        timestamp=NOW,
                    )
                    persisted = persist_workflow_decision(
                        result,
                        None,
                        "wf-dec-1",
                        organization_id=DEFAULT_ORG_ID,
                        store=store,
                    )
                self.assertEqual(init_calls, 0)
                self.assertTrue(persisted.newly_saved)
                self.assertIsNotNone(store.get_decision("wf-dec-1"))

                # Wrong scoped store organization fails closed.
                wrong_scoped = store.for_organization("org-b")
                with self.assertRaises(PermissionError):
                    persist_workflow_decision(
                        result,
                        None,
                        "wf-dec-wrong-org",
                        organization_id=DEFAULT_ORG_ID,
                        store=wrong_scoped,
                    )

                # Path-based CLI compatibility remains intact.
                path_result = run_full_workflow(
                    alert=_sample_alert("WF-PATH-2"),
                    top_k=3,
                    feedback_database_path=db_path,
                    organization_id=DEFAULT_ORG_ID,
                    threat_agent=_StubThreatAgent(),
                    context_agent=ContextAnalysisAgent(),
                    risk_agent=RiskAssessmentAgent(),
                    decision_agent=DecisionIntelligenceAgent(),
                    timestamp=NOW,
                )
                path_persisted = persist_workflow_decision(
                    path_result,
                    db_path,
                    "wf-dec-2",
                    organization_id=DEFAULT_ORG_ID,
                )
                self.assertTrue(path_persisted.newly_saved)
                with self.assertRaisesRegex(ValueError, "database_path or store"):
                    persist_workflow_decision(
                        path_result,
                        None,
                        "wf-dec-3",
                        organization_id=DEFAULT_ORG_ID,
                    )

    def test_concurrent_workflow_calls_with_separate_request_stores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "conc.sqlite3"
            with FeedbackStore(db_path):
                pass
            errors: list[Exception] = []
            lock = threading.Lock()

            def worker(idx: int) -> None:
                try:
                    with FeedbackStore(
                        db_path, initialize=False, check_same_thread=False
                    ) as req_store:
                        res = run_full_workflow(
                            alert=_sample_alert(f"WF-CONC-{idx}"),
                            top_k=2,
                            feedback_database_path=db_path,
                            organization_id=DEFAULT_ORG_ID,
                            store=req_store,
                            threat_agent=_StubThreatAgent(),
                            context_agent=ContextAnalysisAgent(),
                            risk_agent=RiskAssessmentAgent(),
                            decision_agent=DecisionIntelligenceAgent(),
                            timestamp=NOW,
                        )
                        persist_workflow_decision(
                            res,
                            db_path,
                            f"conc-dec-{idx}",
                            organization_id=DEFAULT_ORG_ID,
                            store=req_store,
                        )
                except Exception as exc:
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)
            self.assertEqual(errors, [])
            with FeedbackStore(db_path, initialize=False) as check_store:
                self.assertEqual(len(check_store.list_all_decisions()), 4)

    def test_schema_version_matches_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "ver.sqlite3") as store:
                self.assertEqual(
                    store._connection.execute("PRAGMA user_version").fetchone()[0], 6
                )


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed in this environment")
class TestFastApiPaginationAndStoreReuse(unittest.TestCase):
    """HTTP tests for /reviews pagination, /notifications pagination, and /alerts store reuse."""

    def _auth_header(self, user: str, password: str, org_id: str | None = None) -> dict[str, str]:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers = {"Authorization": f"Basic {token}"}
        if org_id:
            headers["X-TrustSOC-Organization"] = org_id
        return headers

    def test_reviews_pagination_role_filtering_and_org_isolation(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rev_page.sqlite3"
            now = datetime.now(timezone.utc)
            with FeedbackStore(db_path) as store:
                store.create_organization("org-b", name="Org B", status="active")
                bootstrap_default_org_analysts(
                    store,
                    {
                        "mgr-1": {"password": "manager-password", "role": "review_manager"},
                        "rev-1": {"password": "reviewer-password", "role": "reviewer"},
                        "rev-2": {"password": "reviewer-password-2", "role": "reviewer"},
                    },
                )
                scoped_a = store.for_organization(DEFAULT_ORG_ID)
                rev_a = ReviewService(scoped_a)
                for idx in range(7):
                    rec = _make_record(f"rdec-{idx:02d}", timestamp=now - timedelta(minutes=10 - idx))
                    scoped_a.record_decision(rec)
                    rev_a.ensure_review(rec, now=now)
                # Assign 2 reviews exclusively to rev-1.
                mgr_actor = {"analyst_id": "mgr-1", "role": "review_manager", "organization_id": DEFAULT_ORG_ID}
                rev_a.assign("rdec-00", mgr_actor, "rev-1", "a0", now=now)
                rev_a.assign("rdec-01", mgr_actor, "rev-1", "a1", now=now)

                scoped_b = store.for_organization("org-b")
                rec_b = _make_record("orgb-00", timestamp=now, policy=build_default_policy(organization_id="org-b"))
                scoped_b.record_decision(rec_b)
                ReviewService(scoped_b).ensure_review(rec_b, now=now)

            app = create_app(database_path=db_path)
            client = TestClient(app)
            mgr_headers = self._auth_header("mgr-1", "manager-password")
            rev2_headers = self._auth_header("rev-2", "reviewer-password-2")
            try:
                default_resp = client.get("/reviews", headers=mgr_headers)
                self.assertEqual(default_resp.status_code, 200)
                body = default_resp.json()
                self.assertEqual(body["total"], 7)
                self.assertEqual(body["limit"], 100)
                self.assertEqual(body["offset"], 0)
                self.assertEqual(len(body["reviews"]), 7)

                p1 = client.get("/reviews?limit=3&offset=0", headers=mgr_headers).json()
                p2 = client.get("/reviews?limit=3&offset=3", headers=mgr_headers).json()
                p3 = client.get("/reviews?limit=3&offset=6", headers=mgr_headers).json()
                empty = client.get("/reviews?limit=3&offset=50", headers=mgr_headers).json()
                self.assertEqual((len(p1["reviews"]), p1["total"]), (3, 7))
                self.assertEqual((len(p2["reviews"]), p2["total"]), (3, 7))
                self.assertEqual((len(p3["reviews"]), p3["total"]), (1, 7))
                self.assertEqual((len(empty["reviews"]), empty["total"]), (0, 7))

                # rev-2 sees only the 5 unassigned reviews (filtered BEFORE pagination).
                r2_p1 = client.get("/reviews?limit=2&offset=0", headers=rev2_headers).json()
                self.assertEqual(r2_p1["total"], 5)
                self.assertEqual(len(r2_p1["reviews"]), 2)
                self.assertNotIn("rdec-00", {r["decision_id"] for r in r2_p1["reviews"]})
                self.assertNotIn("orgb-00", {r["decision_id"] for r in r2_p1["reviews"]})
            finally:
                client.close()

    def test_notifications_http_pagination_and_unread_count(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "notif_http.sqlite3"
            with FeedbackStore(db_path) as store:
                bootstrap_default_org_analysts(
                    store,
                    {"rev-1": {"password": "reviewer-password", "role": "reviewer"}},
                )
                _seed_notifications(store, "rev-1", 120, read_count=40)

            app = create_app(database_path=db_path)
            client = TestClient(app)
            headers = self._auth_header("rev-1", "reviewer-password")
            try:
                self.assertEqual(client.get("/notifications").status_code, 401)
                default_body = client.get("/notifications", headers=headers).json()
                self.assertEqual(default_body["total"], 120)
                self.assertEqual(default_body["unread_count"], 80)
                self.assertEqual(default_body["limit"], 100)
                self.assertEqual(default_body["offset"], 0)
                self.assertEqual(len(default_body["notifications"]), 100)

                tail = client.get("/notifications?limit=25&offset=100", headers=headers).json()
                self.assertEqual(len(tail["notifications"]), 20)
                self.assertEqual(tail["total"], 120)
                self.assertEqual(tail["unread_count"], 80)
            finally:
                client.close()

    def test_post_alerts_opens_single_feedback_store(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "alerts_reuse.sqlite3"

            def runner(*, alert, top_k, feedback_database_path, organization_id, store=None):
                return run_full_workflow(
                    alert=alert,
                    top_k=top_k,
                    feedback_database_path=feedback_database_path,
                    organization_id=organization_id,
                    store=store,
                    threat_agent=_StubThreatAgent(),
                    context_agent=ContextAnalysisAgent(),
                    risk_agent=RiskAssessmentAgent(),
                    decision_agent=DecisionIntelligenceAgent(),
                )

            app = create_app(
                database_path=db_path,
                workflow_runner=runner,
                analyst_config={"rev-1": {"password": "reviewer-password", "role": "reviewer"}},
            )
            client = TestClient(app)
            headers = self._auth_header("rev-1", "reviewer-password")
            try:
                open_count = 0
                real_init = FeedbackStore.__init__

                def counting_init(self_store, *args, **kwargs):
                    nonlocal open_count
                    open_count += 1
                    return real_init(self_store, *args, **kwargs)

                with mock.patch.object(FeedbackStore, "__init__", counting_init):
                    resp = client.post(
                        "/alerts",
                        headers=headers,
                        json={"alert": _sample_alert("HTTP-REUSE-1"), "top_k": 3},
                    )
                self.assertEqual(resp.status_code, 201, resp.text)
                self.assertEqual(open_count, 1)
            finally:
                client.close()


if __name__ == "__main__":
    unittest.main()
