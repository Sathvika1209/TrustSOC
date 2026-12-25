"""Focused regression tests for Phase 8D.4 targeted backend audit fixes."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from decision.contracts import EvidenceItem, EvidenceKind
from feedback.admin import bootstrap_default_org_analysts
from feedback.models import (
    Action,
    ChallengeResolution,
    ChallengeResolutionStatus,
)
from feedback.reviews import ReviewService, ReviewState
from feedback.service import FeedbackService
from feedback.store import FeedbackStore
from policy.models import DEFAULT_ORG_ID, build_default_policy
from scripts.test_reviews import (
    NOW,
    feedback_for,
    make_challenged_record,
    make_record,
)

HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None


class TestStaleSnapshotReopenAndSchema(unittest.TestCase):
    """F-8D4-01: authoritative feedback read inside BEGIN IMMEDIATE write sweep."""

    def test_stale_preloaded_feedback_rows_do_not_miss_reopen_during_write_sweep(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "stale_sweep.sqlite3"
            with FeedbackStore(db_path) as store:
                bootstrap_default_org_analysts(
                    store,
                    {
                        "manager-a": {"password": "manager-password", "role": "review_manager"},
                        "reviewer-a": {"password": "reviewer-password", "role": "reviewer"},
                    },
                )
                manager = {
                    "analyst_id": "manager-a",
                    "role": "review_manager",
                    "organization_id": DEFAULT_ORG_ID,
                }
                reviewer = {
                    "analyst_id": "reviewer-a",
                    "role": "reviewer",
                    "organization_id": DEFAULT_ORG_ID,
                }
                scoped = store.for_organization(DEFAULT_ORG_ID)
                fb_svc = FeedbackService(scoped)
                reviews = ReviewService(scoped)

                # Decision A: created now, expired AFTER resolving B so assign/start/submit don't expire it early.
                rec_a = make_record("expired-trigger")
                fb_svc.record_decision(rec_a)
                rev_a = reviews.ensure_review(rec_a, now=NOW)

                # Decision B: challenged review resolved with analyst-supplied IdP evidence.
                rec_b = make_challenged_record("reopen-target")
                fb_svc.record_decision(rec_b)
                initial_b = reviews.ensure_review(rec_b, now=NOW)
                ch_id = initial_b["blocking_challenge_ids"][0]
                reviews.assign(rec_b.decision_id, manager, "reviewer-a", "asg-b", now=NOW)
                reviews.start(rec_b.decision_id, reviewer, "str-b", now=NOW)

                valid_id = EvidenceItem(
                    evidence_id="analyst:8d4-idp",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                    value="verified_token_replay",
                    source_id="corp-idp",
                    source_name="Corporate IdP",
                    provenance={
                        "category": "identity_telemetry",
                        "field_path": "authentication_events.status",
                        "source": {"status": "analyst_supplied", "value": "corp-idp"},
                    },
                    relevance="Verified IdP telemetry.",
                )
                resolved_b, _ = reviews.submit_feedback(
                    rec_b.decision_id,
                    reviewer,
                    feedback_for(
                        rec_b,
                        "reviewer-a",
                        Action.APPROVE,
                        "fb-8d4-approve",
                        analyst_evidence=(valid_id,),
                        challenge_resolutions=(
                            ChallengeResolution(
                                ch_id,
                                ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                                "IdP confirms anomaly.",
                                supporting_evidence_ids=("analyst:8d4-idp",),
                            ),
                        ),
                    ),
                    now=NOW,
                )
                self.assertEqual(resolved_b["status"], ReviewState.RESOLVED.value)

                # Now expire A so the upcoming sweep enters BEGIN IMMEDIATE.
                rev_a = scoped.get_review(rec_a.decision_id)
                rev_a["due_at"] = (NOW - timedelta(hours=10)).isoformat().replace("+00:00", "Z")
                rev_a["expires_at"] = (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
                with scoped.transaction():
                    scoped.update_review(rec_a.decision_id, rev_a)

                # Capture stale snapshot BEFORE the reopening correction is committed.
                stale_reviews = list(scoped.list_reviews())
                stale_fb_rows = {
                    rec_a.decision_id: scoped.feedback_rows(rec_a.decision_id),
                    rec_b.decision_id: scoped.feedback_rows(rec_b.decision_id),
                }
                records_by_id = {
                    rec_a.decision_id: rec_a,
                    rec_b.decision_id: rec_b,
                }

                # Concurrent correction commits after stale snapshot was taken.
                fb_svc.record_feedback(
                    feedback_for(
                        rec_b,
                        "reviewer-a",
                        Action.REQUEST_MORE_EVIDENCE,
                        "fb-8d4-reopen",
                        challenge_resolutions=(
                            ChallengeResolution(
                                ch_id,
                                ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                                "Retracting initial IdP correlation.",
                            ),
                        ),
                        supersedes_feedback_id="fb-8d4-approve",
                        revision=1,
                    )
                )

                # Run sweep WITH the stale preloaded feedback snapshot.
                updated = reviews.list_reviews(
                    now=NOW,
                    reviews=stale_reviews,
                    records_by_id=records_by_id,
                    feedback_rows_by_decision=stale_fb_rows,
                )
                updated_by_id = {item["decision_id"]: item for item in updated}

                self.assertEqual(
                    updated_by_id[rec_a.decision_id]["status"],
                    ReviewState.EXPIRED.value,
                )
                reopened_b = updated_by_id[rec_b.decision_id]
                self.assertEqual(reopened_b["status"], ReviewState.ASSIGNED.value)
                self.assertTrue(reopened_b["has_unresolved_material_challenges"])
                self.assertIn(ch_id, reopened_b["reopened_challenge_ids"])
                self.assertIn(ch_id, reopened_b["blocking_challenge_ids"])

                # Historical feedback and review records remain intact.
                fb_events = scoped.list_feedback_events(rec_b.decision_id)
                self.assertEqual(
                    [e["feedback_id"] for e in fb_events],
                    ["fb-8d4-approve", "fb-8d4-reopen"],
                )
                self.assertEqual(
                    fb_events[0]["superseded_by_feedback_id"], "fb-8d4-reopen"
                )
                history = scoped.list_review_events(rec_b.decision_id)
                self.assertEqual(history[-1]["event"], "review_reopened")

    def test_schema_version_matches_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "ver.sqlite3") as store:
                self.assertEqual(
                    store._connection.execute("PRAGMA user_version").fetchone()[0],
                    6,
                )


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed in this environment")
class TestApiAuthAndConfigFixes(unittest.TestCase):
    """F-8D4-02 assignment visibility on /decisions/{id} and F-8D4-06 SLA env validation."""

    def _auth_header(
        self, user: str, password: str, org_id: str | None = None
    ) -> dict[str, str]:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers = {"Authorization": f"Basic {token}"}
        if org_id:
            headers["X-TrustSOC-Organization"] = org_id
        return headers

    def test_get_decision_enforces_reviewer_assignment_and_org_isolation(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "authz.sqlite3"
            now = datetime.now(timezone.utc)
            with FeedbackStore(db_path) as store:
                bootstrap_default_org_analysts(
                    store,
                    {
                        "admin-a": {"password": "admin-password-a", "role": "admin"},
                        "mgr-a": {"password": "manager-password-a", "role": "review_manager"},
                        "rev-1": {"password": "reviewer-password-1", "role": "reviewer"},
                        "rev-2": {"password": "reviewer-password-2", "role": "reviewer"},
                    },
                )
                store.create_organization("org-b", name="Org B", status="active")
                from feedback.admin import hash_password

                salt, digest = hash_password("admin-password-b")
                store.create_analyst_for_org(
                    "org-b", "admin-b", "admin", salt, digest, now.isoformat(), enabled=True
                )

                scoped_a = store.for_organization(DEFAULT_ORG_ID)
                rev_a = ReviewService(scoped_a)
                rec_assigned = make_record("assigned-to-rev1")
                rec_unassigned = make_record("unassigned-a")
                scoped_a.record_decision(rec_assigned)
                scoped_a.record_decision(rec_unassigned)
                rev_a.ensure_review(rec_assigned, now=now)
                rev_a.ensure_review(rec_unassigned, now=now)
                mgr_actor = {
                    "analyst_id": "mgr-a",
                    "role": "review_manager",
                    "organization_id": DEFAULT_ORG_ID,
                }
                rev_a.assign(rec_assigned.decision_id, mgr_actor, "rev-1", "assign-1", now=now)

            app = create_app(database_path=db_path)
            client = TestClient(app)
            try:
                rev1 = self._auth_header("rev-1", "reviewer-password-1")
                rev2 = self._auth_header("rev-2", "reviewer-password-2")
                admin_a = self._auth_header("admin-a", "admin-password-a")
                admin_b = self._auth_header("admin-b", "admin-password-b", org_id="org-b")

                # 1. Reviewer accessing their own assigned decision -> 200.
                self.assertEqual(
                    client.get(f"/decisions/{rec_assigned.decision_id}", headers=rev1).status_code,
                    200,
                )
                # 2. Reviewer accessing an unassigned decision -> 200.
                self.assertEqual(
                    client.get(f"/decisions/{rec_unassigned.decision_id}", headers=rev2).status_code,
                    200,
                )
                # 3. Reviewer accessing another reviewer's assigned decision -> 403 (matches /reviews/{id}).
                denied_dec = client.get(
                    f"/decisions/{rec_assigned.decision_id}", headers=rev2
                )
                denied_inv = client.get(
                    f"/decisions/{rec_assigned.context.investigation_id}", headers=rev2
                )
                denied_rev = client.get(
                    f"/reviews/{rec_assigned.decision_id}", headers=rev2
                )
                self.assertEqual(denied_dec.status_code, 403)
                self.assertEqual(denied_inv.status_code, 403)
                self.assertEqual(denied_dec.json()["detail"], denied_rev.json()["detail"])

                # 4. Admin access -> 200.
                self.assertEqual(
                    client.get(f"/decisions/{rec_assigned.decision_id}", headers=admin_a).status_code,
                    200,
                )
                # 5. Cross-organization access -> 404.
                self.assertEqual(
                    client.get(f"/decisions/{rec_assigned.decision_id}", headers=admin_b).status_code,
                    404,
                )
            finally:
                client.close()

    def test_create_app_validates_expiring_notice_less_than_expiry(self) -> None:
        from api.main import create_app

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cfg.sqlite3"
            # Valid configs succeed.
            with mock.patch.dict(
                os.environ,
                {
                    "TRUSTSOC_REVIEW_DUE_HOURS": "24",
                    "TRUSTSOC_REVIEW_EXPIRY_HOURS": "72",
                    "TRUSTSOC_REVIEW_EXPIRING_NOTICE_HOURS": "71",
                },
                clear=False,
            ):
                app = create_app(database_path=db_path)
                self.assertEqual(app.state.review_settings["expiring_notice_hours"], 71)

            # Invalid configs fail at app initialization.
            for due, expiry, notice in (
                ("24", "72", "72"),
                ("24", "72", "96"),
                ("24", "24", "12"),
                ("24", "72", "0"),
            ):
                with self.subTest(due=due, expiry=expiry, notice=notice):
                    with mock.patch.dict(
                        os.environ,
                        {
                            "TRUSTSOC_REVIEW_DUE_HOURS": due,
                            "TRUSTSOC_REVIEW_EXPIRY_HOURS": expiry,
                            "TRUSTSOC_REVIEW_EXPIRING_NOTICE_HOURS": notice,
                        },
                        clear=False,
                    ):
                        with self.assertRaisesRegex(ValueError, "inconsistent"):
                            create_app(database_path=db_path)


if __name__ == "__main__":
    unittest.main()
