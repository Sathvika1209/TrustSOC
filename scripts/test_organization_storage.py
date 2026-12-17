"""Tests for TrustSOC Phase 5B multi-organization schema, v2->v3 migration, and tenant isolation."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.decision_intelligence import DecisionIntelligenceAgent, ReliabilityTier  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)
from feedback.models import (  # noqa: E402
    Action,
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    EvaluationBasis,
    FindingAssessment,
    FindingDisposition,
    ReliabilityState,
    canonical_json,
    report_fingerprint,
)
from feedback.store import (  # noqa: E402
    CURRENT_SCHEMA_VERSION,
    FeedbackStore,
    OrganizationScopedStore,
)
from policy.models import DEFAULT_ORG_ID, build_default_policy  # noqa: E402


NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_record(
    decision_id: str,
    investigation_id: str | None = None,
    *,
    organization_id: str = DEFAULT_ORG_ID,
) -> DecisionAuditRecord:
    inv_id = investigation_id or f"INV-{decision_id}"
    ev = EvidenceItem(
        evidence_id=f"ev-{decision_id}",
        kind=EvidenceKind.OBSERVED,
        value={"process": "powershell.exe"},
        source_id=f"edr-{decision_id}",
        source_name="EDR",
        provenance={
            "category": "endpoint_telemetry",
            "field_path": "process.name",
            "source": {"status": EvidenceKind.OBSERVED.value, "value": f"edr-{decision_id}"},
        },
        relevance="Process execution telemetry.",
    )
    threat_finding = AgentFinding(
        finding_id=f"finding-{decision_id}",
        statement="Observed process telemetry finding.",
        status=FindingStatus.SUPPORTED,
        evidence_ids=(ev.evidence_id,),
        attributes={"decision_target": "threat_activity"},
    )
    threat_report = AgentReport(
        investigation_id=inv_id,
        agent_id="threat_intelligence",
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
        findings=(threat_finding,),
        evidence=(ev,),
    )
    risk_report = AgentReport(
        investigation_id=inv_id,
        agent_id="risk_assessment",
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
    )
    context_report = AgentReport(
        investigation_id=inv_id,
        agent_id="context_analysis",
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
    )
    context = InvestigationContext(investigation_id=inv_id, evidence=(ev,))
    reports = (threat_report, risk_report, context_report)
    policy = (
        None
        if organization_id == DEFAULT_ORG_ID
        else replace(
            build_default_policy(),
            organization_id=organization_id,
            policy_id=f"policy-{organization_id}",
        ).with_computed_hash()
    )
    decision_report = DecisionIntelligenceAgent().decide(
        context, reports, timestamp=NOW, policy=policy
    )
    return DecisionAuditRecord(
        decision_id=decision_id,
        created_at=NOW,
        context=context,
        source_reports=reports,
        decision_report=decision_report,
    )


def _make_feedback_event(
    record: DecisionAuditRecord,
    *,
    feedback_id: str,
    idempotency_key: str,
    analyst_id: str,
    disposition: FindingDisposition = FindingDisposition.UPHELD,
    supersedes_feedback_id: str | None = None,
    revision: int = 0,
) -> tuple[AnalystFeedbackEvent, dict[str, dict[str, object]]]:
    threat_report = next(r for r in record.source_reports if r.agent_id == "threat_intelligence")
    finding = threat_report.findings[0]
    assessment = FindingAssessment(
        agent_id="threat_intelligence",
        report_fingerprint=report_fingerprint(threat_report),
        finding_id=finding.finding_id,
        disposition=disposition,
        evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
        evidence_ids=finding.evidence_ids,
        rationale="Verified against telemetry.",
    )
    event = AnalystFeedbackEvent(
        feedback_id=feedback_id,
        decision_id=record.decision_id,
        analyst_id=analyst_id,
        action=Action.APPROVE,
        selected_action="analyst_review_assessment",
        rationale="Confirmed assessment.",
        recorded_at=NOW,
        idempotency_key=idempotency_key,
        finding_assessments=(assessment,),
        supersedes_feedback_id=supersedes_feedback_id,
        revision=revision,
    )
    outcomes = {
        "threat_intelligence": {
            "eligible_event": True,
            "outcome": 1.0 if disposition is FindingDisposition.UPHELD else -1.0,
            "eligible_findings": [
                {
                    "finding_id": finding.finding_id,
                    "disposition": disposition.value,
                    "outcome": 1.0 if disposition is FindingDisposition.UPHELD else -1.0,
                    "evidence_ids": list(finding.evidence_ids),
                }
            ],
            "excluded_findings": [],
        }
    }
    return event, outcomes


def _build_legacy_v2_database(db_path: Path) -> dict[str, object]:
    """Create a realistic schema-v2 database with records across all 8 tenant tables."""
    record = _make_record("dec-legacy-1")
    record_json = canonical_json(record.to_dict())
    record_hash = _digest(record_json)

    fb1, fb1_outcomes = _make_feedback_event(
        record,
        feedback_id="fb-legacy-1",
        idempotency_key="idem-fb-1",
        analyst_id="alice",
        disposition=FindingDisposition.OVERTURNED,
        revision=0,
    )
    fb1_json = canonical_json(fb1.to_dict())
    fb1_hash = _digest(canonical_json({
        "feedback_id": fb1.feedback_id,
        "idempotency_key": fb1.idempotency_key,
        "decision_id": fb1.decision_id,
        "supersedes_feedback_id": fb1.supersedes_feedback_id,
        "created_at": fb1.recorded_at.isoformat(),
        "event": fb1.to_dict(),
        "event_outcomes": fb1_outcomes,
    }))
    fb1_fp = _digest(canonical_json(fb1.fingerprint_payload()))

    fb2, fb2_outcomes = _make_feedback_event(
        record,
        feedback_id="fb-legacy-2",
        idempotency_key="idem-fb-2",
        analyst_id="alice",
        disposition=FindingDisposition.UPHELD,
        supersedes_feedback_id="fb-legacy-1",
        revision=1,
    )
    fb2_json = canonical_json(fb2.to_dict())
    fb2_hash = _digest(canonical_json({
        "feedback_id": fb2.feedback_id,
        "idempotency_key": fb2.idempotency_key,
        "decision_id": fb2.decision_id,
        "supersedes_feedback_id": fb2.supersedes_feedback_id,
        "created_at": fb2.recorded_at.isoformat(),
        "event": fb2.to_dict(),
        "event_outcomes": fb2_outcomes,
    }))
    fb2_fp = _digest(canonical_json(fb2.fingerprint_payload()))

    state_dict = {
        "agent_id": "threat_intelligence",
        "eligible_event_count": 5,
        "outcome_sum": 1.0,
        "reliability_index": 55.0,
        "tier": "moderate",
        "basis": "bounded-index-v1",
        "policy_version": "bounded-index-v1",
        "updated_at": NOW.isoformat(),
    }
    rel_explanation = "Legacy update event."
    rel_hash = _digest(canonical_json({
        "feedback_id": fb2.feedback_id,
        "agent_id": "threat_intelligence",
        "previous_state": None,
        "new_state": state_dict,
        "explanation": rel_explanation,
        "created_at": NOW.isoformat(),
    }))

    review_payload = {
        "decision_id": record.decision_id,
        "investigation_id": record.context.investigation_id,
        "required": True,
        "status": "assigned",
        "assigned_analyst_id": "alice",
        "version": 2,
    }
    review_json = canonical_json(review_payload)
    review_hash = _digest(review_json)

    review_event = {
        "event_id": "rev-evt-1",
        "decision_id": record.decision_id,
        "idempotency_key": "idem-rev-1",
        "actor_id": "alice",
        "event": "review_assigned",
        "from_state": "pending",
        "to_state": "assigned",
        "payload": {"assigned_analyst_id": "alice"},
        "created_at": "2026-06-01T12:00:00Z",
        "sequence": 1,
    }
    review_event_json = canonical_json(review_event)
    review_event_hash = _digest(review_event_json)

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript("""
        CREATE TABLE decision_audit (
            decision_id TEXT PRIMARY KEY,
            record_json TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE feedback_events (
            feedback_id TEXT PRIMARY KEY,
            idempotency_key TEXT NOT NULL UNIQUE,
            decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
            event_json TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            semantic_fingerprint TEXT NOT NULL,
            event_outcomes_json TEXT NOT NULL,
            supersedes_feedback_id TEXT UNIQUE REFERENCES feedback_events(feedback_id),
            created_at TEXT NOT NULL
        );
        CREATE TABLE reliability_projection (
            agent_id TEXT PRIMARY KEY,
            eligible_event_count INTEGER NOT NULL,
            outcome_sum REAL NOT NULL,
            reliability_index REAL,
            tier TEXT NOT NULL,
            basis TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE reliability_update_events (
            update_id INTEGER PRIMARY KEY AUTOINCREMENT,
            feedback_id TEXT NOT NULL REFERENCES feedback_events(feedback_id),
            agent_id TEXT NOT NULL,
            previous_state_json TEXT,
            new_state_json TEXT NOT NULL,
            explanation TEXT NOT NULL,
            created_at TEXT NOT NULL,
            content_hash TEXT NOT NULL
        );
        CREATE TABLE analysts (
            analyst_id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE review_records (
            decision_id TEXT PRIMARY KEY REFERENCES decision_audit(decision_id),
            review_json TEXT NOT NULL,
            content_hash TEXT NOT NULL
        );
        CREATE TABLE review_events (
            event_id TEXT PRIMARY KEY,
            decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
            idempotency_key TEXT NOT NULL UNIQUE,
            actor_id TEXT REFERENCES analysts(analyst_id),
            event_json TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            sequence INTEGER
        );
        CREATE TABLE notifications (
            notification_id TEXT PRIMARY KEY,
            dedupe_key TEXT NOT NULL UNIQUE,
            recipient_id TEXT NOT NULL REFERENCES analysts(analyst_id),
            decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
            event TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            delivery_status TEXT NOT NULL,
            delivery_error TEXT,
            read_at TEXT
        );
    """)
    conn.execute(
        "INSERT INTO decision_audit VALUES (?, ?, ?, ?)",
        (record.decision_id, record_json, record_hash, NOW.isoformat()),
    )
    conn.execute(
        "INSERT INTO analysts VALUES (?, ?, ?, ?, 1, ?)",
        ("alice", "reviewer", "salt-hex", "hash-hex", NOW.isoformat()),
    )
    conn.execute(
        "INSERT INTO feedback_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            fb1.feedback_id,
            fb1.idempotency_key,
            record.decision_id,
            fb1_json,
            fb1_hash,
            fb1_fp,
            canonical_json(fb1_outcomes),
            None,
            fb1.recorded_at.isoformat(),
        ),
    )
    conn.execute(
        "INSERT INTO feedback_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            fb2.feedback_id,
            fb2.idempotency_key,
            record.decision_id,
            fb2_json,
            fb2_hash,
            fb2_fp,
            canonical_json(fb2_outcomes),
            fb1.feedback_id,
            fb2.recorded_at.isoformat(),
        ),
    )
    conn.execute(
        "INSERT INTO reliability_projection VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "threat_intelligence",
            5,
            1.0,
            55.0,
            "moderate",
            "bounded-index-v1",
            "bounded-index-v1",
            NOW.isoformat(),
        ),
    )
    conn.execute(
        "INSERT INTO reliability_update_events VALUES (NULL, ?, ?, NULL, ?, ?, ?, ?)",
        (
            fb2.feedback_id,
            "threat_intelligence",
            canonical_json(state_dict),
            rel_explanation,
            NOW.isoformat(),
            rel_hash,
        ),
    )
    conn.execute(
        "INSERT INTO review_records VALUES (?, ?, ?)",
        (record.decision_id, review_json, review_hash),
    )
    conn.execute(
        "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            review_event["event_id"],
            record.decision_id,
            review_event["idempotency_key"],
            "alice",
            review_event_json,
            review_event_hash,
            review_event["created_at"],
            1,
        ),
    )
    conn.execute(
        "INSERT INTO notifications VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
        (
            "notif-legacy-1",
            "dedupe-legacy-1",
            "alice",
            record.decision_id,
            "review_assigned",
            canonical_json({"decision_id": record.decision_id}),
            NOW.isoformat(),
            "delivered",
        ),
    )
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()
    return {
        "record": record,
        "record_hash": record_hash,
        "fb1_hash": fb1_hash,
        "fb2_hash": fb2_hash,
        "rel_hash": rel_hash,
        "review_hash": review_hash,
        "review_event_hash": review_event_hash,
    }


class FreshMultiOrgDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "fresh.sqlite3"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_fresh_database_schema_default_org_and_idempotent_reopen(self) -> None:
        store = FeedbackStore(self.db_path)
        try:
            version = store._connection.execute("PRAGMA user_version").fetchone()[0]
            self.assertEqual(version, CURRENT_SCHEMA_VERSION)
            self.assertEqual(CURRENT_SCHEMA_VERSION, 4)

            default_org = store.get_organization(DEFAULT_ORG_ID)
            self.assertIsNotNone(default_org)
            assert default_org is not None
            self.assertEqual(default_org["status"], "active")

            expected_tables = (
                "organizations",
                "decision_audit",
                "analysts",
                "feedback_events",
                "reliability_projection",
                "reliability_update_events",
                "review_records",
                "review_events",
                "notifications",
            )
            for table in expected_tables:
                cols = {
                    r["name"]
                    for r in store._connection.execute(f"PRAGMA table_info({table})").fetchall()
                }
                self.assertIn("organization_id", cols, f"{table} missing organization_id")

            # Empty DB reads return clean empty collections
            decisions, total = store.list_decisions_for_org(DEFAULT_ORG_ID)
            self.assertEqual((decisions, total), ((), 0))
            self.assertEqual(store.list_reviews_for_org(DEFAULT_ORG_ID), ())
            self.assertEqual(store.list_analysts_for_org(DEFAULT_ORG_ID), ())
            self.assertEqual(store.list_projections_for_org(DEFAULT_ORG_ID), ())

            # Customize default-org name and reopen; migration must not overwrite v3 state
            store.update_organization(DEFAULT_ORG_ID, name="Primary SOC Tenant")
        finally:
            store.close()

        reopened = FeedbackStore(self.db_path)
        try:
            org = reopened.get_organization(DEFAULT_ORG_ID)
            assert org is not None
            self.assertEqual(org["name"], "Primary SOC Tenant")
        finally:
            reopened.close()


class LegacyMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "legacy-v2.sqlite3"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_v2_migration_backfills_default_org_and_preserves_hashes_and_links(self) -> None:
        fixture = _build_legacy_v2_database(self.db_path)
        record: DecisionAuditRecord = fixture["record"]  # type: ignore[assignment]

        store = FeedbackStore(self.db_path)
        try:
            self.assertEqual(
                store._connection.execute("PRAGMA user_version").fetchone()[0],
                CURRENT_SCHEMA_VERSION,
            )
            self.assertIsNotNone(store.get_organization(DEFAULT_ORG_ID))

            for table in (
                "decision_audit",
                "analysts",
                "feedback_events",
                "reliability_projection",
                "reliability_update_events",
                "review_records",
                "review_events",
                "notifications",
            ):
                orgs = {
                    row["organization_id"]
                    for row in store._connection.execute(f"SELECT organization_id FROM {table}")
                }
                self.assertEqual(orgs, {DEFAULT_ORG_ID})

            # Stored hashes preserved bit-for-bit identically
            self.assertEqual(
                store._connection.execute(
                    "SELECT content_hash FROM decision_audit WHERE decision_id = ?",
                    (record.decision_id,),
                ).fetchone()["content_hash"],
                fixture["record_hash"],
            )
            self.assertEqual(
                store._connection.execute(
                    "SELECT event_hash FROM feedback_events WHERE feedback_id = 'fb-legacy-1'"
                ).fetchone()["event_hash"],
                fixture["fb1_hash"],
            )
            self.assertEqual(
                store._connection.execute(
                    "SELECT event_hash FROM feedback_events WHERE feedback_id = 'fb-legacy-2'"
                ).fetchone()["event_hash"],
                fixture["fb2_hash"],
            )
            self.assertEqual(
                store._connection.execute(
                    "SELECT content_hash FROM reliability_update_events WHERE feedback_id = 'fb-legacy-2'"
                ).fetchone()["content_hash"],
                fixture["rel_hash"],
            )
            self.assertEqual(
                store._connection.execute(
                    "SELECT content_hash FROM review_records WHERE decision_id = ?",
                    (record.decision_id,),
                ).fetchone()["content_hash"],
                fixture["review_hash"],
            )
            self.assertEqual(
                store._connection.execute(
                    "SELECT content_hash FROM review_events WHERE event_id = 'rev-evt-1'"
                ).fetchone()["content_hash"],
                fixture["review_event_hash"],
            )

            # End-to-end store integrity readers succeed on migrated rows
            self.assertEqual(store.get_decision_for_org(DEFAULT_ORG_ID, record.decision_id), record)
            events = store.list_feedback_events_for_org(DEFAULT_ORG_ID, record.decision_id)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["superseded_by_feedback_id"], "fb-legacy-2")
            self.assertEqual(events[1]["supersedes_feedback_id"], "fb-legacy-1")
            review = store.get_review_for_org(DEFAULT_ORG_ID, record.decision_id)
            assert review is not None
            self.assertEqual(review["assigned_analyst_id"], "alice")
            self.assertEqual(len(store.list_review_events_for_org(DEFAULT_ORG_ID, record.decision_id)), 1)
            self.assertEqual(len(store.list_notifications_for_org(DEFAULT_ORG_ID, "alice")), 1)
            proj = store.get_projection_for_org(DEFAULT_ORG_ID, "threat_intelligence")
            assert proj is not None
            self.assertEqual(proj.reliability_index, 55.0)
            self.assertEqual(len(store.list_reliability_updates_for_org(DEFAULT_ORG_ID, "threat_intelligence")), 1)
        finally:
            store.close()

        # Reopening an already migrated DB is idempotent
        reopened = FeedbackStore(self.db_path)
        try:
            self.assertEqual(reopened.list_decisions_for_org(DEFAULT_ORG_ID)[1], 1)
            self.assertEqual(len(reopened.list_organizations()), 1)
        finally:
            reopened.close()

    def test_failed_migration_rolls_back_completely(self) -> None:
        _build_legacy_v2_database(self.db_path)

        with patch.object(
            FeedbackStore,
            "_create_v3_indexes_and_triggers",
            side_effect=RuntimeError("simulated migration DDL failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated migration DDL failure"):
                FeedbackStore(self.db_path)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 2)
            tables = {
                r["name"]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            self.assertNotIn("organizations", tables)
            self.assertFalse(any(t.endswith("__v3_tmp") for t in tables))
            cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(decision_audit)").fetchall()
            }
            self.assertNotIn("organization_id", cols)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM decision_audit").fetchone()[0], 1)
        finally:
            conn.close()

    def test_migration_rejects_corrupt_legacy_foreign_key_and_rolls_back(self) -> None:
        _build_legacy_v2_database(self.db_path)
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "INSERT INTO notifications VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
            (
                "notif-orphan",
                "dedupe-orphan",
                "nonexistent-analyst",
                "dec-legacy-1",
                "review_assigned",
                "{}",
                NOW.isoformat(),
                "delivered",
            ),
        )
        conn.commit()
        conn.close()

        with self.assertRaises(sqlite3.IntegrityError):
            FeedbackStore(self.db_path)

        verify = sqlite3.connect(self.db_path)
        try:
            self.assertEqual(verify.execute("PRAGMA user_version").fetchone()[0], 2)
            tables = {
                r[0]
                for r in verify.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            self.assertNotIn("organizations", tables)
        finally:
            verify.close()

    def test_initialize_rechecks_schema_version_under_exclusive_lock(self) -> None:
        FeedbackStore(self.db_path).close()

        with patch.object(
            FeedbackStore,
            "_read_schema_version",
            side_effect=[2, CURRENT_SCHEMA_VERSION],
        ), patch.object(
            FeedbackStore, "_ensure_legacy_v2_tables"
        ) as ensure_mock, patch.object(
            FeedbackStore, "_migrate_legacy_to_v3"
        ) as migrate_mock:
            store = FeedbackStore(self.db_path)
            try:
                self.assertEqual(
                    store._connection.execute("PRAGMA foreign_keys").fetchone()[0],
                    1,
                )
            finally:
                store.close()
        ensure_mock.assert_not_called()
        migrate_mock.assert_not_called()

        with patch.object(
            FeedbackStore,
            "_read_schema_version",
            side_effect=[2, CURRENT_SCHEMA_VERSION + 1],
        ), patch.object(
            FeedbackStore, "_migrate_legacy_to_v3"
        ) as migrate_mock:
            with self.assertRaisesRegex(ValueError, "newer than supported"):
                FeedbackStore(self.db_path)
        migrate_mock.assert_not_called()

    def test_v1_migration_preserves_data_and_backfills_sequences_safely(self) -> None:
        record = _make_record("dec-v1-1")
        record_json = canonical_json(record.to_dict())
        record_hash = _digest(record_json)
        fb1, fb1_outcomes = _make_feedback_event(
            record,
            feedback_id="fb-v1-1",
            idempotency_key="idem-v1-fb-1",
            analyst_id="alice",
            disposition=FindingDisposition.UPHELD,
            revision=0,
        )
        fb1_json = canonical_json(fb1.to_dict())
        fb1_hash = _digest(canonical_json({
            "feedback_id": fb1.feedback_id,
            "idempotency_key": fb1.idempotency_key,
            "decision_id": fb1.decision_id,
            "supersedes_feedback_id": fb1.supersedes_feedback_id,
            "created_at": fb1.recorded_at.isoformat(),
            "event": fb1.to_dict(),
            "event_outcomes": fb1_outcomes,
        }))
        fb1_fp = _digest(canonical_json(fb1.fingerprint_payload()))
        rel_state = {
            "agent_id": "threat_intelligence",
            "eligible_event_count": 5,
            "outcome_sum": 1.0,
            "reliability_index": 55.0,
            "tier": "moderate",
            "basis": "bounded-index-v1",
            "policy_version": "bounded-index-v1",
            "updated_at": NOW.isoformat(),
        }
        rel_hash = _digest(canonical_json({
            "feedback_id": fb1.feedback_id,
            "agent_id": "threat_intelligence",
            "previous_state": None,
            "new_state": rel_state,
            "explanation": "v1 update",
            "created_at": NOW.isoformat(),
        }))
        review_json = canonical_json({"decision_id": record.decision_id, "status": "assigned", "version": 2})
        review_hash = _digest(review_json)

        rev_evt_1 = {
            "event_id": "rev-v1-evt-1",
            "decision_id": record.decision_id,
            "idempotency_key": "idem-rev-v1-1",
            "actor_id": "alice",
            "event": "review_created",
            "created_at": "2026-06-01T12:00:00Z",
        }
        rev_evt_2 = {
            "event_id": "rev-v1-evt-2",
            "decision_id": record.decision_id,
            "idempotency_key": "idem-rev-v1-2",
            "actor_id": "alice",
            "event": "review_assigned",
            "created_at": "2026-06-01T12:01:00Z",
        }
        rev_evt_1_json = canonical_json(rev_evt_1)
        rev_evt_2_json = canonical_json(rev_evt_2)
        rev_evt_1_hash = _digest(rev_evt_1_json)
        rev_evt_2_hash = _digest(rev_evt_2_json)

        # Historical schema v1: review_events has no `sequence` column
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript("""
            CREATE TABLE decision_audit (
                decision_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE feedback_events (
                feedback_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                event_json TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                semantic_fingerprint TEXT NOT NULL,
                event_outcomes_json TEXT NOT NULL,
                supersedes_feedback_id TEXT UNIQUE REFERENCES feedback_events(feedback_id),
                created_at TEXT NOT NULL
            );
            CREATE TABLE reliability_projection (
                agent_id TEXT PRIMARY KEY,
                eligible_event_count INTEGER NOT NULL,
                outcome_sum REAL NOT NULL,
                reliability_index REAL,
                tier TEXT NOT NULL,
                basis TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE reliability_update_events (
                update_id INTEGER PRIMARY KEY AUTOINCREMENT,
                feedback_id TEXT NOT NULL REFERENCES feedback_events(feedback_id),
                agent_id TEXT NOT NULL,
                previous_state_json TEXT,
                new_state_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                content_hash TEXT NOT NULL
            );
            CREATE TABLE analysts (
                analyst_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE review_records (
                decision_id TEXT PRIMARY KEY REFERENCES decision_audit(decision_id),
                review_json TEXT NOT NULL,
                content_hash TEXT NOT NULL
            );
            CREATE TABLE review_events (
                event_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                idempotency_key TEXT NOT NULL UNIQUE,
                actor_id TEXT REFERENCES analysts(analyst_id),
                event_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE notifications (
                notification_id TEXT PRIMARY KEY,
                dedupe_key TEXT NOT NULL UNIQUE,
                recipient_id TEXT NOT NULL REFERENCES analysts(analyst_id),
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                event TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                delivery_status TEXT NOT NULL,
                delivery_error TEXT,
                read_at TEXT
            );
        """)
        conn.execute(
            "INSERT INTO decision_audit VALUES (?, ?, ?, ?)",
            (record.decision_id, record_json, record_hash, NOW.isoformat()),
        )
        conn.execute(
            "INSERT INTO analysts VALUES (?, ?, ?, ?, 1, ?)",
            ("alice", "reviewer", "salt-v1", "hash-v1", NOW.isoformat()),
        )
        conn.execute(
            "INSERT INTO feedback_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                fb1.feedback_id,
                fb1.idempotency_key,
                record.decision_id,
                fb1_json,
                fb1_hash,
                fb1_fp,
                canonical_json(fb1_outcomes),
                None,
                fb1.recorded_at.isoformat(),
            ),
        )
        conn.execute(
            "INSERT INTO reliability_projection VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("threat_intelligence", 5, 1.0, 55.0, "moderate", "bounded-index-v1", "bounded-index-v1", NOW.isoformat()),
        )
        conn.execute(
            "INSERT INTO reliability_update_events VALUES (NULL, ?, ?, NULL, ?, ?, ?, ?)",
            (fb1.feedback_id, "threat_intelligence", canonical_json(rel_state), "v1 update", NOW.isoformat(), rel_hash),
        )
        conn.execute(
            "INSERT INTO review_records VALUES (?, ?, ?)",
            (record.decision_id, review_json, review_hash),
        )
        conn.execute(
            "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("rev-v1-evt-2", record.decision_id, "idem-rev-v1-2", "alice", rev_evt_2_json, rev_evt_2_hash, rev_evt_2["created_at"]),
        )
        conn.execute(
            "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("rev-v1-evt-1", record.decision_id, "idem-rev-v1-1", "alice", rev_evt_1_json, rev_evt_1_hash, rev_evt_1["created_at"]),
        )
        conn.execute(
            "INSERT INTO notifications VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
            ("notif-v1-1", "dedupe-v1-1", "alice", record.decision_id, "review_assigned", "{}", NOW.isoformat(), "delivered"),
        )
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
        conn.close()

        migrated = FeedbackStore(self.db_path)
        try:
            self.assertEqual(migrated._connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
            self.assertEqual(migrated.get_decision_for_org(DEFAULT_ORG_ID, record.decision_id), record)
            self.assertEqual(
                migrated._connection.execute(
                    "SELECT content_hash FROM decision_audit WHERE decision_id = ?",
                    (record.decision_id,),
                ).fetchone()["content_hash"],
                record_hash,
            )
            self.assertEqual(
                migrated._connection.execute(
                    "SELECT content_hash FROM review_events WHERE event_id = 'rev-v1-evt-1'"
                ).fetchone()["content_hash"],
                rev_evt_1_hash,
            )
            rows = migrated._connection.execute(
                "SELECT organization_id, event_id, sequence FROM review_events ORDER BY sequence"
            ).fetchall()
            self.assertEqual([(r["organization_id"], r["event_id"], r["sequence"]) for r in rows], [
                (DEFAULT_ORG_ID, "rev-v1-evt-1", 1),
                (DEFAULT_ORG_ID, "rev-v1-evt-2", 2),
            ])
        finally:
            migrated.close()

        # Reopening v1-migrated DB is safe and idempotent
        FeedbackStore(self.db_path).close()

    def test_sequence_backfill_avoids_rowid_collision_with_existing_sequences(self) -> None:
        mixed_path = Path(self.tmpdir.name) / "mixed-seq-v1.sqlite3"
        _build_legacy_v2_database(mixed_path)
        conn = sqlite3.connect(mixed_path)
        conn.execute("PRAGMA foreign_keys = ON")
        # Rebuild review_events with nullable sequence and insert rowid=1 NULL alongside rowid=2 sequence=1
        conn.executescript("""
            DROP TABLE review_events;
            CREATE TABLE review_events (
                event_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                idempotency_key TEXT NOT NULL UNIQUE,
                actor_id TEXT REFERENCES analysts(analyst_id),
                event_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                sequence INTEGER
            );
        """)
        evt_a = {"event_id": "evt-null-1", "decision_id": "dec-legacy-1", "created_at": "2026-06-01T12:00:00Z"}
        evt_b = {"event_id": "evt-fixed-2", "decision_id": "dec-legacy-1", "created_at": "2026-06-01T12:01:00Z"}
        evt_c = {"event_id": "evt-null-3", "decision_id": "dec-legacy-1", "created_at": "2026-06-01T12:02:00Z"}
        conn.execute(
            "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
            ("evt-null-1", "dec-legacy-1", "k1", "alice", canonical_json(evt_a), _digest(canonical_json(evt_a)), evt_a["created_at"]),
        )
        conn.execute(
            "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
            ("evt-fixed-2", "dec-legacy-1", "k2", "alice", canonical_json(evt_b), _digest(canonical_json(evt_b)), evt_b["created_at"]),
        )
        conn.execute(
            "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
            ("evt-null-3", "dec-legacy-1", "k3", "alice", canonical_json(evt_c), _digest(canonical_json(evt_c)), evt_c["created_at"]),
        )
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
        conn.close()

        store = FeedbackStore(mixed_path)
        try:
            rows = store._connection.execute(
                "SELECT event_id, sequence FROM review_events ORDER BY sequence"
            ).fetchall()
            self.assertEqual([(r["event_id"], r["sequence"]) for r in rows], [
                ("evt-fixed-2", 1),
                ("evt-null-1", 2),
                ("evt-null-3", 3),
            ])
        finally:
            store.close()


class TenantIsolationAndIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "multi-org.sqlite3"
        self.store = FeedbackStore(self.db_path)
        self.store.create_organization("org-alpha", name="Alpha Corp")
        self.store.create_organization("org-beta", name="Beta Corp")
        self.alpha = self.store.for_organization("org-alpha")
        self.beta = self.store.for_organization("org-beta")

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def test_duplicate_identifiers_across_orgs_and_full_read_write_isolation(self) -> None:
        rec_alpha = _make_record("shared-dec-1", investigation_id="shared-inv-1", organization_id="org-alpha")
        rec_beta = _make_record("shared-dec-1", investigation_id="shared-inv-1", organization_id="org-beta")

        # Duplicate decision_id, analyst_id, feedback_id, idempotency keys, review, events, notifications
        with self.store.transaction():
            self.assertTrue(self.alpha.record_decision(rec_alpha))
            self.assertTrue(self.beta.record_decision(rec_beta))

            self.alpha.put_analyst("shared-analyst", "reviewer", "salt-a", "hash-a", NOW.isoformat())
            self.beta.put_analyst("shared-analyst", "admin", "salt-b", "hash-b", NOW.isoformat())

            fb_a, out_a = _make_feedback_event(
                rec_alpha,
                feedback_id="shared-fb-1",
                idempotency_key="shared-idem-1",
                analyst_id="shared-analyst",
                disposition=FindingDisposition.UPHELD,
            )
            fb_b, out_b = _make_feedback_event(
                rec_beta,
                feedback_id="shared-fb-1",
                idempotency_key="shared-idem-1",
                analyst_id="shared-analyst",
                disposition=FindingDisposition.OVERTURNED,
            )
            self.alpha.insert_feedback(fb_a, out_a)
            self.beta.insert_feedback(fb_b, out_b)

            self.alpha.set_projection(
                ReliabilityState(
                    agent_id="threat_intelligence",
                    eligible_event_count=6,
                    outcome_sum=5.0,
                    reliability_index=75.0,
                    tier=ReliabilityTier.ESTABLISHED,
                    basis="alpha-basis",
                    policy_version="bounded-index-v1",
                    updated_at=NOW,
                )
            )
            self.beta.set_projection(
                ReliabilityState(
                    agent_id="threat_intelligence",
                    eligible_event_count=6,
                    outcome_sum=-5.0,
                    reliability_index=25.0,
                    tier=ReliabilityTier.LIMITED,
                    basis="beta-basis",
                    policy_version="bounded-index-v1",
                    updated_at=NOW,
                )
            )
            self.alpha.record_reliability_update(
                feedback_id="shared-fb-1",
                agent_id="threat_intelligence",
                previous_state=None,
                new_state={"tier": "established"},
                explanation="alpha update",
                created_at=NOW.isoformat(),
            )
            self.beta.record_reliability_update(
                feedback_id="shared-fb-1",
                agent_id="threat_intelligence",
                previous_state=None,
                new_state={"tier": "limited"},
                explanation="beta update",
                created_at=NOW.isoformat(),
            )

            self.assertTrue(
                self.alpha.create_review("shared-dec-1", {"decision_id": "shared-dec-1", "tag": "alpha"})
            )
            self.assertTrue(
                self.beta.create_review("shared-dec-1", {"decision_id": "shared-dec-1", "tag": "beta"})
            )
            self.assertTrue(
                self.alpha.append_review_event({
                    "event_id": "shared-rev-evt",
                    "decision_id": "shared-dec-1",
                    "idempotency_key": "shared-rev-idem",
                    "actor_id": "shared-analyst",
                    "payload": {"org": "alpha"},
                    "created_at": NOW.isoformat(),
                })
            )
            self.assertTrue(
                self.beta.append_review_event({
                    "event_id": "shared-rev-evt",
                    "decision_id": "shared-dec-1",
                    "idempotency_key": "shared-rev-idem",
                    "actor_id": "shared-analyst",
                    "payload": {"org": "beta"},
                    "created_at": NOW.isoformat(),
                })
            )
            self.assertTrue(
                self.alpha.add_notification({
                    "notification_id": "shared-notif-1",
                    "dedupe_key": "shared-dedupe-1",
                    "recipient_id": "shared-analyst",
                    "decision_id": "shared-dec-1",
                    "event": "alpha_event",
                    "payload": {"org": "alpha"},
                    "created_at": NOW.isoformat(),
                    "delivery_status": "delivered",
                })
            )
            self.assertTrue(
                self.beta.add_notification({
                    "notification_id": "shared-notif-1",
                    "dedupe_key": "shared-dedupe-1",
                    "recipient_id": "shared-analyst",
                    "decision_id": "shared-dec-1",
                    "event": "beta_event",
                    "payload": {"org": "beta"},
                    "created_at": NOW.isoformat(),
                    "delivery_status": "delivered",
                })
            )

        # Unique org-only records visible strictly to owning org
        rec_alpha_only = _make_record("alpha-only-dec", organization_id="org-alpha")
        self.alpha.record_decision(rec_alpha_only)
        self.assertIsNone(self.beta.get_decision("alpha-only-dec"))
        self.assertEqual(self.beta.list_decisions()[1], 1)
        self.assertEqual(self.alpha.list_decisions()[1], 2)
        self.assertEqual(len(self.alpha.find_decisions_by_investigation("INV-alpha-only-dec")), 1)
        self.assertEqual(len(self.beta.find_decisions_by_investigation("INV-alpha-only-dec")), 0)

        # Legacy compat wrapper sees ONLY default-org (0 records), never alpha or beta
        self.assertIsNone(self.store.get_decision("shared-dec-1"))
        self.assertEqual(self.store.list_decisions()[1], 0)
        self.assertEqual(self.store.list_analysts(), ())
        self.assertEqual(self.store.list_reviews(), ())
        self.assertIsNone(self.store.get_projection("threat_intelligence"))

        # Verify tenant isolation on shared IDs
        self.assertEqual(self.alpha.get_analyst("shared-analyst")["role"], "reviewer")
        self.assertEqual(self.beta.get_analyst("shared-analyst")["role"], "admin")
        self.assertEqual(self.alpha.get_review("shared-dec-1")["tag"], "alpha")
        self.assertEqual(self.beta.get_review("shared-dec-1")["tag"], "beta")
        self.assertEqual(self.alpha.find_review_event("shared-rev-idem")["payload"]["org"], "alpha")
        self.assertEqual(self.beta.find_review_event("shared-rev-idem")["payload"]["org"], "beta")
        self.assertEqual(self.alpha.list_notifications("shared-analyst")[0]["event"], "alpha_event")
        self.assertEqual(self.beta.list_notifications("shared-analyst")[0]["event"], "beta_event")
        self.assertEqual(self.alpha.get_projection("threat_intelligence").tier, ReliabilityTier.ESTABLISHED)
        self.assertEqual(self.beta.get_projection("threat_intelligence").tier, ReliabilityTier.LIMITED)
        self.assertEqual(self.alpha.list_reliability_updates("threat_intelligence")[0]["new_state"]["tier"], "established")
        self.assertEqual(self.beta.list_reliability_updates("threat_intelligence")[0]["new_state"]["tier"], "limited")
        self.assertEqual(len(self.alpha.feedback_rows()), 1)
        self.assertEqual(len(self.beta.feedback_rows()), 1)

        # Verify remaining OrganizationScopedStore & organization listing helpers
        self.assertEqual(len(self.alpha.list_projections()), 1)
        self.assertIsNotNone(self.alpha.find_feedback("shared-fb-1"))
        self.assertIsNotNone(self.alpha.find_feedback_by_idempotency("shared-idem-1"))
        self.assertFalse(self.alpha.has_correction("shared-fb-1"))
        fb_a2, out_a2 = _make_feedback_event(
            rec_alpha,
            feedback_id="alpha-fb-2",
            idempotency_key="alpha-idem-2",
            analyst_id="shared-analyst",
            disposition=FindingDisposition.OVERTURNED,
            supersedes_feedback_id="shared-fb-1",
            revision=1,
        )
        self.alpha.insert_feedback(fb_a2, out_a2)
        self.assertTrue(self.alpha.has_correction("shared-fb-1"))
        self.assertFalse(self.beta.has_correction("shared-fb-1"))

        self.store.update_organization("org-beta", status="suspended")
        active_ids = [o["organization_id"] for o in self.store.list_organizations(status="active")]
        suspended_ids = [o["organization_id"] for o in self.store.list_organizations(status="suspended")]
        self.assertEqual(active_ids, [DEFAULT_ORG_ID, "org-alpha"])
        self.assertEqual(suspended_ids, ["org-beta"])
        with self.assertRaises(ValueError):
            self.store.list_organizations(status="unknown")

    def test_cross_organization_updates_deletes_and_reassignment_blocked(self) -> None:
        rec = _make_record("alpha-dec-lock", organization_id="org-alpha")
        self.alpha.record_decision(rec)
        self.alpha.put_analyst("only-alpha", "reviewer", "s", "h", NOW.isoformat())
        self.alpha.put_analyst("temp-alpha", "reviewer", "s", "h", NOW.isoformat())
        self.alpha.create_review("alpha-dec-lock", {"decision_id": "alpha-dec-lock", "status": "pending"})
        self.alpha.add_notification({
            "notification_id": "notif-alpha-only",
            "dedupe_key": "dedupe-alpha-only",
            "recipient_id": "only-alpha",
            "decision_id": "alpha-dec-lock",
            "event": "review_assigned",
            "payload": {},
            "created_at": NOW.isoformat(),
            "delivery_status": "delivered",
        })

        # Cross-org update / disable / mark_read / delete must fail or affect 0 rows
        with self.assertRaises(ValueError):
            self.beta.update_review("alpha-dec-lock", {"decision_id": "alpha-dec-lock", "status": "hacked"})
        self.assertEqual(self.alpha.get_review("alpha-dec-lock")["status"], "pending")

        self.assertFalse(self.beta.mark_notification_read("notif-alpha-only", "only-alpha", NOW.isoformat()))
        self.assertIsNone(self.alpha.list_notifications("only-alpha")[0]["read_at"])

        self.assertFalse(self.beta.disable_analyst("only-alpha"))
        self.assertEqual(self.alpha.get_analyst("only-alpha")["enabled"], 1)

        self.assertFalse(self.beta.delete_analyst("temp-alpha"))
        self.assertIsNotNone(self.alpha.get_analyst("temp-alpha"))
        self.assertTrue(self.alpha.delete_analyst("temp-alpha"))
        self.assertIsNone(self.alpha.get_analyst("temp-alpha"))

        self.assertFalse(self.beta.delete_notification("notif-alpha-only"))
        self.assertEqual(len(self.alpha.list_notifications("only-alpha")), 1)

        # Payload organization_id mismatch blocked
        with self.assertRaisesRegex(ValueError, "does not match target organization"):
            self.beta.create_review("alpha-dec-lock", {"organization_id": "org-alpha"})

        # SQL-level organization reassignment blocked across ALL eight tenant tables
        fb_lock, out_lock = _make_feedback_event(
            rec,
            feedback_id="alpha-lock-fb",
            idempotency_key="alpha-lock-idem",
            analyst_id="only-alpha",
            revision=0,
        )
        self.alpha.insert_feedback(fb_lock, out_lock)
        self.alpha.set_projection(
            ReliabilityState(
                agent_id="threat_intelligence",
                eligible_event_count=5,
                outcome_sum=1.0,
                reliability_index=55.0,
                tier=ReliabilityTier.MODERATE,
                basis="lock-basis",
                policy_version="bounded-index-v1",
                updated_at=NOW,
            )
        )
        self.alpha.record_reliability_update(
            feedback_id="alpha-lock-fb",
            agent_id="threat_intelligence",
            previous_state=None,
            new_state={"tier": "moderate"},
            explanation="lock test",
            created_at=NOW.isoformat(),
        )
        self.alpha.append_review_event({
            "event_id": "alpha-lock-rev-evt",
            "decision_id": "alpha-dec-lock",
            "idempotency_key": "alpha-lock-rev-idem",
            "actor_id": "only-alpha",
            "payload": {},
            "created_at": NOW.isoformat(),
        })
        reassignment_updates = (
            ("decision_audit", "UPDATE decision_audit SET organization_id = 'org-beta' WHERE decision_id = 'alpha-dec-lock'"),
            ("analysts", "UPDATE analysts SET organization_id = 'org-beta' WHERE analyst_id = 'only-alpha'"),
            ("feedback_events", "UPDATE feedback_events SET organization_id = 'org-beta' WHERE feedback_id = 'alpha-lock-fb'"),
            ("reliability_projection", "UPDATE reliability_projection SET organization_id = 'org-beta' WHERE agent_id = 'threat_intelligence'"),
            ("reliability_update_events", "UPDATE reliability_update_events SET organization_id = 'org-beta' WHERE feedback_id = 'alpha-lock-fb'"),
            ("review_records", "UPDATE review_records SET organization_id = 'org-beta' WHERE decision_id = 'alpha-dec-lock'"),
            ("review_events", "UPDATE review_events SET organization_id = 'org-beta' WHERE event_id = 'alpha-lock-rev-evt'"),
            ("notifications", "UPDATE notifications SET organization_id = 'org-beta' WHERE notification_id = 'notif-alpha-only'"),
        )
        for table_name, sql in reassignment_updates:
            with self.subTest(table=table_name):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.store._connection.execute(sql)

    def test_cross_organization_foreign_keys_and_invalid_org_ids_rejected(self) -> None:
        rec = _make_record("alpha-fk-dec", organization_id="org-alpha")
        self.alpha.record_decision(rec)
        self.alpha.put_analyst("alpha-analyst", "reviewer", "s", "h", NOW.isoformat())

        # Cross-org FK violations raise IntegrityError
        with self.assertRaises(sqlite3.IntegrityError):
            self.beta.create_review("alpha-fk-dec", {"decision_id": "alpha-fk-dec"})

        fb_cross, out_cross = _make_feedback_event(
            rec,
            feedback_id="fb-cross",
            idempotency_key="idem-cross",
            analyst_id="alpha-analyst",
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.beta.insert_feedback(fb_cross, out_cross)

        with self.assertRaises(sqlite3.IntegrityError):
            self.beta.add_notification({
                "notification_id": "notif-cross",
                "dedupe_key": "dedupe-cross",
                "recipient_id": "alpha-analyst",
                "decision_id": "alpha-fk-dec",
                "event": "review_assigned",
                "payload": {},
                "created_at": NOW.isoformat(),
                "delivery_status": "delivered",
            })

        with self.assertRaises(sqlite3.IntegrityError):
            self.beta.append_review_event({
                "event_id": "rev-cross",
                "decision_id": "alpha-fk-dec",
                "idempotency_key": "idem-rev-cross",
                "actor_id": "alpha-analyst",
                "payload": {},
                "created_at": NOW.isoformat(),
            })

        # Unregistered org fails FK constraint
        ghost = self.store.for_organization("org-unregistered")
        with self.assertRaises(sqlite3.IntegrityError):
            ghost.record_decision(_make_record("ghost-dec", organization_id="org-unregistered"))

        # Missing / invalid organization IDs fail loudly
        for bad_id in ("", "   ", " org-alpha ", "../bad", "bad org", None):
            with self.assertRaises(ValueError):
                self.store.for_organization(bad_id)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                self.store.get_decision_for_org(bad_id, "alpha-fk-dec")  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            self.store.get_decision_for_org("alpha-fk-dec")  # type: ignore[call-arg]

        # Disabling compatibility fallback rejects unscoped calls explicitly
        strict_store = FeedbackStore(self.db_path, compatibility_organization_id=None)
        try:
            with self.assertRaisesRegex(ValueError, "explicit organization_id is required"):
                strict_store.get_decision("alpha-fk-dec")
            with self.assertRaisesRegex(ValueError, "explicit organization_id is required"):
                strict_store.list_decisions()
            self.assertIsNotNone(strict_store.get_decision_for_org("org-alpha", "alpha-fk-dec"))
            self.assertIsInstance(strict_store.for_organization("org-alpha"), OrganizationScopedStore)
        finally:
            strict_store.close()


if __name__ == "__main__":
    unittest.main()
