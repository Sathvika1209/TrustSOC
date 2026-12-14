"""Focused tests for persisting completed TrustSOC workflow results."""

import importlib
import sqlite3
import sys
import tempfile
import types
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)
from feedback.models import DecisionAuditRecord  # noqa: E402
from feedback.service import FeedbackService  # noqa: E402
from feedback.store import FeedbackStore  # noqa: E402


NOW = datetime(2026, 12, 8, 5, 0, tzinfo=timezone.utc)
INVESTIGATION_ID = "ALERT-PERSISTENCE"
SPECIALIST_IDS = (
    "threat_intelligence",
    "context_analysis",
    "risk_assessment",
)


def load_persistence_function():
    """Load the CLI module without initializing its heavyweight ML agent."""
    fake_agents = types.ModuleType("agents.threat_intel")
    fake_agents.ThreatIntelAgent = object
    original = sys.modules.get("agents.threat_intel")
    sys.modules["agents.threat_intel"] = fake_agents
    try:
        sys.modules.pop("run_trustsoc", None)
        module = importlib.import_module("run_trustsoc")
    finally:
        if original is None:
            sys.modules.pop("agents.threat_intel", None)
        else:
            sys.modules["agents.threat_intel"] = original
    return module.persist_workflow_decision


persist_workflow_decision = load_persistence_function()


def make_evidence(evidence_id):
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=EvidenceKind.OBSERVED,
        value={"field": evidence_id},
        source_id=f"source:{evidence_id}",
        source_name="Persistence test source",
        provenance={
            "category": "network_flow",
            "field_path": "flow.forward_packets",
            "source": {
                "status": "observed",
                "value": f"source:{evidence_id}",
            },
        },
        relevance="Retained to verify the evidence snapshot.",
    )


def make_report(agent_id, *, investigation_id=INVESTIGATION_ID, metadata=None):
    evidence = make_evidence(f"evidence:{agent_id}")
    return AgentReport(
        investigation_id=investigation_id,
        agent_id=agent_id,
        agent_version="test-version",
        timestamp=NOW,
        status=ReportStatus.PARTIAL,
        findings=(
            AgentFinding(
                finding_id=f"finding:{agent_id}",
                statement=f"Finding from {agent_id}.",
                status=FindingStatus.INSUFFICIENT_INFORMATION,
                evidence_ids=(evidence.evidence_id,),
            ),
        ),
        evidence=(evidence,),
        missing_information=("endpoint_telemetry",),
        conflicts=("test conflict retained",),
        limitations=("test limitation retained",),
        metadata=metadata or {},
    )


def make_workflow_result():
    context_evidence = make_evidence("context:network-flow")
    context = InvestigationContext(
        investigation_id=INVESTIGATION_ID,
        alert_id=INVESTIGATION_ID,
        evidence=(context_evidence,),
        missing_information=("endpoint_telemetry",),
        conflicts=("context conflict",),
        limitations=("context limitation",),
        provenance={
            "network_flow": {
                "availability": "observed",
                "source": {
                    "status": "observed",
                    "value": "test alert source",
                },
            }
        },
    )
    reports = {
        agent_id: make_report(agent_id)
        for agent_id in SPECIALIST_IDS
    }
    decision_report = make_report(
        "decision_intelligence",
        metadata={
            "recommendations": ["Request analyst review"],
            "risk_assessment": {"priority": "unassessed"},
        },
    )
    return {
        "alert": {"alert_id": INVESTIGATION_ID},
        "context": context,
        "specialist_reports": reports,
        "decision_report": decision_report,
    }


class TrustSOCWorkflowPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "audit.sqlite"
        self.workflow_result = make_workflow_result()

    def tearDown(self):
        self.temporary_directory.cleanup()

    def persist(self, workflow_result=None, decision_id="decision-persist-1"):
        return persist_workflow_decision(
            self.workflow_result if workflow_result is None else workflow_result,
            self.database_path,
            decision_id,
        )

    def test_completed_workflow_converts_to_valid_audit_record(self):
        result = self.persist()

        self.assertIsInstance(result.record, DecisionAuditRecord)
        self.assertEqual(result.record.decision_id, "decision-persist-1")
        self.assertEqual(result.record.created_at, NOW)
        self.assertTrue(result.newly_saved)
        self.assertFalse(result.already_present)

    def test_exact_investigation_context_is_preserved(self):
        result = self.persist()

        self.assertEqual(result.record.context, self.workflow_result["context"])
        self.assertEqual(
            result.record.context.to_dict(),
            self.workflow_result["context"].to_dict(),
        )

    def test_all_three_specialist_reports_are_preserved(self):
        result = self.persist()

        self.assertEqual(
            result.record.source_reports,
            tuple(
                self.workflow_result["specialist_reports"][agent_id]
                for agent_id in SPECIALIST_IDS
            ),
        )
        self.assertEqual(
            tuple(report.agent_id for report in result.record.source_reports),
            SPECIALIST_IDS,
        )

    def test_decision_intelligence_report_is_preserved_separately(self):
        result = self.persist()

        self.assertEqual(
            result.record.decision_report,
            self.workflow_result["decision_report"],
        )
        self.assertNotIn(
            "decision_intelligence",
            {report.agent_id for report in result.record.source_reports},
        )

    def test_saved_decision_retrieves_with_integrity_verification(self):
        result = self.persist()
        store = FeedbackStore(self.database_path)
        try:
            retrieved = store.get_decision(result.record.decision_id)
        finally:
            store.close()

        self.assertEqual(retrieved, result.record)
        self.assertEqual(retrieved.context, self.workflow_result["context"])
        self.assertEqual(
            retrieved.source_reports,
            result.record.source_reports,
        )

    def test_identical_decision_save_is_idempotent(self):
        first = self.persist()
        second = self.persist()

        self.assertTrue(first.newly_saved)
        self.assertFalse(first.already_present)
        self.assertFalse(second.newly_saved)
        self.assertTrue(second.already_present)
        self.assertEqual(second.record, first.record)
        connection = sqlite3.connect(self.database_path)
        try:
            count = connection.execute(
                "SELECT COUNT(*) FROM decision_audit"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(count, 1)

    def test_different_content_cannot_reuse_decision_id(self):
        self.persist()
        altered_context = replace(
            self.workflow_result["context"],
            limitations=("changed context limitation",),
        )
        changed = {
            **self.workflow_result,
            "context": altered_context,
        }

        with self.assertRaisesRegex(ValueError, "already exists with different content"):
            self.persist(changed)

    def test_incomplete_or_invalid_workflow_is_rejected_before_opening_store(self):
        incomplete = {
            **self.workflow_result,
            "specialist_reports": {
                key: value
                for key, value in self.workflow_result[
                    "specialist_reports"
                ].items()
                if key != "risk_assessment"
            },
        }
        invalid_report = make_report(
            "risk_assessment",
            investigation_id="ALERT-OTHER",
        )
        invalid = {
            **self.workflow_result,
            "specialist_reports": {
                **self.workflow_result["specialist_reports"],
                "risk_assessment": invalid_report,
            },
        }

        with self.subTest("incomplete"):
            with self.assertRaises((TypeError, ValueError, KeyError)):
                self.persist(incomplete, "incomplete-decision")
        with self.subTest("invalid"):
            with self.assertRaises(ValueError):
                self.persist(invalid, "invalid-decision")
        with self.subTest("empty decision ID"):
            with self.assertRaises(ValueError):
                self.persist(self.workflow_result, " ")

        self.assertFalse(self.database_path.exists())

    def test_persistence_does_not_mutate_workflow_result_or_decision_report(self):
        before = (
            dict(self.workflow_result["alert"]),
            self.workflow_result["context"].to_dict(),
            {
                name: report.to_dict()
                for name, report in self.workflow_result[
                    "specialist_reports"
                ].items()
            },
            self.workflow_result["decision_report"].to_dict(),
        )
        decision_report = self.workflow_result["decision_report"]
        report_before = decision_report.to_dict()

        self.persist()

        after = (
            dict(self.workflow_result["alert"]),
            self.workflow_result["context"].to_dict(),
            {
                name: report.to_dict()
                for name, report in self.workflow_result[
                    "specialist_reports"
                ].items()
            },
            self.workflow_result["decision_report"].to_dict(),
        )
        self.assertEqual(after, before)
        self.assertEqual(decision_report.to_dict(), report_before)

    def test_persistence_does_not_record_approval_or_execute_actions(self):
        store = FeedbackStore
        with patch.object(
            FeedbackService,
            "record_feedback",
            side_effect=AssertionError("feedback must not be submitted"),
        ):
            result = self.persist()

        audit_store = store(self.database_path)
        try:
            self.assertEqual(
                audit_store.list_feedback_events(result.record.decision_id),
                (),
            )
            self.assertEqual(
                result.record.decision_report.metadata["recommendations"],
                ["Request analyst review"],
            )
        finally:
            audit_store.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
