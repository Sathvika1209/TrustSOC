"""Feedback attribution, correction validation, and reliability projection."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from agents.decision_intelligence import (
    AgentReliabilityProfile,
    ReliabilityTier,
)
from decision.contracts import AgentFinding, ReportStatus
from decision.contracts import EvidenceItem, EvidenceKind
from feedback.models import (
    Action,
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    EvaluationBasis,
    FeedbackReceipt,
    FindingAssessment,
    FindingDisposition,
    ReliabilityState,
    canonical_json,
    report_fingerprint,
)
from feedback.store import FeedbackStore


_OUTCOME_VALUE = {
    FindingDisposition.UPHELD: 1.0,
    FindingDisposition.OVERTURNED: -1.0,
    FindingDisposition.PARTIALLY_UPHELD: 0.0,
}
_POLICY_VERSION = "bounded-index-v1"
_MINIMUM_ELIGIBLE_EVENTS = 5


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused for different content."""


class FeedbackService:
    def __init__(self, store: FeedbackStore):
        if not isinstance(store, FeedbackStore):
            raise TypeError("store must be a FeedbackStore.")
        self.store = store

    def record_decision(self, record: DecisionAuditRecord) -> bool:
        if not isinstance(record, DecisionAuditRecord):
            raise TypeError("record must be a DecisionAuditRecord.")
        return self.store.record_decision(record)

    def record_feedback(
        self, event: AnalystFeedbackEvent
    ) -> FeedbackReceipt:
        if not isinstance(event, AnalystFeedbackEvent):
            raise TypeError("event must be an AnalystFeedbackEvent.")
        semantic_fingerprint = hashlib.sha256(
            canonical_json(event.fingerprint_payload()).encode("utf-8")
        ).hexdigest()

        with self.store.transaction():
            previous = self.store.find_feedback_by_idempotency(
                event.idempotency_key
            )
            if previous is not None:
                if previous["semantic_fingerprint"] != semantic_fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency key was already used for different "
                        "feedback content."
                    )
                return FeedbackReceipt(
                    feedback_id=previous["feedback_id"],
                    duplicate=True,
                    updated_agents=(),
                )
            if self.store.find_feedback(event.feedback_id) is not None:
                raise ValueError(
                    f"Feedback ID {event.feedback_id!r} already exists."
                )

            decision = self.store.get_decision(event.decision_id)
            if decision is None:
                raise ValueError(
                    f"Decision {event.decision_id!r} must be recorded before feedback."
                )
            outcome_details = self._validate_and_calculate(event, decision)
            superseded_outcomes = self._validate_correction(event, decision)

            self.store.insert_feedback(event, outcome_details)
            affected_agents = set(outcome_details)
            affected_agents.update(superseded_outcomes)
            if not affected_agents:
                return FeedbackReceipt(
                    feedback_id=event.feedback_id,
                    duplicate=False,
                    updated_agents=(),
                )

            updated_agents = []
            for agent_id in sorted(affected_agents):
                old_state = self.store.get_projection(agent_id)
                state = self._project_agent(agent_id, event.recorded_at)
                self.store.set_projection(state)
                self.store.record_reliability_update(
                    feedback_id=event.feedback_id,
                    agent_id=agent_id,
                    previous_state=self._state_dict(old_state),
                    new_state=self._state_dict(state),
                    explanation=self._update_explanation(
                        event, outcome_details.get(agent_id)
                    ),
                    created_at=event.recorded_at.isoformat(),
                )
                updated_agents.append(agent_id)
            return FeedbackReceipt(
                feedback_id=event.feedback_id,
                duplicate=False,
                updated_agents=tuple(updated_agents),
            )

    def _validate_and_calculate(
        self,
        event: AnalystFeedbackEvent,
        decision: DecisionAuditRecord,
    ) -> dict[str, dict[str, Any]]:
        reports = {
            report.agent_id: report for report in decision.source_reports
        }
        reports["decision_intelligence"] = decision.decision_report
        findings_by_report: dict[tuple[str, str, str], AgentFinding] = {}
        evidence_by_report: dict[tuple[str, str], dict[str, EvidenceItem]] = {}
        for agent_id, report in reports.items():
            fingerprint = report_fingerprint(report)
            for finding in report.findings:
                findings_by_report[
                    (agent_id, fingerprint, finding.finding_id)
                ] = finding
            evidence_by_report[(agent_id, fingerprint)] = {
                item.evidence_id: item for item in report.evidence
            }
        all_report_evidence_ids = {
            evidence_id
            for evidence_items in evidence_by_report.values()
            for evidence_id in evidence_items
        }
        analyst_evidence_ids = {
            item.evidence_id for item in event.analyst_evidence
        }
        if all_report_evidence_ids & analyst_evidence_ids:
            raise ValueError(
                "Analyst-supplied evidence IDs must not collide with evidence "
                "IDs in audited reports."
            )

        assessments_by_agent: dict[str, list[tuple[FindingAssessment, bool]]] = {}
        for assessment in event.finding_assessments:
            report = reports.get(assessment.agent_id)
            if report is None:
                raise ValueError(
                    f"No audited report exists for agent {assessment.agent_id!r}."
                )
            if report.status is ReportStatus.FAILED:
                raise ValueError(
                    f"Feedback cannot assess findings from failed report "
                    f"{assessment.agent_id!r}."
                )
            expected_fingerprint = report_fingerprint(report)
            if assessment.report_fingerprint != expected_fingerprint:
                raise ValueError(
                    "Finding assessment report fingerprint does not match the "
                    "audited decision report."
                )
            key = (
                assessment.agent_id,
                assessment.report_fingerprint,
                assessment.finding_id,
            )
            finding = findings_by_report.get(key)
            if finding is None:
                raise ValueError(
                    f"Finding {assessment.finding_id!r} is not present in the "
                    "attributed agent report."
                )
            cited_ids = set(assessment.evidence_ids)
            report_evidence = evidence_by_report[
                (assessment.agent_id, assessment.report_fingerprint)
            ]
            if not cited_ids <= set(report_evidence) | analyst_evidence_ids:
                raise ValueError(
                    "Finding assessment references evidence absent from its "
                    "report and feedback event."
                )
            report_cited_ids = cited_ids & set(report_evidence)
            if not report_cited_ids <= set(finding.evidence_ids):
                raise ValueError(
                    "Report evidence cited by an assessment must be linked "
                    "to that finding."
                )
            cited_items = [
                report_evidence.get(evidence_id)
                or next(
                    (
                        item for item in event.analyst_evidence
                        if item.evidence_id == evidence_id
                    ),
                    None,
                )
                for evidence_id in assessment.evidence_ids
            ]
            expected_kind = (
                EvidenceKind.RETRIEVED_REFERENCE
                if assessment.evaluation_basis
                is EvaluationBasis.RETRIEVAL_RELEVANCE
                else None
            )
            evidence_supported = bool(cited_items) and all(
                item is not None
                and (
                    item.kind is expected_kind
                    if expected_kind is not None
                    else item.kind in {
                        EvidenceKind.OBSERVED,
                        EvidenceKind.ANALYST_SUPPLIED,
                    }
                )
                and self._provenance_matches_kind(item)
                for item in cited_items
            )
            eligible_disposition = assessment.disposition in _OUTCOME_VALUE
            assessments_by_agent.setdefault(assessment.agent_id, []).append(
                (assessment, evidence_supported and eligible_disposition)
            )

        results: dict[str, dict[str, Any]] = {}
        for agent_id, entries in assessments_by_agent.items():
            eligible = [
                (assessment, _OUTCOME_VALUE[assessment.disposition])
                for assessment, supported in entries
                if supported
            ]
            event_eligible = any(
                item.disposition in {
                    FindingDisposition.UPHELD,
                    FindingDisposition.OVERTURNED,
                }
                for item, _ in eligible
            )
            results[agent_id] = {
                "eligible_event": event_eligible,
                "outcome": (
                    round(sum(value for _, value in eligible) / len(eligible), 6)
                    if event_eligible
                    else None
                ),
                "eligible_findings": [
                    {
                        "finding_id": item.finding_id,
                        "disposition": item.disposition.value,
                        "outcome": value,
                        "evidence_ids": list(item.evidence_ids),
                    }
                    for item, value in eligible
                ],
                "excluded_findings": [
                    item.finding_id
                    for item, supported in entries
                    if not supported
                ],
            }
        return results

    @staticmethod
    def _provenance_matches_kind(evidence: EvidenceItem) -> bool:
        provenance_parts = [evidence.provenance]
        for key in ("category_provenance", "field_provenance"):
            nested = evidence.provenance.get(key)
            if isinstance(nested, dict):
                provenance_parts.append(nested)
        source_statuses = set()
        declared_kinds = set()
        allowed_kinds = {kind.value for kind in EvidenceKind}
        for part in provenance_parts:
            for key in ("kind", "evidence_kind", "status"):
                value = part.get(key)
                if isinstance(value, str) and value in allowed_kinds:
                    declared_kinds.add(value)
            availability = part.get("availability")
            if isinstance(availability, str) and availability in allowed_kinds:
                declared_kinds.add(availability)
            source = part.get("source")
            if isinstance(source, dict):
                status = source.get("status")
                if isinstance(status, str) and status.strip():
                    source_statuses.add(status)
        return (
            source_statuses == {evidence.kind.value}
            and (not declared_kinds or declared_kinds == {evidence.kind.value})
        )

    def _validate_correction(
        self,
        event: AnalystFeedbackEvent,
        decision: DecisionAuditRecord,
    ) -> dict[str, dict[str, Any]]:
        if event.supersedes_feedback_id is None:
            return {}
        row = self.store.find_feedback(event.supersedes_feedback_id)
        if row is None:
            raise ValueError(
                "A correction must reference an existing feedback event."
            )
        if row["decision_id"] != event.decision_id or row["decision_id"] != decision.decision_id:
            raise ValueError(
                "A correction must reference feedback for the same decision."
            )
        if self.store.has_correction(event.supersedes_feedback_id):
            raise ValueError(
                "A feedback event may have only one direct correction."
            )
        parent_event = json.loads(row["event_json"])
        expected_revision = parent_event.get("revision", 0) + 1
        if event.revision != expected_revision:
            raise ValueError(
                f"Correction revision must be {expected_revision}."
            )
        parent_assessment_ids = {
            (
                item["agent_id"],
                item["report_fingerprint"],
                item["finding_id"],
            )
            for item in parent_event.get("finding_assessments", ())
        }
        correction_assessment_ids = {
            (
                item.agent_id,
                item.report_fingerprint,
                item.finding_id,
            )
            for item in event.finding_assessments
        }
        if correction_assessment_ids != parent_assessment_ids:
            raise ValueError(
                "A correction must replace the complete set of finding "
                "assessments from its immediate parent event."
            )
        return json.loads(row["event_outcomes_json"])

    def _project_agent(
        self, agent_id: str, updated_at: datetime
    ) -> ReliabilityState:
        rows = self.store.feedback_rows()
        child_ids = {
            row["supersedes_feedback_id"]
            for row in rows
            if row["supersedes_feedback_id"] is not None
        }
        count = 0
        outcome_sum = 0.0
        for row in rows:
            if row["feedback_id"] in child_ids:
                continue
            outcomes = json.loads(row["event_outcomes_json"])
            result = outcomes.get(agent_id)
            if result and result["eligible_event"]:
                count += 1
                outcome_sum += float(result["outcome"])
        outcome_sum = round(outcome_sum, 6)
        if count < _MINIMUM_ELIGIBLE_EVENTS:
            index = None
            tier = ReliabilityTier.UNRATED
        else:
            index = round(min(80.0, max(20.0, 50.0 + 5.0 * outcome_sum)), 2)
            if index <= 35:
                tier = ReliabilityTier.LIMITED
            elif index < 65:
                tier = ReliabilityTier.MODERATE
            else:
                tier = ReliabilityTier.ESTABLISHED
        basis = (
            "Cumulative saturating operational index: clamp(50 + 5 * "
            "sum(event outcomes), 20, 80); not accuracy, probability, or "
            f"calibrated performance. {count} effective eligible events; "
            f"minimum {_MINIMUM_ELIGIBLE_EVENTS}."
        )
        return ReliabilityState(
            agent_id=agent_id,
            eligible_event_count=count,
            outcome_sum=outcome_sum,
            reliability_index=index,
            tier=tier,
            basis=basis,
            policy_version=_POLICY_VERSION,
            updated_at=updated_at,
        )

    @staticmethod
    def _state_dict(state: ReliabilityState | None) -> dict[str, Any] | None:
        if state is None:
            return None
        value = asdict(state)
        value["tier"] = state.tier.value
        value["updated_at"] = state.updated_at.isoformat()
        return value

    @staticmethod
    def _update_explanation(
        event: AnalystFeedbackEvent,
        outcome: dict[str, Any] | None,
    ) -> str:
        if event.supersedes_feedback_id:
            correction = (
                f"Correction {event.feedback_id} supersedes "
                f"{event.supersedes_feedback_id}; superseded feedback remains "
                "in the audit history but is excluded from the effective score."
            )
        else:
            correction = "New analyst feedback event."
        if outcome and outcome["eligible_event"]:
            disposition_text = ", ".join(
                f"{item['finding_id']}={item['disposition']}"
                for item in outcome["eligible_findings"]
            )
            result = (
                f"One per-agent event outcome {outcome['outcome']:.6g} is the "
                "arithmetic mean of evidence-supported finding dispositions: "
                f"{disposition_text}."
            )
        else:
            result = (
                "No eligible upheld or overturned evidence-supported finding "
                "was supplied for this agent; the event does not increase its "
                "eligible-event count."
            )
        return (
            f"{correction} {result} Reliability is a bounded operational "
            "index, not calibrated performance."
        )

    def get_reliability_state(self, agent_id: str) -> ReliabilityState | None:
        return self.store.get_projection(agent_id)

    def rebuild_reliability_projection(
        self, timestamp: datetime | None = None
    ) -> dict[str, ReliabilityState]:
        """Rebuild the mutable projection from immutable feedback history."""
        rebuilt_at = timestamp or datetime.now(timezone.utc)
        states = {}
        with self.store.transaction():
            for agent_id in self.store.agent_ids:
                state = self._project_agent(agent_id, rebuilt_at)
                self.store.set_projection(state)
                states[agent_id] = state
        return states

    def get_reliability_profiles(
        self,
    ) -> dict[str, AgentReliabilityProfile]:
        profiles: dict[str, AgentReliabilityProfile] = {}
        for agent_id in self.store.agent_ids:
            if agent_id == "decision_intelligence":
                continue
            state = self.store.get_projection(agent_id)
            profiles[agent_id] = AgentReliabilityProfile(
                agent_id=agent_id,
                tier=(
                    state.tier if state is not None else ReliabilityTier.UNRATED
                ),
                basis=(
                    state.basis if state is not None
                    else (
                        "No eligible analyst feedback is recorded; neutral and "
                        "unrated."
                    )
                ),
                sample_count=(
                    state.eligible_event_count if state is not None else 0
                ),
                profile_version=_POLICY_VERSION,
                reliability_index=(
                    state.reliability_index if state is not None else None
                ),
            )
        return profiles

    def list_feedback_events(
        self, decision_id: str
    ) -> tuple[dict[str, Any], ...]:
        return self.store.list_feedback_events(decision_id)

    def list_reliability_updates(
        self, agent_id: str
    ) -> tuple[dict[str, Any], ...]:
        return self.store.list_reliability_updates(agent_id)
