"""Feedback attribution, correction validation, and reliability projection."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from agents.decision_intelligence import (
    AgentReliabilityProfile,
    DecisionIntelligenceAgent,
    ReliabilityTier,
)
from decision.contracts import (
    AgentFinding,
    ChallengeCategory,
    ChallengeMateriality,
    ChallengeRecord,
    EvidenceItem,
    EvidenceKind,
    ReportStatus,
    evidence_support_issue,
)
from feedback.models import (
    Action,
    AnalystFeedbackEvent,
    ChallengeResolution,
    ChallengeResolutionStatus,
    DecisionAuditRecord,
    EvaluationBasis,
    FeedbackReceipt,
    FindingAssessment,
    FindingDisposition,
    ReliabilityState,
    canonical_json,
    report_fingerprint,
)
from feedback.store import FeedbackStore, OrganizationScopedStore
from policy.loader import extract_policy_snapshot_from_decision_report
from policy.models import build_default_policy


_OUTCOME_VALUE = {
    FindingDisposition.UPHELD: 1.0,
    FindingDisposition.OVERTURNED: -1.0,
    FindingDisposition.PARTIALLY_UPHELD: 0.0,
}
_POLICY_VERSION = "bounded-index-v1"
_MINIMUM_ELIGIBLE_EVENTS = 5
_RESOLUTION_ALLOWED_CATEGORIES = frozenset({
    "security_event_context",
    "endpoint_telemetry",
    "identity_telemetry",
    "asset_and_vulnerability_context",
    "network_flow",
})
_IMPACT_RESOLUTION_LEAVES = frozenset({
    "asset_criticality",
    "criticality",
    "impact",
    "business_impact",
    "tier",
    "sensitivity",
    "data_sensitivity",
    "role",
    "asset_role",
    "exfiltration",
    "bytes_exfiltrated",
    "data_exfiltration",
    "data_exfiltration_confirmed",
    "privilege_escalation_confirmed",
    "ransomware",
    "availability_impact",
})
_SEVERITY_RESOLUTION_LEAVES = frozenset({
    "severity",
    "risk_severity",
    "severity_rating",
})
_SEVERITY_ALLOWED_CATEGORIES = frozenset({"security_event_context"})
_IMPACT_ALLOWED_CATEGORIES = frozenset({
    "asset_and_vulnerability_context",
    "security_event_context",
})
_LIKELIHOOD_CATEGORY_LEAVES = {
    "security_event_context": frozenset({
        "likelihood",
        "exploitation_confirmed",
        "intrusion_confirmed",
        "execution_confirmed",
        "lateral_movement_observed",
        "data_exfiltration_confirmed",
        "privilege_escalation_confirmed",
        "detection_signal",
        "behavioral_indicator",
        "threat_activity",
    }),
    "asset_and_vulnerability_context": frozenset({
        "likelihood",
        "internet_facing",
        "externally_exposed",
        "vulnerability_verified",
        "verified",
    }),
    "endpoint_telemetry": frozenset({
        "command_line",
        "cmdline",
        "process_command_line",
        "process_tree",
        "parent_process",
        "execution_confirmed",
        "detection_signal",
        "script_block",
        "script_content",
        "registry_modification",
        "file_modification",
        "memory_injection",
        "credential_access",
        "behavioral_indicator",
    }),
    "identity_telemetry": frozenset({
        "authentication_events",
        "auth_status",
        "status",
        "mfa_bypass",
        "impossible_travel",
        "token_replay",
        "failed_logins",
        "brute_force",
        "privilege_change",
    }),
    "network_flow": frozenset({
        "beaconing",
        "beacon_interval",
        "c2_indicator",
        "dns_tunneling",
        "dns_query",
        "ids_signature",
        "signature_match",
        "payload_signature",
        "exfiltration_bytes",
        "bytes_exfiltrated",
        "detection_signal",
        "lateral_movement_observed",
    }),
}
_LIKELIHOOD_EXPLICIT_VALUE_KEYS = frozenset({
    "likelihood",
    "exploitation_confirmed",
    "intrusion_confirmed",
    "execution_confirmed",
    "internet_facing",
    "externally_exposed",
    "vulnerability_verified",
    "lateral_movement_observed",
})
_ADJUDICATION_LEAVES = frozenset({
    "analyst_adjudication",
    "adjudication",
    "conflict_resolution",
    "resolution",
    "specialist_adjudication",
})
_SPECIALIST_DOMAIN_MARKERS = {
    "risk_assessment": {
        "categories": {"security_event_context", "asset_and_vulnerability_context"},
        "leaves": _SEVERITY_RESOLUTION_LEAVES | _LIKELIHOOD_EXPLICIT_VALUE_KEYS | _IMPACT_RESOLUTION_LEAVES | {
            "risk_assessment", "risk_index", "priority", "analyst_adjudication", "specialist_adjudication",
        },
        "value_keys": {"severity", "likelihood", "impact", "risk_index", "priority", "risk_assessment", "assessment"},
    },
    "context_analysis": {
        "categories": {"endpoint_telemetry", "identity_telemetry", "asset_and_vulnerability_context", "network_flow"},
        "leaves": {"context_analysis", "authorized_activity", "authorized_scanner", "approved_maintenance", "status", "analyst_adjudication", "specialist_adjudication"},
        "value_keys": {"context_analysis", "context", "authorized_activity", "identity", "asset", "endpoint", "network", "assessment"},
    },
    "threat_intelligence": {
        "categories": {"security_event_context", "endpoint_telemetry", "network_flow"},
        "leaves": {"command_line", "process_tree", "detection_signal", "exploitation_confirmed", "threat_intelligence", "indicator", "analyst_adjudication", "specialist_adjudication"},
        "value_keys": {"threat_intelligence", "threat_activity", "technique_id", "detection", "indicator", "assessment"},
    },
}


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused for different content."""


class FeedbackService:
    def __init__(self, store: FeedbackStore | OrganizationScopedStore):
        if not isinstance(store, (FeedbackStore, OrganizationScopedStore)):
            raise TypeError(
                "store must be a FeedbackStore or OrganizationScopedStore."
            )
        self.store = store

    def record_decision(self, record: DecisionAuditRecord) -> bool:
        if not isinstance(record, DecisionAuditRecord):
            raise TypeError("record must be a DecisionAuditRecord.")
        store_org_id = (
            self.store.organization_id
            if isinstance(self.store, OrganizationScopedStore)
            else None
        )
        if store_org_id is not None:
            embedded_policy, has_embedded = extract_policy_snapshot_from_decision_report(
                record.decision_report
            )
            if has_embedded and embedded_policy is not None:
                embedded_policy.assert_belongs_to_organization(store_org_id)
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
            self._validate_challenge_resolutions(event, decision)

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
            all_rows = self.store.feedback_rows()
            for agent_id in sorted(affected_agents):
                old_state = self.store.get_projection(agent_id)
                state = self._project_agent(
                    agent_id, event.recorded_at, rows=all_rows
                )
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
        self,
        agent_id: str,
        updated_at: datetime,
        *,
        rows: tuple[Any, ...] | None = None,
    ) -> ReliabilityState:
        rows = self.store.feedback_rows() if rows is None else rows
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
            all_rows = self.store.feedback_rows()
            for agent_id in self.store.agent_ids:
                state = self._project_agent(agent_id, rebuilt_at, rows=all_rows)
                self.store.set_projection(state)
                states[agent_id] = state
        return states

    def get_reliability_profiles(
        self,
    ) -> dict[str, AgentReliabilityProfile]:
        states_by_agent = {
            state.agent_id: state for state in self.store.list_projections()
        }
        profiles: dict[str, AgentReliabilityProfile] = {}
        for agent_id in self.store.agent_ids:
            if agent_id == "decision_intelligence":
                continue
            state = states_by_agent.get(agent_id)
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

    def project_challenge_resolutions(
        self,
        decision_id: str,
        *,
        decision: DecisionAuditRecord | None = None,
        rows: tuple[Any, ...] | None = None,
    ) -> dict[str, Any]:
        """Compute the effective challenge-resolution projection from append-only history."""
        if decision is None:
            decision = self.store.get_decision(decision_id)
        elif decision.decision_id != decision_id:
            raise ValueError(
                f"Preloaded decision {decision.decision_id!r} does not match "
                f"requested decision_id {decision_id!r}."
            )
        if decision is None:
            raise ValueError(
                f"Decision {decision_id!r} must be recorded before projecting "
                "challenge resolutions."
            )
        challenges = self._decision_challenges(decision)
        if rows is None:
            rows = self.store.feedback_rows(decision_id)
        child_ids = {
            row["supersedes_feedback_id"]
            for row in rows
            if row["supersedes_feedback_id"] is not None
        }

        state_by_id: dict[str, dict[str, Any]] = {
            challenge.challenge_id: {
                "challenge_id": challenge.challenge_id,
                "category": challenge.category.value,
                "materiality": challenge.materiality.value,
                "target_scope": challenge.target_scope,
                "target_id": challenge.target_id,
                "affected_conclusion": challenge.affected_conclusion,
                "status": ChallengeResolutionStatus.UNRESOLVED.value,
                "blocking": challenge.materiality is ChallengeMateriality.MATERIAL,
                "reopened": False,
                "supporting_evidence_ids": [],
                "rationale": None,
                "target_scope_override": None,
                "target_id_override": None,
                "provenance_notes": None,
                "resolved_by_feedback_id": None,
                "resolved_at": None,
                "effective_feedback_id": None,
                "history": [],
            }
            for challenge in challenges
        }
        ever_resolved_historically: set[str] = set()

        for row in rows:
            event = AnalystFeedbackEvent.from_dict(json.loads(row["event_json"]))
            is_effective = event.feedback_id not in child_ids
            if is_effective and event.challenge_resolutions:
                # Re-verify stored resolution rules defensively against decision record.
                self._validate_challenge_resolutions(event, decision)
            for resolution in event.challenge_resolutions:
                entry = state_by_id.get(resolution.challenge_id)
                if entry is None:
                    continue
                if resolution.status is ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE:
                    ever_resolved_historically.add(resolution.challenge_id)
                recorded_at = event.recorded_at.isoformat().replace("+00:00", "Z")
                entry["history"].append({
                    "feedback_id": event.feedback_id,
                    "revision": event.revision,
                    "action": event.action.value,
                    "analyst_id": event.analyst_id,
                    "status": resolution.status.value,
                    "supporting_evidence_ids": list(
                        resolution.supporting_evidence_ids
                    ),
                    "rationale": resolution.rationale,
                    "recorded_at": recorded_at,
                    "effective": is_effective,
                })
                if not is_effective:
                    continue
                challenge = next(
                    c for c in challenges if c.challenge_id == resolution.challenge_id
                )
                entry["status"] = resolution.status.value
                entry["supporting_evidence_ids"] = list(
                    resolution.supporting_evidence_ids
                )
                entry["rationale"] = resolution.rationale
                entry["provenance_notes"] = resolution.provenance_notes
                entry["effective_feedback_id"] = event.feedback_id
                if (
                    resolution.status
                    is ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE
                ):
                    entry["resolved_by_feedback_id"] = event.feedback_id
                    entry["resolved_at"] = recorded_at
                    entry["blocking"] = False
                else:
                    entry["resolved_by_feedback_id"] = None
                    entry["resolved_at"] = None
                    entry["blocking"] = (
                        challenge.materiality is ChallengeMateriality.MATERIAL
                    )

        for challenge_id, entry in state_by_id.items():
            if (
                challenge_id in ever_resolved_historically
                and entry["status"]
                != ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE.value
            ):
                entry["reopened"] = True

        ordered = [state_by_id[c.challenge_id] for c in challenges]
        unresolved_material_ids = [
            item["challenge_id"]
            for item in ordered
            if item["blocking"]
        ]
        acknowledged_material_ids = [
            item["challenge_id"]
            for item in ordered
            if item["blocking"]
            and item["status"]
            == ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST.value
        ]
        resolved_ids = [
            item["challenge_id"]
            for item in ordered
            if item["status"]
            == ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE.value
        ]
        reopened_ids = [
            item["challenge_id"] for item in ordered if item["reopened"]
        ]
        advisory_ids = [
            item["challenge_id"]
            for item in ordered
            if item["materiality"] == ChallengeMateriality.ADVISORY.value
        ]
        for item in ordered:
            item.pop("target_scope_override", None)
            item.pop("target_id_override", None)

        return {
            "decision_id": decision_id,
            "challenges": ordered,
            "unresolved_material_challenge_ids": unresolved_material_ids,
            "blocking_challenge_ids": unresolved_material_ids,
            "acknowledged_material_challenge_ids": acknowledged_material_ids,
            "resolved_challenge_ids": resolved_ids,
            "reopened_challenge_ids": reopened_ids,
            "advisory_challenge_ids": advisory_ids,
            "has_unresolved_material_challenges": bool(unresolved_material_ids),
        }

    @staticmethod
    def _decision_challenges(
        decision: DecisionAuditRecord,
    ) -> tuple[ChallengeRecord, ...]:
        decision_meta = decision.decision_report.metadata.get("decision", {})
        if not isinstance(decision_meta, dict):
            return ()
        raw_challenges = decision_meta.get("independent_challenges", ())
        if not isinstance(raw_challenges, (list, tuple)):
            return ()
        return tuple(
            item if isinstance(item, ChallengeRecord)
            else ChallengeRecord.from_dict(item)
            for item in raw_challenges
        )

    def _validate_challenge_resolutions(
        self,
        event: AnalystFeedbackEvent,
        decision: DecisionAuditRecord,
    ) -> None:
        if not event.challenge_resolutions:
            return
        challenges_by_id = {
            item.challenge_id: item
            for item in self._decision_challenges(decision)
        }
        investigation_evidence_by_id, failed_only_ids = (
            self._collect_investigation_evidence(decision)
        )
        analyst_evidence_by_id = {
            item.evidence_id: item for item in event.analyst_evidence
        }
        context_ids = {item.evidence_id for item in decision.context.evidence}
        if context_ids & set(analyst_evidence_by_id):
            raise ValueError(
                "Analyst-supplied evidence IDs must not collide with "
                "investigation context evidence IDs."
            )
        available_evidence_by_id = {
            **investigation_evidence_by_id,
            **analyst_evidence_by_id,
        }

        decision_policy, has_policy = extract_policy_snapshot_from_decision_report(
            decision.decision_report
        )
        if (
            has_policy
            and decision_policy is not None
            and isinstance(self.store, OrganizationScopedStore)
        ):
            decision_policy.assert_belongs_to_organization(self.store.organization_id)
        challenge_policy = (
            decision_policy.challenges
            if has_policy and decision_policy is not None
            else build_default_policy().challenges
        )
        allowed_resolution_kinds = {
            EvidenceKind(kind)
            for kind in challenge_policy.allowed_resolution_evidence_kinds
        } & {EvidenceKind.OBSERVED, EvidenceKind.ANALYST_SUPPLIED}

        for resolution in event.challenge_resolutions:
            challenge = challenges_by_id.get(resolution.challenge_id)
            if challenge is None:
                raise ValueError(
                    f"Challenge {resolution.challenge_id!r} does not exist "
                    f"in audited decision {decision.decision_id!r}."
                )
            if (
                resolution.target_scope is not None
                and resolution.target_scope != challenge.target_scope
            ):
                raise ValueError(
                    f"Resolution target_scope {resolution.target_scope!r} "
                    f"does not match challenge scope {challenge.target_scope!r}."
                )
            if (
                resolution.target_id is not None
                and resolution.target_id != challenge.target_id
            ):
                raise ValueError(
                    f"Resolution target_id {resolution.target_id!r} does not "
                    f"match challenge target_id {challenge.target_id!r}."
                )
            for evidence_id in resolution.supporting_evidence_ids:
                if evidence_id in failed_only_ids:
                    raise ValueError(
                        f"Evidence {evidence_id!r} belongs only to a failed "
                        "specialist report and cannot be cited."
                    )
                if evidence_id not in available_evidence_by_id:
                    raise ValueError(
                        f"Resolution references missing or fabricated "
                        f"evidence {evidence_id!r}."
                    )

            if (
                resolution.status
                is not ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE
            ):
                continue

            if not resolution.supporting_evidence_ids:
                raise ValueError(
                    "resolved_with_evidence requires valid supporting_evidence_ids."
                )
            unique_evidence_ids = tuple(dict.fromkeys(resolution.supporting_evidence_ids))
            if len(unique_evidence_ids) < challenge_policy.min_resolution_evidence_items:
                raise ValueError(
                    f"Challenge resolution requires at least "
                    f"{challenge_policy.min_resolution_evidence_items} supporting "
                    "evidence item(s) under organization policy."
                )
            cited_items = [
                available_evidence_by_id[eid]
                for eid in resolution.supporting_evidence_ids
            ]
            for item in cited_items:
                self._validate_resolution_evidence_item(
                    item,
                    challenge,
                    allowed_kinds=allowed_resolution_kinds,
                )

            cited_sources = {
                src
                for item in cited_items
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(item),
                )
                if src is not None
            }
            if len(cited_sources) < challenge_policy.min_independent_resolution_sources:
                raise ValueError(
                    f"Challenge resolution requires at least "
                    f"{challenge_policy.min_independent_resolution_sources} "
                    "independent confirmed evidence source(s) under organization policy."
                )

            if (
                challenge.supporting_evidence_ids
                and set(resolution.supporting_evidence_ids)
                <= set(challenge.supporting_evidence_ids)
            ):
                raise ValueError(
                    "Challenge resolution cannot rely solely on the original "
                    "challenged evidence items."
                )
            self._validate_challenge_resolution_relevance(
                challenge, cited_items, investigation_evidence_by_id
            )

    @staticmethod
    def _collect_investigation_evidence(
        decision: DecisionAuditRecord,
    ) -> tuple[dict[str, EvidenceItem], set[str]]:
        evidence_by_id: dict[str, EvidenceItem] = {}
        failed_ids: set[str] = set()
        non_failed_ids: set[str] = set()

        for item in decision.context.evidence:
            evidence_by_id[item.evidence_id] = item
            non_failed_ids.add(item.evidence_id)
        for report in decision.source_reports:
            if report.status is ReportStatus.FAILED:
                for item in report.evidence:
                    failed_ids.add(item.evidence_id)
                continue
            for item in report.evidence:
                evidence_by_id.setdefault(item.evidence_id, item)
                non_failed_ids.add(item.evidence_id)
        for item in decision.decision_report.evidence:
            if item.evidence_id in failed_ids and item.evidence_id not in non_failed_ids:
                continue
            evidence_by_id.setdefault(item.evidence_id, item)
            non_failed_ids.add(item.evidence_id)
        return evidence_by_id, failed_ids - non_failed_ids

    def _validate_resolution_evidence_item(
        self,
        item: EvidenceItem,
        challenge: ChallengeRecord,
        *,
        allowed_kinds: set[EvidenceKind] | None = None,
    ) -> None:
        if item.kind in {
            EvidenceKind.INFERRED,
            EvidenceKind.RETRIEVED_REFERENCE,
        }:
            raise ValueError(
                f"Evidence {item.evidence_id!r} has kind {item.kind.value!r} "
                "and cannot resolve a challenge."
            )
        permitted_kinds = (
            (allowed_kinds & {EvidenceKind.OBSERVED, EvidenceKind.ANALYST_SUPPLIED})
            if allowed_kinds is not None
            else {EvidenceKind.OBSERVED, EvidenceKind.ANALYST_SUPPLIED}
        )
        if item.kind not in permitted_kinds:
            raise ValueError(
                f"Evidence {item.evidence_id!r} kind {item.kind.value!r} is "
                "not eligible to resolve a challenge under organization policy."
            )
        if (
            evidence_support_issue(item) is not None
            or not self._provenance_matches_kind(item)
        ):
            raise ValueError(
                f"Evidence {item.evidence_id!r} failed provenance consistency "
                "verification."
            )
        if DecisionIntelligenceAgent._confirmed_source_identity(item) is None:
            raise ValueError(
                f"Evidence {item.evidence_id!r} lacks a confirmed valid source "
                "identity."
            )
        category = item.provenance.get("category")
        field_path = item.provenance.get("field_path")
        if (
            not isinstance(category, str)
            or not category.strip()
            or not isinstance(field_path, str)
            or not field_path.strip()
        ):
            raise ValueError(
                f"Evidence {item.evidence_id!r} lacks category or field_path "
                "provenance metadata."
            )
        if category.strip().casefold() not in _RESOLUTION_ALLOWED_CATEGORIES:
            raise ValueError(
                f"Evidence {item.evidence_id!r} category {category!r} is "
                "unrelated to investigation telemetry scope."
            )
        if item.provenance.get("related") is False:
            raise ValueError(
                f"Evidence {item.evidence_id!r} is marked unrelated to this "
                "challenge."
            )
        prov_target = item.provenance.get("target_id")
        if (
            isinstance(prov_target, str)
            and prov_target.strip()
            and prov_target.strip() != challenge.target_id
        ):
            raise ValueError(
                f"Evidence {item.evidence_id!r} targets {prov_target!r} "
                f"rather than {challenge.target_id!r}."
            )
        prov_challenge = item.provenance.get("challenge_id")
        if (
            isinstance(prov_challenge, str)
            and prov_challenge.strip()
            and prov_challenge.strip() != challenge.challenge_id
        ):
            raise ValueError(
                f"Evidence {item.evidence_id!r} references challenge "
                f"{prov_challenge!r} rather than {challenge.challenge_id!r}."
            )

    @staticmethod
    def _validate_challenge_resolution_relevance(
        challenge: ChallengeRecord,
        cited_items: list[EvidenceItem],
        investigation_evidence_by_id: dict[str, EvidenceItem],
    ) -> None:
        cited_categories = {
            str(item.provenance["category"]).strip().casefold()
            for item in cited_items
        }
        cited_leaves = {
            str(item.provenance["field_path"]).strip().casefold().rsplit(".", 1)[-1]
            for item in cited_items
        }

        if challenge.target_scope == "risk_dimension":
            if challenge.target_id == "severity":
                has_severity = any(
                    str(item.provenance["category"]).strip().casefold()
                    in _SEVERITY_ALLOWED_CATEGORIES
                    and (
                        (
                            str(item.provenance["field_path"]).strip().casefold().rsplit(".", 1)[-1]
                            in _SEVERITY_RESOLUTION_LEAVES
                        )
                        or (
                            item.kind is EvidenceKind.ANALYST_SUPPLIED
                            and isinstance(item.value, dict)
                            and any(str(k).casefold() in _SEVERITY_RESOLUTION_LEAVES for k in item.value)
                        )
                    )
                    for item in cited_items
                )
                if not has_severity:
                    raise ValueError(
                        "Severity risk-dimension challenge requires explicit "
                        "severity evidence from security_event_context rather "
                        "than unrelated metadata or categories."
                    )
            elif challenge.target_id == "likelihood":
                def _is_valid_likelihood_item(item: EvidenceItem) -> bool:
                    cat = str(item.provenance["category"]).strip().casefold()
                    fp = str(item.provenance["field_path"]).strip().casefold()
                    leaf = fp.rsplit(".", 1)[-1]
                    allowed_leaves = _LIKELIHOOD_CATEGORY_LEAVES.get(cat)
                    if allowed_leaves is None:
                        return False
                    if leaf in allowed_leaves:
                        if leaf == "verified" and "vulnerability" not in fp:
                            return False
                        if leaf == "status" and not (
                            "auth" in fp or "login" in fp or "session" in fp or "mfa" in fp
                        ):
                            return False
                        return True
                    return (
                        item.kind is EvidenceKind.ANALYST_SUPPLIED
                        and cat in {"security_event_context", "asset_and_vulnerability_context"}
                        and isinstance(item.value, dict)
                        and any(
                            str(k).casefold() in _LIKELIHOOD_EXPLICIT_VALUE_KEYS
                            for k in item.value
                        )
                    )

                has_likelihood = any(
                    _is_valid_likelihood_item(item) for item in cited_items
                )
                if not has_likelihood:
                    raise ValueError(
                        "Likelihood risk-dimension challenge requires explicit "
                        "exploitation, exposure, or recognized behavioral "
                        "telemetry rather than shallow or unrelated metadata."
                    )
            elif challenge.target_id == "impact":
                has_impact = any(
                    str(item.provenance["category"]).strip().casefold()
                    in _IMPACT_ALLOWED_CATEGORIES
                    and (
                        (
                            str(item.provenance["field_path"]).strip().casefold().rsplit(".", 1)[-1]
                            in _IMPACT_RESOLUTION_LEAVES
                        )
                        or (
                            item.kind is EvidenceKind.ANALYST_SUPPLIED
                            and isinstance(item.value, dict)
                            and any(str(k).casefold() in _IMPACT_RESOLUTION_LEAVES for k in item.value)
                        )
                    )
                    for item in cited_items
                )
                if not has_impact:
                    raise ValueError(
                        "Impact risk-dimension challenge requires asset "
                        "criticality or realized impact evidence in "
                        "asset_and_vulnerability_context or security_event_context."
                    )

        if challenge.category is ChallengeCategory.SHARED_SOURCE_DEPENDENCE:
            original_sources = {
                src
                for eid in challenge.supporting_evidence_ids
                if eid in investigation_evidence_by_id
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        investigation_evidence_by_id[eid]
                    ),
                )
                if src is not None
            }
            cited_sources = {
                src
                for item in cited_items
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(item),
                )
                if src is not None
            }
            if not (cited_sources - original_sources):
                raise ValueError(
                    "Shared-source dependence challenge cannot be resolved "
                    "using only the original telemetry source."
                )
            if not any(
                DecisionIntelligenceAgent._evidence_substantively_supports_claim(item)
                for item in cited_items
            ):
                raise ValueError(
                    "Shared-source dependence resolution must include relevant "
                    "substantive corroborating evidence."
                )
            return

        if challenge.category is ChallengeCategory.MISSING_CRITICAL_CONTEXT:
            missing_specialist_agents = list(dict.fromkeys(
                cat.split(":", 1)[1].strip().casefold()
                for cat in (
                    *challenge.missing_context_categories,
                    challenge.target_id,
                )
                if cat.strip().casefold().startswith("missing_specialist_report:")
                and cat.split(":", 1)[1].strip()
            ))
            if missing_specialist_agents:
                analyst_items = [
                    item for item in cited_items
                    if item.kind is EvidenceKind.ANALYST_SUPPLIED
                ]
                if not analyst_items:
                    missing_desc = ", ".join(missing_specialist_agents)
                    raise ValueError(
                        "Missing specialist report challenge requires explicit "
                        f"analyst_supplied adjudication addressing {missing_desc} "
                        "rather than pre-existing observed telemetry."
                    )
                for missing_agent in missing_specialist_agents:
                    markers = _SPECIALIST_DOMAIN_MARKERS.get(missing_agent)
                    matches_domain = any(
                        markers is not None
                        and str(item.provenance["category"]).strip().casefold()
                        in markers["categories"]
                        and (
                            str(item.provenance["field_path"]).strip().casefold().rsplit(".", 1)[-1]
                            in markers["leaves"]
                            or (
                                isinstance(item.value, dict)
                                and any(str(k).casefold() in markers["value_keys"] for k in item.value)
                            )
                        )
                        for item in analyst_items
                    )
                    if not matches_domain:
                        raise ValueError(
                            "Analyst-supplied evidence does not address the "
                            f"missing {missing_agent} specialist domain."
                        )
                return

            required_cats = {
                cat.strip().casefold()
                for cat in challenge.missing_context_categories
                if cat.strip().casefold() in _RESOLUTION_ALLOWED_CATEGORIES
            }
            if required_cats and not (required_cats <= cited_categories):
                missing_text = ", ".join(sorted(required_cats - cited_categories))
                raise ValueError(
                    "Missing-critical-context resolution must cover missing "
                    f"categories: {missing_text}."
                )
            if (
                not required_cats
                and challenge.target_scope != "risk_dimension"
                and not any(
                    DecisionIntelligenceAgent._evidence_substantively_supports_claim(item)
                    for item in cited_items
                )
            ):
                raise ValueError(
                    "Missing-critical-context resolution evidence is not "
                    "substantively relevant to the challenge."
                )
            return

        if challenge.category is ChallengeCategory.PLAUSIBLE_BENIGN_ALTERNATIVE:
            required_cats = {
                cat.strip().casefold()
                for cat in challenge.missing_context_categories
                if cat.strip().casefold() in _RESOLUTION_ALLOWED_CATEGORIES
            }
            if required_cats and not (required_cats <= cited_categories):
                missing_text = ", ".join(sorted(required_cats - cited_categories))
                raise ValueError(
                    "Dual-use benign-alternative resolution must cover "
                    f"missing context categories: {missing_text}."
                )
            if not required_cats and not (
                cited_categories
                & {
                    "identity_telemetry",
                    "endpoint_telemetry",
                    "asset_and_vulnerability_context",
                }
            ):
                raise ValueError(
                    "Dual-use benign-alternative resolution requires identity, "
                    "endpoint, or authorization context."
                )
            return

        if challenge.category is ChallengeCategory.CONCLUSION_EXCEEDS_EVIDENCE:
            if not any(
                DecisionIntelligenceAgent._evidence_substantively_supports_claim(item)
                for item in cited_items
            ):
                raise ValueError(
                    "Conclusion-exceeds-evidence challenge requires substantive "
                    "supporting evidence rather than shallow or unrelated metadata."
                )
            return

        if challenge.category is ChallengeCategory.UNVERIFIED_REFERENCE_OR_INFERENCE:
            new_items = [
                item
                for item in cited_items
                if item.evidence_id not in challenge.supporting_evidence_ids
            ]
            if not new_items or (
                challenge.target_scope in {"claim", "specialist_report"}
                and not any(
                    DecisionIntelligenceAgent._evidence_substantively_supports_claim(item)
                    for item in new_items
                )
            ):
                raise ValueError(
                    "Unverified-reference or inference challenge requires new "
                    "substantive factual evidence."
                )
            return

        if challenge.category is ChallengeCategory.CONTRADICTORY_EVIDENCE:
            original_sources = {
                src
                for eid in challenge.supporting_evidence_ids
                if eid in investigation_evidence_by_id
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        investigation_evidence_by_id[eid]
                    ),
                )
                if src is not None
            }
            original_cats = {
                str(
                    investigation_evidence_by_id[eid].provenance.get("category")
                    or ""
                ).casefold()
                for eid in challenge.supporting_evidence_ids
                if eid in investigation_evidence_by_id
            } - {""}
            original_field_paths = {
                str(
                    investigation_evidence_by_id[eid].provenance.get("field_path")
                    or ""
                ).strip().casefold()
                for eid in challenge.supporting_evidence_ids
                if eid in investigation_evidence_by_id
            } - {""}
            new_items = [
                item
                for item in cited_items
                if item.evidence_id not in challenge.supporting_evidence_ids
            ]

            def is_valid_conflict_resolution_item(item: EvidenceItem) -> bool:
                fp = str(item.provenance["field_path"]).strip().casefold()
                leaf = fp.rsplit(".", 1)[-1]
                cat = str(item.provenance["category"]).strip().casefold()
                if item.kind is EvidenceKind.ANALYST_SUPPLIED:
                    # Analyst adjudication must match a conflicted field path or provide
                    # category-aligned explicit conflict adjudication metadata.
                    if original_field_paths and fp in original_field_paths:
                        return True
                    category_aligned = (
                        not original_cats
                        or cat in original_cats
                        or cat == "security_event_context"
                    )
                    explicit_adjudication = (
                        leaf in _ADJUDICATION_LEAVES
                        or str(item.provenance.get("challenge_id") or "").strip()
                        == challenge.challenge_id
                    )
                    return category_aligned and explicit_adjudication

                src = DecisionIntelligenceAgent._confirmed_source_identity(item)
                if src in original_sources:
                    return False
                if original_field_paths:
                    return fp in original_field_paths
                return not original_cats or cat in original_cats

            if not new_items or not any(
                is_valid_conflict_resolution_item(item) for item in new_items
            ):
                raise ValueError(
                    "Contradictory-evidence resolution requires analyst "
                    "adjudication or independent observed evidence addressing "
                    "the conflicted field path."
                )
