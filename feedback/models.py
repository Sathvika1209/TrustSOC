"""Validated records for TrustSOC analyst feedback and audit history."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any

from decision.contracts import (
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    InvestigationContext,
)


_AGENT_IDS = {
    "threat_intelligence",
    "risk_assessment",
    "context_analysis",
    "decision_intelligence",
}


class Action(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"
    MODIFY = "modify"
    REQUEST_MORE_EVIDENCE = "request_more_evidence"


class FindingDisposition(str, Enum):
    UPHELD = "upheld"
    OVERTURNED = "overturned"
    PARTIALLY_UPHELD = "partially_upheld"
    NOT_ASSESSED = "not_assessed"


class EvaluationBasis(str, Enum):
    FACTUAL_ACCURACY = "factual_accuracy"
    CONTEXT_ACCURACY = "context_accuracy"
    RISK_RATING_ACCURACY = "risk_rating_accuracy"
    RECOMMENDATION_QUALITY = "recommendation_quality"
    RETRIEVAL_RELEVANCE = "retrieval_relevance"


class ChallengeResolutionStatus(str, Enum):
    UNRESOLVED = "unresolved"
    ACKNOWLEDGED_BY_ANALYST = "acknowledged_by_analyst"
    RESOLVED_WITH_EVIDENCE = "resolved_with_evidence"


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _aware_datetime(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone.")
    return value.astimezone(timezone.utc)


def _string_tuple(value: Any, name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{name} must be a sequence of strings.")
    result = tuple(value)
    if any(not isinstance(item, str) or not item.strip() for item in result):
        raise ValueError(f"{name} must contain only non-empty strings.")
    if len(set(result)) != len(result):
        raise ValueError(f"{name} values must be unique.")
    return result


def _enum(value: Any, enum_type: type[Enum], name: str):
    try:
        return value if isinstance(value, enum_type) else enum_type(value)
    except (TypeError, ValueError) as error:
        allowed = ", ".join(member.value for member in enum_type)
        raise ValueError(f"{name} must be one of: {allowed}.") from error


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def report_fingerprint(report: AgentReport) -> str:
    if not isinstance(report, AgentReport):
        raise TypeError("report must be an AgentReport.")
    return hashlib.sha256(canonical_json(report.to_dict()).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FindingAssessment:
    agent_id: str
    report_fingerprint: str
    finding_id: str
    disposition: FindingDisposition | str
    evaluation_basis: EvaluationBasis | str
    rationale: str
    evidence_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.agent_id not in _AGENT_IDS:
            raise ValueError(f"Unknown feedback agent_id {self.agent_id!r}.")
        _text(self.report_fingerprint, "report_fingerprint")
        _text(self.finding_id, "finding_id")
        _text(self.rationale, "rationale")
        object.__setattr__(
            self,
            "disposition",
            _enum(self.disposition, FindingDisposition, "disposition"),
        )
        object.__setattr__(
            self,
            "evaluation_basis",
            _enum(self.evaluation_basis, EvaluationBasis, "evaluation_basis"),
        )
        object.__setattr__(
            self, "evidence_ids", _string_tuple(self.evidence_ids, "evidence_ids")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "report_fingerprint": self.report_fingerprint,
            "finding_id": self.finding_id,
            "disposition": self.disposition.value,
            "evaluation_basis": self.evaluation_basis.value,
            "rationale": self.rationale,
            "evidence_ids": list(self.evidence_ids),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FindingAssessment":
        return cls(
            agent_id=data["agent_id"],
            report_fingerprint=data["report_fingerprint"],
            finding_id=data["finding_id"],
            disposition=data["disposition"],
            evaluation_basis=data["evaluation_basis"],
            rationale=data["rationale"],
            evidence_ids=data.get("evidence_ids", ()),
        )


@dataclass(frozen=True)
class ChallengeResolution:
    challenge_id: str
    status: ChallengeResolutionStatus | str
    rationale: str
    supporting_evidence_ids: tuple[str, ...] = ()
    target_scope: str | None = None
    target_id: str | None = None
    provenance_notes: str | None = None

    def __post_init__(self) -> None:
        _text(self.challenge_id, "challenge_id")
        object.__setattr__(
            self,
            "status",
            _enum(self.status, ChallengeResolutionStatus, "status"),
        )
        _text(self.rationale, "rationale")
        evidence_ids = _string_tuple(
            self.supporting_evidence_ids, "supporting_evidence_ids"
        )
        object.__setattr__(self, "supporting_evidence_ids", evidence_ids)
        if (
            self.status is ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE
            and not evidence_ids
        ):
            raise ValueError(
                "resolved_with_evidence requires non-empty "
                "supporting_evidence_ids."
            )
        if self.target_scope is not None:
            _text(self.target_scope, "target_scope")
        if self.target_id is not None:
            _text(self.target_id, "target_id")
        if self.provenance_notes is not None:
            _text(self.provenance_notes, "provenance_notes")

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "status": self.status.value,
            "rationale": self.rationale,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "target_scope": self.target_scope,
            "target_id": self.target_id,
            "provenance_notes": self.provenance_notes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ChallengeResolution":
        return cls(
            challenge_id=data["challenge_id"],
            status=data["status"],
            rationale=data["rationale"],
            supporting_evidence_ids=data.get("supporting_evidence_ids", ()),
            target_scope=data.get("target_scope"),
            target_id=data.get("target_id"),
            provenance_notes=data.get("provenance_notes"),
        )


@dataclass(frozen=True)
class AnalystFeedbackEvent:
    feedback_id: str
    idempotency_key: str
    decision_id: str
    analyst_id: str
    recorded_at: datetime
    action: Action | str
    rationale: str
    selected_action: str | None = None
    requested_evidence: tuple[str, ...] = ()
    finding_assessments: tuple[FindingAssessment, ...] = ()
    analyst_evidence: tuple[EvidenceItem, ...] = ()
    supersedes_feedback_id: str | None = None
    revision: int = 0
    challenge_resolutions: tuple[ChallengeResolution, ...] = ()

    def __post_init__(self) -> None:
        for name in (
            "feedback_id",
            "idempotency_key",
            "decision_id",
            "analyst_id",
            "rationale",
        ):
            _text(getattr(self, name), name)
        object.__setattr__(self, "recorded_at", _aware_datetime(
            self.recorded_at, "recorded_at"
        ))
        object.__setattr__(self, "action", _enum(self.action, Action, "action"))
        if self.selected_action is not None:
            _text(self.selected_action, "selected_action")
        if self.action in {Action.APPROVE, Action.MODIFY} and not self.selected_action:
            raise ValueError(
                "approve and modify feedback must identify the selected action."
            )
        object.__setattr__(
            self,
            "requested_evidence",
            _string_tuple(self.requested_evidence, "requested_evidence"),
        )
        assessments = tuple(self.finding_assessments)
        if not all(isinstance(item, FindingAssessment) for item in assessments):
            raise TypeError(
                "finding_assessments must contain FindingAssessment instances."
            )
        refs = {
            (item.agent_id, item.report_fingerprint, item.finding_id)
            for item in assessments
        }
        if len(refs) != len(assessments):
            raise ValueError("A finding may be assessed only once per event.")
        object.__setattr__(self, "finding_assessments", assessments)
        evidence = tuple(self.analyst_evidence)
        if not all(isinstance(item, EvidenceItem) for item in evidence):
            raise TypeError("analyst_evidence must contain EvidenceItem instances.")
        if any(item.kind is not EvidenceKind.ANALYST_SUPPLIED for item in evidence):
            raise ValueError(
                "Feedback-provided evidence must be analyst_supplied."
            )
        if len({item.evidence_id for item in evidence}) != len(evidence):
            raise ValueError("analyst_evidence IDs must be unique.")
        object.__setattr__(self, "analyst_evidence", evidence)
        if (
            isinstance(self.revision, bool)
            or not isinstance(self.revision, int)
            or self.revision < 0
        ):
            raise ValueError("revision must be a non-negative integer.")
        if self.supersedes_feedback_id is not None:
            _text(self.supersedes_feedback_id, "supersedes_feedback_id")
            if self.supersedes_feedback_id == self.feedback_id:
                raise ValueError("A feedback event cannot supersede itself.")
            if self.revision < 1:
                raise ValueError("A correction must have a positive revision.")
        elif self.revision != 0:
            raise ValueError("A non-correction event must have revision 0.")
        resolutions = tuple(self.challenge_resolutions)
        if not all(
            isinstance(item, ChallengeResolution) for item in resolutions
        ):
            raise TypeError(
                "challenge_resolutions must contain ChallengeResolution "
                "instances."
            )
        if len({item.challenge_id for item in resolutions}) != len(resolutions):
            raise ValueError(
                "A challenge may be addressed only once per feedback event."
            )
        object.__setattr__(self, "challenge_resolutions", resolutions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "feedback_id": self.feedback_id,
            "idempotency_key": self.idempotency_key,
            "decision_id": self.decision_id,
            "analyst_id": self.analyst_id,
            "recorded_at": self.recorded_at.isoformat().replace("+00:00", "Z"),
            "action": self.action.value,
            "rationale": self.rationale,
            "selected_action": self.selected_action,
            "requested_evidence": list(self.requested_evidence),
            "finding_assessments": [
                item.to_dict() for item in self.finding_assessments
            ],
            "analyst_evidence": [
                item.to_dict() for item in self.analyst_evidence
            ],
            "supersedes_feedback_id": self.supersedes_feedback_id,
            "revision": self.revision,
            "challenge_resolutions": [
                item.to_dict() for item in self.challenge_resolutions
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AnalystFeedbackEvent":
        timestamp = data["recorded_at"]
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        return cls(
            feedback_id=data["feedback_id"],
            idempotency_key=data["idempotency_key"],
            decision_id=data["decision_id"],
            analyst_id=data["analyst_id"],
            recorded_at=timestamp,
            action=data["action"],
            rationale=data["rationale"],
            selected_action=data.get("selected_action"),
            requested_evidence=data.get("requested_evidence", ()),
            finding_assessments=tuple(
                FindingAssessment.from_dict(item)
                for item in data.get("finding_assessments", ())
            ),
            analyst_evidence=tuple(
                EvidenceItem.from_dict(item)
                for item in data.get("analyst_evidence", ())
            ),
            supersedes_feedback_id=data.get("supersedes_feedback_id"),
            revision=data.get("revision", 0),
            challenge_resolutions=tuple(
                ChallengeResolution.from_dict(item)
                for item in data.get("challenge_resolutions", ())
            ),
        )

    def fingerprint_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        for key in ("feedback_id", "idempotency_key", "recorded_at", "revision"):
            payload.pop(key)
        if not payload.get("challenge_resolutions"):
            payload.pop("challenge_resolutions", None)
        return payload


@dataclass(frozen=True)
class DecisionAuditRecord:
    decision_id: str
    created_at: datetime
    context: InvestigationContext
    source_reports: tuple[AgentReport, ...]
    decision_report: AgentReport
    schema_version: str = "1"
    reliability_policy_version: str = "bounded-index-v1"

    def __post_init__(self) -> None:
        _text(self.decision_id, "decision_id")
        _text(self.schema_version, "schema_version")
        _text(self.reliability_policy_version, "reliability_policy_version")
        object.__setattr__(
            self, "created_at", _aware_datetime(self.created_at, "created_at")
        )
        if not isinstance(self.context, InvestigationContext):
            raise TypeError("context must be an InvestigationContext.")
        reports = tuple(self.source_reports)
        if not all(isinstance(item, AgentReport) for item in reports):
            raise TypeError("source_reports must contain AgentReport instances.")
        if not isinstance(self.decision_report, AgentReport):
            raise TypeError("decision_report must be an AgentReport.")
        if self.decision_report.agent_id != "decision_intelligence":
            raise ValueError("decision_report must come from decision_intelligence.")
        investigation_id = self.context.investigation_id
        if self.decision_report.investigation_id != investigation_id:
            raise ValueError("Decision report investigation_id does not match context.")
        if any(item.investigation_id != investigation_id for item in reports):
            raise ValueError("Source report investigation IDs must match context.")
        if len({item.agent_id for item in reports}) != len(reports):
            raise ValueError("At most one source report per agent is supported.")
        if any(item.agent_id == "decision_intelligence" for item in reports):
            raise ValueError("source_reports must not include decision_intelligence.")
        object.__setattr__(self, "source_reports", reports)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "created_at": self.created_at.isoformat().replace("+00:00", "Z"),
            "context": self.context.to_dict(),
            "source_reports": [item.to_dict() for item in self.source_reports],
            "decision_report": self.decision_report.to_dict(),
            "schema_version": self.schema_version,
            "reliability_policy_version": self.reliability_policy_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DecisionAuditRecord":
        created_at = data["created_at"]
        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(
                created_at.replace("Z", "+00:00")
            )
        return cls(
            decision_id=data["decision_id"],
            created_at=created_at,
            context=InvestigationContext.from_dict(data["context"]),
            source_reports=tuple(
                AgentReport.from_dict(item)
                for item in data["source_reports"]
            ),
            decision_report=AgentReport.from_dict(data["decision_report"]),
            schema_version=data.get("schema_version", "1"),
            reliability_policy_version=data.get(
                "reliability_policy_version", "bounded-index-v1"
            ),
        )


@dataclass(frozen=True)
class ReliabilityState:
    agent_id: str
    eligible_event_count: int
    outcome_sum: float
    reliability_index: float | None
    tier: Any
    basis: str
    policy_version: str
    updated_at: datetime


@dataclass(frozen=True)
class FeedbackReceipt:
    feedback_id: str
    duplicate: bool
    updated_agents: tuple[str, ...]
