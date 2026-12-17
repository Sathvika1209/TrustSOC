"""Semantic conflict and operational warning detection for TrustSOC organization policies."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from policy.models import (
    DEFAULT_ORG_ID,
    RISK_INDEX_MAX,
    OrganizationPolicy,
    PolicyStatus,
)
from policy.validation import ValidationReport, validate_policy


@dataclass(frozen=True)
class PolicyConflict:
    """Detected contradiction or operational warning within a policy configuration."""

    code: str
    message: str
    fields: tuple[str, ...]
    severity: str = "conflict"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "fields": list(self.fields),
            "severity": self.severity,
        }


@dataclass(frozen=True)
class ConflictReport:
    """Aggregated conflict and warning report for an OrganizationPolicy."""

    has_conflicts: bool
    conflicts: tuple[PolicyConflict, ...] = ()
    warnings: tuple[PolicyConflict, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "has_conflicts": self.has_conflicts,
            "conflicts": [item.to_dict() for item in self.conflicts],
            "warnings": [item.to_dict() for item in self.warnings],
        }


@dataclass(frozen=True)
class PolicyEvaluationReport:
    """Combined invariant validation + conflict detection assessment."""

    valid: bool
    validation: ValidationReport
    conflicts: ConflictReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "validation": self.validation.to_dict(),
            "conflicts": self.conflicts.to_dict(),
        }


class PolicyConflictError(ValueError):
    """Raised when an organization policy contains unresolved configuration conflicts."""

    def __init__(self, conflicts: tuple[PolicyConflict, ...] | list[PolicyConflict]):
        self.conflicts = tuple(conflicts)
        summary = "; ".join(f"{item.code}: {item.message}" for item in self.conflicts)
        super().__init__(summary or "Policy configuration contains conflicts.")


def detect_policy_conflicts(policy: OrganizationPolicy) -> ConflictReport:
    """Detect semantically incompatible rules and operational warnings inside a policy."""
    if not isinstance(policy, OrganizationPolicy):
        raise TypeError("policy must be an OrganizationPolicy instance.")

    conflicts: list[PolicyConflict] = []
    warnings: list[PolicyConflict] = []

    def add_conflict(code: str, message: str, *fields: str) -> None:
        conflicts.append(
            PolicyConflict(
                code=code,
                message=message,
                fields=tuple(fields),
                severity="conflict",
            )
        )

    def add_warning(code: str, message: str, *fields: str) -> None:
        warnings.append(
            PolicyConflict(
                code=code,
                message=message,
                fields=tuple(fields),
                severity="warning",
            )
        )

    # 1. Review SLA ordering conflicts
    if policy.review.expiry_hours <= policy.review.due_hours:
        add_conflict(
            "REVIEW_EXPIRY_NOT_AFTER_DUE",
            (
                f"review.expiry_hours ({policy.review.expiry_hours}) must exceed "
                f"review.due_hours ({policy.review.due_hours}) so overdue reviews can expire normally."
            ),
            "review.due_hours",
            "review.expiry_hours",
        )

    if policy.review.expiring_notice_hours >= policy.review.expiry_hours:
        add_conflict(
            "EXPIRING_NOTICE_EXCEEDS_EXPIRY",
            (
                f"review.expiring_notice_hours ({policy.review.expiring_notice_hours}) must be less than "
                f"review.expiry_hours ({policy.review.expiry_hours})."
            ),
            "review.expiring_notice_hours",
            "review.expiry_hours",
        )

    # 2. Human review approval vs trigger consistency
    has_triggers = bool(
        policy.review.high_impact_actions or policy.review.mandatory_review_conditions
    )
    if policy.review.require_human_approval and not has_triggers:
        add_conflict(
            "APPROVAL_REQUIRED_WITH_NO_TRIGGERS",
            "require_human_approval is enabled, but both high_impact_actions and mandatory_review_conditions are empty.",
            "review.require_human_approval",
            "review.high_impact_actions",
            "review.mandatory_review_conditions",
        )
    elif not policy.review.require_human_approval and has_triggers:
        add_conflict(
            "HIGH_IMPACT_ACTIONS_WITHOUT_APPROVAL",
            "High-impact actions or mandatory review conditions are configured while require_human_approval is disabled.",
            "review.require_human_approval",
            "review.high_impact_actions",
            "review.mandatory_review_conditions",
        )

    # 3. Context requirements vs sufficiency evaluation
    if policy.evidence.required_context_categories and not policy.evidence.require_sufficiency_evaluation:
        add_conflict(
            "REQUIRED_CONTEXT_WITHOUT_SUFFICIENCY",
            "required_context_categories are configured while require_sufficiency_evaluation is disabled.",
            "evidence.required_context_categories",
            "evidence.require_sufficiency_evaluation",
        )

    # 4. Challenge source/item threshold consistency
    if (
        policy.challenges.min_independent_resolution_sources
        > policy.challenges.min_resolution_evidence_items
    ):
        add_conflict(
            "CHALLENGE_SOURCES_EXCEED_ITEMS",
            (
                f"min_independent_resolution_sources ({policy.challenges.min_independent_resolution_sources}) "
                f"cannot exceed min_resolution_evidence_items ({policy.challenges.min_resolution_evidence_items})."
            ),
            "challenges.min_independent_resolution_sources",
            "challenges.min_resolution_evidence_items",
        )

    # 5. Retention hierarchy
    if policy.retention.audit_retention_days < policy.retention.decision_retention_days:
        add_conflict(
            "RETENTION_AUDIT_SHORTER_THAN_DECISION",
            (
                f"audit_retention_days ({policy.retention.audit_retention_days}) cannot be shorter than "
                f"decision_retention_days ({policy.retention.decision_retention_days})."
            ),
            "retention.decision_retention_days",
            "retention.audit_retention_days",
        )

    # 6. Threat-intelligence duplicate / conflicting definitions
    seen_sources: dict[str, tuple[bool, bool]] = {}
    conflicted_sources: set[str] = set()
    duplicated_sources: set[str] = set()
    for src in policy.threat_intel.sources:
        sig = (src.enabled, src.treat_as_factual_evidence)
        if src.source_id in seen_sources:
            if seen_sources[src.source_id] != sig:
                conflicted_sources.add(src.source_id)
            else:
                duplicated_sources.add(src.source_id)
        else:
            seen_sources[src.source_id] = sig

    if conflicted_sources:
        add_conflict(
            "CONFLICTING_THREAT_INTEL_SOURCES",
            f"Conflicting configurations found for threat-intelligence source(s): {', '.join(sorted(conflicted_sources))}.",
            "threat_intel.sources",
        )
    elif duplicated_sources:
        add_conflict(
            "DUPLICATE_THREAT_INTEL_SOURCES",
            f"Duplicate entries found for threat-intelligence source(s): {', '.join(sorted(duplicated_sources))}.",
            "threat_intel.sources",
        )

    # 7. Risk priority band continuity & escalation alignment
    bands = policy.risk.priority_bands
    if bands:
        prev_bound: int | None = None
        band_labels: set[str] = set()
        duplicate_labels: set[str] = set()
        overlapping = False
        for band in bands:
            if prev_bound is not None and band.upper_bound <= prev_bound:
                overlapping = True
            if band.priority in band_labels:
                duplicate_labels.add(band.priority)
            band_labels.add(band.priority)
            prev_bound = band.upper_bound

        if overlapping:
            add_conflict(
                "OVERLAPPING_OR_UNORDERED_PRIORITY_BANDS",
                "Priority bands overlap or are not strictly ascending.",
                "risk.priority_bands",
            )
        if duplicate_labels:
            add_conflict(
                "DUPLICATE_PRIORITY_BAND_LABEL",
                f"Duplicate priority band label(s): {', '.join(sorted(duplicate_labels))}.",
                "risk.priority_bands",
            )
        if bands[-1].upper_bound != RISK_INDEX_MAX:
            add_conflict(
                "INCOMPLETE_PRIORITY_BAND_COVERAGE",
                f"Priority bands end at {bands[-1].upper_bound} instead of {RISK_INDEX_MAX}, leaving upper risk scores unmapped.",
                "risk.priority_bands",
            )
        missing_escalation = [
            p for p in policy.risk.escalation_priorities if p not in band_labels
        ]
        if missing_escalation:
            add_conflict(
                "ESCALATION_PRIORITY_UNDEFINED",
                f"Escalation priority label(s) not present in priority_bands: {', '.join(missing_escalation)}.",
                "risk.escalation_priorities",
                "risk.priority_bands",
            )

    # Operational warnings (advisory, non-blocking)
    if not any(src.enabled for src in policy.threat_intel.sources):
        add_warning(
            "ALL_THREAT_INTEL_SOURCES_DISABLED",
            "All threat-intelligence corpora are disabled; Threat Intelligence retrieval will yield no reference enrichment.",
            "threat_intel.sources",
        )

    if policy.retention.audit_hold and (
        policy.retention.decision_retention_days < 365
        or policy.retention.audit_retention_days < 730
    ):
        add_warning(
            "SHORT_RETENTION_UNDER_AUDIT_HOLD",
            "audit_hold is active while retention days are below standard defaults (365d decision / 730d audit).",
            "retention.audit_hold",
            "retention.decision_retention_days",
            "retention.audit_retention_days",
        )

    if policy.organization_id == DEFAULT_ORG_ID and policy.status != PolicyStatus.ACTIVE:
        add_warning(
            "INACTIVE_DEFAULT_ORG_POLICY",
            f"Policy for {DEFAULT_ORG_ID!r} has status {policy.status.value!r} instead of 'active'.",
            "organization_id",
            "status",
        )

    if policy.evidence.min_independent_sources > 2:
        add_warning(
            "STRICT_INDEPENDENT_SOURCE_THRESHOLD",
            f"min_independent_sources={policy.evidence.min_independent_sources} may classify single- or dual-source alerts as insufficient.",
            "evidence.min_independent_sources",
        )

    if not policy.risk.escalation_priorities:
        add_warning(
            "EMPTY_ESCALATION_PRIORITIES",
            "escalation_priorities is empty; priority-based human-review escalation is disabled.",
            "risk.escalation_priorities",
        )

    return ConflictReport(
        has_conflicts=len(conflicts) > 0,
        conflicts=tuple(conflicts),
        warnings=tuple(warnings),
    )


def evaluate_policy(policy: OrganizationPolicy) -> PolicyEvaluationReport:
    """Run invariant validation and semantic conflict detection on a policy."""
    validation_report = validate_policy(policy)
    conflict_report = detect_policy_conflicts(policy)
    return PolicyEvaluationReport(
        valid=validation_report.valid and not conflict_report.has_conflicts,
        validation=validation_report,
        conflicts=conflict_report,
    )
