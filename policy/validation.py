"""Invariant validation for immutable, organization-scoped TrustSOC policies."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from policy.models import (
    DISALLOWED_FACTUAL_EVIDENCE_KINDS,
    ELIGIBLE_FACTUAL_EVIDENCE_KINDS,
    KNOWN_THREAT_INTEL_SOURCES,
    RISK_INDEX_MAX,
    RISK_INDEX_MIN,
    SCHEMA_VERSION,
    SUPPORTED_CONTEXT_CATEGORIES,
    OrganizationPolicy,
    is_valid_identifier,
)


@dataclass(frozen=True)
class ValidationIssue:
    """Single structured policy validation finding."""

    code: str
    message: str
    field_path: str
    severity: str = "error"

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "message": self.message,
            "field_path": self.field_path,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class ValidationReport:
    """Structured result of invariant validation."""

    valid: bool
    errors: tuple[ValidationIssue, ...] = ()
    warnings: tuple[ValidationIssue, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": [item.to_dict() for item in self.errors],
            "warnings": [item.to_dict() for item in self.warnings],
        }


class PolicyValidationError(ValueError):
    """Raised when an organization policy violates one or more mandatory invariants."""

    def __init__(self, errors: tuple[ValidationIssue, ...] | list[ValidationIssue]):
        self.errors = tuple(errors)
        summary = "; ".join(f"{item.code} ({item.field_path}): {item.message}" for item in self.errors)
        super().__init__(summary or "Policy failed invariant validation.")


def validate_policy(policy: OrganizationPolicy) -> ValidationReport:
    """Validate an OrganizationPolicy against all non-weakening TrustSOC invariants."""
    if not isinstance(policy, OrganizationPolicy):
        raise TypeError("policy must be an OrganizationPolicy instance.")

    errors: list[ValidationIssue] = []
    warnings: list[ValidationIssue] = []

    def add_error(code: str, message: str, field_path: str) -> None:
        errors.append(
            ValidationIssue(
                code=code,
                message=message,
                field_path=field_path,
                severity="error",
            )
        )

    # 1. Identity, schema, versioning, and integrity hash
    if not is_valid_identifier(policy.policy_id):
        add_error(
            "INVALID_POLICY_ID",
            "policy_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$.",
            "policy_id",
        )
    if not is_valid_identifier(policy.organization_id):
        add_error(
            "INVALID_ORGANIZATION_ID",
            "organization_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$.",
            "organization_id",
        )
    if policy.version < 1:
        add_error(
            "INVALID_POLICY_VERSION",
            "version must be >= 1.",
            "version",
        )
    if policy.schema_version != SCHEMA_VERSION:
        add_error(
            "UNSUPPORTED_SCHEMA_VERSION",
            f"schema_version must equal {SCHEMA_VERSION}.",
            "schema_version",
        )
    if policy.supersedes_policy_version is not None:
        if policy.supersedes_policy_version < 1 or policy.supersedes_policy_version >= policy.version:
            add_error(
                "INVALID_SUPERCEDED_VERSION",
                "supersedes_policy_version must be >= 1 and strictly less than version.",
                "supersedes_policy_version",
            )
    if not policy.verify_content_hash():
        add_error(
            "CONTENT_HASH_MISMATCH",
            "content_hash does not match canonical SHA-256 policy digest.",
            "content_hash",
        )

    # 2. Evidence non-weakening invariants
    if policy.evidence.min_independent_sources < 1:
        add_error(
            "INVALID_MIN_INDEPENDENT_SOURCES",
            "min_independent_sources must be >= 1.",
            "evidence.min_independent_sources",
        )

    seen_categories: set[str] = set()
    for raw_cat in policy.evidence.required_context_categories:
        normalized_cat = raw_cat.lower()
        if normalized_cat not in SUPPORTED_CONTEXT_CATEGORIES:
            add_error(
                "UNSUPPORTED_CONTEXT_CATEGORY",
                f"Unsupported context category {raw_cat!r}.",
                "evidence.required_context_categories",
            )
        elif normalized_cat in seen_categories:
            add_error(
                "DUPLICATE_CONTEXT_CATEGORY",
                f"Duplicate context category {raw_cat!r} in required_context_categories.",
                "evidence.required_context_categories",
            )
        seen_categories.add(normalized_cat)

    if not policy.evidence.require_sufficiency_evaluation:
        add_error(
            "SUFFICIENCY_EVALUATION_DISABLED",
            "Policies cannot disable Phase 3A evidence sufficiency evaluation.",
            "evidence.require_sufficiency_evaluation",
        )

    if not policy.evidence.allowed_evidence_kinds:
        add_error(
            "EMPTY_ALLOWED_EVIDENCE_KINDS",
            "allowed_evidence_kinds must contain at least one eligible factual evidence kind.",
            "evidence.allowed_evidence_kinds",
        )
    else:
        for raw_kind in policy.evidence.allowed_evidence_kinds:
            kind = raw_kind.lower()
            if kind in DISALLOWED_FACTUAL_EVIDENCE_KINDS:
                add_error(
                    "DISALLOWED_FACTUAL_EVIDENCE_KIND",
                    f"Evidence kind {kind!r} cannot be permitted as factual evidence.",
                    "evidence.allowed_evidence_kinds",
                )
            elif kind not in ELIGIBLE_FACTUAL_EVIDENCE_KINDS:
                add_error(
                    "UNKNOWN_EVIDENCE_KIND",
                    f"Unknown evidence kind {raw_kind!r}.",
                    "evidence.allowed_evidence_kinds",
                )

    if policy.evidence.promote_candidate_findings:
        add_error(
            "CANDIDATE_PROMOTION_FORBIDDEN",
            "Policies cannot promote candidate findings into verified factual findings.",
            "evidence.promote_candidate_findings",
        )

    # 3. Challenge non-weakening invariants
    if not policy.challenges.enable_material_challenges:
        add_error(
            "MATERIAL_CHALLENGES_DISABLED",
            "Policies cannot disable material challenges.",
            "challenges.enable_material_challenges",
        )
    if policy.challenges.allow_approval_with_unresolved_material_challenges:
        add_error(
            "UNRESOLVED_CHALLENGE_APPROVAL_FORBIDDEN",
            "Policies cannot allow approval when unresolved material challenges remain.",
            "challenges.allow_approval_with_unresolved_material_challenges",
        )
    if policy.challenges.min_resolution_evidence_items < 1:
        add_error(
            "INVALID_MIN_RESOLUTION_EVIDENCE_ITEMS",
            "min_resolution_evidence_items must be >= 1.",
            "challenges.min_resolution_evidence_items",
        )
    if policy.challenges.min_independent_resolution_sources < 1:
        add_error(
            "INVALID_MIN_RESOLUTION_SOURCES",
            "min_independent_resolution_sources must be >= 1.",
            "challenges.min_independent_resolution_sources",
        )
    if not policy.challenges.allowed_resolution_evidence_kinds:
        add_error(
            "EMPTY_ALLOWED_RESOLUTION_EVIDENCE_KINDS",
            "allowed_resolution_evidence_kinds must contain at least one eligible factual kind.",
            "challenges.allowed_resolution_evidence_kinds",
        )
    else:
        for raw_kind in policy.challenges.allowed_resolution_evidence_kinds:
            kind = raw_kind.lower()
            if kind in DISALLOWED_FACTUAL_EVIDENCE_KINDS:
                add_error(
                    "DISALLOWED_RESOLUTION_EVIDENCE_KIND",
                    f"Evidence kind {kind!r} cannot be used to resolve material challenges.",
                    "challenges.allowed_resolution_evidence_kinds",
                )
            elif kind not in ELIGIBLE_FACTUAL_EVIDENCE_KINDS:
                add_error(
                    "UNKNOWN_RESOLUTION_EVIDENCE_KIND",
                    f"Unknown resolution evidence kind {raw_kind!r}.",
                    "challenges.allowed_resolution_evidence_kinds",
                )

    # 4. Risk priority bands (must stay within 1–125 and cover the full index exhaustively)
    bands = policy.risk.priority_bands
    defined_priorities: set[str] = set()
    if not bands:
        add_error(
            "EMPTY_PRIORITY_BANDS",
            "priority_bands must define at least one priority tier covering 1–125.",
            "risk.priority_bands",
        )
    else:
        prev_bound: int | None = None
        seen_labels: set[str] = set()
        for band in bands:
            if band.upper_bound < RISK_INDEX_MIN or band.upper_bound > RISK_INDEX_MAX:
                add_error(
                    "PRIORITY_BAND_OUT_OF_RANGE",
                    f"PriorityBand upper_bound {band.upper_bound} must be within {RISK_INDEX_MIN}–{RISK_INDEX_MAX}.",
                    "risk.priority_bands",
                )
            if prev_bound is not None and band.upper_bound <= prev_bound:
                add_error(
                    "NON_ASCENDING_PRIORITY_BANDS",
                    f"PriorityBand upper_bound {band.upper_bound} must be strictly greater than {prev_bound}.",
                    "risk.priority_bands",
                )
            if band.priority in seen_labels:
                add_error(
                    "DUPLICATE_PRIORITY_LABEL",
                    f"Duplicate priority band label {band.priority!r}.",
                    "risk.priority_bands",
                )
            seen_labels.add(band.priority)
            defined_priorities.add(band.priority)
            prev_bound = band.upper_bound

        if bands[-1].upper_bound != RISK_INDEX_MAX:
            add_error(
                "INCOMPLETE_RISK_INDEX_COVERAGE",
                f"Highest PriorityBand upper_bound must equal {RISK_INDEX_MAX} (got {bands[-1].upper_bound}).",
                "risk.priority_bands",
            )

    seen_escalation: set[str] = set()
    for priority in policy.risk.escalation_priorities:
        if priority in seen_escalation:
            add_error(
                "DUPLICATE_ESCALATION_PRIORITY",
                f"Duplicate escalation priority {priority!r}.",
                "risk.escalation_priorities",
            )
        seen_escalation.add(priority)
        if defined_priorities and priority not in defined_priorities:
            add_error(
                "UNKNOWN_ESCALATION_PRIORITY",
                f"Escalation priority {priority!r} is not defined in priority_bands.",
                "risk.escalation_priorities",
            )

    # 5. Review SLA bounds
    if policy.review.due_hours < 1:
        add_error(
            "INVALID_REVIEW_DUE_HOURS",
            "due_hours must be >= 1.",
            "review.due_hours",
        )
    if policy.review.expiry_hours < 1:
        add_error(
            "INVALID_REVIEW_EXPIRY_HOURS",
            "expiry_hours must be >= 1.",
            "review.expiry_hours",
        )
    if policy.review.expiring_notice_hours < 1:
        add_error(
            "INVALID_REVIEW_EXPIRING_NOTICE_HOURS",
            "expiring_notice_hours must be >= 1.",
            "review.expiring_notice_hours",
        )
    if policy.review.expiry_hours <= policy.review.due_hours:
        add_error(
            "INVALID_REVIEW_SLA_ORDER",
            "expiry_hours must be strictly greater than due_hours.",
            "review.expiry_hours",
        )
    if policy.review.expiring_notice_hours >= policy.review.expiry_hours:
        add_error(
            "INVALID_REVIEW_EXPIRING_NOTICE",
            "expiring_notice_hours must be strictly less than expiry_hours.",
            "review.expiring_notice_hours",
        )

    # 6. Threat-intelligence sources (non-factual references only, known sources only)
    seen_sources: set[str] = set()
    for source in policy.threat_intel.sources:
        if source.source_id not in KNOWN_THREAT_INTEL_SOURCES:
            add_error(
                "UNKNOWN_THREAT_INTEL_SOURCE",
                f"Unknown threat-intelligence source {source.source_id!r}.",
                "threat_intel.sources",
            )
        elif source.source_id in seen_sources:
            add_error(
                "DUPLICATE_THREAT_INTEL_SOURCE",
                f"Duplicate threat-intelligence source {source.source_id!r}.",
                "threat_intel.sources",
            )
        seen_sources.add(source.source_id)

        if source.treat_as_factual_evidence:
            add_error(
                "THREAT_INTEL_AS_FACTUAL_FORBIDDEN",
                f"Threat-intelligence source {source.source_id!r} cannot be treated as factual evidence.",
                "threat_intel.sources",
            )

    # 7. Retention invariants
    if policy.retention.decision_retention_days < 1:
        add_error(
            "INVALID_DECISION_RETENTION_DAYS",
            "decision_retention_days must be >= 1.",
            "retention.decision_retention_days",
        )
    if policy.retention.audit_retention_days < 1:
        add_error(
            "INVALID_AUDIT_RETENTION_DAYS",
            "audit_retention_days must be >= 1.",
            "retention.audit_retention_days",
        )
    if policy.retention.audit_retention_days < policy.retention.decision_retention_days:
        add_error(
            "AUDIT_RETENTION_SHORTER_THAN_DECISION",
            "audit_retention_days must be greater than or equal to decision_retention_days.",
            "retention.audit_retention_days",
        )

    return ValidationReport(
        valid=len(errors) == 0,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def validate_policy_payload(
    data: Mapping[str, Any],
    *,
    require_content_hash: bool = False,
) -> tuple[OrganizationPolicy | None, ValidationReport]:
    """Parse and validate a raw policy dictionary into structured ValidationIssues."""
    if not isinstance(data, Mapping):
        return (
            None,
            ValidationReport(
                valid=False,
                errors=(
                    ValidationIssue(
                        code="INVALID_POLICY_PAYLOAD",
                        message="Policy payload must be a mapping.",
                        field_path="$",
                    ),
                ),
            ),
        )

    pre_errors: list[ValidationIssue] = []
    if require_content_hash and not (
        isinstance(data.get("content_hash"), str) and data["content_hash"].strip()
    ):
        pre_errors.append(
            ValidationIssue(
                code="MISSING_CONTENT_HASH",
                message="content_hash is required when verifying persisted or signed policy payloads.",
                field_path="content_hash",
            )
        )

    try:
        policy = OrganizationPolicy.from_dict(data)
    except KeyError as error:
        missing_key = str(error.args[0]) if error.args else "unknown"
        pre_errors.append(
            ValidationIssue(
                code="MISSING_REQUIRED_FIELD",
                message=f"Missing required policy field {missing_key!r}.",
                field_path=missing_key,
            )
        )
        return None, ValidationReport(valid=False, errors=tuple(pre_errors))
    except (TypeError, ValueError) as error:
        pre_errors.append(
            ValidationIssue(
                code="INVALID_POLICY_PAYLOAD",
                message=str(error),
                field_path="$",
            )
        )
        return None, ValidationReport(valid=False, errors=tuple(pre_errors))

    report = validate_policy(policy)
    if not pre_errors:
        return policy, report

    combined_errors = tuple(pre_errors) + report.errors
    return policy, ValidationReport(
        valid=False,
        errors=combined_errors,
        warnings=report.warnings,
    )


def require_valid_policy(
    policy_or_payload: OrganizationPolicy | Mapping[str, Any],
    *,
    require_content_hash: bool = False,
) -> OrganizationPolicy:
    """Return a validated OrganizationPolicy or raise PolicyValidationError."""
    if isinstance(policy_or_payload, OrganizationPolicy):
        report = validate_policy(policy_or_payload)
        if not report.valid:
            raise PolicyValidationError(report.errors)
        return policy_or_payload

    if isinstance(policy_or_payload, Mapping):
        policy, report = validate_policy_payload(
            policy_or_payload,
            require_content_hash=require_content_hash,
        )
        if not report.valid or policy is None:
            raise PolicyValidationError(report.errors)
        return policy

    raise PolicyValidationError(
        [
            ValidationIssue(
                code="INVALID_POLICY_PAYLOAD",
                message="Expected OrganizationPolicy or mapping payload.",
                field_path="$",
            )
        ]
    )
