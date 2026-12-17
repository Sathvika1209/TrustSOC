"""Immutable, organization-scoped domain models and deterministic serialization for TrustSOC policies."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any

from decision.contracts import EvidenceKind


SCHEMA_VERSION = 1
DEFAULT_ORG_ID = "default-org"
DEFAULT_POLICY_ID = "policy-default-v1"
DEFAULT_POLICY_CREATED_BY = "system"
DEFAULT_POLICY_TIMESTAMP = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)

RISK_INDEX_MIN = 1
RISK_INDEX_MAX = 125

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Verbatim defaults matching existing TrustSOC runtime modules:
# - agents/risk_assessment.py (_PRIORITY_BANDS) and agents/decision_intelligence.py (_PRIORITY_BANDS)
DEFAULT_PRIORITY_BANDS_SPEC: tuple[tuple[int, str], ...] = (
    (19, "low"),
    (49, "moderate"),
    (79, "high"),
    (125, "critical"),
)

# - feedback/reviews.py (DEFAULT_HIGH_IMPACT_ACTIONS)
DEFAULT_HIGH_IMPACT_ACTIONS: tuple[str, ...] = (
    "block_network",
    "contain_host",
    "disable_account",
    "human_review_high_priority",
    "isolate_host",
)

# - feedback/reviews.py (ReviewService.__init__) and api/main.py (review_settings)
DEFAULT_REVIEW_DUE_HOURS = 24
DEFAULT_REVIEW_EXPIRY_HOURS = 72
DEFAULT_REVIEW_EXPIRING_NOTICE_HOURS = 24

# - scripts/demo_threat_intel.py (inspect_alert_evidence) and feedback/service.py (_RESOLUTION_ALLOWED_CATEGORIES)
SUPPORTED_CONTEXT_CATEGORIES: frozenset[str] = frozenset({
    "network_flow",
    "endpoint_telemetry",
    "identity_telemetry",
    "asset_and_vulnerability_context",
    "security_event_context",
})

# - agents/decision_intelligence.py (_ELIGIBLE_EVIDENCE_KINDS) & decision/contracts.py
ELIGIBLE_FACTUAL_EVIDENCE_KINDS: frozenset[str] = frozenset({
    EvidenceKind.OBSERVED.value,
    EvidenceKind.ANALYST_SUPPLIED.value,
})
DISALLOWED_FACTUAL_EVIDENCE_KINDS: frozenset[str] = frozenset({
    EvidenceKind.RETRIEVED_REFERENCE.value,
    EvidenceKind.INFERRED.value,
})

DEFAULT_MANDATORY_REVIEW_CONDITIONS: tuple[str, ...] = (
    "low_confidence",
    "insufficient_evidence",
    "unassessed_confidence",
    "unresolved_conflicts",
    "context_gaps",
    "high_or_critical_priority",
    "high_impact_action",
    "unresolved_material_challenges",
)

KNOWN_THREAT_INTEL_SOURCES: frozenset[str] = frozenset({
    "mitre_attack",
    "nvd_cve",
})


class PolicyStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    ARCHIVED = "archived"


class ThreatIntelSourceId(str, Enum):
    MITRE_ATTACK = "mitre_attack"
    NVD_CVE = "nvd_cve"


def canonical_policy_json(value: Any) -> str:
    """Serialize normalized policy values deterministically for SHA-256 hashing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def parse_aware_datetime(value: Any, field_name: str) -> datetime:
    """Parse an ISO-8601 string or aware datetime into canonical UTC."""
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp.")
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as error:
            raise ValueError(f"{field_name} is not a valid ISO-8601 timestamp.") from error
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise TypeError(f"{field_name} must be a timezone-aware datetime or ISO-8601 string.")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must include timezone information.")
    return parsed.astimezone(timezone.utc)


def format_utc_timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def is_valid_identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(_IDENTIFIER_PATTERN.fullmatch(value.strip()))


def _require_non_bool_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an integer.")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{field_name} must be a boolean.")
    return value


def _require_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _normalized_string_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{field_name} must be a sequence of strings.")
    result: list[str] = []
    for item in value:
        result.append(_require_text(item, field_name))
    return tuple(result)


@dataclass(frozen=True)
class PriorityBand:
    """Single upper-bounded priority tier within TrustSOC's 1–125 ordinal index."""

    upper_bound: int
    priority: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "upper_bound",
            _require_non_bool_int(self.upper_bound, "priority_band.upper_bound"),
        )
        object.__setattr__(
            self,
            "priority",
            _require_text(self.priority, "priority_band.priority").lower(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "upper_bound": self.upper_bound,
            "priority": self.priority,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PriorityBand":
        if not isinstance(data, Mapping):
            raise TypeError("PriorityBand entry must be a mapping.")
        return cls(
            upper_bound=data["upper_bound"],
            priority=data["priority"],
        )


DEFAULT_PRIORITY_BANDS: tuple[PriorityBand, ...] = tuple(
    PriorityBand(upper_bound=bound, priority=label)
    for bound, label in DEFAULT_PRIORITY_BANDS_SPEC
)


@dataclass(frozen=True)
class EvidenceRequirements:
    """Organization-scoped rules specifying minimum required evidence (cannot weaken invariants)."""

    min_independent_sources: int = 1
    required_context_categories: tuple[str, ...] = ()
    require_sufficiency_evaluation: bool = True
    allowed_evidence_kinds: tuple[str, ...] = (
        EvidenceKind.OBSERVED.value,
        EvidenceKind.ANALYST_SUPPLIED.value,
    )
    promote_candidate_findings: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "min_independent_sources",
            _require_non_bool_int(self.min_independent_sources, "min_independent_sources"),
        )
        object.__setattr__(
            self,
            "required_context_categories",
            _normalized_string_tuple(
                self.required_context_categories, "required_context_categories"
            ),
        )
        object.__setattr__(
            self,
            "require_sufficiency_evaluation",
            _require_bool(
                self.require_sufficiency_evaluation, "require_sufficiency_evaluation"
            ),
        )
        object.__setattr__(
            self,
            "allowed_evidence_kinds",
            _normalized_string_tuple(
                self.allowed_evidence_kinds, "allowed_evidence_kinds"
            ),
        )
        object.__setattr__(
            self,
            "promote_candidate_findings",
            _require_bool(self.promote_candidate_findings, "promote_candidate_findings"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "min_independent_sources": self.min_independent_sources,
            "required_context_categories": list(self.required_context_categories),
            "require_sufficiency_evaluation": self.require_sufficiency_evaluation,
            "allowed_evidence_kinds": list(self.allowed_evidence_kinds),
            "promote_candidate_findings": self.promote_candidate_findings,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceRequirements":
        if not isinstance(data, Mapping):
            raise TypeError("evidence section must be a mapping.")
        return cls(
            min_independent_sources=data.get("min_independent_sources", 1),
            required_context_categories=tuple(
                data.get("required_context_categories", ())
            ),
            require_sufficiency_evaluation=data.get(
                "require_sufficiency_evaluation", True
            ),
            allowed_evidence_kinds=tuple(
                data.get(
                    "allowed_evidence_kinds",
                    (
                        EvidenceKind.OBSERVED.value,
                        EvidenceKind.ANALYST_SUPPLIED.value,
                    ),
                )
            ),
            promote_candidate_findings=data.get("promote_candidate_findings", False),
        )


@dataclass(frozen=True)
class RiskConfiguration:
    """Ordinal priority bands and escalation priority levels within 1–125."""

    priority_bands: tuple[PriorityBand, ...] = DEFAULT_PRIORITY_BANDS
    escalation_priorities: tuple[str, ...] = ("high", "critical")

    def __post_init__(self) -> None:
        if isinstance(self.priority_bands, (str, bytes)) or not isinstance(
            self.priority_bands, Sequence
        ):
            raise TypeError("priority_bands must be a sequence of PriorityBand.")
        bands = tuple(self.priority_bands)
        if not all(isinstance(band, PriorityBand) for band in bands):
            raise TypeError("priority_bands must contain PriorityBand instances.")
        object.__setattr__(self, "priority_bands", bands)
        object.__setattr__(
            self,
            "escalation_priorities",
            tuple(
                item.lower()
                for item in _normalized_string_tuple(
                    self.escalation_priorities, "escalation_priorities"
                )
            ),
        )

    def priority_for(self, risk_index: int) -> str:
        """Map an ordinal risk index (1-125) to the configured priority label."""
        if isinstance(risk_index, bool) or not isinstance(risk_index, int):
            raise TypeError("risk_index must be an integer.")
        if risk_index < RISK_INDEX_MIN or risk_index > RISK_INDEX_MAX:
            raise ValueError(
                f"risk_index must be between {RISK_INDEX_MIN} and {RISK_INDEX_MAX}."
            )
        for band in self.priority_bands:
            if risk_index <= band.upper_bound:
                return band.priority
        raise ValueError(
            f"risk_index {risk_index} is not covered by configured priority_bands."
        )

    def priority_band_ranges(self) -> dict[str, list[int]]:
        """Return contiguous [lower, upper] inclusive ranges for each priority tier."""
        ranges: dict[str, list[int]] = {}
        lower = RISK_INDEX_MIN
        for band in self.priority_bands:
            ranges[band.priority] = [lower, band.upper_bound]
            lower = band.upper_bound + 1
        return ranges

    def to_dict(self) -> dict[str, Any]:
        return {
            "priority_bands": [band.to_dict() for band in self.priority_bands],
            "escalation_priorities": list(self.escalation_priorities),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RiskConfiguration":
        if not isinstance(data, Mapping):
            raise TypeError("risk section must be a mapping.")
        raw_bands = data.get("priority_bands")
        if raw_bands is None:
            bands = DEFAULT_PRIORITY_BANDS
        else:
            if isinstance(raw_bands, (str, bytes)) or not isinstance(raw_bands, Sequence):
                raise TypeError("priority_bands must be a sequence.")
            bands = tuple(PriorityBand.from_dict(item) for item in raw_bands)
        return cls(
            priority_bands=bands,
            escalation_priorities=tuple(
                data.get("escalation_priorities", ("high", "critical"))
            ),
        )


@dataclass(frozen=True)
class HumanReviewConfiguration:
    """Human review triggers, approval gates, and SLA durations."""

    high_impact_actions: tuple[str, ...] = DEFAULT_HIGH_IMPACT_ACTIONS
    mandatory_review_conditions: tuple[str, ...] = DEFAULT_MANDATORY_REVIEW_CONDITIONS
    require_human_approval: bool = True
    due_hours: int = DEFAULT_REVIEW_DUE_HOURS
    expiry_hours: int = DEFAULT_REVIEW_EXPIRY_HOURS
    expiring_notice_hours: int = DEFAULT_REVIEW_EXPIRING_NOTICE_HOURS

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "high_impact_actions",
            _normalized_string_tuple(self.high_impact_actions, "high_impact_actions"),
        )
        object.__setattr__(
            self,
            "mandatory_review_conditions",
            _normalized_string_tuple(
                self.mandatory_review_conditions, "mandatory_review_conditions"
            ),
        )
        object.__setattr__(
            self,
            "require_human_approval",
            _require_bool(self.require_human_approval, "require_human_approval"),
        )
        object.__setattr__(
            self, "due_hours", _require_non_bool_int(self.due_hours, "due_hours")
        )
        object.__setattr__(
            self, "expiry_hours", _require_non_bool_int(self.expiry_hours, "expiry_hours")
        )
        object.__setattr__(
            self,
            "expiring_notice_hours",
            _require_non_bool_int(self.expiring_notice_hours, "expiring_notice_hours"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "high_impact_actions": list(self.high_impact_actions),
            "mandatory_review_conditions": list(self.mandatory_review_conditions),
            "require_human_approval": self.require_human_approval,
            "due_hours": self.due_hours,
            "expiry_hours": self.expiry_hours,
            "expiring_notice_hours": self.expiring_notice_hours,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "HumanReviewConfiguration":
        if not isinstance(data, Mapping):
            raise TypeError("review section must be a mapping.")
        return cls(
            high_impact_actions=tuple(
                data.get("high_impact_actions", DEFAULT_HIGH_IMPACT_ACTIONS)
            ),
            mandatory_review_conditions=tuple(
                data.get(
                    "mandatory_review_conditions",
                    DEFAULT_MANDATORY_REVIEW_CONDITIONS,
                )
            ),
            require_human_approval=data.get("require_human_approval", True),
            due_hours=data.get("due_hours", DEFAULT_REVIEW_DUE_HOURS),
            expiry_hours=data.get("expiry_hours", DEFAULT_REVIEW_EXPIRY_HOURS),
            expiring_notice_hours=data.get(
                "expiring_notice_hours", DEFAULT_REVIEW_EXPIRING_NOTICE_HOURS
            ),
        )


@dataclass(frozen=True)
class ChallengeRequirements:
    """Challenge-evaluation and resolution evidence minimums (non-weakening only)."""

    enable_material_challenges: bool = True
    allow_approval_with_unresolved_material_challenges: bool = False
    min_resolution_evidence_items: int = 1
    min_independent_resolution_sources: int = 1
    allowed_resolution_evidence_kinds: tuple[str, ...] = (
        EvidenceKind.OBSERVED.value,
        EvidenceKind.ANALYST_SUPPLIED.value,
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "enable_material_challenges",
            _require_bool(self.enable_material_challenges, "enable_material_challenges"),
        )
        object.__setattr__(
            self,
            "allow_approval_with_unresolved_material_challenges",
            _require_bool(
                self.allow_approval_with_unresolved_material_challenges,
                "allow_approval_with_unresolved_material_challenges",
            ),
        )
        object.__setattr__(
            self,
            "min_resolution_evidence_items",
            _require_non_bool_int(
                self.min_resolution_evidence_items, "min_resolution_evidence_items"
            ),
        )
        object.__setattr__(
            self,
            "min_independent_resolution_sources",
            _require_non_bool_int(
                self.min_independent_resolution_sources,
                "min_independent_resolution_sources",
            ),
        )
        object.__setattr__(
            self,
            "allowed_resolution_evidence_kinds",
            _normalized_string_tuple(
                self.allowed_resolution_evidence_kinds,
                "allowed_resolution_evidence_kinds",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "enable_material_challenges": self.enable_material_challenges,
            "allow_approval_with_unresolved_material_challenges": (
                self.allow_approval_with_unresolved_material_challenges
            ),
            "min_resolution_evidence_items": self.min_resolution_evidence_items,
            "min_independent_resolution_sources": (
                self.min_independent_resolution_sources
            ),
            "allowed_resolution_evidence_kinds": list(
                self.allowed_resolution_evidence_kinds
            ),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ChallengeRequirements":
        if not isinstance(data, Mapping):
            raise TypeError("challenges section must be a mapping.")
        return cls(
            enable_material_challenges=data.get("enable_material_challenges", True),
            allow_approval_with_unresolved_material_challenges=data.get(
                "allow_approval_with_unresolved_material_challenges", False
            ),
            min_resolution_evidence_items=data.get(
                "min_resolution_evidence_items", 1
            ),
            min_independent_resolution_sources=data.get(
                "min_independent_resolution_sources", 1
            ),
            allowed_resolution_evidence_kinds=tuple(
                data.get(
                    "allowed_resolution_evidence_kinds",
                    (
                        EvidenceKind.OBSERVED.value,
                        EvidenceKind.ANALYST_SUPPLIED.value,
                    ),
                )
            ),
        )


@dataclass(frozen=True)
class ThreatIntelSourcePolicy:
    """Approval status for one threat-intelligence corpus."""

    source_id: str
    enabled: bool = True
    treat_as_factual_evidence: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "source_id",
            _require_text(self.source_id, "threat_intel_source.source_id").lower(),
        )
        object.__setattr__(
            self, "enabled", _require_bool(self.enabled, "threat_intel_source.enabled")
        )
        object.__setattr__(
            self,
            "treat_as_factual_evidence",
            _require_bool(
                self.treat_as_factual_evidence,
                "threat_intel_source.treat_as_factual_evidence",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "enabled": self.enabled,
            "treat_as_factual_evidence": self.treat_as_factual_evidence,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ThreatIntelSourcePolicy":
        if not isinstance(data, Mapping):
            raise TypeError("ThreatIntelSourcePolicy entry must be a mapping.")
        return cls(
            source_id=data["source_id"],
            enabled=data.get("enabled", True),
            treat_as_factual_evidence=data.get("treat_as_factual_evidence", False),
        )


DEFAULT_THREAT_INTEL_SOURCES: tuple[ThreatIntelSourcePolicy, ...] = (
    # Matches current runtime: MITRE ATT&CK enabled, NVD/CVE pilot disabled pending quality curation.
    ThreatIntelSourcePolicy(
        source_id=ThreatIntelSourceId.MITRE_ATTACK.value,
        enabled=True,
        treat_as_factual_evidence=False,
    ),
    ThreatIntelSourcePolicy(
        source_id=ThreatIntelSourceId.NVD_CVE.value,
        enabled=False,
        treat_as_factual_evidence=False,
    ),
)


@dataclass(frozen=True)
class ThreatIntelConfiguration:
    """Approved threat-intelligence sources for an organization."""

    sources: tuple[ThreatIntelSourcePolicy, ...] = DEFAULT_THREAT_INTEL_SOURCES

    def __post_init__(self) -> None:
        if isinstance(self.sources, (str, bytes)) or not isinstance(
            self.sources, Sequence
        ):
            raise TypeError("sources must be a sequence of ThreatIntelSourcePolicy.")
        items = tuple(self.sources)
        if not all(isinstance(item, ThreatIntelSourcePolicy) for item in items):
            raise TypeError("sources must contain ThreatIntelSourcePolicy instances.")
        object.__setattr__(self, "sources", items)

    def is_source_approved(self, source_id: str) -> bool:
        normalized = str(source_id or "").strip().lower()
        return any(
            item.source_id == normalized and item.enabled
            for item in self.sources
        )

    def to_dict(self) -> dict[str, Any]:
        return {"sources": [item.to_dict() for item in self.sources]}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ThreatIntelConfiguration":
        if not isinstance(data, Mapping):
            raise TypeError("threat_intel section must be a mapping.")
        raw_sources = data.get("sources")
        if raw_sources is None:
            items = DEFAULT_THREAT_INTEL_SOURCES
        else:
            if isinstance(raw_sources, (str, bytes)) or not isinstance(
                raw_sources, Sequence
            ):
                raise TypeError("sources must be a sequence.")
            items = tuple(
                ThreatIntelSourcePolicy.from_dict(entry) for entry in raw_sources
            )
        return cls(sources=items)


@dataclass(frozen=True)
class RetentionConfiguration:
    """Retention durations and legal/audit hold controls."""

    decision_retention_days: int = 365
    audit_retention_days: int = 730
    audit_hold: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "decision_retention_days",
            _require_non_bool_int(
                self.decision_retention_days, "decision_retention_days"
            ),
        )
        object.__setattr__(
            self,
            "audit_retention_days",
            _require_non_bool_int(self.audit_retention_days, "audit_retention_days"),
        )
        object.__setattr__(
            self, "audit_hold", _require_bool(self.audit_hold, "audit_hold")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_retention_days": self.decision_retention_days,
            "audit_retention_days": self.audit_retention_days,
            "audit_hold": self.audit_hold,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RetentionConfiguration":
        if not isinstance(data, Mapping):
            raise TypeError("retention section must be a mapping.")
        return cls(
            decision_retention_days=data.get("decision_retention_days", 365),
            audit_retention_days=data.get("audit_retention_days", 730),
            audit_hold=data.get("audit_hold", False),
        )


@dataclass(frozen=True)
class OrganizationPolicy:
    """Immutable, versioned, organization-scoped policy snapshot."""

    policy_id: str
    organization_id: str
    version: int
    status: PolicyStatus | str
    effective_from: datetime
    created_at: datetime
    created_by: str
    supersedes_policy_version: int | None = None
    schema_version: int = SCHEMA_VERSION
    evidence: EvidenceRequirements = EvidenceRequirements()
    risk: RiskConfiguration = RiskConfiguration()
    review: HumanReviewConfiguration = HumanReviewConfiguration()
    challenges: ChallengeRequirements = ChallengeRequirements()
    threat_intel: ThreatIntelConfiguration = ThreatIntelConfiguration()
    retention: RetentionConfiguration = RetentionConfiguration()
    content_hash: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "policy_id", _require_text(self.policy_id, "policy_id")
        )
        object.__setattr__(
            self,
            "organization_id",
            _require_text(self.organization_id, "organization_id"),
        )
        object.__setattr__(
            self, "version", _require_non_bool_int(self.version, "version")
        )
        status_enum = (
            self.status
            if isinstance(self.status, PolicyStatus)
            else PolicyStatus(self.status)
        )
        object.__setattr__(self, "status", status_enum)
        object.__setattr__(
            self,
            "effective_from",
            parse_aware_datetime(self.effective_from, "effective_from"),
        )
        object.__setattr__(
            self,
            "created_at",
            parse_aware_datetime(self.created_at, "created_at"),
        )
        object.__setattr__(
            self, "created_by", _require_text(self.created_by, "created_by")
        )
        if self.supersedes_policy_version is not None:
            object.__setattr__(
                self,
                "supersedes_policy_version",
                _require_non_bool_int(
                    self.supersedes_policy_version, "supersedes_policy_version"
                ),
            )
        object.__setattr__(
            self,
            "schema_version",
            _require_non_bool_int(self.schema_version, "schema_version"),
        )
        if not isinstance(self.evidence, EvidenceRequirements):
            raise TypeError("evidence must be EvidenceRequirements.")
        if not isinstance(self.risk, RiskConfiguration):
            raise TypeError("risk must be RiskConfiguration.")
        if not isinstance(self.review, HumanReviewConfiguration):
            raise TypeError("review must be HumanReviewConfiguration.")
        if not isinstance(self.challenges, ChallengeRequirements):
            raise TypeError("challenges must be ChallengeRequirements.")
        if not isinstance(self.threat_intel, ThreatIntelConfiguration):
            raise TypeError("threat_intel must be ThreatIntelConfiguration.")
        if not isinstance(self.retention, RetentionConfiguration):
            raise TypeError("retention must be RetentionConfiguration.")

        computed = self.compute_content_hash()
        if not self.content_hash:
            object.__setattr__(self, "content_hash", computed)
        elif not isinstance(self.content_hash, str) or not self.content_hash.strip():
            raise ValueError("content_hash must be a non-empty string when provided.")

    def hashable_dict(self) -> dict[str, Any]:
        """Return canonical policy representation excluding content_hash itself."""
        return {
            "schema_version": self.schema_version,
            "policy_id": self.policy_id,
            "organization_id": self.organization_id,
            "version": self.version,
            "status": self.status.value,
            "effective_from": format_utc_timestamp(self.effective_from),
            "created_at": format_utc_timestamp(self.created_at),
            "created_by": self.created_by,
            "supersedes_policy_version": self.supersedes_policy_version,
            "evidence": self.evidence.to_dict(),
            "risk": self.risk.to_dict(),
            "review": self.review.to_dict(),
            "challenges": self.challenges.to_dict(),
            "threat_intel": self.threat_intel.to_dict(),
            "retention": self.retention.to_dict(),
        }

    def canonical_json_without_hash(self) -> str:
        return canonical_policy_json(self.hashable_dict())

    def compute_content_hash(self) -> str:
        return hashlib.sha256(
            self.canonical_json_without_hash().encode("utf-8")
        ).hexdigest()

    def verify_content_hash(self) -> bool:
        return self.content_hash == self.compute_content_hash()

    def assert_belongs_to_organization(self, organization_id: str) -> None:
        if self.organization_id != organization_id:
            raise PermissionError(
                f"Policy {self.policy_id!r} belongs to organization "
                f"{self.organization_id!r} and cannot be used by {organization_id!r}."
            )

    def with_computed_hash(self) -> "OrganizationPolicy":
        return replace(self, content_hash=self.compute_content_hash())

    def provenance_dict(self) -> dict[str, Any]:
        """Return metadata identifying the policy snapshot without duplicating sub-sections."""
        return {
            "organization_id": self.organization_id,
            "policy_id": self.policy_id,
            "policy_version": self.version,
            "policy_content_hash": self.content_hash,
            "status": self.status.value,
            "effective_from": format_utc_timestamp(self.effective_from),
            "schema_version": self.schema_version,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.hashable_dict()
        payload["content_hash"] = self.content_hash
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OrganizationPolicy":
        if not isinstance(data, Mapping):
            raise TypeError("OrganizationPolicy data must be a mapping.")
        return cls(
            policy_id=data["policy_id"],
            organization_id=data["organization_id"],
            version=data["version"],
            status=data["status"],
            effective_from=data["effective_from"],
            created_at=data["created_at"],
            created_by=data["created_by"],
            supersedes_policy_version=data.get("supersedes_policy_version"),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
            evidence=EvidenceRequirements.from_dict(data.get("evidence", {})),
            risk=RiskConfiguration.from_dict(data.get("risk", {})),
            review=HumanReviewConfiguration.from_dict(data.get("review", {})),
            challenges=ChallengeRequirements.from_dict(data.get("challenges", {})),
            threat_intel=ThreatIntelConfiguration.from_dict(
                data.get("threat_intel", {})
            ),
            retention=RetentionConfiguration.from_dict(data.get("retention", {})),
            content_hash=data.get("content_hash", ""),
        )


def build_default_policy(
    *,
    organization_id: str = DEFAULT_ORG_ID,
    policy_id: str = DEFAULT_POLICY_ID,
    version: int = 1,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    effective_from: datetime = DEFAULT_POLICY_TIMESTAMP,
    created_at: datetime = DEFAULT_POLICY_TIMESTAMP,
    created_by: str = DEFAULT_POLICY_CREATED_BY,
) -> OrganizationPolicy:
    """Create the default backward-compatible policy preserving current TrustSOC behavior."""
    return OrganizationPolicy(
        policy_id=policy_id,
        organization_id=organization_id,
        version=version,
        status=status,
        effective_from=effective_from,
        created_at=created_at,
        created_by=created_by,
        supersedes_policy_version=None,
        schema_version=SCHEMA_VERSION,
        evidence=EvidenceRequirements(),
        risk=RiskConfiguration(),
        review=HumanReviewConfiguration(),
        challenges=ChallengeRequirements(),
        threat_intel=ThreatIntelConfiguration(),
        retention=RetentionConfiguration(),
    )
