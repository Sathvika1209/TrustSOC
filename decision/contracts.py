"""Validated, dependency-free contracts for TrustSOC agent communication."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

from decision.provenance import copy_provenance, scrub_label_keys


class EvidenceKind(str, Enum):
    OBSERVED = "observed"
    RETRIEVED_REFERENCE = "retrieved_reference"
    INFERRED = "inferred"
    ANALYST_SUPPLIED = "analyst_supplied"


class FindingStatus(str, Enum):
    CANDIDATE = "candidate"
    SUPPORTED = "supported"
    REFUTED = "refuted"
    INSUFFICIENT_INFORMATION = "insufficient_information"
    CONFLICTED = "conflicted"


class ReportStatus(str, Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    INSUFFICIENT_INFORMATION = "insufficient_information"
    FAILED = "failed"


TRUSTSOC_AGENT_IDS = frozenset({
    "threat_intelligence",
    "risk_assessment",
    "context_analysis",
    "decision_intelligence",
})

AGENT_DISPLAY_NAMES = {
    "threat_intelligence": "Threat Intelligence Agent",
    "risk_assessment": "Risk Assessment Agent",
    "context_analysis": "Context Analysis Agent",
    "decision_intelligence": "Decision Intelligence Agent",
}

_NETWORK_GROUPS = frozenset({
    "service",
    "flow",
    "traffic",
    "packet_characteristics",
    "timing",
    "tcp_flags",
    "connection",
})
_EVIDENCE_CATEGORIES = {
    **{group: "network_flow" for group in _NETWORK_GROUPS},
    "process": "endpoint_telemetry",
    "process_tree": "endpoint_telemetry",
    "command_line": "endpoint_telemetry",
    "endpoint_events": "endpoint_telemetry",
    "endpoint": "endpoint_telemetry",
    "user": "identity_telemetry",
    "account": "identity_telemetry",
    "authentication_events": "identity_telemetry",
    "software": "asset_and_vulnerability_context",
    "software_version": "asset_and_vulnerability_context",
    "cve_id": "asset_and_vulnerability_context",
    "affected_product": "asset_and_vulnerability_context",
    "asset": "asset_and_vulnerability_context",
    "event_type": "security_event_context",
    "rule_name": "security_event_context",
    "detection_reason": "security_event_context",
    "source_alert": "security_event_context",
    "security_event_context": "security_event_context",
}


def _require_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value


def _as_tuple(value: Any, field_name: str) -> tuple:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{field_name} must be a sequence.")
    return tuple(value)


def _string_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    result = _as_tuple(value, field_name)
    for item in result:
        _require_text(item, field_name)
    return result


def _enum_value(value: Any, enum_type: type[Enum], field_name: str):
    try:
        return value if isinstance(value, enum_type) else enum_type(value)
    except (TypeError, ValueError) as error:
        choices = ", ".join(member.value for member in enum_type)
        raise ValueError(
            f"{field_name} must be one of: {choices}."
        ) from error


def _json_copy(value: Any, field_name: str) -> Any:
    try:
        return json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError, OverflowError) as error:
        raise TypeError(f"{field_name} must contain JSON-compatible data.") from error


def _datetime(value: Any, field_name: str = "timestamp") -> datetime:
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must include a timezone.")
    return value.astimezone(timezone.utc)


def _parse_datetime(value: Any, field_name: str = "timestamp") -> datetime:
    if isinstance(value, datetime):
        return _datetime(value, field_name)
    if isinstance(value, str):
        try:
            return _datetime(datetime.fromisoformat(value.replace("Z", "+00:00")), field_name)
        except ValueError as error:
            raise ValueError(f"{field_name} must be an ISO-8601 datetime.") from error
    raise TypeError(f"{field_name} must be an ISO-8601 string or datetime.")


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (Mapping, list, tuple, set)):
        return len(value) == 0
    try:
        result = math.isnan(value)
        return isinstance(result, bool) and result
    except (TypeError, ValueError):
        return False


def _provenance_classification(
    category_provenance: Any,
    field_path: str,
) -> tuple[EvidenceKind, str, Mapping[str, Any]] | None:
    if not isinstance(category_provenance, Mapping):
        return None
    category_availability = category_provenance.get("availability")
    if category_availability is not None and not isinstance(
        category_availability, str
    ):
        return None
    if category_availability is not None and category_availability not in {
        "observed",
        "inferred",
    }:
        return None

    field_provenance = None
    has_field_provenance = False
    for container_name in ("field_provenance", "fields"):
        container = category_provenance.get(container_name)
        if not isinstance(container, Mapping):
            continue
        has_field_provenance = True
        path_options = (field_path, field_path.split(".", 1)[-1])
        field_provenance = next(
            (container[path] for path in path_options if path in container),
            None,
        )
        if field_provenance is not None:
            break
    if has_field_provenance and field_provenance is None:
        return None
    if field_provenance is not None and not isinstance(field_provenance, Mapping):
        return None

    field_provenance = field_provenance or {}
    field_kind = (
        field_provenance.get("kind")
        or field_provenance.get("evidence_kind")
        or field_provenance.get("availability")
        or field_provenance.get("status")
    )
    category_kind = (
        category_provenance.get("kind")
        or category_provenance.get("evidence_kind")
        or category_availability
        or category_provenance.get("status")
    )
    declared_kind = field_kind or category_kind
    if not isinstance(declared_kind, str) or declared_kind not in {
        "observed",
        "inferred",
    }:
        return None
    if category_availability == "inferred" and declared_kind == "observed":
        return None

    source = field_provenance.get("source", category_provenance.get("source"))
    if not isinstance(source, Mapping):
        return None
    source_status = source.get("status")
    source_value = source.get("value")
    if (
        not isinstance(source_status, str)
        or source_status not in {"observed", "inferred"}
        or _is_missing(source_value)
    ):
        return None
    if declared_kind == "observed" and source_status != "observed":
        return None

    kind = (
        EvidenceKind.OBSERVED
        if declared_kind == "observed"
        else EvidenceKind.INFERRED
    )
    return kind, str(source_value), field_provenance


_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_FACTUAL_EVIDENCE_KINDS = frozenset({
    EvidenceKind.OBSERVED,
    EvidenceKind.ANALYST_SUPPLIED,
})


def evidence_support_issue(evidence: EvidenceItem) -> dict[str, Any] | None:
    """Return a provenance consistency issue if factual evidence lacks valid support."""
    if evidence.kind not in _FACTUAL_EVIDENCE_KINDS:
        return None

    provenance_parts = [evidence.provenance]
    for key in ("category_provenance", "field_provenance"):
        nested = evidence.provenance.get(key)
        if isinstance(nested, Mapping):
            provenance_parts.append(nested)

    allowed_kinds = {kind.value for kind in EvidenceKind}
    declared_kinds = set()
    source_statuses = set()
    for provenance in provenance_parts:
        for key in ("kind", "evidence_kind", "status"):
            value = provenance.get(key)
            if isinstance(value, str) and value in allowed_kinds:
                declared_kinds.add(value)
        availability = provenance.get("availability")
        if isinstance(availability, str) and availability in (
            allowed_kinds | {"unavailable", "not_supplied"}
        ):
            declared_kinds.add(availability)
        source = provenance.get("source")
        if isinstance(source, Mapping):
            status = source.get("status")
            if isinstance(status, str) and status.strip():
                source_statuses.add(status)

    expected_kind = evidence.kind.value
    if source_statuses != {expected_kind} or (
        declared_kinds and declared_kinds != {expected_kind}
    ):
        return {
            "code": (
                "missing_provenance_source_status"
                if not source_statuses
                else "evidence_kind_provenance_mismatch"
            ),
            "provenance_source_statuses": sorted(source_statuses),
        }
    return None


def is_factual_evidence_eligible(evidence: EvidenceItem) -> bool:
    """Return True only when evidence is factual and consistently backed by provenance."""
    return (
        evidence.kind in _FACTUAL_EVIDENCE_KINDS
        and evidence_support_issue(evidence) is None
    )


def _flatten_alert_values(
    alert: Mapping[str, Any],
    *,
    missing_information: list[str] | None = None,
    limitations: list[str] | None = None,
) -> tuple["EvidenceItem", ...]:
    alert_id = alert.get("alert_id") or alert.get("investigation_id") or "unknown"
    provenance_by_category = copy_provenance(
        alert.get("evidence_provenance", {})
    )
    if not isinstance(provenance_by_category, Mapping):
        provenance_by_category = {}
    items = []

    def visit(value: Any, group: str, path: tuple[str, ...]) -> None:
        if _is_missing(value):
            return
        if isinstance(value, Mapping):
            for key, child in value.items():
                if str(key).casefold() == "label":
                    continue
                visit(child, group, path + (str(key),))
            return
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            normalized = [_json_safe(scrub_label_keys(item)) if isinstance(item, Mapping) else _json_safe(item) for item in value if not _is_missing(item)]
            if group == "cve_id":
                valid_cves = [
                    item.strip().upper()
                    for item in normalized
                    if isinstance(item, str) and _CVE_PATTERN.fullmatch(item.strip())
                ]
                if len(valid_cves) != len(normalized):
                    field_path = ".".join(path)
                    if missing_information is not None and f"invalid_field:{field_path}" not in missing_information:
                        missing_information.append(f"invalid_field:{field_path}")
                    if limitations is not None:
                        limitation = (
                            f"Field {field_path!r} contained an invalid CVE identifier and was not treated as an observed fact."
                        )
                        if limitation not in limitations:
                            limitations.append(limitation)
                if not valid_cves:
                    return
                evidence_value = valid_cves
            else:
                if group in {"software_version", "affected_product"}:
                    filtered = [item for item in normalized if not isinstance(item, bool)]
                    if len(filtered) != len(normalized) and limitations is not None:
                        field_path = ".".join(path)
                        limitation = (
                            f"Field {field_path!r} contained a non-descriptive boolean value that was excluded."
                        )
                        if limitation not in limitations:
                            limitations.append(limitation)
                        if missing_information is not None and f"invalid_field:{field_path}" not in missing_information:
                            missing_information.append(f"invalid_field:{field_path}")
                    normalized = filtered
                if not normalized:
                    return
                evidence_value = normalized
        else:
            if group == "cve_id":
                if not isinstance(value, str) or not _CVE_PATTERN.fullmatch(value.strip()):
                    field_path = ".".join(path)
                    if missing_information is not None and f"invalid_field:{field_path}" not in missing_information:
                        missing_information.append(f"invalid_field:{field_path}")
                    if limitations is not None:
                        limitation = (
                            f"Field {field_path!r} failed CVE format validation and was not treated as an observed fact."
                        )
                        if limitation not in limitations:
                            limitations.append(limitation)
                    return
                evidence_value = value.strip().upper()
            elif group in {"software", "software_version", "affected_product"} and isinstance(value, bool):
                field_path = ".".join(path)
                if missing_information is not None and f"invalid_field:{field_path}" not in missing_information:
                    missing_information.append(f"invalid_field:{field_path}")
                if limitations is not None:
                    limitation = (
                        f"Field {field_path!r} failed validation and was not treated as an observed fact."
                    )
                    if limitation not in limitations:
                        limitations.append(limitation)
                return
            else:
                evidence_value = _json_safe(value)

        category = _EVIDENCE_CATEGORIES.get(group)
        if category is None:
            return
        field_path = ".".join(path)
        category_provenance = provenance_by_category.get(category)
        classification = _provenance_classification(
            category_provenance, field_path
        )
        if classification is None:
            if missing_information is not None and category not in missing_information:
                missing_information.append(category)
            if limitations is not None:
                limitation = (
                    f"{field_path} was excluded from evidence because its "
                    "provenance does not establish an observed or inferred source."
                )
                if limitation not in limitations:
                    limitations.append(limitation)
            return

        evidence_kind, source_value, field_provenance = classification
        source_id = source_value
        provenance = {
            "alert_id": str(alert_id),
            "category": category,
            "field_path": field_path,
        }
        if isinstance(category_provenance, Mapping) and category_provenance:
            provenance["category_provenance"] = _json_copy(
                category_provenance, "alert evidence provenance"
            )
        if field_provenance:
            provenance["field_provenance"] = _json_copy(
                field_provenance, "field evidence provenance"
            )
        if evidence_kind is EvidenceKind.INFERRED and limitations is not None:
            limitation = (
                f"{field_path} is explicitly inferred and was not classified "
                "as observed evidence."
            )
            if limitation not in limitations:
                limitations.append(limitation)
        items.append(EvidenceItem(
            evidence_id=f"alert:{alert_id}:{field_path}",
            kind=evidence_kind,
            value=evidence_value,
            source_id=source_id,
            source_name=source_value,
            provenance=provenance,
            relevance=(
                "Alert telemetry retained with its declared provenance; it "
                "does not by itself establish malicious activity."
            ),
        ))

    for group, value in alert.items():
        if group in _EVIDENCE_CATEGORIES:
            visit(value, group, (group,))
    return tuple(items)


def _json_safe(value: Any) -> Any:
    """Convert common scalar wrappers to JSON values without stringifying data."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers are not valid evidence values.")
        return value
    if isinstance(value, Mapping):
        return {str(key): _json_safe(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(child) for child in value]
    item = getattr(value, "item", None)
    if callable(item):
        return _json_safe(item())
    isoformat = getattr(value, "isoformat", None)
    if callable(isoformat):
        return isoformat()
    raise TypeError(f"Value of type {type(value).__name__} is not JSON-compatible.")


@dataclass(frozen=True)
class EvidenceItem:
    evidence_id: str
    kind: EvidenceKind | str
    value: Any
    source_id: str
    source_name: str
    provenance: Mapping[str, Any]
    relevance: str

    def __post_init__(self) -> None:
        _require_text(self.evidence_id, "evidence_id")
        object.__setattr__(
            self, "kind", _enum_value(self.kind, EvidenceKind, "kind")
        )
        _require_text(self.source_id, "source_id")
        _require_text(self.source_name, "source_name")
        _require_text(self.relevance, "relevance")
        if _is_missing(self.value):
            raise ValueError("Evidence value must not be missing.")
        if (
            "mitre" in self.source_name.casefold()
            and isinstance(self.value, Mapping)
            and self.value.get("technique_id")
            and self.kind is not EvidenceKind.RETRIEVED_REFERENCE
        ):
            raise ValueError(
                "Retrieved MITRE ATT&CK techniques must be references, not observations."
            )
        if not isinstance(self.provenance, Mapping) or not self.provenance:
            raise ValueError("provenance must be a non-empty mapping.")
        sanitized_provenance = scrub_label_keys(self.provenance)
        if not sanitized_provenance:
            raise ValueError("provenance must contain non-label metadata.")
        object.__setattr__(
            self,
            "provenance",
            _json_copy(sanitized_provenance, "provenance"),
        )
        sanitized_value = scrub_label_keys(self.value)
        if _is_missing(sanitized_value):
            raise ValueError("Evidence value must not contain only label data.")
        object.__setattr__(
            self, "value", _json_copy(sanitized_value, "value")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind.value,
            "value": deepcopy(self.value),
            "source_id": self.source_id,
            "source_name": self.source_name,
            "provenance": deepcopy(dict(self.provenance)),
            "relevance": self.relevance,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceItem":
        if not isinstance(data, Mapping):
            raise TypeError("Evidence item data must be a mapping.")
        required = {
            "evidence_id", "kind", "value", "source_id", "source_name",
            "provenance", "relevance",
        }
        missing = required - data.keys()
        if missing:
            raise ValueError(f"Evidence item is missing fields: {sorted(missing)}.")
        return cls(**{key: data[key] for key in required})


@dataclass(frozen=True)
class AgentFinding:
    finding_id: str
    statement: str
    status: FindingStatus | str
    evidence_ids: tuple[str, ...] = ()
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_text(self.finding_id, "finding_id")
        _require_text(self.statement, "statement")
        object.__setattr__(
            self, "status", _enum_value(self.status, FindingStatus, "finding status")
        )
        evidence_ids = _string_tuple(self.evidence_ids, "evidence_ids")
        if len(set(evidence_ids)) != len(evidence_ids):
            raise ValueError("evidence_ids must be unique within a finding.")
        object.__setattr__(self, "evidence_ids", evidence_ids)
        if self.status in {
            FindingStatus.CANDIDATE,
            FindingStatus.SUPPORTED,
            FindingStatus.REFUTED,
        } and not evidence_ids:
            raise ValueError(
                f"Findings with status {self.status.value!r} require evidence."
            )
        if not isinstance(self.attributes, Mapping):
            raise TypeError("finding attributes must be a mapping.")
        object.__setattr__(
            self,
            "attributes",
            _json_copy(scrub_label_keys(self.attributes), "attributes"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "statement": self.statement,
            "status": self.status.value,
            "evidence_ids": list(self.evidence_ids),
            "attributes": deepcopy(dict(self.attributes)),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AgentFinding":
        if not isinstance(data, Mapping):
            raise TypeError("Finding data must be a mapping.")
        return cls(
            finding_id=data.get("finding_id"),
            statement=data.get("statement"),
            status=data.get("status"),
            evidence_ids=data.get("evidence_ids", ()),
            attributes=data.get("attributes", {}),
        )


@dataclass(frozen=True)
class InvestigationContext:
    investigation_id: str
    evidence: tuple[EvidenceItem, ...] = ()
    missing_information: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    alert_id: str | None = None
    provenance: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_text(self.investigation_id, "investigation_id")
        if self.alert_id is not None:
            _require_text(self.alert_id, "alert_id")
        for name in ("evidence",):
            items = _as_tuple(getattr(self, name), name)
            if not all(isinstance(item, EvidenceItem) for item in items):
                raise TypeError(f"{name} must contain EvidenceItem instances.")
            if len({item.evidence_id for item in items}) != len(items):
                raise ValueError(f"{name} evidence IDs must be unique.")
            object.__setattr__(self, name, items)
        for name in ("missing_information", "conflicts", "limitations"):
            object.__setattr__(
                self, name, _string_tuple(getattr(self, name), name)
            )
        if not isinstance(self.provenance, Mapping):
            raise TypeError("context provenance must be a mapping.")
        object.__setattr__(
            self,
            "provenance",
            _json_copy(scrub_label_keys(self.provenance), "provenance"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "alert_id": self.alert_id,
            "evidence": [item.to_dict() for item in self.evidence],
            "missing_information": list(self.missing_information),
            "conflicts": list(self.conflicts),
            "limitations": list(self.limitations),
            "provenance": deepcopy(dict(self.provenance)),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "InvestigationContext":
        if not isinstance(data, Mapping):
            raise TypeError("Investigation context data must be a mapping.")
        return cls(
            investigation_id=data.get("investigation_id"),
            alert_id=data.get("alert_id"),
            evidence=tuple(
                EvidenceItem.from_dict(item)
                for item in data.get("evidence", ())
            ),
            missing_information=data.get("missing_information", ()),
            conflicts=data.get("conflicts", ()),
            limitations=data.get("limitations", ()),
            provenance=data.get("provenance", {}),
        )


@dataclass(frozen=True)
class AgentReport:
    investigation_id: str
    agent_id: str
    agent_version: str
    timestamp: datetime
    status: ReportStatus | str
    findings: tuple[AgentFinding, ...] = ()
    evidence: tuple[EvidenceItem, ...] = ()
    missing_information: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_text(self.investigation_id, "investigation_id")
        _require_text(self.agent_id, "agent_id")
        if self.agent_id not in TRUSTSOC_AGENT_IDS:
            raise ValueError(
                f"Unknown agent_id {self.agent_id!r}. "
                f"Expected one of: {', '.join(sorted(TRUSTSOC_AGENT_IDS))}."
    )
        _require_text(self.agent_version, "agent_version")
        object.__setattr__(self, "timestamp", _datetime(self.timestamp))
        object.__setattr__(
            self, "status", _enum_value(self.status, ReportStatus, "report status")
        )
        findings = _as_tuple(self.findings, "findings")
        evidence = _as_tuple(self.evidence, "evidence")
        if not all(isinstance(item, AgentFinding) for item in findings):
            raise TypeError("findings must contain AgentFinding instances.")
        if not all(isinstance(item, EvidenceItem) for item in evidence):
            raise TypeError("evidence must contain EvidenceItem instances.")
        if len({item.finding_id for item in findings}) != len(findings):
            raise ValueError("finding IDs must be unique within a report.")
        evidence_by_id = {item.evidence_id: item for item in evidence}
        if len(evidence_by_id) != len(evidence):
            raise ValueError("evidence IDs must be unique within a report.")
        for finding in findings:
            unknown_ids = set(finding.evidence_ids) - evidence_by_id.keys()
            if unknown_ids:
                raise ValueError(
                    f"Finding {finding.finding_id!r} references unknown evidence: "
                    f"{sorted(unknown_ids)}."
                )
            linked = [evidence_by_id[item] for item in finding.evidence_ids]
            if finding.status is FindingStatus.CANDIDATE and not any(
                item.kind is EvidenceKind.RETRIEVED_REFERENCE for item in linked
            ):
                raise ValueError(
                    "Candidate findings must reference retrieved_reference evidence."
                )
            if finding.status in {
                FindingStatus.SUPPORTED,
                FindingStatus.REFUTED,
            } and any(
                item.kind is EvidenceKind.RETRIEVED_REFERENCE for item in linked
            ) and not any(
                item.kind in {
                    EvidenceKind.OBSERVED,
                    EvidenceKind.ANALYST_SUPPLIED,
                }
                for item in linked
            ):
                raise ValueError(
                    "Retrieved references alone cannot support or refute a finding."
                )
            if finding.status is FindingStatus.SUPPORTED and not any(
                item.kind in {
                    EvidenceKind.OBSERVED,
                    EvidenceKind.ANALYST_SUPPLIED,
                }
                for item in linked
            ):
                raise ValueError(
                    "Supported findings require observed or analyst-supplied evidence."
                )
        object.__setattr__(self, "findings", findings)
        object.__setattr__(self, "evidence", evidence)
        for name in ("missing_information", "conflicts", "limitations"):
            object.__setattr__(
                self, name, _string_tuple(getattr(self, name), name)
            )
        if not isinstance(self.metadata, Mapping):
            raise TypeError("report metadata must be a mapping.")
        object.__setattr__(
            self,
            "metadata",
            _json_copy(scrub_label_keys(self.metadata), "metadata"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "agent_id": self.agent_id,
            "agent_version": self.agent_version,
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "status": self.status.value,
            "findings": [item.to_dict() for item in self.findings],
            "evidence": [item.to_dict() for item in self.evidence],
            "missing_information": list(self.missing_information),
            "conflicts": list(self.conflicts),
            "limitations": list(self.limitations),
            "metadata": deepcopy(dict(self.metadata)),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AgentReport":
        if not isinstance(data, Mapping):
            raise TypeError("Agent report data must be a mapping.")
        required = {
            "investigation_id", "agent_id", "agent_version", "timestamp",
            "status",
        }
        missing = required - data.keys()
        if missing:
            raise ValueError(f"Agent report is missing fields: {sorted(missing)}.")
        return cls(
            investigation_id=data["investigation_id"],
            agent_id=data["agent_id"],
            agent_version=data["agent_version"],
            timestamp=_parse_datetime(data["timestamp"]),
            status=data["status"],
            findings=tuple(
                AgentFinding.from_dict(item)
                for item in data.get("findings", ())
            ),
            evidence=tuple(
                EvidenceItem.from_dict(item)
                for item in data.get("evidence", ())
            ),
            missing_information=data.get("missing_information", ()),
            conflicts=data.get("conflicts", ()),
            limitations=data.get("limitations", ()),
            metadata=data.get("metadata", {}),
        )

    @classmethod
    def from_json(cls, serialized: str) -> "AgentReport":
        try:
            data = json.loads(serialized)
        except (TypeError, json.JSONDecodeError) as error:
            raise ValueError("Agent report JSON is invalid.") from error
        return cls.from_dict(data)

    def to_decision_input(
        self, context: InvestigationContext | None = None
    ) -> dict[str, Any]:
        """Adapt the typed report to the decision layer's legacy input shape."""
        if context is not None and not isinstance(context, InvestigationContext):
            raise TypeError("context must be an InvestigationContext.")
        observed_categories = {
            item.provenance.get("category")
            for item in self.evidence
            if item.kind is EvidenceKind.OBSERVED
        }
        observed_telemetry: dict[str, Any] = {}
        for finding in self.findings:
            legacy_observed = finding.attributes.get("legacy_observed_telemetry")
            if isinstance(legacy_observed, Mapping):
                observed_telemetry.update({
                    category: deepcopy(value)
                    for category, value in legacy_observed.items()
                    if category in observed_categories
                })

        if not observed_telemetry:
            for item in self.evidence:
                if item.kind is not EvidenceKind.OBSERVED:
                    continue
                category = item.provenance.get("category")
                field_path = item.provenance.get("field_path")
                if isinstance(category, str) and isinstance(field_path, str):
                    observed_telemetry.setdefault(category, {})[field_path] = (
                        deepcopy(item.value)
                    )

        candidates = [
            deepcopy(item.value)
            for item in self.evidence
            if item.kind is EvidenceKind.RETRIEVED_REFERENCE
            and isinstance(item.value, Mapping)
        ]
        return {
            "alert_id": (
                context.alert_id if context and context.alert_id
                else self.investigation_id
            ),
            "agent": AGENT_DISPLAY_NAMES.get(self.agent_id, self.agent_id),
            "overall_assessment": self.status.value,
            "observed_telemetry": observed_telemetry,
            "evidence_provenance": (
                deepcopy(dict(context.provenance)) if context else {}
            ),
            "missing_context": list(self.missing_information),
            "mitre_candidates": candidates,
            "conflicts": list(self.conflicts),
            "limitations": list(self.limitations),
            "metadata": deepcopy(dict(self.metadata)),
        }


def _canonical_data_quality(
    alert: Mapping[str, Any],
    provenance: Mapping[str, Any],
) -> tuple[list[str], list[str]]:
    data_quality = alert.get("data_quality")
    if not isinstance(data_quality, Mapping):
        canonical_event = provenance.get("canonical_event")
        data_quality = (
            canonical_event.get("data_quality")
            if isinstance(canonical_event, Mapping)
            else None
        )
    if not isinstance(data_quality, Mapping):
        return [], []

    missing: list[str] = []
    limitations: list[str] = []
    for field_name in data_quality.get("missing_fields", ()):
        if isinstance(field_name, str) and field_name.strip():
            missing.append(f"missing_field:{field_name.strip()}")
    for field_name in data_quality.get("invalid_fields", ()):
        if isinstance(field_name, str) and field_name.strip():
            cleaned = field_name.strip()
            missing.append(f"invalid_field:{cleaned}")
            limitations.append(
                f"Canonical field {cleaned!r} failed validation and was not "
                "treated as an observed fact."
            )
    for warning in data_quality.get("warnings", ()):
        if not isinstance(warning, Mapping):
            continue
        code = warning.get("code")
        field_name = warning.get("field")
        message = warning.get("message")
        severity = warning.get("severity") or "warning"
        if (
            isinstance(code, str) and code.strip()
            and isinstance(field_name, str) and field_name.strip()
            and isinstance(message, str) and message.strip()
        ):
            limitations.append(
                f"Ingestion {severity} ({code.strip()}) on "
                f"{field_name.strip()}: {message.strip()}"
            )
    return missing, limitations


def investigation_context_from_alert(
    alert: Mapping[str, Any],
    missing_information: Sequence[str] = (),
) -> InvestigationContext:
    if not isinstance(alert, Mapping):
        raise TypeError("Alert must be a mapping.")
    investigation_id = (
        alert.get("investigation_id")
        or alert.get("alert_id")
    )
    if not investigation_id:
        raise ValueError("Alert must include an investigation_id or alert_id.")
    provenance = copy_provenance(alert.get("evidence_provenance", {}))
    sanitized_alert = dict(alert)
    sanitized_alert["evidence_provenance"] = provenance
    excluded_information: list[str] = []
    limitations: list[str] = []
    evidence = _flatten_alert_values(
        sanitized_alert,
        missing_information=excluded_information,
        limitations=limitations,
    )
    quality_missing, quality_limitations = _canonical_data_quality(
        sanitized_alert, provenance
    )
    context_missing = _string_tuple(missing_information, "missing_information")
    combined_missing = tuple(dict.fromkeys((
        *context_missing,
        *excluded_information,
        *quality_missing,
    )))
    combined_limitations = tuple(dict.fromkeys((
        *limitations,
        *quality_limitations,
    )))
    return InvestigationContext(
        investigation_id=str(investigation_id),
        alert_id=str(alert.get("alert_id") or investigation_id),
        evidence=evidence,
        missing_information=combined_missing,
        limitations=combined_limitations,
        provenance=provenance,
    )


def adapt_legacy_threat_intel_report(
    report: Mapping[str, Any],
    context: InvestigationContext,
    *,
    timestamp: datetime | None = None,
) -> AgentReport:
    """Validate a legacy ThreatIntelAgent report without changing retrieval."""
    if not isinstance(report, Mapping):
        raise TypeError("Threat Intelligence report must be a mapping.")
    if not isinstance(context, InvestigationContext):
        raise TypeError("context must be an InvestigationContext.")

    evidence = list(context.evidence)
    findings: list[AgentFinding] = []
    context_evidence_ids = tuple(item.evidence_id for item in context.evidence)
    observed_inventory = report.get("observed_telemetry", {})
    if context_evidence_ids:
        findings.append(AgentFinding(
            finding_id="supplied-telemetry",
            statement=(
                "Supplied telemetry is retained for investigation; this "
                "report does not determine whether activity is malicious."
            ),
            status=FindingStatus.INSUFFICIENT_INFORMATION,
            evidence_ids=context_evidence_ids,
            attributes={
                "legacy_observed_telemetry": (
                    deepcopy(dict(observed_inventory))
                    if isinstance(observed_inventory, Mapping)
                    else {}
                )
            },
        ))

    raw_candidates = report.get("mitre_candidates", [])
    if raw_candidates is None:
        raw_candidates = []
    if not isinstance(raw_candidates, Sequence) or isinstance(
        raw_candidates, (str, bytes)
    ):
        raise TypeError("mitre_candidates must be a sequence.")
    for index, candidate in enumerate(raw_candidates):
        if not isinstance(candidate, Mapping):
            raise TypeError("Each MITRE candidate must be a mapping.")
        candidate_value = _json_copy(dict(candidate), "MITRE candidate")
        technique_id = str(candidate.get("technique_id") or f"candidate-{index}")
        candidate_source = str(candidate.get("source") or "MITRE ATT&CK")
        evidence_id = f"retrieved-reference:{index}:{technique_id}"
        evidence.append(EvidenceItem(
            evidence_id=evidence_id,
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value=candidate_value,
            source_id=technique_id,
            source_name=candidate_source,
            provenance={
                "investigation_id": context.investigation_id,
                "alert_id": context.alert_id,
                "retrieval_status": candidate.get(
                    "retrieval_status", "candidate_retrieved"
                ),
                "retrieval_rank": candidate.get("retrieval_rank"),
                "retrieval_distance": candidate.get("retrieval_distance"),
                "similarity_score": candidate.get("similarity_score"),
                "reference_type": "MITRE ATT&CK candidate",
            },
            relevance=(
                str(candidate.get("reason") or
                    "Retrieved by semantic similarity; reference only, not a confirmed observation.")
            ),
        ))
        findings.append(AgentFinding(
            finding_id=f"mitre-candidate-{index}",
            statement=(
                f"Retrieved ATT&CK candidate {technique_id}; it remains a "
                "reference and is not confirmed as observed activity."
            ),
            status=FindingStatus.CANDIDATE,
            evidence_ids=(evidence_id,),
            attributes={"technique_id": technique_id},
        ))

    raw_cve_candidates = report.get("cve_candidates", [])
    if raw_cve_candidates is None:
        raw_cve_candidates = []
    if not isinstance(raw_cve_candidates, Sequence) or isinstance(
        raw_cve_candidates, (str, bytes)
    ):
        raise TypeError("cve_candidates must be a sequence.")
    for index, candidate in enumerate(raw_cve_candidates):
        if not isinstance(candidate, Mapping):
            raise TypeError("Each CVE candidate must be a mapping.")
        candidate_value = _json_copy(dict(candidate), "CVE candidate")
        cve_id = str(candidate.get("cve_id") or f"cve-{index}")
        candidate_source = str(candidate.get("source") or "NVD")
        evidence_id = f"retrieved-cve-reference:{index}:{cve_id}"
        evidence.append(EvidenceItem(
            evidence_id=evidence_id,
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value=candidate_value,
            source_id=cve_id,
            source_name=candidate_source,
            provenance={
                "investigation_id": context.investigation_id,
                "alert_id": context.alert_id,
                "retrieval_status": candidate.get(
                    "retrieval_status", "candidate_retrieved"
                ),
                "match_classification": candidate.get("match_classification"),
                "published": candidate.get("published"),
                "last_modified": candidate.get("last_modified"),
                "reference_type": "NVD CVE candidate",
            },
            relevance=(
                str(
                    candidate.get("reason")
                    or "Retrieved NVD CVE reference; remains unverified on target asset."
                )
            ),
        ))
        findings.append(AgentFinding(
            finding_id=f"cve-candidate-{index}",
            statement=(
                f"Retrieved NVD CVE candidate {cve_id} ({candidate.get('match_classification', 'reference')}); "
                "it remains a reference candidate and does not confirm vulnerability applicability."
            ),
            status=FindingStatus.CANDIDATE,
            evidence_ids=(evidence_id,),
            attributes={
                "cve_id": cve_id,
                "match_classification": candidate.get("match_classification"),
            },
        ))

    raw_status = report.get("overall_assessment")
    try:
        status = ReportStatus(raw_status)
    except (TypeError, ValueError):
        status = ReportStatus.INSUFFICIENT_INFORMATION
    raw_limitations = _string_tuple(
        report.get("limitations", ()), "limitations"
    )
    limitations = list(dict.fromkeys((*context.limitations, *raw_limitations)))
    eligible_context_ids = {
        item.evidence_id
        for item in context.evidence
        if is_factual_evidence_eligible(item)
    }
    raw_claims = report.get("threat_claims", ())
    if raw_claims is None:
        raw_claims = ()
    if not isinstance(raw_claims, Sequence) or isinstance(raw_claims, (str, bytes)):
        raise TypeError("threat_claims must be a sequence.")
    for claim_index, claim in enumerate(raw_claims):
        if not isinstance(claim, Mapping):
            raise TypeError("Each threat claim must be a mapping.")
        try:
            claim_status = FindingStatus(claim.get("status"))
        except (TypeError, ValueError):
            claim_status = None
        if claim_status not in {FindingStatus.SUPPORTED, FindingStatus.REFUTED}:
            limitations.append(
                "Legacy threat claim was ignored because its status is not supported or refuted."
            )
            continue
        raw_ev_ids = claim.get("evidence_ids", ())
        if isinstance(raw_ev_ids, (str, bytes)) or not isinstance(raw_ev_ids, Sequence):
            limitations.append("Legacy threat claim was ignored because evidence_ids is invalid.")
            continue
        cited_ids = tuple(
            eid for eid in raw_ev_ids
            if isinstance(eid, str) and eid in eligible_context_ids
        )
        if not cited_ids or len(cited_ids) != len(raw_ev_ids):
            limitations.append(
                "Legacy threat claim was ignored because it cited missing or provenance-ineligible evidence."
            )
            continue
        claim_finding_id = str(claim.get("finding_id") or f"threat-activity-{claim_index}")
        claim_statement = str(claim.get("statement") or "Evidence-backed threat-activity claim.")
        claim_attrs: dict[str, Any] = {"decision_target": "threat_activity"}
        if isinstance(claim.get("claim_id"), str) and claim["claim_id"].strip():
            claim_attrs["claim_id"] = claim["claim_id"].strip()
        findings.append(AgentFinding(
            finding_id=claim_finding_id,
            statement=claim_statement,
            status=claim_status,
            evidence_ids=tuple(dict.fromkeys(cited_ids)),
            attributes=claim_attrs,
        ))
    if raw_status != status.value:
        limitations.append(
            f"Legacy agent status {raw_status!r} was not recognized; "
            "it was normalized to insufficient_information."
        )

    report_missing = _string_tuple(
        report.get("missing_context", context.missing_information),
        "missing_context",
    )
    missing_information = tuple(dict.fromkeys(
        (*context.missing_information, *report_missing)
    ))
    conflicts = tuple(dict.fromkeys((
        *context.conflicts,
        *_string_tuple(report.get("conflicts", ()), "conflicts"),
    )))
    handled_fields = {
        "agent",
        "alert_id",
        "overall_assessment",
        "observed_telemetry",
        "evidence_provenance",
        "missing_context",
        "mitre_candidates",
        "cve_candidates",
        "threat_claims",
        "conflicts",
        "limitations",
    }
    metadata = {
        "legacy_agent": report.get("agent"),
        "legacy_alert_id": report.get("alert_id"),
        "legacy_status": raw_status,
        "legacy_observed_telemetry": (
            deepcopy(dict(observed_inventory))
            if isinstance(observed_inventory, Mapping)
            else {}
        ),
    }
    metadata.update({
        str(key): _json_copy(value, f"legacy metadata {key}")
        for key, value in report.items()
        if key not in handled_fields
    })
    return AgentReport(
        investigation_id=context.investigation_id,
        agent_id="threat_intelligence",
        agent_version="1",
        timestamp=timestamp or datetime.now(timezone.utc),
        status=status,
        findings=tuple(findings),
        evidence=tuple(evidence),
        missing_information=missing_information,
        conflicts=conflicts,
        limitations=tuple(limitations),
        metadata=metadata,
    )


class RetrievalServiceError(RuntimeError):
    """Expected failure when a required threat-intelligence retrieval dependency is unavailable."""

    code = "retrieval_unavailable"
    category = "retrieval_unavailable"
    public_message = "Threat intelligence retrieval service is unavailable."

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        category: str | None = None,
        public_message: str | None = None,
    ) -> None:
        if code is not None:
            self.code = code
        if category is not None:
            self.category = category
        if public_message is not None:
            self.public_message = public_message
        super().__init__(message or self.public_message)

    def to_public_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "category": self.category,
            "message": self.public_message,
            "retrieval_status": "unavailable",
        }


class RetrievalArtifactError(RetrievalServiceError):
    code = "retrieval_artifact_invalid"
    category = "artifact_error"
    public_message = "Threat intelligence retrieval artifacts are invalid or corrupted."


class RetrievalModelError(RetrievalServiceError):
    code = "retrieval_model_unavailable"
    category = "model_unavailable"
    public_message = "Threat intelligence embedding model is unavailable."


class RetrievalEmbeddingError(RetrievalServiceError):
    code = "retrieval_embedding_failed"
    category = "embedding_failed"
    public_message = "Threat intelligence query embedding failed."


class RetrievalIndexError(RetrievalServiceError):
    code = "retrieval_index_failed"
    category = "index_failed"
    public_message = "Threat intelligence index search failed."


class EvidenceSufficiencyStatus(str, Enum):
    SUFFICIENT = "sufficient"
    INSUFFICIENT = "insufficient"
    CONFLICTING = "conflicting"
    UNVERIFIABLE = "unverifiable"


class ChallengeCategory(str, Enum):
    CONTRADICTORY_EVIDENCE = "contradictory_evidence"
    PLAUSIBLE_BENIGN_ALTERNATIVE = "plausible_benign_alternative"
    SHARED_SOURCE_DEPENDENCE = "shared_source_dependence"
    CONCLUSION_EXCEEDS_EVIDENCE = "conclusion_exceeds_evidence"
    UNVERIFIED_REFERENCE_OR_INFERENCE = "unverified_reference_or_inference"
    MISSING_CRITICAL_CONTEXT = "missing_critical_context"


class ChallengeMateriality(str, Enum):
    MATERIAL = "material"
    ADVISORY = "advisory"


_VALID_TARGET_SCOPES = frozenset({
    "claim",
    "risk_dimension",
    "investigation",
    "specialist_report",
})


def build_challenge_id(
    *,
    category: ChallengeCategory | str,
    target_scope: str,
    target_id: str,
    challenged_assumption: str,
    affected_conclusion: str,
    challenged_finding_refs: Sequence[str] = (),
    supporting_evidence_ids: Sequence[str] = (),
    missing_context_categories: Sequence[str] = (),
) -> str:
    """Build a deterministic, collision-safe challenge identifier."""
    category_enum = _enum_value(category, ChallengeCategory, "category")
    scope_text = _require_text(target_scope, "target_scope").strip()
    target_text = _require_text(target_id, "target_id").strip()
    assumption_text = " ".join(
        _require_text(challenged_assumption, "challenged_assumption").split()
    )
    conclusion_text = " ".join(
        _require_text(affected_conclusion, "affected_conclusion").split()
    )
    payload = {
        "category": category_enum.value,
        "target_scope": scope_text,
        "target_id": target_text,
        "challenged_assumption": assumption_text,
        "affected_conclusion": conclusion_text,
        "challenged_finding_refs": sorted(
            set(_string_tuple(challenged_finding_refs, "challenged_finding_refs"))
        ),
        "supporting_evidence_ids": sorted(
            set(_string_tuple(supporting_evidence_ids, "supporting_evidence_ids"))
        ),
        "missing_context_categories": sorted(
            set(
                _string_tuple(
                    missing_context_categories,
                    "missing_context_categories",
                )
            )
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    digest = hashlib.sha256(encoded).hexdigest()[:16]
    return f"ch-{category_enum.value}-{scope_text}-{digest}"


@dataclass(frozen=True)
class SufficiencyAssessment:
    target_scope: str
    target_id: str
    status: EvidenceSufficiencyStatus | str
    rationale: str
    supporting_evidence_ids: tuple[str, ...] = ()
    contradicting_evidence_ids: tuple[str, ...] = ()
    ineligible_evidence_ids: tuple[str, ...] = ()
    missing_requirements: tuple[str, ...] = ()
    independent_source_count: int = 0
    blocking_challenge_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        scope = _require_text(self.target_scope, "target_scope").strip()
        if scope not in _VALID_TARGET_SCOPES:
            raise ValueError(
                "target_scope must be one of: "
                + ", ".join(sorted(_VALID_TARGET_SCOPES))
                + "."
            )
        object.__setattr__(self, "target_scope", scope)
        object.__setattr__(
            self, "target_id", _require_text(self.target_id, "target_id").strip()
        )
        object.__setattr__(
            self,
            "status",
            _enum_value(self.status, EvidenceSufficiencyStatus, "status"),
        )
        object.__setattr__(
            self, "rationale", _require_text(self.rationale, "rationale")
        )
        for field_name in (
            "supporting_evidence_ids",
            "contradicting_evidence_ids",
            "ineligible_evidence_ids",
            "missing_requirements",
            "blocking_challenge_ids",
        ):
            values = tuple(
                dict.fromkeys(_string_tuple(getattr(self, field_name), field_name))
            )
            object.__setattr__(self, field_name, values)
        if (
            not isinstance(self.independent_source_count, int)
            or isinstance(self.independent_source_count, bool)
            or self.independent_source_count < 0
        ):
            raise ValueError(
                "independent_source_count must be a non-negative integer."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_scope": self.target_scope,
            "target_id": self.target_id,
            "status": self.status.value,
            "rationale": self.rationale,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "contradicting_evidence_ids": list(self.contradicting_evidence_ids),
            "ineligible_evidence_ids": list(self.ineligible_evidence_ids),
            "missing_requirements": list(self.missing_requirements),
            "independent_source_count": self.independent_source_count,
            "blocking_challenge_ids": list(self.blocking_challenge_ids),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "SufficiencyAssessment":
        return cls(
            target_scope=payload.get("target_scope"),
            target_id=payload.get("target_id"),
            status=payload.get("status"),
            rationale=payload.get("rationale"),
            supporting_evidence_ids=payload.get("supporting_evidence_ids", ()),
            contradicting_evidence_ids=payload.get("contradicting_evidence_ids", ()),
            ineligible_evidence_ids=payload.get("ineligible_evidence_ids", ()),
            missing_requirements=payload.get("missing_requirements", ()),
            independent_source_count=payload.get("independent_source_count", 0),
            blocking_challenge_ids=payload.get("blocking_challenge_ids", ()),
        )


@dataclass(frozen=True)
class ChallengeRecord:
    category: ChallengeCategory | str
    materiality: ChallengeMateriality | str
    target_scope: str
    target_id: str
    affected_conclusion: str
    challenged_assumption: str
    materiality_rationale: str
    challenged_finding_refs: tuple[str, ...] = ()
    supporting_evidence_ids: tuple[str, ...] = ()
    missing_context_categories: tuple[str, ...] = ()
    challenge_id: str = ""

    def __post_init__(self) -> None:
        category = _enum_value(self.category, ChallengeCategory, "category")
        materiality = _enum_value(
            self.materiality, ChallengeMateriality, "materiality"
        )
        scope = _require_text(self.target_scope, "target_scope").strip()
        if scope not in _VALID_TARGET_SCOPES:
            raise ValueError(
                "target_scope must be one of: "
                + ", ".join(sorted(_VALID_TARGET_SCOPES))
                + "."
            )
        target_id = _require_text(self.target_id, "target_id").strip()
        affected_conclusion = _require_text(
            self.affected_conclusion, "affected_conclusion"
        )
        challenged_assumption = _require_text(
            self.challenged_assumption, "challenged_assumption"
        )
        materiality_rationale = _require_text(
            self.materiality_rationale, "materiality_rationale"
        )
        finding_refs = tuple(
            dict.fromkeys(
                _string_tuple(
                    self.challenged_finding_refs, "challenged_finding_refs"
                )
            )
        )
        evidence_ids = tuple(
            dict.fromkeys(
                _string_tuple(
                    self.supporting_evidence_ids, "supporting_evidence_ids"
                )
            )
        )
        missing_categories = tuple(
            dict.fromkeys(
                _string_tuple(
                    self.missing_context_categories,
                    "missing_context_categories",
                )
            )
        )
        if not evidence_ids and not missing_categories:
            raise ValueError(
                "ChallengeRecord must cite supporting_evidence_ids or "
                "missing_context_categories."
            )
        challenge_id = (
            _require_text(self.challenge_id, "challenge_id").strip()
            if isinstance(self.challenge_id, str) and self.challenge_id.strip()
            else build_challenge_id(
                category=category,
                target_scope=scope,
                target_id=target_id,
                challenged_assumption=challenged_assumption,
                affected_conclusion=affected_conclusion,
                challenged_finding_refs=finding_refs,
                supporting_evidence_ids=evidence_ids,
                missing_context_categories=missing_categories,
            )
        )
        object.__setattr__(self, "category", category)
        object.__setattr__(self, "materiality", materiality)
        object.__setattr__(self, "target_scope", scope)
        object.__setattr__(self, "target_id", target_id)
        object.__setattr__(self, "affected_conclusion", affected_conclusion)
        object.__setattr__(self, "challenged_assumption", challenged_assumption)
        object.__setattr__(self, "materiality_rationale", materiality_rationale)
        object.__setattr__(self, "challenged_finding_refs", finding_refs)
        object.__setattr__(self, "supporting_evidence_ids", evidence_ids)
        object.__setattr__(self, "missing_context_categories", missing_categories)
        object.__setattr__(self, "challenge_id", challenge_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "category": self.category.value,
            "materiality": self.materiality.value,
            "target_scope": self.target_scope,
            "target_id": self.target_id,
            "affected_conclusion": self.affected_conclusion,
            "challenged_assumption": self.challenged_assumption,
            "materiality_rationale": self.materiality_rationale,
            "challenged_finding_refs": list(self.challenged_finding_refs),
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "missing_context_categories": list(self.missing_context_categories),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "ChallengeRecord":
        return cls(
            challenge_id=payload.get("challenge_id", ""),
            category=payload.get("category"),
            materiality=payload.get("materiality"),
            target_scope=payload.get("target_scope"),
            target_id=payload.get("target_id"),
            affected_conclusion=payload.get("affected_conclusion"),
            challenged_assumption=payload.get("challenged_assumption"),
            materiality_rationale=payload.get("materiality_rationale"),
            challenged_finding_refs=payload.get("challenged_finding_refs", ()),
            supporting_evidence_ids=payload.get("supporting_evidence_ids", ()),
            missing_context_categories=payload.get("missing_context_categories", ()),
        )
