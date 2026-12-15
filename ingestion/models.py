"""Canonical, source-neutral SOC alert contract."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import json
import math
import re

from typing import Any
from uuid import uuid4


class NormalizedSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


_SEVERITY_ALIASES = {
    "emergency": NormalizedSeverity.CRITICAL,
    "alert": NormalizedSeverity.CRITICAL,
    "critical": NormalizedSeverity.CRITICAL,
    "fatal": NormalizedSeverity.CRITICAL,
    "error": NormalizedSeverity.HIGH,
    "high": NormalizedSeverity.HIGH,
    "warning": NormalizedSeverity.MEDIUM,
    "warn": NormalizedSeverity.MEDIUM,
    "medium": NormalizedSeverity.MEDIUM,
    "notice": NormalizedSeverity.LOW,
    "low": NormalizedSeverity.LOW,
    "informational": NormalizedSeverity.INFORMATIONAL,
    "info": NormalizedSeverity.INFORMATIONAL,
    "debug": NormalizedSeverity.INFORMATIONAL,
    "unknown": NormalizedSeverity.UNKNOWN,
}

_CICIDS_WORKFLOW_FIELDS = {
    "Destination Port": ("service", "destination_port"),
    "Flow Duration": ("flow", "duration"),
    "Total Fwd Packets": ("flow", "forward_packets"),
    "Total Backward Packets": ("flow", "backward_packets"),
    "Total Length of Fwd Packets": ("flow", "forward_bytes"),
    "Total Length of Bwd Packets": ("flow", "backward_bytes"),
    "Flow Bytes/s": ("traffic", "bytes_per_second"),
    "Flow Packets/s": ("traffic", "packets_per_second"),
    "Fwd Packets/s": ("traffic", "forward_packets_per_second"),
    "Bwd Packets/s": ("traffic", "backward_packets_per_second"),
    "Fwd Packet Length Mean": ("packet_characteristics", "forward_length_mean"),
    "Bwd Packet Length Mean": ("packet_characteristics", "backward_length_mean"),
    "Packet Length Mean": ("packet_characteristics", "packet_length_mean"),
    "Packet Length Std": ("packet_characteristics", "packet_length_std"),
    "Flow IAT Mean": ("timing", "flow_iat_mean"),
    "Flow IAT Std": ("timing", "flow_iat_std"),
    "Flow IAT Max": ("timing", "flow_iat_max"),
    "Flow IAT Min": ("timing", "flow_iat_min"),
    "FIN Flag Count": ("tcp_flags", "fin"),
    "SYN Flag Count": ("tcp_flags", "syn"),
    "RST Flag Count": ("tcp_flags", "rst"),
    "PSH Flag Count": ("tcp_flags", "psh"),
    "ACK Flag Count": ("tcp_flags", "ack"),
    "URG Flag Count": ("tcp_flags", "urg"),
    "Init_Win_bytes_forward": ("connection", "init_window_forward"),
    "Init_Win_bytes_backward": ("connection", "init_window_backward"),
    "Active Mean": ("connection", "active_mean"),
    "Idle Mean": ("connection", "idle_mean"),
}
_WORKFLOW_TO_NETWORK_FIELD = {
    f"{group}.{alias}": source_key
    for source_key, (group, alias) in _CICIDS_WORKFLOW_FIELDS.items()
}
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def normalize_cve_values(value: Any) -> tuple[Any, bool]:
    """Validate and normalize scalar/sequence/mapping CVE values without fabricating facts."""
    if value is None:
        return None, False
    if isinstance(value, bool):
        return None, True
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None, False
        if _CVE_PATTERN.fullmatch(cleaned):
            return cleaned.upper(), False
        return None, True
    if isinstance(value, Mapping):
        cleaned_map: dict[str, Any] = {}
        had_invalid = False
        for key, child in value.items():
            norm_child, child_invalid = normalize_cve_values(child)
            if child_invalid:
                had_invalid = True
            if norm_child is not None:
                cleaned_map[str(key)] = norm_child
        return (cleaned_map or None), had_invalid
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        cleaned_list: list[Any] = []
        had_invalid = False
        for item in value:
            norm_item, item_invalid = normalize_cve_values(item)
            if item_invalid:
                had_invalid = True
            if norm_item is not None:
                cleaned_list.append(norm_item)
        return (cleaned_list or None), had_invalid
    return None, True


def _sanitize_evidence_group_value(key: str, value: Any) -> tuple[Any, bool]:
    """Preserve valid mappings, sequences, or scalars for top-level alert groups."""
    if key == "cve_id":
        return normalize_cve_values(value)
    if value is None:
        return None, False
    if isinstance(value, Mapping):
        return deepcopy(dict(value)), False
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        cleaned_items: list[Any] = []
        had_invalid = False
        for item in value:
            cleaned_item, item_invalid = _sanitize_evidence_group_value(
                f"{key}[]", item
            )
            if item_invalid:
                had_invalid = True
            if cleaned_item is not None:
                cleaned_items.append(cleaned_item)
        return (cleaned_items or None), had_invalid
    if isinstance(value, bool):
        if key in {"software", "software_version", "affected_product"} or key.endswith("[]"):
            return None, True
        return value, False
    if isinstance(value, str):
        cleaned = value.strip()
        return (cleaned if cleaned else None), False
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None, True
        return value, False
    return None, True


def normalize_severity(value: Any) -> NormalizedSeverity | None:
    if not isinstance(value, str):
        return None
    return _SEVERITY_ALIASES.get(value.strip().casefold())


def _ground_truth_key(key: Any) -> bool:
    normalized = "".join(
        character for character in str(key).casefold() if character.isalnum()
    )
    if normalized in {
        "label",
        "labels",
        "groundtruth",
        "groundtruthlabel",
        "targetlabel",
        "attacklabel",
        "class",
        "classlabel",
    } or "groundtruth" in normalized:
        return True
    return normalized.endswith("label") and normalized not in {
        "severitylabel",
        "risklabel",
    }


def remove_ground_truth(value: Any, path: str = "") -> tuple[Any, tuple[str, ...]]:
    """Copy JSON-like data while excluding known ground-truth label keys."""
    removed: list[str] = []
    if isinstance(value, Mapping):
        result = {}
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            if _ground_truth_key(key):
                removed.append(child_path)
                continue
            clean_child, child_removed = remove_ground_truth(child, child_path)
            result[str(key)] = clean_child
            removed.extend(child_removed)
        return result, tuple(removed)
    if isinstance(value, (list, tuple)):
        result = []
        for index, child in enumerate(value):
            clean_child, child_removed = remove_ground_truth(
                child, f"{path}[{index}]"
            )
            result.append(clean_child)
            removed.extend(child_removed)
        return result, tuple(removed)
    return deepcopy(value), ()


def _json_value(value: Any, field_name: str) -> Any:
    try:
        return json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError, OverflowError) as error:
        raise ValueError(f"{field_name} must contain finite JSON values.") from error


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{name} must be a mapping.")
    sanitized, _ = remove_ground_truth(value)
    return _json_value(sanitized, name)


def _timestamp(value: Any, name: str) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError(f"{name} must be an ISO-8601 timestamp.") from error
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime or ISO-8601 string.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone.")
    return value.astimezone(timezone.utc)


def _ip_address(value: Any, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a valid IP address or null.")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as error:
        raise ValueError(f"{name} must be a valid IP address.") from error


def _port(value: Any, name: str) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer from 0 through 65535.")
    if isinstance(value, str):
        if not value.strip().isdigit():
            raise ValueError(f"{name} must be an integer from 0 through 65535.")
        value = int(value.strip())
    if not isinstance(value, int) or not 0 <= value <= 65535:
        raise ValueError(f"{name} must be an integer from 0 through 65535.")
    return value


@dataclass(frozen=True)
class NormalizationIssue:
    code: str
    field: str
    message: str
    severity: str = "warning"

    def __post_init__(self) -> None:
        if not self.code.strip() or not self.field.strip() or not self.message.strip():
            raise ValueError("Normalization issues require code, field, and message.")
        if self.severity not in {"warning", "error"}:
            raise ValueError("Issue severity must be warning or error.")

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "field": self.field,
            "message": self.message,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class CanonicalSOCAlert:
    """Validated event envelope; source-specific fields remain provenance-backed."""

    ingestion_id: str = field(default_factory=lambda: str(uuid4()))
    schema_version: str = "1.0"
    event_id: str | None = None
    source_system: str | None = None
    source_type: str = "generic_siem_json"
    event_timestamp: datetime | None = None
    ingested_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    event_category: str | None = None
    event_type: str | None = None
    severity_original: Any = None
    severity_normalized: NormalizedSeverity | str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    host: Mapping[str, Any] = field(default_factory=dict)
    endpoint: Mapping[str, Any] = field(default_factory=dict)
    user: Mapping[str, Any] = field(default_factory=dict)
    network_telemetry: Mapping[str, Any] = field(default_factory=dict)
    endpoint_telemetry: Mapping[str, Any] = field(default_factory=dict)
    detection_name: str | None = None
    signature: str | None = None
    rule_id: str | None = None
    description: str | None = None
    evidence_references: tuple[str, ...] = ()
    raw_event: Mapping[str, Any] | str = field(default_factory=dict)
    source_metadata: Mapping[str, Any] = field(default_factory=dict)
    field_provenance: Mapping[str, Any] = field(default_factory=dict)
    missing_fields: tuple[str, ...] = ()
    unsupported_fields: tuple[str, ...] = ()
    unknown_fields: tuple[str, ...] = ()
    invalid_fields: tuple[str, ...] = ()
    quality_warnings: tuple[NormalizationIssue, ...] = ()

    def __post_init__(self) -> None:
        for name in ("ingestion_id", "schema_version", "source_type"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string.")
        if self.event_id is not None and (
            not isinstance(self.event_id, str) or not self.event_id.strip()
        ):
            raise ValueError("event_id must be a non-empty string or null.")
        if self.source_system is not None and (
            not isinstance(self.source_system, str) or not self.source_system.strip()
        ):
            raise ValueError("source_system must be a non-empty string or null.")
        if self.event_category is not None and not isinstance(self.event_category, str):
            raise TypeError("event_category must be a string or null.")
        if self.event_type is not None and not isinstance(self.event_type, str):
            raise TypeError("event_type must be a string or null.")
        object.__setattr__(
            self, "event_timestamp", _timestamp(self.event_timestamp, "event_timestamp")
        )
        ingested = _timestamp(self.ingested_at, "ingested_at")
        if ingested is None:
            raise ValueError("ingested_at is required.")
        object.__setattr__(self, "ingested_at", ingested)
        object.__setattr__(self, "source_ip", _ip_address(self.source_ip, "source_ip"))
        object.__setattr__(
            self,
            "destination_ip",
            _ip_address(self.destination_ip, "destination_ip"),
        )
        object.__setattr__(self, "source_port", _port(self.source_port, "source_port"))
        object.__setattr__(
            self,
            "destination_port",
            _port(self.destination_port, "destination_port"),
        )
        if self.protocol is not None and not isinstance(self.protocol, str):
            raise TypeError("protocol must be a string or null.")
        if self.severity_normalized is not None:
            try:
                severity = (
                    self.severity_normalized
                    if isinstance(self.severity_normalized, NormalizedSeverity)
                    else NormalizedSeverity(self.severity_normalized)
                )
            except (TypeError, ValueError) as error:
                raise ValueError("severity_normalized is not recognized.") from error
            object.__setattr__(self, "severity_normalized", severity)
        if self.severity_original is not None:
            object.__setattr__(
                self, "severity_original", _json_value(self.severity_original, "severity_original")
            )
        for name in (
            "host",
            "endpoint",
            "user",
            "network_telemetry",
            "endpoint_telemetry",
            "source_metadata",
            "field_provenance",
        ):
            object.__setattr__(self, name, _mapping(getattr(self, name), name))
        if not isinstance(self.raw_event, (Mapping, str)):
            raise TypeError("raw_event must be a mapping or string.")
        clean_raw, _ = remove_ground_truth(self.raw_event)
        object.__setattr__(self, "raw_event", _json_value(clean_raw, "raw_event"))
        for name in (
            "detection_name",
            "signature",
            "rule_id",
            "description",
        ):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be a string or null.")
        for name in (
            "evidence_references",
            "missing_fields",
            "unsupported_fields",
            "unknown_fields",
            "invalid_fields",
        ):
            values = tuple(getattr(self, name))
            if any(not isinstance(item, str) or not item.strip() for item in values):
                raise ValueError(f"{name} must contain non-empty strings.")
            object.__setattr__(self, name, tuple(dict.fromkeys(values)))
        issues = tuple(self.quality_warnings)
        if not all(isinstance(item, NormalizationIssue) for item in issues):
            raise TypeError("quality_warnings must contain NormalizationIssue values.")
        object.__setattr__(self, "quality_warnings", issues)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ingestion_id": self.ingestion_id,
            "event_id": self.event_id,
            "source_system": self.source_system,
            "source_type": self.source_type,
            "event_timestamp": (
                self.event_timestamp.isoformat().replace("+00:00", "Z")
                if self.event_timestamp
                else None
            ),
            "ingested_at": self.ingested_at.isoformat().replace("+00:00", "Z"),
            "event_category": self.event_category,
            "event_type": self.event_type,
            "severity": {
                "original": deepcopy(self.severity_original),
                "normalized": (
                    self.severity_normalized.value
                    if isinstance(self.severity_normalized, NormalizedSeverity)
                    else self.severity_normalized
                ),
            },
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "host": deepcopy(dict(self.host)),
            "endpoint": deepcopy(dict(self.endpoint)),
            "user": deepcopy(dict(self.user)),
            "network_telemetry": deepcopy(dict(self.network_telemetry)),
            "endpoint_telemetry": deepcopy(dict(self.endpoint_telemetry)),
            "detection_name": self.detection_name,
            "signature": self.signature,
            "rule_id": self.rule_id,
            "description": self.description,
            "evidence_references": list(self.evidence_references),
            "raw_event": deepcopy(self.raw_event),
            "source_metadata": deepcopy(dict(self.source_metadata)),
            "field_provenance": deepcopy(dict(self.field_provenance)),
            "data_quality": {
                "missing_fields": list(self.missing_fields),
                "unsupported_fields": list(self.unsupported_fields),
                "unknown_fields": list(self.unknown_fields),
                "invalid_fields": list(self.invalid_fields),
                "warnings": [item.to_dict() for item in self.quality_warnings],
            },
        }

    def to_workflow_alert(self) -> dict[str, Any]:
        """Adapt the canonical envelope to the existing agent alert contract."""
        from decision.provenance import scrub_label_keys

        payload = (
            scrub_label_keys(dict(self.raw_event))
            if isinstance(self.raw_event, Mapping)
            else {}
        )
        alert: dict[str, Any] = {}
        runtime_invalid_fields: list[str] = []
        runtime_warnings: list[dict[str, Any]] = []
        for key in (
            "service",
            "flow",
            "traffic",
            "packet_characteristics",
            "timing",
            "tcp_flags",
            "connection",
            "process",
            "process_tree",
            "command_line",
            "endpoint_events",
            "endpoint",
            "user",
            "account",
            "authentication_events",
            "asset",
            "software",
            "software_version",
            "cve_id",
            "affected_product",
            "event_type",
            "rule_name",
            "detection_reason",
            "source_alert",
            "security_event_context",
        ):
            value = payload.get(key)
            cleaned_value, had_invalid = _sanitize_evidence_group_value(key, value)
            if had_invalid:
                if key not in self.invalid_fields and key not in runtime_invalid_fields:
                    runtime_invalid_fields.append(key)
                    runtime_warnings.append({
                        "code": f"invalid_{key}",
                        "field": key,
                        "message": f"Canonical field {key!r} failed validation and was not treated as an observed fact.",
                        "severity": "warning",
                    })
            if cleaned_value is not None:
                alert[key] = cleaned_value

        service = alert.setdefault("service", {})
        flow = alert.setdefault("flow", {})
        if self.destination_port is not None:
            service.setdefault("destination_port", self.destination_port)
        if self.source_ip is not None:
            flow.setdefault("source_ip", self.source_ip)
        if self.destination_ip is not None:
            flow.setdefault("destination_ip", self.destination_ip)
        if self.source_port is not None:
            flow.setdefault("source_port", self.source_port)
        if self.protocol is not None:
            flow.setdefault("protocol", self.protocol)
        for field_name, value in self.network_telemetry.items():
            flow.setdefault(field_name, value)
            mapped = _CICIDS_WORKFLOW_FIELDS.get(field_name)
            if mapped is not None:
                group_name, alias = mapped
                alert.setdefault(group_name, {}).setdefault(alias, value)
        if not _has_observed_value(alert.get("service")):
            alert.pop("service", None)
        if not _has_observed_value(alert.get("flow")):
            alert.pop("flow", None)
        for field_name, value in self.endpoint_telemetry.items():
            if field_name in {"process", "process_tree", "command_line", "endpoint_events"}:
                existing = alert.setdefault(field_name, {})
                if isinstance(value, Mapping):
                    existing.update(deepcopy(dict(value)))
                else:
                    existing.setdefault("value", value)
            elif value is not None:
                alert.setdefault("endpoint_events", {})[field_name] = deepcopy(value)
        if self.endpoint:
            alert.setdefault("endpoint", {}).update(deepcopy(dict(self.endpoint)))
        if self.user:
            alert.setdefault("user", {}).update(deepcopy(dict(self.user)))
        if self.host:
            alert.setdefault("asset", {}).update(deepcopy(dict(self.host)))
        security_context = alert.setdefault("security_event_context", {})
        for key, value in (
            ("severity", self.severity_normalized.value if isinstance(self.severity_normalized, NormalizedSeverity) else self.severity_normalized),
            ("event_category", self.event_category),
            ("event_type", self.event_type),
            ("detection_name", self.detection_name),
            ("signature", self.signature),
            ("rule_id", self.rule_id),
            ("description", self.description),
        ):
            if value is not None:
                security_context.setdefault(key, value)
        if self.evidence_references:
            security_context.setdefault(
                "evidence_references", list(self.evidence_references)
            )
        category_for_group = {
            "service": "network_flow",
            "flow": "network_flow",
            "traffic": "network_flow",
            "packet_characteristics": "network_flow",
            "timing": "network_flow",
            "tcp_flags": "network_flow",
            "connection": "network_flow",
            "process": "endpoint_telemetry",
            "process_tree": "endpoint_telemetry",
            "command_line": "endpoint_telemetry",
            "endpoint_events": "endpoint_telemetry",
            "endpoint": "endpoint_telemetry",
            "user": "identity_telemetry",
            "account": "identity_telemetry",
            "authentication_events": "identity_telemetry",
            "asset": "asset_and_vulnerability_context",
            "software": "asset_and_vulnerability_context",
            "software_version": "asset_and_vulnerability_context",
            "cve_id": "asset_and_vulnerability_context",
            "affected_product": "asset_and_vulnerability_context",
            "security_event_context": "security_event_context",
            "event_type": "security_event_context",
            "rule_name": "security_event_context",
            "detection_reason": "security_event_context",
            "source_alert": "security_event_context",
        }
        for key in tuple(category_for_group):
            if key in alert and not _has_observed_value(alert[key]):
                alert.pop(key, None)

        source_id = self.event_id or self.ingestion_id
        provenance: dict[str, Any] = {}
        supplied_provenance = payload.get("evidence_provenance")
        if isinstance(supplied_provenance, Mapping):
            provenance.update(deepcopy(dict(supplied_provenance)))
        categories = {
            "network_flow": any(
                _has_observed_value(alert.get(key)) for key in (
                    "service", "flow", "traffic", "packet_characteristics",
                    "timing", "tcp_flags", "connection",
                )
            ),
            "endpoint_telemetry": any(
                _has_observed_value(alert.get(key)) for key in (
                    "process", "process_tree", "command_line",
                    "endpoint_events", "endpoint",
                )
            ),
            "identity_telemetry": any(
                _has_observed_value(alert.get(key)) for key in (
                    "user", "account", "authentication_events",
                )
            ),
            "asset_and_vulnerability_context": any(
                _has_observed_value(alert.get(key)) for key in (
                    "asset", "software", "software_version", "cve_id",
                    "affected_product",
                )
            ),
            "security_event_context": _has_observed_value(alert.get("security_event_context")) or any(
                _has_observed_value(alert.get(key)) for key in (
                    "event_type", "rule_name", "detection_reason", "source_alert",
                )
            ),
        }
        grouped_fields: dict[str, dict[str, Any]] = {}
        for group, value in alert.items():
            category = category_for_group.get(group)
            if category is None or value is None:
                continue
            flattened = _flatten_values(value, group)
            grouped_fields.setdefault(category, {}).update(flattened)
        for category, available in categories.items():
            if not available:
                continue
            current = provenance.get(category)
            if not isinstance(current, Mapping):
                current = {}
            explicit_category_source = (
                deepcopy(dict(current["source"]))
                if isinstance(current.get("source"), Mapping)
                else None
            )
            entry = dict(current)
            entry.setdefault("category", category)
            entry.setdefault("availability", "observed")
            entry.setdefault(
                "source",
                {"status": "observed", "value": self.source_system or self.source_type},
            )
            fields = entry.get("fields")
            if not isinstance(fields, Mapping):
                fields = {}
            merged_fields = dict(fields)
            if entry.get("availability") == "observed":
                for path in grouped_fields.get(category, {}):
                    field_meta = self._field_provenance_for(path)
                    field_source = (
                        deepcopy(dict(field_meta["source"]))
                        if isinstance(field_meta.get("source"), Mapping)
                        else deepcopy(explicit_category_source)
                        if explicit_category_source is not None
                        else {"status": "observed", "value": source_id}
                    )
                    field_status = (
                        field_meta["status"]
                        if isinstance(field_meta.get("status"), str)
                        and field_meta["status"].strip()
                        else "observed"
                    )
                    merged_fields.setdefault(path, {
                        "status": field_status,
                        "source": field_source,
                        "source_field": field_meta.get("source_field", path),
                        "source_type": field_meta.get("source_type", self.source_type),
                        "transformation": field_meta.get(
                            "transformation", "source field preserved"
                        ),
                    })
            if merged_fields or "fields" in entry:
                entry["fields"] = merged_fields
            provenance[category] = entry
        canonical_snapshot = self.to_dict()
        if runtime_invalid_fields or runtime_warnings:
            quality = canonical_snapshot["data_quality"]
            quality["invalid_fields"] = list(dict.fromkeys((
                *quality["invalid_fields"],
                *runtime_invalid_fields,
            )))
            existing_warning_keys = {
                (item.get("code"), item.get("field"))
                for item in quality["warnings"]
                if isinstance(item, Mapping)
            }
            for warning in runtime_warnings:
                if (warning["code"], warning["field"]) not in existing_warning_keys:
                    quality["warnings"].append(warning)
        provenance["canonical_event"] = canonical_snapshot
        alert.update({
            "alert_id": self.event_id or self.ingestion_id,
            "investigation_id": payload.get("investigation_id")
            or self.event_id
            or self.ingestion_id,
            "source_type": self.source_type,
            "source_system": self.source_system,
            "event_timestamp": (
                self.event_timestamp.isoformat().replace("+00:00", "Z")
                if self.event_timestamp
                else None
            ),
            "evidence_provenance": provenance,
        })
        return scrub_label_keys(alert)

    def _field_provenance_for(self, path: str) -> Mapping[str, Any]:
        direct_aliases = {
            "service.destination_port": ("destination_port",),
            "flow.source_ip": ("source_ip",),
            "flow.destination_ip": ("destination_ip",),
            "flow.source_port": ("source_port",),
            "flow.protocol": ("protocol",),
            "security_event_context.severity": ("severity",),
            "security_event_context.event_category": ("event_category",),
            "security_event_context.event_type": ("event_type",),
            "security_event_context.detection_name": ("detection_name",),
            "security_event_context.signature": ("signature",),
            "security_event_context.rule_id": ("rule_id",),
            "security_event_context.description": ("description",),
            "security_event_context.evidence_references": ("evidence_references",),
        }
        candidates = [path, *direct_aliases.get(path, ())]
        remapped_network = _WORKFLOW_TO_NETWORK_FIELD.get(path)
        if remapped_network is not None:
            candidates.append(f"network_telemetry.{remapped_network}")
            candidates.append(remapped_network)
        if path.startswith("flow."):
            candidates.append(f"network_telemetry.{path.removeprefix('flow.')}")
        elif path.startswith("asset."):
            candidates.append(f"host.{path.removeprefix('asset.')}")
        elif path.startswith(("process.", "process_tree.", "command_line.", "endpoint_events.")):
            candidates.append(f"endpoint_telemetry.{path}")
            if path.endswith(".value"):
                candidates.append(
                    f"endpoint_telemetry.{path.removesuffix('.value')}"
                )
            if path.startswith("endpoint_events."):
                candidates.append(
                    f"endpoint_telemetry.{path.removeprefix('endpoint_events.')}"
                )
        for key in candidates:
            entry = self.field_provenance.get(key)
            if isinstance(entry, Mapping):
                return entry
        return {}


def _has_observed_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return not (isinstance(value, float) and math.isnan(value))
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, bytes):
        return len(value) > 0
    if isinstance(value, Mapping):
        return any(_has_observed_value(child) for child in value.values())
    if isinstance(value, (Sequence, set, frozenset)):
        return any(_has_observed_value(item) for item in value)
    return True


def _flatten_values(value: Any, prefix: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if isinstance(value, Mapping):
        for key, child in value.items():
            result.update(_flatten_values(child, f"{prefix}.{key}"))
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        if value:
            result[prefix] = list(value)
    elif value is not None:
        result[prefix] = value
    return result
