"""Adapters from supported alert formats into the canonical TrustSOC contract."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import csv
import io
import ipaddress
import json
import math
import re
from typing import Any, Protocol

from ingestion.cicids2017 import CANONICAL_COLUMNS, CICIDS_COLUMNS
from ingestion.models import (
    CanonicalSOCAlert,
    NormalizationIssue,
    NormalizedSeverity,
    normalize_cve_values,
    normalize_severity,
    remove_ground_truth,
)


@dataclass(frozen=True)
class AdapterIssue:
    code: str
    field: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "field": self.field, "message": self.message}


class AdapterError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "invalid_input",
        issues: tuple[AdapterIssue, ...] = (),
    ) -> None:
        super().__init__(message)
        self.code = code
        self.issues = issues or (AdapterIssue(code, "$", message),)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": str(self),
            "issues": [issue.to_dict() for issue in self.issues],
        }


class SourceAdapter(Protocol):
    source_type: str

    def normalize(self, payload: Any) -> CanonicalSOCAlert: ...


def _key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def _first(data: Mapping[str, Any], *names: str) -> tuple[str | None, Any]:
    normalized = {_key(key): str(key) for key in data}
    for name in names:
        actual = normalized.get(_key(name))
        if actual is not None:
            return actual, data[actual]
    return None, None


def _leaf_paths(value: Any, prefix: str) -> list[str]:
    if isinstance(value, Mapping):
        return [
            path
            for key, child in value.items()
            for path in _leaf_paths(child, f"{prefix}.{key}")
        ]
    return [prefix]


def _timestamp(value: Any, source_field: str, issues: list[NormalizationIssue]) -> datetime | None:
    if value in (None, ""):
        return None
    if not isinstance(value, (str, datetime)):
        issues.append(NormalizationIssue(
            "invalid_timestamp", source_field, "Timestamp is not a string or datetime."
        ))
        return None
    try:
        if isinstance(value, datetime):
            parsed = value
        else:
            text = value.strip()
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                if source_field == "timestamp":
                    parsed = datetime.strptime(text, "%m/%d/%Y %H:%M:%S")
                else:
                    raise
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("Timezone is missing.")
        return parsed
    except ValueError:
        issues.append(NormalizationIssue(
            "invalid_timestamp",
            source_field,
            "Timestamp must be valid ISO-8601 and include a timezone.",
        ))
        return None


def _typed_value(
    value: Any,
    canonical_field: str,
    source_field: str | None,
    issues: list[NormalizationIssue],
    invalid_fields: list[str],
) -> Any:
    if value in (None, ""):
        return None
    try:
        if canonical_field in {"source_ip", "destination_ip"}:
            if not isinstance(value, str):
                raise ValueError("IP address must be a string.")
            return str(ipaddress.ip_address(value.strip()))
        if canonical_field in {"source_port", "destination_port"}:
            if isinstance(value, bool):
                raise ValueError("Port must be an integer.")
            if isinstance(value, str):
                if not value.strip().isdigit():
                    raise ValueError("Port must be an integer.")
                value = int(value.strip())
            if not isinstance(value, int) or not 0 <= value <= 65535:
                raise ValueError("Port must be between 0 and 65535.")
            return value
    except ValueError as error:
        invalid_fields.append(canonical_field)
        issues.append(NormalizationIssue(
            f"invalid_{canonical_field}",
            source_field or canonical_field,
            str(error),
            "error",
        ))
        raise AdapterError(
            f"Invalid {canonical_field}: {error}",
            code=f"invalid_{canonical_field}",
            issues=(AdapterIssue(
                f"invalid_{canonical_field}", source_field or canonical_field, str(error)
            ),),
        ) from error
    return value


def _raw_mapping(
    payload: Any, *, allow_non_finite: bool = False
) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        raise AdapterError(
            "The selected source adapter requires a JSON object or field mapping.",
            code="invalid_payload_shape",
        )
    clean, _ = remove_ground_truth(payload)
    if not isinstance(clean, dict):
        raise AdapterError("Input must be a JSON object.", code="invalid_payload_shape")
    if allow_non_finite:
        clean = _preserve_non_finite(clean)
    try:
        json.dumps(clean, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise AdapterError(
            "Payload must contain finite JSON-compatible values.",
            code="invalid_json_value",
        ) from error
    return clean


def _preserve_non_finite(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _preserve_non_finite(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_preserve_non_finite(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        if math.isnan(value):
            return "NaN"
        return "-Infinity" if value < 0 else "Infinity"
    return value


def _base_normalize(
    payload: Mapping[str, Any],
    *,
    source_type: str,
    source_system: str | None = None,
    event_id: Any = None,
    timestamp: Any = None,
    timestamp_field: str = "timestamp",
    category: str | None = None,
    event_type: Any = None,
    severity: Any = None,
    normalized_severity_override: NormalizedSeverity | None = None,
    source_ip: Any = None,
    destination_ip: Any = None,
    source_port: Any = None,
    destination_port: Any = None,
    protocol: Any = None,
    host: Mapping[str, Any] | None = None,
    endpoint: Mapping[str, Any] | None = None,
    user: Mapping[str, Any] | None = None,
    network_telemetry: Mapping[str, Any] | None = None,
    endpoint_telemetry: Mapping[str, Any] | None = None,
    detection_name: Any = None,
    signature: Any = None,
    rule_id: Any = None,
    description: Any = None,
    evidence_references: Any = None,
    source_fields: Mapping[str, str | None] | None = None,
    unsupported_fields: tuple[str, ...] = (),
    known_fields: set[str] | None = None,
) -> CanonicalSOCAlert:
    issues: list[NormalizationIssue] = []
    invalid_fields: list[str] = []
    source_fields = dict(source_fields or {})
    timestamp_value = _timestamp(timestamp, timestamp_field, issues)
    if any(issue.code == "invalid_timestamp" for issue in issues):
        invalid_fields.append("event_timestamp")
    values = {}
    for field_name, value in (
        ("source_ip", source_ip),
        ("destination_ip", destination_ip),
        ("source_port", source_port),
        ("destination_port", destination_port),
    ):
        values[field_name] = _typed_value(
            value, field_name, source_fields.get(field_name), issues, invalid_fields
        )

    normalized_severity = normalized_severity_override or normalize_severity(severity)
    if (
        severity not in (None, "")
        and normalize_severity(severity) is None
        and normalized_severity_override is None
    ):
        issues.append(NormalizationIssue(
            "unknown_severity",
            source_fields.get("severity", "severity"),
            "Severity value is preserved but has no normalized equivalent.",
        ))
    mapped_fields = set(source_fields.values()) | {
        "event_id", "timestamp", "event_type", "severity", "source_ip",
        "destination_ip", "source_port", "destination_port", "protocol",
        "host", "endpoint", "user", "detection_name", "signature",
        "rule_id", "description", "evidence_provenance",
    }
    known_fields = known_fields or set()
    unknown = tuple(
        str(key) for key in payload
        if _key(key) not in {_key(item) for item in known_fields | mapped_fields}
    )
    missing: list[str] = []
    for name, value in (
        ("event_id", event_id),
        ("event_timestamp", timestamp),
        ("severity", severity),
    ):
        if value in (None, ""):
            missing.append(name)
    provenance = {
        field_name: {
            "source_field": source_field,
            "source_type": source_type,
            "transformation": (
                "normalized" if field_name in {
                    "event_timestamp", "severity", "source_ip", "destination_ip",
                    "source_port", "destination_port",
                } else "mapped"
            ),
        }
        for field_name, source_field in source_fields.items()
        if source_field is not None
    }
    for container_name, container in (
        ("host", host),
        ("endpoint", endpoint),
        ("user", user),
        ("network_telemetry", network_telemetry),
        ("endpoint_telemetry", endpoint_telemetry),
    ):
        for key in container or {}:
            path = f"{container_name}.{key}"
            for leaf_path in _leaf_paths(container[key], path):
                provenance[leaf_path] = {
                    "source_field": leaf_path.removeprefix(
                        f"{container_name}."
                    ),
                    "source_type": source_type,
                    "transformation": "source field preserved",
                }
    for context_key in ("software", "software_version", "cve_id", "affected_product"):
        if context_key not in payload:
            continue
        raw_val = payload.get(context_key)
        if context_key == "cve_id":
            cleaned_cve, had_invalid = normalize_cve_values(raw_val)
            if had_invalid:
                if "cve_id" not in invalid_fields:
                    invalid_fields.append("cve_id")
                issues.append(NormalizationIssue(
                    "invalid_cve_id",
                    "cve_id",
                    "CVE identifier failed format validation and was not treated as an observed fact.",
                ))
            if cleaned_cve is not None:
                for leaf_path in _leaf_paths(cleaned_cve, "cve_id"):
                    provenance[leaf_path] = {
                        "source_field": "cve_id",
                        "source_type": source_type,
                        "transformation": "normalized" if isinstance(raw_val, str) and raw_val.strip() != cleaned_cve else "source field preserved",
                    }
        elif isinstance(raw_val, bool):
            if context_key not in invalid_fields:
                invalid_fields.append(context_key)
            issues.append(NormalizationIssue(
                f"invalid_{context_key}",
                context_key,
                f"Field {context_key!r} failed validation and was not treated as an observed fact.",
            ))
        elif raw_val not in (None, ""):
            for leaf_path in _leaf_paths(raw_val, context_key):
                provenance[leaf_path] = {
                    "source_field": leaf_path,
                    "source_type": source_type,
                    "transformation": "source field preserved",
                }
    source_metadata = {
        "adapter": source_type,
        "source_system": source_system,
        "unsupported_fields": list(unsupported_fields),
        "unknown_fields": list(unknown),
    }
    vendor_metadata = {
        key: payload[key]
        for key in ("vendor_metadata", "vendor", "product", "sensor", "source", "device")
        if key in payload
    }
    if vendor_metadata:
        source_metadata["vendor_metadata"] = vendor_metadata
    if evidence_references is None:
        references: tuple[str, ...] = ()
    elif isinstance(evidence_references, str):
        references = (evidence_references,)
    elif isinstance(evidence_references, (list, tuple)):
        references = tuple(evidence_references)
    else:
        raise AdapterError(
            "evidence_references must be a string or list of strings.",
            code="invalid_evidence_references",
        )
    return CanonicalSOCAlert(
        event_id=str(event_id).strip() if event_id not in (None, "") else None,
        source_system=str(source_system).strip() if source_system not in (None, "") else None,
        source_type=source_type,
        event_timestamp=timestamp_value,
        event_category=category,
        event_type=str(event_type) if event_type not in (None, "") else None,
        severity_original=severity if severity not in ("",) else None,
        severity_normalized=normalized_severity or (
            NormalizedSeverity.UNKNOWN if severity not in (None, "") else None
        ),
        source_ip=values["source_ip"],
        destination_ip=values["destination_ip"],
        source_port=values["source_port"],
        destination_port=values["destination_port"],
        protocol=str(protocol) if protocol not in (None, "") else None,
        host=host or {},
        endpoint=endpoint or {},
        user=user or {},
        network_telemetry=network_telemetry or {},
        endpoint_telemetry=endpoint_telemetry or {},
        detection_name=str(detection_name) if detection_name not in (None, "") else None,
        signature=str(signature) if signature not in (None, "") else None,
        rule_id=str(rule_id) if rule_id not in (None, "") else None,
        description=str(description) if description not in (None, "") else None,
        evidence_references=references,
        raw_event=payload,
        source_metadata=source_metadata,
        field_provenance=provenance,
        missing_fields=tuple(missing),
        unsupported_fields=unsupported_fields,
        unknown_fields=unknown,
        invalid_fields=tuple(invalid_fields),
        quality_warnings=tuple(issues),
    )


class GenericSIEMJSONAdapter:
    source_type = "generic_siem_json"
    _MAP = {
        "event_id": ("event_id", "alert_id", "id", "uuid"),
        "timestamp": ("event_timestamp", "timestamp", "@timestamp", "time"),
        "event_category": ("event_category", "category"),
        "event_type": ("event_type", "type"),
        "severity": ("severity", "priority", "level", "risk"),
        "source_ip": ("source_ip", "src_ip", "src", "client_ip"),
        "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "dst"),
        "source_port": ("source_port", "src_port", "sport"),
        "destination_port": ("destination_port", "dst_port", "dport"),
        "protocol": ("protocol", "network_protocol", "proto"),
        "detection_name": ("detection_name", "signature", "rule_name", "title"),
        "signature": ("signature", "signature_name"),
        "rule_id": ("rule_id", "signature_id", "rule_identifier"),
        "description": ("description", "message", "reason"),
        "source_system": ("source_system", "product", "sensor"),
        "evidence_references": ("evidence_references", "evidence_refs", "references"),
    }

    def normalize(self, payload: Any) -> CanonicalSOCAlert:
        data = _raw_mapping(payload)
        found = {name: _first(data, *aliases) for name, aliases in self._MAP.items()}
        relevant = {
            "eventid", "alertid", "timestamp", "severity", "priority", "level",
            "sourceip", "srcip", "destinationip", "destip", "dstip", "detectionname",
            "rulename", "description", "message", "signature",
            "network_telemetry", "endpoint_telemetry", "source_type",
            "source_system", "event_category", "event_type", "category", "type",
            "cveid", "affectedproduct", "software", "softwareversion",
        }
        if not any(_key(key) in relevant for key in data):
            raise AdapterError(
                "JSON object does not contain recognizable alert fields.",
                code="unsupported_payload",
            )
        source = data.get("source") if isinstance(data.get("source"), Mapping) else {}
        destination = data.get("destination") if isinstance(data.get("destination"), Mapping) else {}
        nested_src = source.get("ip") if source else None
        nested_dst = destination.get("ip") if destination else None
        get = lambda name: found[name][1]
        source_ip = get("source_ip") if get("source_ip") is not None else nested_src
        destination_ip = get("destination_ip") if get("destination_ip") is not None else nested_dst
        source_port = get("source_port")
        if source_port is None and source:
            source_port = source.get("port")
        destination_port = get("destination_port")
        if destination_port is None and destination:
            destination_port = destination.get("port")
        event_id = get("event_id")
        timestamp_field = found["timestamp"][0] or "timestamp"
        source_fields = {
            name: found[name][0]
            for name in found if found[name][0] is not None
        }
        if source_ip is not None and source_fields.get("source_ip") is None:
            source_fields["source_ip"] = "source.ip"
        if destination_ip is not None and source_fields.get("destination_ip") is None:
            source_fields["destination_ip"] = "destination.ip"
        return _base_normalize(
            data,
            source_type=self.source_type,
            source_system=get("source_system"),
            event_id=event_id,
            timestamp=get("timestamp"),
            timestamp_field=timestamp_field,
            category=get("event_category") or "security_alert",
            event_type=get("event_type"),
            severity=get("severity"),
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=get("protocol"),
            host=(
                data.get("host")
                if isinstance(data.get("host"), Mapping)
                else {"name": data["host"]}
                if isinstance(data.get("host"), str)
                else {}
            ),
            endpoint=data.get("endpoint") if isinstance(data.get("endpoint"), Mapping) else {},
            user=data.get("user") if isinstance(data.get("user"), Mapping) else {},
            network_telemetry=data.get("network_telemetry", {}),
            endpoint_telemetry=data.get("endpoint_telemetry", {}),
            detection_name=get("detection_name"),
            signature=get("signature"),
            rule_id=get("rule_id"),
            description=get("description"),
            evidence_references=get("evidence_references"),
            source_fields=source_fields,
            known_fields=set(self._MAP) | {
                alias for aliases in self._MAP.values() for alias in aliases
            } | {
                "source", "destination", "host", "endpoint", "user", "asset",
                "account", "authentication_events", "software", "software_version",
                "cve_id", "affected_product", "rule_name", "detection_reason",
                "source_alert", "security_event_context",
            },
        )


_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d+)\s+(?P<timestamp>\S+)\s+"
    r"(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+(?P<structured>(?:-|\[.*\]))\s?(?P<message>.*)$"
)
_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<app>[^:\s]+)"
    r"(?:\[(?P<procid>\d+)\])?:\s?(?P<message>.*)$"
)


class SyslogAdapter:
    source_type = "syslog"

    def normalize(self, payload: Any) -> CanonicalSOCAlert:
        if isinstance(payload, Mapping):
            data = _raw_mapping(payload)
            raw = data.get("message", data.get("raw", data.get("syslog")))
            if not isinstance(raw, str):
                raise AdapterError(
                    "Syslog mapping must include a string message, raw, or syslog field.",
                    code="invalid_syslog",
                )
            envelope = data
        elif isinstance(payload, str):
            raw = payload
            envelope = {}
        else:
            raise AdapterError("Syslog input must be a string or mapping.", code="invalid_syslog")
        line = raw.strip()
        match = _RFC5424.match(line)
        format_name = "rfc5424"
        if not match:
            match = _RFC3164.match(line)
            format_name = "rfc3164"
        if not match:
            if not line:
                raise AdapterError("Syslog message is empty.", code="invalid_syslog")
            return _base_normalize(
                {"message": line, **envelope},
                source_type=self.source_type,
                source_system="syslog",
                category="syslog_event",
                event_type="unstructured_syslog",
                description=line,
                source_fields={"description": "message"},
                known_fields={"message", "raw", "syslog"},
                unsupported_fields=("syslog_header",),
            )
        groups = match.groupdict()
        structured = groups.get("structured")
        timestamp = groups.get("timestamp")
        parsed_timestamp = (
            timestamp
            if format_name == "rfc5424" and timestamp != "-"
            else None
        )
        timestamp_field = "timestamp"
        pri = int(groups["pri"])
        if pri > 191:
            raise AdapterError(
                "Syslog PRI must be between 0 and 191.",
                code="invalid_syslog_priority",
                issues=(AdapterIssue(
                    "invalid_syslog_priority", "PRI", "Value must be between 0 and 191."
                ),),
            )
        facility = pri // 8
        priority = pri % 8
        syslog_severity = (
            "critical" if priority <= 2 else
            "high" if priority == 3 else
            "medium" if priority == 4 else
            "low" if priority == 5 else
            "informational"
        )
        parsed = {
            "message": groups.get("message") or "",
            "host": {"name": groups.get("host")},
            "application": groups.get("app"),
            "process_id": groups.get("procid"),
            "message_id": groups.get("msgid"),
            "structured_data": structured,
            "priority": priority,
            "facility": facility,
            "format": format_name,
        }
        merged = {**envelope, **parsed}
        event_id = envelope.get("event_id") or envelope.get("id")
        result = _base_normalize(
            merged,
            source_type=self.source_type,
            source_system=groups.get("app") or "syslog",
            event_id=event_id,
            timestamp=parsed_timestamp,
            timestamp_field=timestamp_field,
            category="syslog_event",
            event_type="structured_syslog" if structured != "-" else "syslog",
            severity=envelope.get("severity", priority),
            normalized_severity_override=(
                normalize_severity(envelope["severity"])
                if envelope.get("severity") is not None
                else NormalizedSeverity(syslog_severity)
            ),
            host={"name": groups.get("host")},
            detection_name=groups.get("msgid"),
            description=groups.get("message"),
            source_fields={
                "event_timestamp": "timestamp",
                "description": "message",
                "severity": "PRI",
            },
            known_fields={
                "message", "raw", "syslog", "event_id", "id", "severity",
                "pri", "host", "application", "process_id", "message_id",
                "structured_data", "priority", "facility", "format",
            },
        )
        return result


class NetworkFlowCSVAdapter:
    source_type = "network_flow_csv"

    def normalize(self, payload: Any) -> CanonicalSOCAlert:
        if isinstance(payload, str):
            try:
                reader = csv.reader(io.StringIO(payload), strict=True)
                headers = next(reader)
                rows = list(reader)
            except csv.Error as error:
                raise AdapterError("Malformed CSV record.", code="malformed_csv") from error
            except StopIteration as error:
                raise AdapterError("CSV input is empty.", code="invalid_csv_shape") from error
            stripped_headers = [header.strip() for header in headers]
            if not stripped_headers or any(not header for header in stripped_headers):
                raise AdapterError(
                    "CSV headers must be non-empty.",
                    code="invalid_csv_header",
                )
            if len({_key(header) for header in stripped_headers}) != len(stripped_headers):
                raise AdapterError(
                    "CSV headers contain duplicate fields.",
                    code="duplicate_csv_header",
                )
            if len(rows) != 1:
                raise AdapterError(
                    "CSV alert input must contain headers and exactly one data row.",
                    code="invalid_csv_shape",
                )
            if tuple(_key(value) for value in rows[0]) == tuple(
                _key(value) for value in stripped_headers
            ):
                raise AdapterError(
                    "CSV input contains a repeated header instead of an alert row.",
                    code="repeated_csv_header",
                )
            if len(rows[0]) != len(stripped_headers):
                raise AdapterError(
                    f"CSV row has {len(rows[0])} fields; expected {len(stripped_headers)}.",
                    code="csv_row_width",
                )
            data = dict(zip(stripped_headers, rows[0]))
        else:
            data = _raw_mapping(payload)
        if not isinstance(data, Mapping) or not data:
            raise AdapterError("CSV flow record is empty.", code="invalid_csv_shape")
        return _normalize_network_flow(data, source_type=self.source_type)


class CICIDS2017Adapter:
    source_type = "cicids2017"

    def normalize(self, payload: Any) -> CanonicalSOCAlert:
        data = _raw_mapping(payload, allow_non_finite=True)
        if not any(_key(key) in {
            "label", "flowduration", "totfwdpackets", "totalfwdpackets", "destinationport",
        } for key in data):
            raise AdapterError(
                "Record does not match the CICIDS2017 flow schema.",
                code="unsupported_payload",
            )
        numeric_feature_keys = {
            _key(name)
            for name in CANONICAL_COLUMNS
            if name.casefold() != "label"
        }
        issues = []
        for field_name, value in data.items():
            if _key(field_name) not in numeric_feature_keys or value in (None, ""):
                continue
            try:
                if isinstance(value, bool):
                    raise ValueError
                numeric_value = float(value)
                if not math.isfinite(numeric_value):
                    continue
            except (TypeError, ValueError):
                issues.append(AdapterIssue(
                    "invalid_numeric_feature",
                    str(field_name),
                    "CICIDS2017 telemetry values must be numeric, missing, NaN, or infinity.",
                ))
        if issues:
            raise AdapterError(
                "CICIDS2017 record contains invalid numeric features.",
                code="invalid_numeric_feature",
                issues=tuple(issues),
            )
        return _normalize_network_flow(data, source_type=self.source_type)


def _normalize_network_flow(
    data: Mapping[str, Any], *, source_type: str
) -> CanonicalSOCAlert:
    clean, removed_paths = remove_ground_truth(data)
    if not isinstance(clean, Mapping):
        raise AdapterError("Network flow input must be an object.", code="invalid_payload_shape")
    normalized_keys = {_key(key): str(key) for key in clean}

    def get(*names: str) -> tuple[str | None, Any]:
        for name in names:
            actual = normalized_keys.get(_key(name))
            if actual is not None:
                return actual, clean[actual]
        return None, None

    is_cicids = source_type == "cicids2017"
    aliases = {
        "event_id": ("record_id", "_record_id", "event_id", "id"),
        "timestamp": ("timestamp", "flow_start_time"),
        "source_ip": ("source_ip", "src_ip", "source"),
        "destination_ip": ("destination_ip", "dst_ip", "destination"),
        "source_port": ("source_port", "src_port", "sport"),
        "destination_port": ("destination_port", "dst_port", "dport"),
        "protocol": ("protocol", "proto"),
    }
    chosen = {name: get(*values) for name, values in aliases.items()}
    if is_cicids:
        aliases["timestamp"] = ("timestamp", "flow_start_time")
        chosen = {name: get(*values) for name, values in aliases.items()}
    warnings: list[NormalizationIssue] = []
    telemetry: dict[str, Any] = {}
    for key, value in clean.items():
        if key in {actual for actual, _ in chosen.values() if actual} or _key(key) in {
            "sourcefile", "sourcerow", "sourcerownumber", "rownumber", "duplicategroupid",
            "recordid", "ingestionid",
        }:
            continue
        if isinstance(value, str):
            normalized = value.strip()
            if not normalized:
                telemetry[key] = None
                continue
            if normalized.casefold() in {"nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}:
                telemetry[key] = None
                warnings.append(NormalizationIssue(
                    "non_finite_numeric",
                    str(key),
                    "Non-finite or NaN value represented as missing telemetry.",
                ))
                continue
            try:
                number = float(normalized)
                telemetry[key] = int(number) if number.is_integer() else number
                continue
            except ValueError:
                telemetry[key] = normalized
                continue
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if isinstance(value, float) and not math.isfinite(value):
                telemetry[key] = None
                warnings.append(NormalizationIssue(
                    "non_finite_numeric",
                    str(key),
                    "Non-finite or NaN value represented as missing telemetry.",
                ))
            else:
                telemetry[key] = value
        else:
            telemetry[key] = value
    fields = {
        name: actual
        for name, (actual, _) in chosen.items() if actual is not None
    }
    event_id = chosen["event_id"][1]
    source_file = clean.get("_source_file") or clean.get("source_file")
    source_system = "CICIDS2017" if is_cicids else (
        str(clean.get("source_system")) if clean.get("source_system") else "network_flow_csv"
    )
    source_fields = {
        canonical: source_field
        for canonical, source_field in fields.items()
    }
    recognized_network_fields = {
        *CICIDS_COLUMNS,
        *CANONICAL_COLUMNS,
        "record_id",
        "_record_id",
        "duplicate_group_id",
        "source_file",
        "_source_file",
        "source_row_number",
        "row_number",
        "source_system",
        "description",
        "id",
        "event_id",
        "source_ip",
        "src_ip",
        "source",
        "destination_ip",
        "dst_ip",
        "destination",
        "source_port",
        "src_port",
        "sport",
        "destination_port",
        "dst_port",
        "dport",
        "protocol",
        "proto",
        "timestamp",
        "flow_start_time",
    }
    result = _base_normalize(
        clean,
        source_type=source_type,
        source_system=source_system,
        event_id=event_id,
        timestamp=chosen["timestamp"][1],
        timestamp_field=fields.get("timestamp", "timestamp"),
        category="network_flow",
        event_type="cicids2017_flow" if is_cicids else "network_flow",
        severity=None,
        source_ip=chosen["source_ip"][1],
        destination_ip=chosen["destination_ip"][1],
        source_port=chosen["source_port"][1],
        destination_port=chosen["destination_port"][1],
        protocol=chosen["protocol"][1],
        network_telemetry=telemetry,
        detection_name=clean.get("Label") if not is_cicids else None,
        description=clean.get("description"),
        source_fields=source_fields,
        known_fields=recognized_network_fields,
    )
    # Labels, including case- and whitespace-variant CICIDS headers, never enter the event.
    if is_cicids:
        object.__setattr__(result, "detection_name", None)
        object.__setattr__(result, "severity_original", None)
        object.__setattr__(result, "severity_normalized", None)
    if source_file or clean.get("source_row_number") is not None or clean.get("duplicate_group_id") is not None:
        metadata = dict(result.source_metadata)
        if source_file:
            metadata["source_file"] = str(source_file)
        row_number = clean.get("source_row_number") or clean.get("row_number")
        if row_number is not None:
            metadata["source_row_number"] = row_number
        group_id = clean.get("duplicate_group_id")
        if group_id is not None:
            metadata["duplicate_group_id"] = str(group_id)
        object.__setattr__(result, "source_metadata", metadata)
    if removed_paths:
        metadata = dict(result.source_metadata)
        metadata["ground_truth_fields_excluded"] = list(removed_paths)
        object.__setattr__(result, "source_metadata", metadata)
    if warnings:
        object.__setattr__(result, "quality_warnings", result.quality_warnings + tuple(warnings))
    return result


class GenericEDRJSONAdapter:
    source_type = "generic_edr_json"

    def normalize(self, payload: Any) -> CanonicalSOCAlert:
        data = _raw_mapping(payload)
        normalized = {_key(key): str(key) for key in data}
        edr_markers = {
            "process", "processname", "processid", "commandline",
            "parentprocess", "hostname", "deviceid", "filehash", "username",
        }
        if not any(key in edr_markers for key in normalized):
            raise AdapterError(
                "JSON object does not contain recognizable endpoint-event fields.",
                code="unsupported_payload",
            )
        def find(*names: str) -> tuple[str | None, Any]:
            return _first(data, *names)
        event_id = find("event_id", "alert_id", "id")
        timestamp = find("timestamp", "event_timestamp", "@timestamp")
        source_ip = find("source_ip", "src_ip", "ip_address")
        host_name = find("hostname", "host_name", "device_name")
        process = data.get("process")
        if not isinstance(process, Mapping):
            process = {
                key: value for key, value in data.items()
                if _key(key) in {
                    "processname", "processid", "commandline", "parentprocess",
                    "parentprocessname", "filehash", "imagepath",
                }
            }
        endpoint = {
            key: value for key, value in data.items()
            if _key(key) in {"deviceid", "hostname", "host_name", "device_name", "os"}
        }
        user = data.get("user") if isinstance(data.get("user"), Mapping) else {
            "name": data.get("username") or data.get("user_name")
        } if data.get("username") or data.get("user_name") else {}
        evidence_references = find("evidence_references", "evidence_refs", "references")
        return _base_normalize(
            data,
            source_type=self.source_type,
            source_system=data.get("source_system") or data.get("vendor") or "generic_edr",
            event_id=event_id[1],
            timestamp=timestamp[1],
            timestamp_field=timestamp[0] or "timestamp",
            category="endpoint_security",
            event_type=data.get("event_type") or data.get("event_action"),
            severity=data.get("severity"),
            source_ip=source_ip[1],
            host={"name": host_name[1]} if host_name[1] else {},
            endpoint=endpoint,
            user=user,
            endpoint_telemetry={"process": dict(process)},
            detection_name=data.get("detection_name") or data.get("rule_name"),
            rule_id=data.get("rule_id"),
            description=data.get("description") or data.get("message"),
            evidence_references=evidence_references[1],
            source_fields={
                name: pair[0] for name, pair in {
                    "event_id": event_id,
                    "event_timestamp": timestamp,
                    "source_ip": source_ip,
                    "host": (find("hostname", "host_name", "device_name")[0], host_name[1]),
                    "evidence_references": evidence_references,
                }.items() if pair[0]
            },
            known_fields={
                "event_id", "alert_id", "id", "timestamp", "event_timestamp",
                "@timestamp", "source_ip", "src_ip", "ip_address", "hostname",
                "host_name", "device_name", "process", "process_name",
                "processname", "process_id", "processid", "command_line",
                "commandline", "parent_process", "parentprocess",
                "parent_process_name", "parentprocessname", "file_hash",
                "filehash", "image_path", "imagepath", "device_id", "deviceid",
                "os", "user", "username", "user_name", "source_system",
                "vendor", "event_type", "event_action", "severity",
                "detection_name", "rule_name", "rule_id", "description",
                "message", "evidence_references", "evidence_refs", "references",
                "asset", "account", "authentication_events", "software",
                "software_version", "cve_id", "affected_product",
            },
        )


_WAZUH_MAX_STRING_FIELD_LEN = 8192


def _wazuh_level_to_severity(level: Any) -> tuple[NormalizedSeverity | None, Any, bool]:
    """Map Wazuh numeric rule.level (0-15+) without inventing missing severity.

    Returns (normalized_severity, original_value, is_invalid).
    """
    if level in (None, ""):
        return None, None, False
    if isinstance(level, bool):
        return NormalizedSeverity.UNKNOWN, level, True
    parsed: int | None = None
    if isinstance(level, int):
        parsed = level
    elif isinstance(level, str) and level.strip().isdigit():
        parsed = int(level.strip())
    if parsed is None or parsed < 0 or parsed > 16:
        return NormalizedSeverity.UNKNOWN, level, True
    if parsed <= 3:
        return NormalizedSeverity.INFORMATIONAL, parsed, False
    if parsed <= 6:
        return NormalizedSeverity.LOW, parsed, False
    if parsed <= 11:
        return NormalizedSeverity.MEDIUM, parsed, False
    if parsed <= 14:
        return NormalizedSeverity.HIGH, parsed, False
    return NormalizedSeverity.CRITICAL, parsed, False


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else []
    if isinstance(value, (list, tuple)):
        items: list[str] = []
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                items.append(entry.strip())
        return list(dict.fromkeys(items))
    return []


def _bound_wazuh_payload(data: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Keep a bounded representation of oversized Wazuh text fields for diagnostics."""
    bounded = dict(data)
    truncated: list[str] = []
    for key in ("full_log", "previous_log"):
        raw = bounded.get(key)
        if isinstance(raw, str) and len(raw) > _WAZUH_MAX_STRING_FIELD_LEN:
            bounded[key] = raw[:_WAZUH_MAX_STRING_FIELD_LEN]
            truncated.append(key)
    return bounded, truncated


class WazuhAlertAdapter:
    """Normalize Wazuh alert JSON while preserving rule.mitre.* as candidate metadata only."""

    source_type = "wazuh"

    def normalize(self, payload: Any) -> CanonicalSOCAlert:
        data = _raw_mapping(payload)
        rule = data.get("rule") if isinstance(data.get("rule"), Mapping) else {}
        agent = data.get("agent") if isinstance(data.get("agent"), Mapping) else {}
        manager = data.get("manager") if isinstance(data.get("manager"), Mapping) else {}
        decoder = data.get("decoder") if isinstance(data.get("decoder"), Mapping) else {}
        event_data = data.get("data") if isinstance(data.get("data"), Mapping) else {}

        wazuh_markers = ("rule", "agent", "manager", "decoder", "location", "full_log", "predecoder")
        if not any(isinstance(data.get(k), (Mapping, str)) and data.get(k) for k in wazuh_markers):
            raise AdapterError(
                "JSON object does not contain recognizable Wazuh alert fields.",
                code="unsupported_payload",
            )

        bounded_raw, truncated_fields = _bound_wazuh_payload(data)

        event_id = data.get("id") or data.get("event_id")
        if event_id is not None and not isinstance(event_id, (str, int)):
            event_id = None
        timestamp = data.get("timestamp") or data.get("@timestamp")

        norm_sev, orig_sev, sev_invalid = _wazuh_level_to_severity(rule.get("level"))

        # Map agent metadata safely without inventing values.
        host: dict[str, Any] = {}
        if isinstance(agent.get("name"), str) and agent["name"].strip():
            host["name"] = agent["name"].strip()
        if isinstance(agent.get("id"), str) and agent["id"].strip():
            host["agent_id"] = agent["id"].strip()
        agent_ip = agent.get("ip") if isinstance(agent.get("ip"), str) and agent["ip"].strip() else None
        if agent_ip is not None:
            try:
                host["ip"] = str(ipaddress.ip_address(agent_ip.strip()))
            except ValueError:
                pass

        # Network fields from Wazuh data.* (when valid/present).
        src_ip = event_data.get("srcip") or event_data.get("src_ip") or event_data.get("source_ip")
        dst_ip = event_data.get("dstip") or event_data.get("dst_ip") or event_data.get("destination_ip")
        src_port = event_data.get("srcport") or event_data.get("src_port") or event_data.get("source_port")
        dst_port = event_data.get("dstport") or event_data.get("dst_port") or event_data.get("destination_port")
        protocol = event_data.get("protocol") or event_data.get("proto")

        # Optional user context from Wazuh data.* (without fabricating identities).
        user: dict[str, Any] = {}
        src_user = event_data.get("srcuser") or event_data.get("src_user") or event_data.get("username")
        dst_user = event_data.get("dstuser") or event_data.get("dst_user")
        if isinstance(src_user, str) and src_user.strip():
            user["username"] = src_user.strip()
        if isinstance(dst_user, str) and dst_user.strip():
            user["target_username"] = dst_user.strip()

        # Preserve safe endpoint/decoder/location metadata.
        endpoint: dict[str, Any] = {}
        if isinstance(agent.get("id"), str) and agent["id"].strip():
            endpoint["agent_id"] = agent["id"].strip()
        if isinstance(agent.get("name"), str) and agent["name"].strip():
            endpoint["hostname"] = agent["name"].strip()

        endpoint_telemetry: dict[str, Any] = {}
        if isinstance(data.get("location"), str) and data["location"].strip():
            endpoint_telemetry["log_location"] = data["location"].strip()
        if isinstance(decoder.get("name"), str) and decoder["name"].strip():
            endpoint_telemetry["decoder"] = decoder["name"].strip()

        rule_id = str(rule["id"]).strip() if rule.get("id") not in (None, "") else None
        rule_description = (
            rule["description"].strip()
            if isinstance(rule.get("description"), str) and rule["description"].strip()
            else None
        )
        rule_groups = _as_str_list(rule.get("groups"))

        # CRITICAL PROVENANCE RULE:
        # Wazuh rule.mitre.* fields are candidate/reference metadata ONLY.
        # Keep them strictly under source_metadata with explicit non-factual markers
        # so they are never promoted into observed factual evidence or corroboration.
        raw_mitre = rule.get("mitre") if isinstance(rule.get("mitre"), Mapping) else {}
        mitre_ids = _as_str_list(raw_mitre.get("id"))
        mitre_tactics = _as_str_list(raw_mitre.get("tactic"))
        mitre_techniques = _as_str_list(raw_mitre.get("technique"))
        has_mitre_candidates = bool(mitre_ids or mitre_tactics or mitre_techniques)

        manager_name = (
            manager["name"].strip()
            if isinstance(manager.get("name"), str) and manager["name"].strip()
            else None
        )
        source_system = f"wazuh:{manager_name}" if manager_name else "wazuh"

        source_fields: dict[str, str | None] = {}
        if event_id not in (None, ""):
            source_fields["event_id"] = "id" if data.get("id") is not None else "event_id"
        if timestamp not in (None, ""):
            source_fields["event_timestamp"] = "timestamp" if data.get("timestamp") is not None else "@timestamp"
        if orig_sev is not None:
            source_fields["severity"] = "rule.level"
        if rule_id is not None:
            source_fields["rule_id"] = "rule.id"
        if rule_description is not None:
            source_fields["description"] = "rule.description"
            source_fields["detection_name"] = "rule.description"
        if src_ip not in (None, ""):
            source_fields["source_ip"] = "data.srcip"
        if dst_ip not in (None, ""):
            source_fields["destination_ip"] = "data.dstip"
        if src_port not in (None, ""):
            source_fields["source_port"] = "data.srcport"
        if dst_port not in (None, ""):
            source_fields["destination_port"] = "data.dstport"
        if protocol not in (None, ""):
            source_fields["protocol"] = "data.protocol"

        result = _base_normalize(
            bounded_raw,
            source_type=self.source_type,
            source_system=source_system,
            event_id=event_id,
            timestamp=timestamp,
            timestamp_field=source_fields.get("event_timestamp") or "timestamp",
            category=rule_groups[0] if rule_groups else "security_alert",
            event_type=decoder.get("name") if isinstance(decoder.get("name"), str) and decoder["name"].strip() else None,
            severity=orig_sev,
            normalized_severity_override=norm_sev,
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol=protocol,
            host=host,
            endpoint=endpoint,
            user=user,
            endpoint_telemetry=endpoint_telemetry,
            detection_name=rule_description,
            signature=rule_id,
            rule_id=rule_id,
            description=rule_description,
            evidence_references=(),
            source_fields=source_fields,
            known_fields={
                "id", "event_id", "timestamp", "@timestamp", "rule", "agent",
                "manager", "decoder", "location", "data", "full_log",
                "previous_log", "predecoder", "syscheck", "cluster", "input",
            },
        )

        # Attach Wazuh-specific provenance & candidate MITRE metadata without
        # promoting rule.mitre.* into observed evidence or factual corroboration.
        metadata = dict(result.source_metadata)
        metadata["source_integration"] = "wazuh"
        if manager_name:
            metadata["manager_name"] = manager_name
        if decoder.get("name"):
            metadata["decoder_name"] = str(decoder["name"]).strip()
        if data.get("location"):
            metadata["location"] = str(data["location"]).strip()
        if rule_groups:
            metadata["rule_groups"] = rule_groups
        if truncated_fields:
            metadata["truncated_fields"] = truncated_fields
        if has_mitre_candidates:
            metadata["mitre_candidates"] = {
                "ids": mitre_ids,
                "tactics": mitre_tactics,
                "techniques": mitre_techniques,
                "kind": "retrieved_reference",
                "source_attribution": "wazuh_rule_mitre_candidate",
                "treat_as_factual_evidence": False,
                "note": (
                    "Candidate ATT&CK tags emitted by Wazuh rule metadata. "
                    "Reference intelligence only; never independently establishes observed attacker behavior."
                ),
            }
        object.__setattr__(result, "source_metadata", metadata)

        if sev_invalid:
            warnings = result.quality_warnings + (
                NormalizationIssue(
                    "invalid_wazuh_rule_level",
                    "rule.level",
                    "Wazuh rule.level must be an integer between 0 and 16.",
                ),
            )
            object.__setattr__(result, "quality_warnings", warnings)
            invalid_fields = tuple(dict.fromkeys((*result.invalid_fields, "severity")))
            object.__setattr__(result, "invalid_fields", invalid_fields)

        if agent_ip is not None and "ip" not in host:
            warnings = result.quality_warnings + (
                NormalizationIssue(
                    "invalid_agent_ip",
                    "agent.ip",
                    "Wazuh agent.ip failed IP address validation and was excluded.",
                ),
            )
            object.__setattr__(result, "quality_warnings", warnings)

        return result


_ADAPTERS: dict[str, SourceAdapter] = {
    "generic_siem_json": GenericSIEMJSONAdapter(),
    "siem_json": GenericSIEMJSONAdapter(),
    "syslog": SyslogAdapter(),
    "network_flow_csv": NetworkFlowCSVAdapter(),
    "csv_network_flow": NetworkFlowCSVAdapter(),
    "generic_edr_json": GenericEDRJSONAdapter(),
    "edr_json": GenericEDRJSONAdapter(),
    "cicids2017": CICIDS2017Adapter(),
    "cicids": CICIDS2017Adapter(),
    "wazuh": WazuhAlertAdapter(),
}


def register_adapter(source_type: str, adapter: SourceAdapter) -> None:
    key = source_type.strip().casefold()
    if not key:
        raise ValueError("source_type must not be empty.")
    if key in _ADAPTERS:
        raise ValueError(f"Adapter already registered for {key!r}.")
    _ADAPTERS[key] = adapter


def normalize_event(
    payload: Any,
    source_type: str | None = None,
    *,
    format: str | None = None,
) -> CanonicalSOCAlert:
    selected = (format or source_type or "generic_siem_json").strip().casefold()
    adapter = _ADAPTERS.get(selected)
    if adapter is None:
        raise AdapterError(
            f"Unsupported source type or format: {selected!r}.",
            code="unsupported_source_type",
        )
    return adapter.normalize(payload)
