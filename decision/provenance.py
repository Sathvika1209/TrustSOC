"""Dependency-free evidence provenance helpers."""

from copy import deepcopy
import math


PROVENANCE_FIELDS = (
    "source",
    "source_host",
    "destination_host",
    "alert_timestamp",
    "time_window",
)

CATEGORIES = (
    "network_flow",
    "endpoint_telemetry",
    "identity_telemetry",
    "asset_and_vulnerability_context",
    "security_event_context",
)


def _is_missing(value):
    if value is None:
        return True
    try:
        if math.isnan(value):
            return True
    except (TypeError, ValueError):
        pass
    try:
        comparison = value != value
        try:
            if bool(comparison):
                return True
        except (TypeError, ValueError):
            pass
    except (TypeError, ValueError):
        pass
    return str(value).strip() == ""


def provenance_value(value):
    """Represent a supplied scalar without turning missing data into a fact."""
    if _is_missing(value):
        return {"status": "unavailable", "value": None}
    return {"status": "observed", "value": value}


def unavailable_value():
    return {"status": "not_supplied", "value": None}


def _row_value(row, names):
    for name in names:
        value = row.get(name)
        if not _is_missing(value):
            return value
    return None


def build_sample_provenance(row):
    """Build provenance for an offline flow sample without inferring its origin."""
    network_flow = {
        "category": "network_flow",
        "availability": "observed",
        "source": {
            "status": "observed",
            "value": "offline/sample network-flow input",
            "note": (
                "The local dataset filename is not treated as the originating "
                "security system."
            ),
        },
        "source_host": provenance_value(
            _row_value(row, ("Source IP", "Source Host", "Src IP"))
        ),
        "destination_host": provenance_value(
            _row_value(row, ("Destination IP", "Destination Host", "Dst IP"))
        ),
        "alert_timestamp": provenance_value(
            _row_value(row, ("Timestamp", "timestamp", "Alert Timestamp"))
        ),
        "time_window": {
            "status": "not_supplied",
            "start": None,
            "end": None,
        },
    }

    provenance = {"network_flow": network_flow}
    for category in CATEGORIES[1:]:
        provenance[category] = {
            "category": category,
            "availability": "unavailable",
            **{field: unavailable_value() for field in PROVENANCE_FIELDS},
        }
    return provenance


def copy_provenance(provenance):
    """Copy caller-supplied provenance so reports cannot mutate the alert."""
    if not isinstance(provenance, dict):
        raise TypeError("Evidence provenance must be a mapping.")
    return deepcopy(provenance)
