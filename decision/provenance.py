"""Dependency-free evidence provenance helpers."""

from copy import deepcopy
from collections.abc import Mapping
import math


NETWORK_TELEMETRY_FEATURES = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Total",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)

PROVENANCE_FIELDS = (
    "source",
    "source_host",
    "destination_host",
    "alert_timestamp",
    "time_window",
)

_NETWORK_FEATURE_BY_NORMALIZED_NAME = {
    name.casefold(): name for name in NETWORK_TELEMETRY_FEATURES
}


def _is_label_key(key):
    return "label" in str(key).strip().casefold()


def scrub_label_keys(value):
    """Recursively remove label-like mapping keys from untrusted data."""
    if isinstance(value, Mapping):
        return {
            key: scrub_label_keys(item)
            for key, item in value.items()
            if not _is_label_key(key)
        }
    if isinstance(value, list):
        return [scrub_label_keys(item) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_label_keys(item) for item in value)
    return deepcopy(value)


def network_telemetry_features(row):
    """Return only named CICIDS network telemetry features from a row."""
    if not isinstance(row, Mapping) and not callable(getattr(row, "items", None)):
        raise TypeError("Network telemetry row must provide mapping items.")

    features = {}
    for key, value in row.items():
        if not isinstance(key, str) or _is_label_key(key):
            continue
        canonical_name = _NETWORK_FEATURE_BY_NORMALIZED_NAME.get(
            key.strip().casefold()
        )
        if canonical_name is not None:
            features[canonical_name] = value
    return features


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
    """Copy and sanitize caller provenance before retaining it."""
    if not isinstance(provenance, Mapping):
        raise TypeError("Evidence provenance must be a mapping.")
    return scrub_label_keys(provenance)
