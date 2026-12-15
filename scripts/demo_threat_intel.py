
from pathlib import Path
import json
import argparse
import csv
from collections.abc import Mapping
import numbers
import os
import sys

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import numpy as np
import pandas as pd
import faiss
from sentence_transformers import SentenceTransformer
from retrieval_artifacts import (
    DOCS_PATH as SHARED_DOCS_PATH,
    MODEL_NAME,
    build_or_reuse_index,
)
from decision.provenance import (
    build_sample_provenance,
    copy_provenance,
    scrub_label_keys,
)

MITRE_DOCS_PATH = SHARED_DOCS_PATH

LEGACY_SAMPLE_DATA_PATH = (
    PROJECT_DIR / "data" / "processed"
    / "Friday-WorkingHours-Morning.pcap_ISCX_recovered.csv"
)
DEFAULT_NORMALIZED_SAMPLE_PATH = (
    Path(os.environ.get(
        "TRUSTSOC_PROCESSED_DATA_DIR",
        PROJECT_DIR / "data" / "processed" / "cicids2017_phase1",
    ))
    / "Friday-WorkingHours-Morning.pcap_ISCX.normalized.csv"
)
ALTERNATE_NORMALIZED_SAMPLE_PATH = (
    PROJECT_DIR
    / "data"
    / "processed"
    / "cicids2017"
    / "Friday-WorkingHours-Morning.pcap_ISCX.normalized.csv"
)
_sample_path_candidates = [DEFAULT_NORMALIZED_SAMPLE_PATH]
if "TRUSTSOC_PROCESSED_DATA_DIR" not in os.environ:
    _sample_path_candidates.append(ALTERNATE_NORMALIZED_SAMPLE_PATH)
_sample_path_candidates.append(LEGACY_SAMPLE_DATA_PATH)
SAMPLE_DATA_PATH = next(
    (path for path in _sample_path_candidates if path.exists()),
    DEFAULT_NORMALIZED_SAMPLE_PATH,
)

DETECTION_EVIDENCE_PATH = (
    PROJECT_DIR
    / "data"
    / "knowledge_base"
    / "mitre_attack"
    / "detection_evidence.json"
)

def load_mitre_documents():
    if not MITRE_DOCS_PATH.exists():
        raise FileNotFoundError(
            f"MITRE documents not found: {MITRE_DOCS_PATH}"
        )

    with open(MITRE_DOCS_PATH, "r", encoding="utf-8") as file:
        documents = json.load(file)

    if not documents:
        raise ValueError("The MITRE document collection is empty.")

    return documents



def build_mitre_index(documents, model):
    return build_or_reuse_index(faiss, documents, model, MODEL_NAME)


def retrieve_mitre_evidence(query, documents, model, index, top_k=5):
    if top_k < 1:
        raise ValueError("top_k must be at least 1.")

    query_embedding = model.encode(
        [query],
        convert_to_numpy=True
    )
    query_embedding = np.asarray(query_embedding, dtype="float32")

    distances, indices = index.search(
        query_embedding,
        min(top_k, len(documents))
    )

    results = []

    for rank, (distance, document_index) in enumerate(
        zip(distances[0], indices[0]),
        start=1
    ):
        if document_index < 0:
            continue

        document = documents[int(document_index)]

        results.append({
            "rank": rank,
            "source": document.get("source", "MITRE ATT&CK"),
            "technique_id": document.get("technique_id"),
            "name": document.get("name", "Unknown technique"),
            "description": document.get("description", ""),
            "distance": float(distance),
            "tactics": document.get("tactics", []),
            "platforms": document.get("platforms", [])
        })

    return results


def create_soc_alert(row, alert_id, evidence_provenance=None):
    def replace_missing(value):
        if isinstance(value, Mapping):
            return {key: replace_missing(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [replace_missing(item) for item in value]
        scalar = getattr(value, "item", None)
        if callable(scalar):
            value = scalar()
        return None if _is_missing(value) else value

    return replace_missing({
        "alert_id": alert_id,
        "evidence_provenance": (
            build_sample_provenance(row)
            if evidence_provenance is None
            else copy_provenance(evidence_provenance)
        ),
        "service": {
            "destination_port": row.get("Destination Port")
        },
        "flow": {
            "duration": row.get("Flow Duration"),
            "forward_packets": row.get("Total Fwd Packets"),
            "backward_packets": row.get("Total Backward Packets"),
            "forward_bytes": row.get("Total Length of Fwd Packets"),
            "backward_bytes": row.get("Total Length of Bwd Packets")
        },
        "traffic": {
            "bytes_per_second": row.get("Flow Bytes/s"),
            "packets_per_second": row.get("Flow Packets/s"),
            "forward_packets_per_second": row.get("Fwd Packets/s"),
            "backward_packets_per_second": row.get("Bwd Packets/s")
        },
        "packet_characteristics": {
            "forward_length_mean": row.get("Fwd Packet Length Mean"),
            "backward_length_mean": row.get("Bwd Packet Length Mean"),
            "packet_length_mean": row.get("Packet Length Mean"),
            "packet_length_std": row.get("Packet Length Std")
        },
        "timing": {
            "flow_iat_mean": row.get("Flow IAT Mean"),
            "flow_iat_std": row.get("Flow IAT Std"),
            "flow_iat_max": row.get("Flow IAT Max"),
            "flow_iat_min": row.get("Flow IAT Min")
        },
        "tcp_flags": {
            "fin": row.get("FIN Flag Count"),
            "syn": row.get("SYN Flag Count"),
            "rst": row.get("RST Flag Count"),
            "psh": row.get("PSH Flag Count"),
            "ack": row.get("ACK Flag Count"),
            "urg": row.get("URG Flag Count")
        },
        "connection": {
            "init_window_forward": row.get("Init_Win_bytes_forward"),
            "init_window_backward": row.get("Init_Win_bytes_backward"),
            "active_mean": row.get("Active Mean"),
            "idle_mean": row.get("Idle Mean")
        }
    })



def build_retrieval_query(alert):
    if not isinstance(alert, Mapping):
        raise TypeError("Alert must be a mapping.")

    def section(name):
        value = alert.get(name, {})
        if _is_missing(value):
            return {}
        if not isinstance(value, Mapping):
            raise TypeError(f"Alert field '{name}' must be a mapping.")
        return scrub_label_keys(value)

    def clean_value(value):
        if _is_missing(value):
            return None
        if isinstance(value, Mapping):
            cleaned = {}
            for key, item in scrub_label_keys(value).items():
                cleaned_item = clean_value(item)
                if cleaned_item is not None and not _is_missing(cleaned_item):
                    cleaned[key] = cleaned_item
            return cleaned or None
        if isinstance(value, (list, tuple)):
            cleaned = []
            for item in value:
                cleaned_item = clean_value(item)
                if cleaned_item is not None and not _is_missing(cleaned_item):
                    cleaned.append(cleaned_item)
            return cleaned or None
        return value

    service = section("service")
    flow = section("flow")
    traffic = section("traffic")
    flags = section("tcp_flags")
    timing = section("timing")
    packet = section("packet_characteristics")
    connection = section("connection")

    known_flow_keys = {
        "duration",
        "forward_packets",
        "backward_packets",
        "forward_bytes",
        "backward_bytes",
        "source_port",
        "protocol",
        "source_ip",
        "destination_ip",
    }
    known_traffic_keys = {"bytes_per_second", "packets_per_second"}
    extra_flow = {
        key: value for key, value in flow.items() if key not in known_flow_keys
    }
    extra_traffic = {
        key: value
        for key, value in traffic.items()
        if key not in known_traffic_keys
    }

    fields = [
        ("Destination port", service.get("destination_port")),
        ("Source port", flow.get("source_port")),
        ("Protocol", flow.get("protocol")),
        ("Flow duration", flow.get("duration")),
        ("Forward packets", flow.get("forward_packets")),
        ("Backward packets", flow.get("backward_packets")),
        ("Forward bytes", flow.get("forward_bytes")),
        ("Backward bytes", flow.get("backward_bytes")),
        ("Additional flow telemetry", extra_flow),
        ("Bytes per second", traffic.get("bytes_per_second")),
        ("Packets per second", traffic.get("packets_per_second")),
        ("Additional traffic telemetry", extra_traffic),
        ("TCP flags", flags),
        ("Packet characteristics", packet),
        ("Flow timing", timing),
        ("Connection telemetry", connection),
        ("Process", alert.get("process")),
        ("Process tree", alert.get("process_tree")),
        ("Command line", alert.get("command_line")),
        ("Endpoint events", alert.get("endpoint_events")),
        ("Endpoint", alert.get("endpoint")),
        ("User", alert.get("user")),
        ("Account", alert.get("account")),
        ("Authentication events", alert.get("authentication_events")),
        ("Asset", alert.get("asset")),
        ("Software", alert.get("software")),
        ("Software version", alert.get("software_version")),
        ("CVE ID", alert.get("cve_id")),
        ("Affected product", alert.get("affected_product")),
        ("Security event context", alert.get("security_event_context")),
        ("Event type", alert.get("event_type")),
        ("Rule name", alert.get("rule_name")),
        ("Detection reason", alert.get("detection_reason")),
        ("Source alert", alert.get("source_alert")),
    ]
    observations = [
        f"{label}: {cleaned}"
        for label, value in fields
        if (cleaned := clean_value(value)) is not None
    ]
    if not observations:
        observed_text = "No usable telemetry or event context supplied."
    else:
        source_meta = []
        if not _is_missing(alert.get("source_type")):
            source_meta.append(f"Source format: {alert.get('source_type')}")
        if not _is_missing(alert.get("source_system")):
            source_meta.append(f"Source system: {alert.get('source_system')}")
        observed_text = "\n".join([*source_meta, *observations])

    return f"""
Retrieve MITRE ATT&CK reference documents for investigating this
security alert.

Observed telemetry and event context:
{observed_text}

Focus on techniques whose documented behavior is relevant to the
supplied network, endpoint, identity, asset, or security-event
context. Distinguish directly observable evidence from techniques
requiring telemetry that was not supplied.

Do not infer an attack or protocol from a destination port or metadata alone.
Numeric flow statistics and alert metadata are observations, not proof of maliciousness.
Retrieved documents are candidates, not confirmed findings.
""" 


def _is_missing(value):
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, Mapping):
        return all(_is_missing(item) for item in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return all(_is_missing(item) for item in value)
    try:
        missing = pd.isna(value)
    except (TypeError, ValueError):
        return False
    return isinstance(missing, (bool, np.bool_)) and bool(missing)


def inspect_alert_evidence(alert):
    if not isinstance(alert, Mapping):
        raise TypeError("Alert must be a mapping.")

    cleaned_alert = scrub_label_keys(alert)

    evidence_categories = {
        "network_flow": [
            "flow", "traffic", "service", "tcp_flags",
            "timing", "packet_characteristics", "connection"
        ],
        "endpoint_telemetry": [
            "process", "process_tree", "command_line",
            "endpoint_events", "endpoint"
        ],
        "identity_telemetry": [
            "user", "account", "authentication_events"
        ],
        "asset_and_vulnerability_context": [
            "software", "software_version", "cve_id",
            "affected_product", "asset"
        ],
        "security_event_context": [
            "security_event_context", "event_type", "rule_name",
            "detection_reason", "source_alert"
        ]
    }

    inventory = {}

    for category, keys in evidence_categories.items():
        present = []

        for key in keys:
            value = cleaned_alert.get(key)
            if not _is_missing(value):
                present.append(key)

        inventory[category] = {"present": present}

    return inventory


def get_investigation_hint(technique_id):
    hints = {
        "T1016": (
            "Look for endpoint or network-device configuration discovery "
            "events, such as relevant command execution or configuration "
            "queries. Flow statistics alone do not establish discovery."
        ),
        "T1016.001": (
            "Look for endpoint evidence of connectivity checks, such as "
            "relevant ping, traceroute, or HTTP request activity. A flow "
            "record alone does not establish an internet connectivity check."
        ),
        "T1048": (
            "Look for evidence of data transfer, the protocol used, and "
            "whether the transfer was unauthorized or involved exfiltration. "
            "Byte counts alone do not establish data theft."
        ),
        "T1040": (
            "Look for packet-capture activity, interface monitoring, or "
            "other evidence of traffic sniffing. Network flow statistics "
            "alone do not establish packet capture."
        ),
        "T1070.007": (
            "Look for host or application logs and artifacts showing that "
            "network connection history or configuration evidence was "
            "removed. Flow statistics alone do not establish removal."
        ),
        "T1205.002": (
            "Look for evidence of socket-filter installation and packets "
            "matching the relevant filter conditions. A TCP flag or flow "
            "record alone does not establish socket-filter signaling."
        ),
        "T1005": (
            "Look for endpoint evidence of local file, database, or memory "
            "collection. Network-flow statistics alone do not establish "
            "local data collection."
        ),
    }

    return hints.get(
        technique_id,
        "Review the MITRE technique description and identify the "
        "specific host, network, or other telemetry needed to test "
        "its behavior. Do not infer applicability from retrieval alone."
    )


def _read_csv_headers(path):
    try:
        with path.open(newline="", encoding="utf-8-sig") as csv_file:
            raw_headers = next(csv.reader(csv_file), None)
    except (csv.Error, UnicodeDecodeError) as error:
        raise ValueError(f"Processed sample CSV is malformed: {path}") from error
    if not raw_headers:
        raise ValueError("Processed sample CSV has no columns.")
    headers = [name.strip() for name in raw_headers]
    if any(not name for name in headers):
        raise ValueError(
            "Processed sample CSV has an empty or malformed column name."
        )
    if len(set(headers)) != len(headers):
        raise ValueError(
            "Processed sample CSV has duplicate columns after trimming whitespace."
        )
    return headers


def load_detection_evidence():
    """Load structured MITRE detection guidance indexed by technique ID."""
    if not DETECTION_EVIDENCE_PATH.exists():
        raise FileNotFoundError(
            "Detection evidence file not found: "
            f"{DETECTION_EVIDENCE_PATH}"
        )

    with DETECTION_EVIDENCE_PATH.open("r", encoding="utf-8") as file:
        records = json.load(file)

    evidence_by_technique = {}

    for record in records:
        technique_id = record.get("technique_id")

        if not technique_id:
            continue

        if technique_id in evidence_by_technique:
            raise ValueError(
                f"Duplicate detection evidence for {technique_id}"
            )

        evidence_by_technique[technique_id] = record

    return evidence_by_technique



def validate_mitre_evidence(alert, evidence, detection_evidence=None):
    inventory = inspect_alert_evidence(alert)

    missing_context = [
        category
        for category, details in inventory.items()
        if not details["present"]
    ]

    candidates = []

    for item in evidence:
        technique_id = item.get("technique_id")
        detection_record = (
            detection_evidence.get(technique_id, {})
            if detection_evidence is not None
            else {}
        )

        strategies = detection_record.get("detection_strategies", [])

        analytics = []
        for strategy in strategies:
            for analytic in strategy.get("analytics", []):
                analytics.append({
                    "analytic_id": analytic.get("analytic_id"),
                    "name": analytic.get("name"),
                    "description": analytic.get("description", ""),
                    "platforms": analytic.get("platforms", []),
                    "log_sources": analytic.get("log_sources", []),
                })

        candidates.append({
            "source": item.get("source", "MITRE ATT&CK"),
            "technique_id": technique_id,
            "technique_name": item.get("name"),
            "retrieval_distance": item.get("distance"),
            "retrieval_status": "candidate_retrieved",
            "applicability": "insufficient_information",
            "investigation_priority": "unassessed",
            "investigation_hint": get_investigation_hint(technique_id),
            "detection_guidance": {
                "metadata_available": bool(strategies),
                "strategy_names": [
                    strategy.get("name", "")
                    for strategy in strategies
                ],
                "analytics": analytics,
            },
            "reason": (
                "Semantic retrieval returned this candidate. Its linked "
                "detection guidance is reference material, not proof that "
                "the described behavior occurred. The available alert "
                "does not establish technique applicability."
            ),
        })

    return {
        "alert_id": alert.get("alert_id"),
        "agent": "Threat Intelligence Agent",
        "overall_assessment": "insufficient_information",
        "observed_telemetry": {
            category: details["present"]
            for category, details in inventory.items()
        },
        "evidence_provenance": copy_provenance(
            alert.get("evidence_provenance", {})
        ),
        "missing_context": missing_context,
        "mitre_candidates": candidates,
    }


def load_sample_alert(sample_number):
    if (
        isinstance(sample_number, bool)
        or not isinstance(sample_number, numbers.Integral)
        or sample_number < 1
    ):
        raise ValueError("Invalid sample number: must be a positive integer.")

    if not SAMPLE_DATA_PATH.exists():
        raise FileNotFoundError(
            f"Processed sample CSV not found: {SAMPLE_DATA_PATH}"
        )

    headers = _read_csv_headers(SAMPLE_DATA_PATH)
    if "Destination Port" not in headers:
        raise ValueError(
            "Processed sample CSV is missing required column: Destination Port."
        )

    try:
        rows_seen = 0
        frame = None
        with pd.read_csv(
            SAMPLE_DATA_PATH,
            chunksize=4096,
            low_memory=False,
            encoding="utf-8-sig",
        ) as chunks:
            for chunk in chunks:
                chunk.columns = chunk.columns.str.strip()
                next_row = sample_number - rows_seen
                if next_row <= len(chunk):
                    frame = chunk.iloc[[next_row - 1]]
                    break
                rows_seen += len(chunk)
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError) as error:
        raise ValueError(
            f"Processed sample CSV is empty or malformed: {SAMPLE_DATA_PATH}"
        ) from error

    if frame is None:
        raise ValueError(
            f"No data row found for sample number {sample_number}."
        )

    # The label is deliberately excluded from the alert.
    row = frame.iloc[0].drop(labels=["Label"], errors="ignore")
    return create_soc_alert(row, f"ALERT_{sample_number:04d}")



def create_deterministic_explanation(report):
    available = [
        category.replace("_", " ")
        for category, fields in report["observed_telemetry"].items()
        if fields
    ]

    missing = [
        category.replace("_", " ")
        for category in report["missing_context"]
    ]

    candidate_count = len(report["mitre_candidates"])
    available_text = ", ".join(available) if available else "none"
    missing_text = ", ".join(missing) if missing else "none"

    return (
        f'Alert {report["alert_id"]} has an overall assessment of '
        f'{report["overall_assessment"]}. Available telemetry includes '
        f'{available_text}. Missing context includes {missing_text}. '
        f'{candidate_count} MITRE ATT&CK candidates were retrieved, but '
        f'none is established as applicable by this assessment. '
        f'Insufficient information does not mean the alert is benign.'
    )


def print_report(alert, report):
    print("\n" + "=" * 72)
    print("TRUSTSOC | THREAT INTELLIGENCE AGENT")
    print("=" * 72)

    print("\nAlert ID:", alert["alert_id"])
    print("Destination port:", alert["service"]["destination_port"])
    print("Flow duration:", alert["flow"]["duration"])
    print("Forward packets:", alert["flow"]["forward_packets"])
    print("Backward packets:", alert["flow"]["backward_packets"])
    print("Forward bytes:", alert["flow"]["forward_bytes"])
    print("Backward bytes:", alert["flow"]["backward_bytes"])
    print("Traffic rate (bytes/sec):", alert["traffic"]["bytes_per_second"])
    print("TCP flags:", alert["tcp_flags"])

    print("\nOVERALL ASSESSMENT:", report["overall_assessment"])

    print("\nRETRIEVED MITRE ATT&CK CANDIDATES")

    for item in report["mitre_candidates"]:
        print("\n" + "-" * 60)
        print(f'{item["technique_id"]} — {item["technique_name"]}')
        print("Applicability:", item["applicability"])
        print("Reason:", item["reason"])

        if item.get("retrieval_distance") is not None:
            print("Retrieval distance:", f'{item["retrieval_distance"]:.4f}')

        print("Retrieval status:", item.get(
            "retrieval_status", "candidate_retrieved"
        ))
        print("Investigation priority:", item.get(
            "investigation_priority", "unassessed"
        ))

        guidance = item.get("detection_guidance", {})
        print("\n  DETECTION GUIDANCE")
        print("  Metadata available:", guidance.get("metadata_available", False))

        strategies = guidance.get("strategy_names", [])
        if strategies:
            for strategy_name in strategies[:3]:
                print("  Strategy:", strategy_name)
            if len(strategies) > 3:
                print(f"  ... and {len(strategies) - 3} more strategies")
        else:
            print("  No linked detection strategy was loaded.")

        analytics = guidance.get("analytics", [])
        if analytics:
            print("  Analytics linked:", len(analytics))

            for analytic in analytics[:2]:
                print("  Analytic:", analytic.get("name", "Unnamed analytic"))

                description = analytic.get("description", "").strip()
                if description:
                    print("    Description:", description[:350])

                platforms = analytic.get("platforms", [])
                if platforms:
                    print("    Platforms:", ", ".join(platforms))

                sources = analytic.get("log_sources", [])
                if sources:
                    print("    Example log sources:")
                    for source in sources[:3]:
                        component = source.get("data_component") or "Unresolved component"
                        name = source.get("name") or "Unnamed source"
                        channel = source.get("channel") or "Channel unspecified"
                        print(
                            f"      - {name} | {component} | {channel[:160]}"
                        )

            if len(analytics) > 2:
                print(f"  ... and {len(analytics) - 2} more analytics")
        else:
            print("  No analytics available for this candidate.")

        print(
            "  Interpretation: Detection guidance describes what to investigate; "
            "it does not confirm this technique occurred."
        )

    print("\nEVIDENCE GAP SUMMARY")
    print("Observed in this alert:")
    print("- Network-flow summary: duration, packet counts, byte counts, and traffic rate")
    print("- TCP flag summary")

    print("Not supplied in this alert:")
    print("- Endpoint process and command-line events")
    print("- Identity and user activity events")
    print("- Asset inventory and vulnerability context")
    print("- Additional security-event logs needed to test specific detection analytics")

    print("Recommended next step:")
    print(
        "Collect relevant endpoint, identity, asset, and security-event context "
        "before determining whether a retrieved technique applies."
    )
    print(
        "The example log sources listed under detection guidance are references; "
        "their availability in this alert has not been verified."
    )

    print("\nMISSING CONTEXT")
    for category in report["missing_context"]:
        print("-", category.replace("_", " "))

    print("\nANALYST EXPLANATION")
    print(create_deterministic_explanation(report))

    print("\nLIMITATIONS")
    print(
        "Semantic retrieval identifies candidate knowledge, "
        "not proof of technique applicability."
    )
    print(
        "Detection analytics are investigation guidance. This prototype "
        "does not verify their detection conditions against raw endpoint "
        "or identity events."
    )
    print(
        "This prototype does not establish that a specific technique "
        "occurred or that the alert is benign."
    )

    print("\n" + "=" * 72)

def main():
    parser = argparse.ArgumentParser(
        description="Run the TrustSOC Threat Intelligence demo."
    )
    parser.add_argument(
        "--sample",
        type=int,
        default=1,
        help="One-based row number from the recovered CSV (default: 1)."
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=5,
        help="Number of MITRE candidates to retrieve."
    )
    args = parser.parse_args()

    if args.sample < 1:
        parser.error("--sample must be at least 1.")
    if args.top_k < 1:
        parser.error("--top-k must be at least 1.")

    print("Loading MITRE ATT&CK documents...")
    documents = load_mitre_documents()
    print(f"Loaded {len(documents)} documents.")

    print(f"Loading embedding model: {MODEL_NAME}")
    model = SentenceTransformer(MODEL_NAME)

    print("Building FAISS index...")
    index = build_mitre_index(documents, model)
    print(f"Index ready: {index.ntotal} vectors.")

    print("Loading sample alert...")
    alert = load_sample_alert(args.sample)

    query = build_retrieval_query(alert)
    evidence = retrieve_mitre_evidence(
        query, documents, model, index, top_k=args.top_k
    )

    detection_evidence = load_detection_evidence()
    print(
        "Loaded detection evidence for "
        f"{len(detection_evidence)} techniques."
    )
    report = validate_mitre_evidence(alert, evidence, detection_evidence)
    print_report(alert, report)


if __name__ == "__main__":
    main()
