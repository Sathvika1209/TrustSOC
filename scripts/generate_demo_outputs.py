"""Generate three genuine pre-assessment-layer TrustSOC demo images.

The script uses the existing ThreatIntelAgent resources and retrieval
implementation, but intentionally renders only the pre-suspicious-activity
report fields. It never passes Label into alert creation or retrieval.
"""

from __future__ import annotations

import argparse
import csv
import json
import numbers
import sys
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT / "outputs"
FIGURE_SIZE = (16, 10)

DEMOS = (
    {
        "output": "demo_01_alert_analysis.png",
        "title": "01 | Network Alert Analysis",
        "sample": 107618,
        "dataset_names": (
            "Tuesday-WorkingHours.pcap_ISCX.csv",
            "Friday-WorkingHours-Morning.pcap_ISCX_recovered.csv",
        ),
    },
    {
        "output": "demo_02_threat_intelligence.png",
        "title": "02 | Threat Intelligence Retrieval",
        "sample": 143659,
        "dataset_names": ("Wednesday-workingHours.pcap_ISCX.csv",),
    },
    {
        "output": "demo_03_decision_support.png",
        "title": "03 | Decision Support",
        "sample": 11348,
        "dataset_names": ("Tuesday-WorkingHours.pcap_ISCX.csv",),
    },
)


def find_dataset(names, explicit=None):
    candidates = [Path(explicit)] if explicit else []
    for root in (
        ROOT / "data" / "processed",
        ROOT / "data" / "raw" / "cicids2017" / "MachineLearningCVE",
        ROOT / "data" / "raw" / "cicids2017",
    ):
        candidates.extend(root / name for name in names)
    return next((path for path in candidates if path.exists()), None)


def read_label_after_inference(path, sample):
    if (
        isinstance(sample, bool)
        or not isinstance(sample, numbers.Integral)
        or sample < 1
    ):
        raise ValueError("Invalid sample number: must be a positive integer.")

    try:
        with path.open(
            newline="", encoding="utf-8-sig", errors="replace"
        ) as handle:
            raw_headers = next(csv.reader(handle), None)
            if not raw_headers:
                raise ValueError(f"CSV has no header: {path}")
            if any(not name.strip() for name in raw_headers):
                raise ValueError(f"CSV has an empty or malformed header: {path}")
            headers = [name.strip() for name in raw_headers]
            if len(set(headers)) != len(headers):
                raise ValueError(
                    f"CSV has duplicate columns after trimming whitespace: {path}"
                )
            if "Label" not in headers:
                raise ValueError(f"CSV is missing required column: Label.")

        rows_seen = 0
        with pd.read_csv(
            path,
            chunksize=4096,
            low_memory=False,
            encoding="utf-8-sig",
            encoding_errors="replace",
        ) as chunks:
            for chunk in chunks:
                chunk.columns = chunk.columns.str.strip()
                next_row = sample - rows_seen
                if next_row <= len(chunk):
                    return chunk["Label"].iloc[next_row - 1]
                rows_seen += len(chunk)
    except (csv.Error, pd.errors.EmptyDataError, pd.errors.ParserError) as error:
        raise ValueError(f"CSV is empty or malformed: {path}") from error

    raise ValueError(f"No data row found for sample number {sample}.")


def load_runtime():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as error:
        raise RuntimeError(
            "PNG rendering requires matplotlib, which is unavailable."
        ) from error

    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        sys.path.insert(0, str(ROOT))
        import demo_threat_intel as demo
        from agents.threat_intel import ThreatIntelAgent
        from decision.decision_layer import make_decision
    except Exception as error:
        raise RuntimeError(
            "TrustSOC runtime dependencies are unavailable."
        ) from error
    return plt, demo, ThreatIntelAgent, make_decision


def execute_real_sample(spec, dataset, runtime, top_k):
    plt, demo, threat_intel_agent, make_decision = runtime

    # Construct the existing agent so its real corpus/model/index lifecycle is
    # used. The report is assembled through its existing retrieval functions
    # without invoking the post-assessment extension in analyze_alert().
    agent = threat_intel_agent()
    alert = agent.load_alert(spec["sample"], str(dataset))
    query = demo.build_retrieval_query(alert)
    evidence = demo.retrieve_mitre_evidence(
        query, agent.documents, agent.model, agent.index, top_k=top_k
    )
    report = demo.validate_mitre_evidence(
        alert, evidence, agent.detection_evidence
    )
    decision = make_decision([report], alert_id=alert["alert_id"])
    ground_truth = read_label_after_inference(dataset, spec["sample"])
    return plt, alert, report, decision, ground_truth


def stringify(value):
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def lines(items, limit=None):
    result = []
    for item in items:
        result.append(stringify(item))
    return result[:limit] if limit else result


def render_alert_analysis(plt, spec, alert, report, decision, label, output):
    fig, axes = plt.subplots(2, 2, figsize=FIGURE_SIZE)
    fig.patch.set_facecolor("#0f172a")
    fig.suptitle(spec["title"], color="white", fontsize=22, fontweight="bold")
    fig.text(
        0.02,
        0.94,
        f"Alert ID: {alert['alert_id']} | Evaluation label read after inference: {label or 'unavailable'}",
        color="#94a3b8",
        fontsize=10,
    )

    sections = (
        ("Available network-flow features", [
            f"{key}: {value}"
            for group in ("service", "flow", "traffic", "tcp_flags")
            for key, value in alert.get(group, {}).items()
            if value is not None
        ]),
        ("Telemetry types", [
            f"{category}: {', '.join(fields) if fields else 'none'}"
            for category, fields in report["observed_telemetry"].items()
        ]),
        ("Evidence provenance", [
            f"{category}: {details.get('availability', 'not_supplied')}"
            for category, details in alert.get("evidence_provenance", {}).items()
        ] or ["not available in this input"]),
        ("Inference boundary", [
            "Label excluded before alert creation and retrieval.",
            "Network-flow evidence only; no attack confirmation.",
            f"Decision status: {decision['decision_status']}",
        ]),
    )
    for axis, (title, values) in zip(axes.flat, sections):
        axis.set_facecolor("#1e293b")
        axis.axis("off")
        axis.set_title(title, loc="left", color="#38bdf8", fontsize=13)
        axis.text(0.02, 0.92, "\n".join(values[:14]), va="top", color="#e2e8f0", fontsize=9, wrap=True)
    fig.savefig(output, dpi=100, facecolor=fig.get_facecolor())
    plt.close(fig)


def render_retrieval(plt, spec, alert, report, label, output):
    fig, axis = plt.subplots(figsize=FIGURE_SIZE)
    fig.patch.set_facecolor("#0f172a")
    axis.set_facecolor("#0f172a")
    axis.axis("off")
    axis.text(0.02, 0.96, spec["title"], color="white", fontsize=22, fontweight="bold")
    axis.text(
        0.02,
        0.91,
        f"Alert ID: {alert['alert_id']} | Evaluation label read after inference: {label or 'unavailable'}",
        color="#94a3b8",
        fontsize=10,
    )
    axis.text(
        0.02,
        0.86,
        "Actual top-k retrieval | FAISS L2 values are embedding-space distances, not confidence or probability.",
        color="#fbbf24",
        fontsize=11,
    )
    y = 0.79
    for item in report["mitre_candidates"][:5]:
        title = f"{item['technique_id']} | {item['technique_name']} | L2 distance: {item['retrieval_distance']:.6f}"
        axis.text(0.03, y, title, color="#38bdf8", fontsize=12, fontweight="bold")
        y -= 0.035
        description = item.get("reason", "Description unavailable in report.")
        axis.text(0.05, y, "\n".join(_wrap(description, 125)), color="#e2e8f0", fontsize=9)
        y -= 0.075
    fig.savefig(output, dpi=100, facecolor=fig.get_facecolor())
    plt.close(fig)


def _wrap(value, width):
    words = str(value).split()
    result, current = [], ""
    for word in words:
        if current and len(current) + len(word) + 1 > width:
            result.append(current)
            current = ""
        current += (" " if current else "") + word
    if current:
        result.append(current)
    return result


def render_decision(plt, spec, alert, report, decision, label, output):
    fig, axis = plt.subplots(figsize=FIGURE_SIZE)
    fig.patch.set_facecolor("#0f172a")
    axis.set_facecolor("#0f172a")
    axis.axis("off")
    axis.text(0.02, 0.96, spec["title"], color="white", fontsize=22, fontweight="bold")
    axis.text(0.02, 0.91, f"Alert ID: {alert['alert_id']} | Evaluation label read after inference: {label or 'unavailable'}", color="#94a3b8", fontsize=10)
    axis.text(0.02, 0.85, "Decision explanation", color="#38bdf8", fontsize=14, fontweight="bold")
    explanation = (
        "The existing decision layer preserves a conservative result. "
        "Retrieved ATT&CK candidates remain hypotheses and missing telemetry "
        "prevents a confirmed conclusion."
    )
    axis.text(0.03, 0.81, "\n".join(_wrap(explanation, 120)), color="#e2e8f0", fontsize=12)
    values = [
        f"Decision status: {decision['decision_status']}",
        f"Priority: {decision['priority']}",
        f"Confidence: {decision['confidence']}",
        "Missing evidence:",
        *[f"  - {gap['category']}" for gap in decision["evidence_gaps"]],
        "Analyst next steps:",
        *[f"  - {step}" for step in decision["analyst_next_steps"][:5]],
    ]
    axis.text(0.03, 0.68, "\n".join(values), color="#e2e8f0", fontsize=11, va="top")
    axis.text(
        0.03,
        0.18,
        "No successful detection is manufactured. No confidence, risk, or priority score is inferred.",
        color="#fbbf24",
        fontsize=11,
    )
    fig.savefig(output, dpi=100, facecolor=fig.get_facecolor())
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", help="Optional CICIDS CSV used for all three samples.")
    parser.add_argument("--top-k", type=int, default=5)
    args = parser.parse_args()
    if args.top_k < 1:
        parser.error("--top-k must be at least one")

    datasets = [
        find_dataset(spec["dataset_names"], args.data)
        for spec in DEMOS
    ]
    missing = [
        f"{spec['output']}: dataset not found"
        for spec, dataset in zip(DEMOS, datasets)
        if dataset is None
    ]
    if missing:
        raise SystemExit(
            "No images generated. Actual CICIDS2017 execution is unavailable:\n"
            + "\n".join(missing)
        )

    try:
        runtime = load_runtime()
    except RuntimeError as error:
        raise SystemExit(f"No images generated: {error}") from error

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for index, (spec, dataset) in enumerate(zip(DEMOS, datasets)):
        plt, alert, report, decision, label = execute_real_sample(
            spec, dataset, runtime, args.top_k
        )
        output = OUTPUT_DIR / spec["output"]
        if index == 0:
            render_alert_analysis(plt, spec, alert, report, decision, label, output)
        elif index == 1:
            render_retrieval(plt, spec, alert, report, label, output)
        else:
            render_decision(plt, spec, alert, report, decision, label, output)
        print(f"{output.resolve()} | generated | alert={alert['alert_id']}")


if __name__ == "__main__":
    main()
