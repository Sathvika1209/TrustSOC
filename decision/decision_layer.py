"""Minimal deterministic Decision Intelligence layer for TrustSOC.

Input : a list of agent reports (dicts), e.g. the output of
        validate_mitre_evidence() from the Threat Intelligence Agent.
Output: one structured decision record separating observed facts, retrieved
        candidates, evidence gaps, assessment status, and next steps.

It deliberately computes NO risk score, confidence, or priority: the current
agents provide no evidence that would justify one. Retrieval distance is not
copied into the decision.
"""

import math
import re

from decision.contracts import AgentReport, InvestigationContext
from decision.provenance import copy_provenance


STATUS_INSUFFICIENT = "insufficient_information"
KNOWN_STATUSES = {STATUS_INSUFFICIENT}
PRIORITY_UNASSESSED = "unassessed"
CONFIDENCE_NOT_COMPUTED = "not_computed"

GAP_GUIDANCE = {
    "endpoint_telemetry": {
        "why_it_matters": (
            "Without process, file, or host activity records, flow statistics "
            "cannot show which program produced the traffic."
        ),
        "telemetry_to_collect": (
            "process-creation and network-connection events from the involved "
            "hosts around the time of the flow"
        ),
    },
    "identity_telemetry": {
        "why_it_matters": (
            "Without authentication and account activity, it is unknown "
            "whether a user or service account was involved."
        ),
        "telemetry_to_collect": (
            "authentication and directory logs for the involved hosts and "
            "time window"
        ),
    },
    "asset_and_vulnerability_context": {
        "why_it_matters": (
            "Without asset role, criticality, and known vulnerabilities, the "
            "possible impact of the activity cannot be judged."
        ),
        "telemetry_to_collect": (
            "asset inventory details (owner, role, criticality) and "
            "vulnerability scan results for the involved hosts"
        ),
    },
    "security_event_context": {
        "why_it_matters": (
            "Without related alerts or detections, it is unknown whether "
            "this flow is isolated or part of a wider pattern."
        ),
        "telemetry_to_collect": (
            "other alerts or IDS/firewall events involving the same hosts or "
            "ports in the surrounding time window"
        ),
    },
}

GENERIC_GAP = {
    "why_it_matters": (
        "This context category was reported missing, so the evidence needed "
        "to interpret the alert is incomplete."
    ),
    "telemetry_to_collect": "data for this category from the relevant source systems",
}

BASE_LIMITATIONS = [
    "Retrieved ATT&CK techniques are candidates found by text similarity; "
    "they are not evidence that any technique occurred.",
    "Retrieval distance is not a probability, confidence, or risk score and "
    "is not used in this decision.",
    "A technique that was not retrieved is not evidence that it does not "
    "apply; the retriever has known misses on the labeled benchmark.",
    "ATT&CK detection guidance is reference material; a log source named in "
    "it is not evidence that the source exists in this environment.",
    "Missing context means the data was unavailable to this prototype, not "
    "that it is absent from the real environment.",
    "insufficient_information does not mean the alert is benign.",
    "No risk score, confidence value, or priority is computed in this version.",
]


def _gap_entry(category):
    info = GAP_GUIDANCE.get(category, GENERIC_GAP)
    return {"category": category, **info}


def _missing(value):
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
    return isinstance(value, str) and not value.strip()


def _comparison_value(value):
    """Normalize presentation-only differences without changing raw values."""
    if _missing(value):
        return None
    if isinstance(value, str):
        normalized = " ".join(value.split()).casefold()
        if re.fullmatch(r"[+-]?\d+", normalized):
            return int(normalized)
        if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)", normalized):
            return float(normalized)
        return normalized
    if isinstance(value, dict):
        return tuple(
            (key, _comparison_value(value[key]))
            for key in sorted(value)
        )
    if isinstance(value, list):
        return tuple(_comparison_value(item) for item in value)
    return value


def _iter_observations(value, path=()):
    if isinstance(value, dict):
        if "status" in value and "value" in value:
            if value.get("status") == "observed" and not _missing(value["value"]):
                yield path, value["value"]
            return
        for key, child in value.items():
            if key in {"category", "availability", "status", "note"}:
                continue
            yield from _iter_observations(child, path + (str(key),))
        return
    if isinstance(value, list):
        if value and not all(_missing(item) for item in value):
            yield path, value
        return
    if not _missing(value):
        yield path, value


def _collect_report_observations(report):
    sources = (
        ("observed_telemetry", report.get("observed_telemetry")),
        ("evidence_provenance", report.get("evidence_provenance")),
    )
    observations = []
    for source, value in sources:
        if source == "evidence_provenance" and isinstance(value, dict):
            value = copy_provenance(value)
        if not isinstance(value, dict):
            continue
        for path, observed_value in _iter_observations(value):
            if path:
                observations.append((source, ".".join(path), observed_value))
    return observations


def _find_conflicts(reports):
    by_field = {}
    for report in reports:
        explicit_agent = report.get("agent") or report.get("agent_name")
        for source, field, value in _collect_report_observations(report):
            key = (source, field)
            by_field.setdefault(key, []).append((explicit_agent, value))

    conflicts = []
    for (source, field), observations in by_field.items():
        normalized = {
            repr(_comparison_value(value))
            for _, value in observations
        }
        if len(normalized) < 2:
            continue
        entries = []
        for agent, value in observations:
            entry = {"value": value}
            if agent:
                entry["agent"] = agent
            entries.append(entry)
        conflicts.append({
            "source": source,
            "field": field,
            "observations": entries,
        })
    return conflicts


def make_decision(
    agent_reports,
    alert_id=None,
    context: InvestigationContext | None = None,
):
    if isinstance(agent_reports, AgentReport):
        agent_reports = [agent_reports]

    if isinstance(agent_reports, dict):
        agent_reports = [agent_reports]

    if agent_reports is None:
        agent_reports = []

    elif not isinstance(agent_reports, (list, tuple)):
        raise TypeError(
            "agent_reports must be an AgentReport, dict, list, tuple, or None."
        )

    reports = []
    for report in agent_reports or []:
        if isinstance(report, AgentReport):
            reports.append(report.to_decision_input(context))
        elif isinstance(report, dict):
            reports.append(report)

    limitations = list(BASE_LIMITATIONS)
    if not reports:
        limitations.append("No agent assessments were provided.")

    agents_consulted = []
    observed_facts = {}
    evidence_provenance = {}
    evidence_conflicts = _find_conflicts(reports)
    gap_categories = []
    candidates = []

    for report in reports:
        agent_name = (
            report.get("agent") or report.get("agent_name") or "unknown_agent"
        )
        status = report.get("overall_assessment")
        if status not in KNOWN_STATUSES:
            limitations.append(
                f"{agent_name} returned an unrecognized or missing status "
                f"{status!r}; it was treated as insufficient_information."
            )
            status = STATUS_INSUFFICIENT
        agents_consulted.append(
            {"agent": agent_name, "overall_assessment": status}
        )

        for limitation in report.get("limitations", ()):
            if isinstance(limitation, str) and limitation not in limitations:
                limitations.append(limitation)
        reported_conflicts = report.get("conflicts", ())
        if isinstance(reported_conflicts, (list, tuple)):
            for conflict in reported_conflicts:
                if isinstance(conflict, str) and conflict.strip():
                    conflict_limitation = (
                        f"{agent_name} reported conflict: {conflict}"
                    )
                    if conflict_limitation not in limitations:
                        limitations.append(conflict_limitation)

        if alert_id is None:
            alert_id = report.get("alert_id")

        observed = report.get("observed_telemetry")
        if isinstance(observed, dict):
            for category, data in observed.items():
                if data:
                    observed_facts.setdefault(category, data)

        provenance = report.get("evidence_provenance")
        if isinstance(provenance, dict):
            provenance = copy_provenance(provenance)
            for category, data in provenance.items():
                if data:
                    evidence_provenance.setdefault(category, data)

        missing = report.get("missing_context")
        if isinstance(missing, (list, tuple)):
            for category in missing:
                if category not in gap_categories:
                    gap_categories.append(category)

        raw_candidates = report.get("mitre_candidates")
        if isinstance(raw_candidates, list):
            for cand in raw_candidates:
                if not isinstance(cand, dict):
                    continue
                applicability = cand.get("applicability")
                if applicability not in KNOWN_STATUSES:
                    applicability = STATUS_INSUFFICIENT
                guidance = cand.get("detection_guidance") or {}
                # Retrieval distance is intentionally NOT copied.
                candidates.append(
                    {
                        "source_agent": agent_name,
                        "technique_id": cand.get("technique_id"),
                        "technique_name": cand.get("technique_name"),
                        "retrieval_status": cand.get("retrieval_status"),
                        "applicability": applicability,
                        "investigation_hint": cand.get("investigation_hint"),
                        "detection_guidance_available": bool(
                            guidance.get("metadata_available")
                        ),
                        "detection_strategy_names": list(
                            guidance.get("strategy_names") or []
                        ),
                        "detection_analytic_count": len(
                            guidance.get("analytics") or []
                        ),
                    }
                )

    evidence_gaps = [_gap_entry(c) for c in gap_categories]

    next_steps = [
        f"Collect {g['telemetry_to_collect']} ({g['category']})."
        for g in evidence_gaps
    ]
    if candidates:
        next_steps.append(
            "Compare each retrieved ATT&CK technique description with the "
            "telemetry you collect; treat the techniques as hypotheses to "
            "check, not as findings."
        )
    if any(c["detection_guidance_available"] for c in candidates):
        next_steps.append(
            "Use the linked ATT&CK detection guidance to decide which logs "
            "to review for each candidate."
        )
    if evidence_conflicts:
        limitations.append(
            "Agent reports contain conflicting observations; the disagreement "
            "is recorded for analyst review and does not establish maliciousness."
        )
        next_steps.append(
            "Review the conflicting observations and their source evidence; "
            "do not select an agent as correct without additional evidence."
        )
    if not next_steps:
        next_steps.append(
            "No further steps could be derived from the available agent reports."
        )

    return {
        "alert_id": alert_id or "unknown_alert",
        "decision_status": STATUS_INSUFFICIENT,
        "priority": PRIORITY_UNASSESSED,
        "confidence": CONFIDENCE_NOT_COMPUTED,
        "agents_consulted": agents_consulted,
        "observed_facts": observed_facts,
        "evidence_provenance": evidence_provenance,
        "evidence_conflicts": evidence_conflicts,
        "retrieved_candidates": candidates,
        "evidence_gaps": evidence_gaps,
        "analyst_next_steps": next_steps,
        "limitations": limitations,
    }


def render_decision_text(decision):
    lines = []
    add = lines.append
    add(f"TRUSTSOC DECISION SUPPORT - {decision['alert_id']}")
    add("=" * 60)
    add(f"Decision status : {decision['decision_status']}")
    add(f"Priority        : {decision['priority']}")
    add(f"Confidence      : {decision['confidence']}")
    add("")
    add(
        "In plain terms: the available evidence is not enough to say whether "
        "this alert is malicious or benign. This is not a finding that the "
        "activity is safe."
    )
    add("")
    observed = list(decision["observed_facts"])
    add("What was observed: " + (", ".join(observed) if observed else "nothing usable") + ".")
    if set(observed) <= {"network_flow"}:
        add(
            "Network-flow statistics alone do not establish an application, "
            "an attack, or a specific ATT&CK technique."
        )
    add("")
    if decision.get("evidence_provenance"):
        add("Evidence provenance:")
        for category, details in decision["evidence_provenance"].items():
            availability = details.get("availability", "not_supplied")
            add(f"  - {category}: {availability}")
            source = details.get("source", {})
            if source.get("status") == "observed":
                add(f"      Source: {source.get('value')}")
        add("")
    if decision.get("evidence_conflicts"):
        add("Conflicting agent observations:")
        for conflict in decision["evidence_conflicts"]:
            add(f"  - {conflict['source']}.{conflict['field']}")
            for observation in conflict["observations"]:
                agent = observation.get("agent")
                label = f" ({agent})" if agent else ""
                add(f"      {label}: {observation['value']!r}")
        add("")
    if decision["retrieved_candidates"]:
        add("Possible ATT&CK techniques to check (found by text similarity, NOT confirmed):")
        for c in decision["retrieved_candidates"]:
            add(f"  - {c['technique_id']} {c['technique_name']}")
            if c["investigation_hint"]:
                add(f"      Hint: {c['investigation_hint']}")
            if c["detection_analytic_count"]:
                add(
                    f"      ATT&CK detection guidance: {c['detection_analytic_count']} "
                    "analytics (reference only)."
                )
    else:
        add("No ATT&CK candidates were retrieved.")
    add("")
    if decision["evidence_gaps"]:
        add("Missing context:")
        for g in decision["evidence_gaps"]:
            add(f"  - {g['category']}: {g['why_it_matters']}")
        add("")
    add("Suggested next steps:")
    for i, step in enumerate(decision["analyst_next_steps"], 1):
        add(f"  {i}. {step}")
    add("")
    add("Limitations:")
    for item in decision["limitations"]:
        add(f"  - {item}")
    return "\n".join(lines)
