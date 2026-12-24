"""Run alert -> Threat Intelligence Agent -> Decision layer and print the result.

Example: python scripts/run_trustsoc.py --sample 1 --top-k 5
"""
import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import inspect
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from agents.threat_intel import ThreatIntelAgent  # noqa: E402
from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentReport,
    InvestigationContext,
    RetrievalServiceError,
    adapt_legacy_threat_intel_report,
    investigation_context_from_alert,
)
from decision.decision_layer import make_decision, render_decision_text  # noqa: E402
from feedback.models import DecisionAuditRecord  # noqa: E402
from feedback.service import FeedbackService  # noqa: E402
from feedback.store import FeedbackStore  # noqa: E402
from ingestion.adapters import normalize_event  # noqa: E402
from ingestion.models import CanonicalSOCAlert  # noqa: E402
from policy.conflicts import PolicyConflictError, detect_policy_conflicts  # noqa: E402
from policy.loader import (  # noqa: E402
    extract_policy_snapshot_from_decision_report,
    load_effective_policy,
)
from policy.models import (  # noqa: E402
    DEFAULT_ORG_ID,
    OrganizationPolicy,
    build_default_policy,
)
from policy.validation import require_valid_policy  # noqa: E402


_SPECIALIST_REPORT_IDS = (
    "threat_intelligence",
    "context_analysis",
    "risk_assessment",
)


@dataclass(frozen=True)
class WorkflowPersistenceResult:
    decision_id: str
    newly_saved: bool
    record: DecisionAuditRecord

    @property
    def already_present(self) -> bool:
        return not self.newly_saved


def _validate_workflow_report(report, expected_agent_id, investigation_id):
    if not isinstance(report, AgentReport):
        raise TypeError(
            f"{expected_agent_id} must return an AgentReport."
        )
    if report.agent_id != expected_agent_id:
        raise ValueError(
            f"Expected report from {expected_agent_id!r}, "
            f"got {report.agent_id!r}."
        )
    if report.investigation_id != investigation_id:
        raise ValueError(
            f"{expected_agent_id} report investigation_id does not match "
            "the alert context."
        )
    return report


def run_pipeline(agent, sample_number, top_k=5, data_path=None):
    alert = agent.load_alert(sample_number, data_path)
    report = agent.analyze_alert(alert, top_k=top_k)
    context = investigation_context_from_alert(
        alert, report.get("missing_context", ())
    )
    validated_report = adapt_legacy_threat_intel_report(report, context)
    decision = make_decision(
        [validated_report],
        alert_id=alert.get("alert_id"),
        context=context,
    )
    return alert, report, decision


def _accepts_policy_kwarg(callable_obj) -> bool:
    try:
        params = inspect.signature(callable_obj).parameters
    except (TypeError, ValueError):
        return False
    return "policy" in params or any(
        param.kind is inspect.Parameter.VAR_KEYWORD
        for param in params.values()
    )


def _resolve_workflow_policy(
    *,
    organization_id: str | None,
    policy: OrganizationPolicy | None,
    feedback_database_path: str | Path | None,
    timestamp: Any,
    store: Any = None,
) -> OrganizationPolicy:
    resolved_org_id = DEFAULT_ORG_ID if organization_id is None else organization_id
    if policy is not None:
        validated = require_valid_policy(policy)
        conflicts = detect_policy_conflicts(validated)
        if conflicts.has_conflicts:
            raise PolicyConflictError(conflicts.conflicts)
        if organization_id is not None:
            validated.assert_belongs_to_organization(organization_id)
        return validated
    return load_effective_policy(
        organization_id=resolved_org_id,
        database_path=None if store is not None else feedback_database_path,
        store=store,
        effective_at=timestamp,
    )


def _scoped_store_for_org(store: Any, organization_id: str):
    if hasattr(store, "for_organization"):
        return store.for_organization(organization_id)
    scoped_org_id = getattr(store, "organization_id", None)
    if scoped_org_id != organization_id:
        raise PermissionError(
            f"Scoped store belongs to organization {scoped_org_id!r}, "
            f"not {organization_id!r}."
        )
    return store


def run_full_workflow(
    sample_number=None,
    top_k=5,
    data_path=None,
    *,
    alert=None,
    feedback_database_path=None,
    organization_id: str | None = None,
    policy: OrganizationPolicy | None = None,
    store: Any = None,
    threat_agent=None,
    context_agent=None,
    risk_agent=None,
    decision_agent=None,
    timestamp=None,
):
    """Run all four agents over one alert under one immutable policy snapshot."""
    effective_policy = _resolve_workflow_policy(
        organization_id=organization_id,
        policy=policy,
        feedback_database_path=feedback_database_path,
        timestamp=timestamp,
        store=store,
    )
    default_snapshot = build_default_policy()
    custom_policy_active = effective_policy.hashable_dict() != default_snapshot.hashable_dict()

    if threat_agent is None:
        threat_agent = ThreatIntelAgent()
    if context_agent is None:
        context_agent = ContextAnalysisAgent()
    if risk_agent is None:
        risk_agent = RiskAssessmentAgent()
    if decision_agent is None:
        decision_agent = DecisionIntelligenceAgent()

    if alert is None:
        if sample_number is None:
            raise ValueError("sample_number or alert must be provided.")
        alert = threat_agent.load_alert(sample_number, data_path)
    else:
        if sample_number is not None or data_path is not None:
            raise ValueError(
                "alert cannot be combined with sample_number or data_path."
            )
    if isinstance(alert, CanonicalSOCAlert):
        alert = alert.to_workflow_alert()
    elif isinstance(alert, Mapping):
        source_type = alert.get("source_type")
        event = normalize_event(
            alert,
            source_type=source_type if isinstance(source_type, str) else None,
        )
        alert = event.to_workflow_alert()
    if not isinstance(alert, Mapping):
        raise TypeError("alert must be a canonical event or mapping.")
    alert = dict(alert)

    if _accepts_policy_kwarg(threat_agent.analyze_alert):
        legacy_threat_report = threat_agent.analyze_alert(
            alert, top_k=top_k, policy=effective_policy
        )
    elif custom_policy_active:
        raise TypeError(
            "threat_agent.analyze_alert must accept policy when enforcing a custom organization policy."
        )
    else:
        legacy_threat_report = threat_agent.analyze_alert(alert, top_k=top_k)

    context = investigation_context_from_alert(
        alert, legacy_threat_report.get("missing_context", ())
    )
    threat_report = _validate_workflow_report(
        adapt_legacy_threat_intel_report(
            legacy_threat_report,
            context,
            timestamp=timestamp,
        ),
        "threat_intelligence",
        context.investigation_id,
    )

    context_report = _validate_workflow_report(
        context_agent.analyze(
            context,
            (threat_report,),
            timestamp=timestamp,
        ),
        "context_analysis",
        context.investigation_id,
    )
    if _accepts_policy_kwarg(risk_agent.assess):
        raw_risk_report = risk_agent.assess(
            context,
            (threat_report, context_report),
            policy=effective_policy,
            timestamp=timestamp,
        )
    elif custom_policy_active:
        raise TypeError(
            "risk_agent.assess must accept policy when enforcing a custom organization policy."
        )
    else:
        raw_risk_report = risk_agent.assess(
            context,
            (threat_report, context_report),
            timestamp=timestamp,
        )
    risk_report = _validate_workflow_report(
        raw_risk_report,
        "risk_assessment",
        context.investigation_id,
    )

    specialist_reports = (threat_report, context_report, risk_report)
    if store is not None:
        scoped_store = _scoped_store_for_org(
            store, effective_policy.organization_id
        )
        reliability_profiles = FeedbackService(
            scoped_store
        ).get_reliability_profiles()
    elif feedback_database_path is None:
        reliability_profiles = None
    else:
        feedback_store = FeedbackStore(feedback_database_path)
        try:
            scoped_store = feedback_store.for_organization(
                effective_policy.organization_id
            )
            reliability_profiles = FeedbackService(
                scoped_store
            ).get_reliability_profiles()
        finally:
            feedback_store.close()

    if _accepts_policy_kwarg(decision_agent.decide):
        decision_result = decision_agent.decide(
            context,
            specialist_reports,
            reliability_profiles=reliability_profiles,
            timestamp=timestamp,
            policy=effective_policy,
        )
    elif custom_policy_active:
        raise TypeError(
            "decision_agent.decide must accept policy when enforcing a custom organization policy."
        )
    else:
        decision_result = decision_agent.decide(
            context,
            specialist_reports,
            reliability_profiles=reliability_profiles,
            timestamp=timestamp,
        )
    decision_report = _validate_workflow_report(
        decision_result,
        "decision_intelligence",
        context.investigation_id,
    )

    return {
        "alert": alert,
        "context": context,
        "specialist_reports": {
            "threat_intelligence": threat_report,
            "context_analysis": context_report,
            "risk_assessment": risk_report,
        },
        "decision_report": decision_report,
    }


def persist_workflow_decision(
    workflow_result: Mapping[str, Any],
    database_path: str | Path | None,
    decision_id: str,
    *,
    organization_id: str | None = None,
    store: Any = None,
) -> WorkflowPersistenceResult:
    """Persist a completed workflow snapshot using the feedback audit store."""
    if not isinstance(decision_id, str) or not decision_id.strip():
        raise ValueError("decision_id must be a non-empty string.")
    if not isinstance(workflow_result, Mapping):
        raise TypeError("workflow_result must be a mapping.")

    required_keys = {
        "alert",
        "context",
        "specialist_reports",
        "decision_report",
    }
    missing_keys = required_keys - workflow_result.keys()
    if missing_keys:
        raise ValueError(
            f"workflow_result is missing fields: {sorted(missing_keys)}."
        )
    if not isinstance(workflow_result["alert"], Mapping):
        raise TypeError("workflow_result alert must be a mapping.")

    context = workflow_result["context"]
    if not isinstance(context, InvestigationContext):
        raise TypeError("workflow_result context must be an InvestigationContext.")
    specialist_reports = workflow_result["specialist_reports"]
    if not isinstance(specialist_reports, Mapping):
        raise TypeError("specialist_reports must be a mapping.")
    if set(specialist_reports) != set(_SPECIALIST_REPORT_IDS):
        raise ValueError(
            "specialist_reports must contain exactly the Threat Intelligence, "
            "Context Analysis, and Risk Assessment reports."
        )
    source_reports = []
    for agent_id in _SPECIALIST_REPORT_IDS:
        report = specialist_reports[agent_id]
        if not isinstance(report, AgentReport):
            raise TypeError(f"{agent_id} report must be an AgentReport.")
        if report.agent_id != agent_id:
            raise ValueError(
                f"specialist_reports key {agent_id!r} does not match report "
                f"agent_id {report.agent_id!r}."
            )
        if report.investigation_id != context.investigation_id:
            raise ValueError(
                f"{agent_id} report investigation_id does not match context."
            )
        source_reports.append(report)

    decision_report = workflow_result["decision_report"]
    if not isinstance(decision_report, AgentReport):
        raise TypeError("decision_report must be an AgentReport.")
    if decision_report.agent_id != "decision_intelligence":
        raise ValueError(
            "decision_report must be from the Decision Intelligence Agent."
        )
    if decision_report.investigation_id != context.investigation_id:
        raise ValueError(
            "decision_report investigation_id does not match context."
        )

    embedded_policy, has_embedded = extract_policy_snapshot_from_decision_report(
        decision_report
    )
    if has_embedded and embedded_policy is not None:
        target_org_id = embedded_policy.organization_id
        if organization_id is not None and organization_id != target_org_id:
            raise PermissionError(
                f"Decision policy belongs to organization {target_org_id!r}, "
                f"not {organization_id!r}."
            )
    else:
        target_org_id = (
            DEFAULT_ORG_ID if organization_id is None else organization_id
        )

    record = DecisionAuditRecord(
        decision_id=decision_id,
        created_at=decision_report.timestamp,
        context=context,
        source_reports=tuple(source_reports),
        decision_report=decision_report,
    )
    if store is not None:
        scoped_store = _scoped_store_for_org(store, target_org_id)
        newly_saved = FeedbackService(scoped_store).record_decision(record)
    else:
        if database_path is None:
            raise ValueError("Provide either database_path or store.")
        owned_store = FeedbackStore(database_path)
        try:
            scoped_store = owned_store.for_organization(target_org_id)
            newly_saved = FeedbackService(scoped_store).record_decision(record)
        finally:
            owned_store.close()
    return WorkflowPersistenceResult(
        decision_id=decision_id,
        newly_saved=newly_saved,
        record=record,
    )


def submit_analyst_feedback(database_path, event):
    """Submit feedback for a persisted decision using the existing service."""
    store = FeedbackStore(database_path)
    try:
        return FeedbackService(store).record_feedback(event)
    finally:
        store.close()



def render_workflow_text(result):
    """Render a concise summary of the four-agent workflow."""
    decision = result["decision_report"]
    lines = [
        f"TRUSTSOC FOUR-AGENT WORKFLOW - {decision.investigation_id}",
        "=" * 65,
        f"Decision status : {decision.status.value}",
        "",
        "SPECIALIST REPORTS",
    ]

    for agent_id, report in result["specialist_reports"].items():
        lines.extend([
            f"\n{agent_id.replace('_', ' ').title()}",
            f"  Status: {report.status.value}",
            f"  Findings: {len(report.findings)}",
        ])
        if report.missing_information:
            lines.append(
                "  Missing information: "
                + ", ".join(report.missing_information)
            )
        if report.conflicts:
            lines.append("  Conflicts: " + "; ".join(report.conflicts))
        if report.limitations:
            lines.append("  Limitations: " + "; ".join(report.limitations))

    lines.extend([
        "",
        "DECISION INTELLIGENCE",
        f"  Status: {decision.status.value}",
        f"  Findings: {len(decision.findings)}",
    ])

    if decision.missing_information:
        lines.append(
            "  Missing information: "
            + ", ".join(decision.missing_information)
        )

    if decision.conflicts:
        lines.append("  Conflicts: " + "; ".join(decision.conflicts))

    lines.extend([
        "",
        "This is decision support, not an automated declaration "
        "that activity is malicious or benign.",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Run the TrustSOC pipeline.")
    parser.add_argument("--sample", type=int, default=1)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--file", default=None, help="Optional processed CSV path.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON.")
    parser.add_argument(
        "--legacy",
        action="store_true",
        help="Run the original Threat Intelligence-only pipeline.",
    )
    args = parser.parse_args()

    if args.sample < 1 or args.top_k < 1:
        parser.error("--sample and --top-k must be at least 1.")

    try:
        if args.legacy:
            agent = ThreatIntelAgent()
            _, _, decision = run_pipeline(
                agent, args.sample, args.top_k, args.file
            )
            if args.json:
                print(json.dumps(decision, indent=2, default=str))
            else:
                print(render_decision_text(decision))
            return

        result = run_full_workflow(
            sample_number=args.sample,
            top_k=args.top_k,
            data_path=args.file,
        )
    except RetrievalServiceError as error:
        sys.stderr.write(f"error ({error.code}): {error.public_message}\n")
        raise SystemExit(2) from error
    decision = result["decision_report"]

    if args.json:
        print(decision.to_json())
    else:
        print(render_workflow_text(result))


if __name__ == "__main__":
    main()
