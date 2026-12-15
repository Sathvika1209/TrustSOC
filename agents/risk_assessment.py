"""Deterministic, evidence-gated ordinal risk assessment.

Upstream supported findings may provide a ``risk_dimensions`` mapping in
``AgentFinding.attributes``. Its optional keys are ``severity``,
``likelihood``, and ``impact``; values must be integer ratings from 1 to 5.
Each rating is used only when its finding links to observed or analyst-supplied
evidence. Inferred evidence and retrieved references are retained for context,
but never support a rating.

Severity and impact use 1 (negligible), 2 (low), 3 (moderate), 4 (high), and
5 (critical). Likelihood uses 1 (very unlikely), 2 (unlikely), 3 (plausible),
4 (likely), and 5 (very likely). Likelihood labels are qualitative judgments,
not calibrated probabilities.

When all three dimensions have one unconflicted rating, the ordinal index is
``severity * likelihood * impact``. Priorities are low (1-19), moderate
(20-49), high (50-79), and critical (80-125). These are transparent,
project-local decision-support bands, not statistically calibrated risk
thresholds. A missing or conflicting dimension leaves priority unassessed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from agents.decision_intelligence import DecisionIntelligenceAgent
from decision.contracts import (
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
    evidence_support_issue,
)


AGENT_VERSION = "1.0.0"
_DIMENSIONS = ("severity", "likelihood", "impact")
_DIMENSION_LABELS = {
    "severity": {
        1: "negligible",
        2: "low",
        3: "moderate",
        4: "high",
        5: "critical",
    },
    "likelihood": {
        1: "very unlikely",
        2: "unlikely",
        3: "plausible",
        4: "likely",
        5: "very likely",
    },
    "impact": {
        1: "negligible",
        2: "low",
        3: "moderate",
        4: "high",
        5: "critical",
    },
}
_PRIORITY_BANDS = (
    (19, "low"),
    (49, "moderate"),
    (79, "high"),
    (125, "critical"),
)
_ELIGIBLE_EVIDENCE_KINDS = {
    EvidenceKind.OBSERVED,
    EvidenceKind.ANALYST_SUPPLIED,
}
_SEVERITY_ORDINAL_MAP = {
    "informational": 1,
    "low": 2,
    "medium": 3,
    "moderate": 3,
    "high": 4,
    "critical": 5,
}
_SEVERITY_FIELD_PATHS = {
    "security_event_context.severity",
    "severity",
}


def _unique(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _priority_for(risk_index: int) -> str:
    for upper_bound, priority in _PRIORITY_BANDS:
        if risk_index <= upper_bound:
            return priority
    raise ValueError("risk_index must be between 1 and 125.")


class RiskAssessmentAgent:
    """Assess explicit, evidence-linked ordinal risk ratings."""

    agent_id = "risk_assessment"
    agent_version = AGENT_VERSION

    def assess(
        self,
        context: InvestigationContext,
        reports: Sequence[AgentReport] = (),
        *,
        timestamp: datetime | None = None,
    ) -> AgentReport:
        if not isinstance(context, InvestigationContext):
            raise TypeError("context must be an InvestigationContext.")
        if isinstance(reports, (str, bytes, Mapping)) or not isinstance(
            reports, Sequence
        ):
            raise TypeError("reports must be a sequence of AgentReport instances.")
        if not all(isinstance(report, AgentReport) for report in reports):
            raise TypeError("reports must contain AgentReport instances.")
        if any(
            report.investigation_id != context.investigation_id
            for report in reports
        ):
            raise ValueError(
                "All reports must match the context investigation_id."
            )

        limitations = list(context.limitations)
        conflicts = list(context.conflicts)
        missing_information = list(context.missing_information)
        evidence_by_id: dict[str, EvidenceItem] = {}
        for item in context.evidence:
            self._preserve_evidence(
                item, "context", evidence_by_id, conflicts
            )
        report_evidence_maps: list[dict[str, str]] = []

        for report_index, report in enumerate(reports):
            report_evidence_maps.append({
                item.evidence_id: self._preserve_evidence(
                    item,
                    f"report-{report_index}-{report.agent_id}",
                    evidence_by_id,
                    conflicts,
                )
                for item in report.evidence
            })
            missing_information.extend(report.missing_information)
            conflicts.extend(report.conflicts)
            limitations.extend(report.limitations)

        ineligible_evidence_ids: set[str] = set()
        for evidence_id, item in evidence_by_id.items():
            if item.kind not in _ELIGIBLE_EVIDENCE_KINDS:
                continue
            issue = evidence_support_issue(item)
            if issue is None:
                continue
            ineligible_evidence_ids.add(evidence_id)
            limitations.append(
                f"Evidence {evidence_id!r} was preserved but excluded from "
                f"risk ratings because its declared kind conflicts with or "
                f"is not confirmed by provenance ({issue['code']})."
            )

        if any(
            item.kind is EvidenceKind.INFERRED
            for item in evidence_by_id.values()
        ):
            limitations.append(
                "Inferred evidence was retained for context but did not "
                "support or increase any risk rating."
            )
        if any(
            item.kind is EvidenceKind.RETRIEVED_REFERENCE
            for item in evidence_by_id.values()
        ):
            limitations.append(
                "Retrieved references, including MITRE ATT&CK candidates, "
                "were retained but did not contribute to risk ratings."
            )
        limitations.append(
            "Risk ratings require explicit supported inputs linked to "
            "observed or analyst-supplied evidence."
        )
        limitations.append(
            "The ordinal risk index and priority bands are not statistically "
            "calibrated probabilities or thresholds."
        )

        ratings: dict[str, list[tuple[int, tuple[str, ...], str, str]]] = {
            dimension: [] for dimension in _DIMENSIONS
        }
        for evidence_id, item in evidence_by_id.items():
            if (
                item.kind not in _ELIGIBLE_EVIDENCE_KINDS
                or evidence_id in ineligible_evidence_ids
            ):
                continue
            provenance = (
                item.provenance if isinstance(item.provenance, Mapping) else {}
            )
            if (
                provenance.get("category") != "security_event_context"
                or provenance.get("field_path") not in _SEVERITY_FIELD_PATHS
            ):
                continue
            normalized_severity = (
                item.value.strip().lower()
                if isinstance(item.value, str)
                else ""
            )
            mapped_rating = _SEVERITY_ORDINAL_MAP.get(normalized_severity)
            if mapped_rating is None:
                limitations.append(
                    f"Observed severity evidence {evidence_id!r} could not "
                    "be mapped to the 1-5 ordinal scale and was left "
                    "unassessed."
                )
                continue
            ratings["severity"].append((
                mapped_rating,
                (evidence_id,),
                "observed-severity",
                self.agent_id,
            ))

        for report_index, report in enumerate(reports):
            if report.status is ReportStatus.FAILED:
                limitations.append(
                    f"Risk ratings from failed report {report.agent_id!r} "
                    "were ignored."
                )
                continue
            evidence_map = report_evidence_maps[report_index]
            source_evidence = {
                item.evidence_id: item for item in report.evidence
            }
            for finding in report.findings:
                raw_dimensions = finding.attributes.get("risk_dimensions")
                if raw_dimensions is None:
                    continue
                if finding.status is not FindingStatus.SUPPORTED:
                    limitations.append(
                        f"Risk ratings on finding {finding.finding_id!r} were "
                        "ignored because the finding is not supported."
                    )
                    continue
                if not isinstance(raw_dimensions, Mapping):
                    limitations.append(
                        f"Risk ratings on finding {finding.finding_id!r} "
                        "were ignored because risk_dimensions is not a mapping."
                    )
                    continue

                eligible_ids = tuple(
                    evidence_map[evidence_id]
                    for evidence_id in finding.evidence_ids
                    if source_evidence[evidence_id].kind
                    in _ELIGIBLE_EVIDENCE_KINDS
                    and evidence_map[evidence_id]
                    not in ineligible_evidence_ids
                )
                if not eligible_ids:
                    limitations.append(
                        f"Risk ratings on finding {finding.finding_id!r} "
                        "were ignored because it has no linked observed or "
                        "analyst-supplied evidence."
                    )
                    continue

                for dimension, value in raw_dimensions.items():
                    if dimension not in _DIMENSIONS:
                        limitations.append(
                            f"Unknown risk dimension {dimension!r} on finding "
                            f"{finding.finding_id!r} was ignored."
                        )
                        continue
                    if (
                        isinstance(value, bool)
                        or not isinstance(value, int)
                        or not 1 <= value <= 5
                    ):
                        limitations.append(
                            f"Invalid {dimension} rating on finding "
                            f"{finding.finding_id!r}; expected an integer "
                            "from 1 through 5."
                        )
                        continue
                    ratings[dimension].append((
                        value,
                        eligible_ids,
                        finding.finding_id,
                        report.agent_id,
                    ))

        findings: list[AgentFinding] = []
        resolved: dict[str, dict[str, Any]] = {}
        risk_evidence_ids: list[str] = []
        any_rating = False

        for dimension in _DIMENSIONS:
            candidates = ratings[dimension]
            values = sorted({rating[0] for rating in candidates})
            evidence_ids = _unique(tuple(
                evidence_id
                for _, linked_ids, _, _ in candidates
                for evidence_id in linked_ids
            ))
            risk_evidence_ids.extend(evidence_ids)
            if len(values) > 1:
                conflict = (
                    f"Conflicting supported {dimension} ratings were "
                    f"provided: {', '.join(map(str, values))}."
                )
                conflicts.append(conflict)
                resolved[dimension] = {
                    "status": "conflicted",
                    "rating": None,
                    "label": None,
                    "evidence_ids": list(evidence_ids),
                    "competing_ratings": values,
                }
                findings.append(AgentFinding(
                    finding_id=f"risk-{dimension}",
                    statement=conflict,
                    status=FindingStatus.CONFLICTED,
                    evidence_ids=evidence_ids,
                    attributes={
                        "dimension": dimension,
                        "competing_ratings": values,
                    },
                ))
            elif values:
                any_rating = True
                rating = values[0]
                label = _DIMENSION_LABELS[dimension][rating]
                resolved[dimension] = {
                    "status": "assessed",
                    "rating": rating,
                    "label": label,
                    "evidence_ids": list(evidence_ids),
                    "sources": sorted({
                        f"{agent_id}:{finding_id}"
                        for _, _, finding_id, agent_id in candidates
                    }),
                }
                findings.append(AgentFinding(
                    finding_id=f"risk-{dimension}",
                    statement=(
                        f"Source-backed {dimension} rating: {rating}/5 "
                        f"({label}); this is an ordinal input, not a "
                        "statistically calibrated estimate."
                    ),
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=evidence_ids,
                    attributes={
                        "dimension": dimension,
                        "rating": rating,
                        "label": label,
                    },
                ))
            else:
                resolved[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "label": None,
                    "evidence_ids": [],
                }
                findings.append(AgentFinding(
                    finding_id=f"risk-{dimension}",
                    statement=(
                        f"{dimension.capitalize()} is unassessed because no "
                        "valid supported rating linked to eligible evidence "
                        "was available."
                    ),
                    status=FindingStatus.INSUFFICIENT_INFORMATION,
                    attributes={"dimension": dimension, "rating": None},
                ))

        dimension_values = [
            resolved[dimension]["rating"] for dimension in _DIMENSIONS
        ]
        all_assessed = all(value is not None for value in dimension_values)
        no_rating_conflicts = all(
            resolved[dimension]["status"] != "conflicted"
            for dimension in _DIMENSIONS
        )
        risk_index = (
            dimension_values[0] * dimension_values[1] * dimension_values[2]
            if all_assessed and no_rating_conflicts
            else None
        )
        priority = _priority_for(risk_index) if risk_index is not None else "unassessed"

        if risk_index is not None:
            findings.append(AgentFinding(
                finding_id="risk-overall",
                statement=(
                    f"Ordinal risk index {risk_index}/125 maps to "
                    f"{priority} priority using the documented project-local "
                    "bands; it is not a probability."
                ),
                status=FindingStatus.SUPPORTED,
                evidence_ids=_unique(tuple(risk_evidence_ids)),
                attributes={
                    "risk_index": risk_index,
                    "priority": priority,
                    "interpretation": "uncalibrated_ordinal_index",
                },
            ))

        if all_assessed and no_rating_conflicts:
            status = ReportStatus.COMPLETED
        elif any_rating or any(
            resolved[dimension]["status"] == "conflicted"
            for dimension in _DIMENSIONS
        ):
            status = ReportStatus.PARTIAL
        else:
            status = ReportStatus.INSUFFICIENT_INFORMATION

        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id=self.agent_id,
            agent_version=self.agent_version,
            timestamp=(
                datetime.now(timezone.utc) if timestamp is None else timestamp
            ),
            status=status,
            findings=tuple(findings),
            evidence=tuple(evidence_by_id.values()),
            missing_information=_unique(missing_information),
            conflicts=_unique(conflicts),
            limitations=_unique(limitations),
            metadata={
                "risk_assessment": {
                    "dimensions": resolved,
                    "risk_index": risk_index,
                    "risk_index_method": "severity * likelihood * impact",
                    "priority": priority,
                    "priority_bands": {
                        "low": [1, 19],
                        "moderate": [20, 49],
                        "high": [50, 79],
                        "critical": [80, 125],
                    },
                    "risk_index_interpretation": (
                        "uncalibrated_ordinal_index"
                    ),
                }
            },
        )

    @staticmethod
    def _preserve_evidence(
        evidence: EvidenceItem,
        owner: str,
        evidence_by_id: dict[str, EvidenceItem],
        conflicts: list[str],
    ) -> str:
        existing = evidence_by_id.get(evidence.evidence_id)
        if existing is None:
            evidence_by_id[evidence.evidence_id] = evidence
            return evidence.evidence_id
        if existing == evidence:
            return evidence.evidence_id

        new_id = f"{evidence.evidence_id}::risk-input-{owner}"
        suffix = 2
        while new_id in evidence_by_id:
            new_id = f"{evidence.evidence_id}::risk-input-{owner}-{suffix}"
            suffix += 1
        evidence_by_id[new_id] = replace(evidence, evidence_id=new_id)
        conflicts.append(
            f"Evidence ID {evidence.evidence_id!r} had different content in "
            f"{owner}; that evidence was preserved as {new_id!r}."
        )
        return new_id
