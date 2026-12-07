"""Conservative decision synthesis over validated TrustSOC agent reports.

Threat claims are considered only when a supported or refuted finding is
explicitly tagged with ``attributes["decision_target"] == "threat_activity"``.
This convention is not currently emitted by the specialist agents, so their
existing reports cannot produce a malicious/benign verdict.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import json
import re
from typing import Any

from decision.contracts import (
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)


AGENT_VERSION = "1.0.0"
_SPECIALIST_AGENT_IDS = (
    "threat_intelligence",
    "risk_assessment",
    "context_analysis",
)
_ELIGIBLE_EVIDENCE_KINDS = {
    EvidenceKind.OBSERVED,
    EvidenceKind.ANALYST_SUPPLIED,
}
_RISK_DIMENSIONS = ("severity", "likelihood", "impact")
_PRIORITY_BANDS = (
    (19, "low"),
    (49, "moderate"),
    (79, "high"),
    (125, "critical"),
)


class ReliabilityTier(str, Enum):
    UNRATED = "unrated"
    LIMITED = "limited"
    ESTABLISHED = "established"


@dataclass(frozen=True)
class AgentReliabilityProfile:
    """Explicit, qualitative reliability input; not a probability."""

    agent_id: str
    tier: ReliabilityTier | str
    basis: str
    sample_count: int
    profile_version: str

    def __post_init__(self) -> None:
        if self.agent_id not in _SPECIALIST_AGENT_IDS:
            raise ValueError(
                f"agent_id must be one of: {', '.join(_SPECIALIST_AGENT_IDS)}."
            )
        try:
            tier = (
                self.tier
                if isinstance(self.tier, ReliabilityTier)
                else ReliabilityTier(self.tier)
            )
        except (TypeError, ValueError) as error:
            raise ValueError(
                "tier must be unrated, limited, or established."
            ) from error
        object.__setattr__(self, "tier", tier)
        if not isinstance(self.basis, str) or not self.basis.strip():
            raise ValueError("basis must be a non-empty string.")
        if (
            isinstance(self.sample_count, bool)
            or not isinstance(self.sample_count, int)
            or self.sample_count < 0
        ):
            raise ValueError("sample_count must be a non-negative integer.")
        if not isinstance(self.profile_version, str) or not self.profile_version.strip():
            raise ValueError("profile_version must be a non-empty string.")
        if tier is ReliabilityTier.UNRATED and self.sample_count != 0:
            raise ValueError("unrated profiles must have sample_count 0.")
        if tier is not ReliabilityTier.UNRATED and self.sample_count == 0:
            raise ValueError(
                "rated profiles must have a positive sample_count."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "tier": self.tier.value,
            "basis": self.basis,
            "sample_count": self.sample_count,
            "profile_version": self.profile_version,
        }


def _unique(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _canonical(value: Any) -> str:
    if isinstance(value, str):
        normalized = " ".join(value.split())
        if re.fullmatch(r"[+-]?\d+", normalized):
            return json.dumps(int(normalized))
        if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)", normalized):
            return json.dumps(float(normalized), allow_nan=False)
        value = normalized.casefold()
    elif isinstance(value, Mapping):
        value = {
            key: json.loads(_canonical(child))
            for key, child in sorted(value.items())
        }
    elif isinstance(value, (list, tuple)):
        value = [json.loads(_canonical(child)) for child in value]
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _priority_for(risk_index: int) -> str:
    for upper_bound, priority in _PRIORITY_BANDS:
        if risk_index <= upper_bound:
            return priority
    raise ValueError("risk_index must be between 1 and 125.")


class DecisionIntelligenceAgent:
    """Synthesize specialist evidence without voting or probability scoring."""

    agent_id = "decision_intelligence"
    agent_version = AGENT_VERSION

    def decide(
        self,
        context: InvestigationContext,
        reports: Sequence[AgentReport] = (),
        reliability_profiles: Mapping[
            str, AgentReliabilityProfile
        ] | None = None,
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
        if reliability_profiles is None:
            reliability_profiles = {}
        if not isinstance(reliability_profiles, Mapping):
            raise TypeError("reliability_profiles must be a mapping.")

        reports_by_agent: dict[str, AgentReport] = {}
        for report in reports:
            if report.agent_id not in _SPECIALIST_AGENT_IDS:
                raise ValueError(
                    f"Decision input must be a specialist report, not "
                    f"{report.agent_id!r}."
                )
            if report.investigation_id != context.investigation_id:
                raise ValueError(
                    "All reports must match the context investigation_id."
                )
            if report.agent_id in reports_by_agent:
                raise ValueError(
                    f"Duplicate specialist report for {report.agent_id!r}."
                )
            reports_by_agent[report.agent_id] = report

        profiles: dict[str, AgentReliabilityProfile] = {}
        for key, profile in reliability_profiles.items():
            if not isinstance(profile, AgentReliabilityProfile):
                raise TypeError(
                    "reliability_profiles values must be "
                    "AgentReliabilityProfile instances."
                )
            if key != profile.agent_id:
                raise ValueError(
                    "Reliability profile mapping keys must match profile agent_id."
                )
            profiles[key] = profile

        evidence_by_id: dict[str, EvidenceItem] = {}
        conflicts = list(context.conflicts)
        limitations = list(context.limitations)
        missing_information = list(context.missing_information)
        for category, details in context.provenance.items():
            if not isinstance(details, Mapping):
                continue
            availability = details.get("availability")
            if isinstance(availability, str) and availability in {
                "unavailable",
                "not_supplied",
            }:
                missing_information.append(category)
                limitations.append(
                    f"Provenance declares {category} {availability}; this "
                    "is a context gap, not a negative finding."
                )
        context_evidence_map = {
            item.evidence_id: self._preserve_evidence(
                item, "context", evidence_by_id, conflicts
            )
            for item in context.evidence
        }
        report_evidence_maps: dict[str, dict[str, str]] = {}
        for report_index, agent_id in enumerate(_SPECIALIST_AGENT_IDS):
            report = reports_by_agent.get(agent_id)
            if report is None:
                continue
            report_evidence_maps[agent_id] = {
                item.evidence_id: self._preserve_evidence(
                    item,
                    f"report-{report_index}-{agent_id}",
                    evidence_by_id,
                    conflicts,
                )
                for item in report.evidence
            }
            missing_information.extend(report.missing_information)
            conflicts.extend(report.conflicts)
            limitations.extend(report.limitations)

        missing_agents = [
            agent_id for agent_id in _SPECIALIST_AGENT_IDS
            if agent_id not in reports_by_agent
        ]
        for agent_id in missing_agents:
            missing_information.append(f"missing_specialist_report:{agent_id}")
            limitations.append(
                f"No {agent_id} report was provided; its absence is not "
                "evidence for or against the alert."
            )

        active_evidence_ids = set(context_evidence_map.values())
        for agent_id, report in reports_by_agent.items():
            if report.status is not ReportStatus.FAILED:
                active_evidence_ids.update(
                    report_evidence_maps[agent_id].values()
                )

        evidence_quality = self._evidence_quality(
            evidence_by_id, active_evidence_ids
        )
        for issue in evidence_quality["issues"]:
            limitations.append(issue["message"])
        eligible_evidence_ids = set(
            evidence_quality["factual_support_eligible_evidence_ids"]
        )
        structured_conflicts = self._find_evidence_conflicts(
            evidence_by_id, active_evidence_ids, eligible_evidence_ids
        )
        for conflict in structured_conflicts:
            conflict_text = (
                f"Conflicting direct evidence for "
                f"{conflict['category']}.{conflict['field_path']}."
            )
            conflicts.append(conflict_text)

        for agent_id, report in reports_by_agent.items():
            if report.status is ReportStatus.FAILED:
                limitations.append(
                    f"Evidence from failed {agent_id} report was retained, "
                    "but its findings were not used."
                )

        threat_claims, claim_limitations = self._collect_threat_claims(
            reports_by_agent,
            report_evidence_maps,
            evidence_by_id,
            eligible_evidence_ids,
        )
        limitations.extend(claim_limitations)
        claim_disagreements = self._find_claim_disagreements(threat_claims)
        for disagreement in claim_disagreements:
            conflicts.append(
                f"Conflicting specialist statuses for threat claim "
                f"{disagreement['claim_id']!r}."
            )
        risk_assessment, risk_limitations = self._validated_risk_assessment(
            reports_by_agent.get("risk_assessment"),
            report_evidence_maps.get("risk_assessment", {}),
            eligible_evidence_ids,
            structured_conflicts,
        )
        limitations.extend(risk_limitations)

        reliability_summary = {
            agent_id: (
                profiles[agent_id].to_dict()
                if agent_id in profiles
                else {
                    "agent_id": agent_id,
                    "tier": ReliabilityTier.UNRATED.value,
                    "basis": "No explicit reliability profile was supplied.",
                    "sample_count": 0,
                    "profile_version": None,
                }
            )
            for agent_id in _SPECIALIST_AGENT_IDS
        }
        confidence = self._confidence_assessment(
            threat_claims,
            evidence_by_id,
            evidence_quality,
            missing_information,
            conflicts,
            profiles,
        )

        priority = risk_assessment["priority"]
        review_reasons = []
        if missing_agents:
            review_reasons.append("one_or_more_specialist_reports_missing")
        if conflicts:
            review_reasons.append("unresolved_evidence_or_report_conflicts")
        if missing_information:
            review_reasons.append("material_context_gaps_reported")
        if confidence["level"] == "insufficient_evidence":
            review_reasons.append("no_sufficient_supported_threat_assessment")
        elif confidence["level"] == "low":
            review_reasons.append("low_confidence_requires_analyst_review")
        if priority in {"high", "critical"}:
            review_reasons.append("high_or_critical_investigation_priority")
        if any(
            reliability_summary[claim["agent_id"]]["tier"]
            in {ReliabilityTier.UNRATED.value, ReliabilityTier.LIMITED.value}
            for claim in threat_claims
        ):
            review_reasons.append(
                "supporting_agent_reliability_is_unrated_or_limited"
            )
        review_reasons = list(_unique(review_reasons))
        human_review_required = bool(review_reasons)

        recommendation = self._recommend_action(
            structured_conflicts,
            claim_disagreements,
            conflicts,
            missing_information,
            threat_claims,
            evidence_by_id,
            active_evidence_ids,
            priority,
        )
        recommendation["evidence_ids"] = list(_unique(
            recommendation["evidence_ids"]
        ))

        decision_status = (
            "evidence_conflicted"
            if conflicts
            else (
                "assessment_available"
                if threat_claims
                else "insufficient_information"
            )
        )
        findings = self._decision_findings(
            structured_conflicts,
            claim_disagreements,
            threat_claims,
            risk_assessment,
            recommendation,
            evidence_by_id,
        )

        missing_information = list(_unique(missing_information))
        conflicts = list(_unique(conflicts))
        limitations = list(_unique(limitations))
        input_report_summaries = [
            self._report_summary(
                reports_by_agent[agent_id],
                report_evidence_maps[agent_id],
            )
            for agent_id in _SPECIALIST_AGENT_IDS
            if agent_id in reports_by_agent
        ]

        report_status = self._report_status(
            reports_by_agent,
            missing_information,
            conflicts,
        )
        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id=self.agent_id,
            agent_version=self.agent_version,
            timestamp=(
                datetime.now(timezone.utc) if timestamp is None else timestamp
            ),
            status=report_status,
            findings=tuple(findings),
            evidence=tuple(evidence_by_id.values()),
            missing_information=tuple(missing_information),
            conflicts=tuple(conflicts),
            limitations=tuple(limitations),
            metadata={
                "decision": {
                    "decision_status": decision_status,
                    "assessment_target": "whether supplied evidence supports "
                    "an explicit threat-activity claim",
                    "confidence_assessment": confidence,
                    "investigation_priority": risk_assessment,
                    "recommended_action": recommendation,
                    "human_review": {
                        "required": human_review_required,
                        "reasons": review_reasons,
                    },
                    "evidence_quality": evidence_quality,
                    "structured_conflicts": structured_conflicts,
                    "claim_disagreements": claim_disagreements,
                    "input_reports": input_report_summaries,
                    "missing_specialist_reports": missing_agents,
                    "agent_reliability": reliability_summary,
                    "context_provenance": dict(context.provenance),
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

        original_id = evidence.evidence_id
        new_id = f"{original_id}::decision-intelligence-{owner}"
        suffix = 2
        while new_id in evidence_by_id:
            new_id = (
                f"{original_id}::decision-intelligence-{owner}-{suffix}"
            )
            suffix += 1
        provenance = dict(evidence.provenance)
        remappings = provenance.get("decision_intelligence_id_remappings", [])
        if not isinstance(remappings, list):
            remappings = [{"preserved_value": remappings}]
        remappings.append({
            "original_evidence_id": original_id,
            "remapped_evidence_id": new_id,
        })
        provenance["decision_intelligence_id_remappings"] = remappings
        evidence_by_id[new_id] = replace(
            evidence,
            evidence_id=new_id,
            provenance=provenance,
        )
        conflicts.append(
            f"Different evidence items shared ID {original_id!r}; "
            f"{owner} was preserved as {new_id!r}."
        )
        return new_id

    @staticmethod
    def _evidence_quality(
        evidence_by_id: Mapping[str, EvidenceItem],
        active_evidence_ids: set[str],
    ) -> dict[str, Any]:
        counts = {kind.value: 0 for kind in EvidenceKind}
        active_counts = {kind.value: 0 for kind in EvidenceKind}
        provenance_by_id = {}
        eligible_evidence_ids = []
        issues = []
        for evidence_id, evidence in evidence_by_id.items():
            counts[evidence.kind.value] += 1
            if evidence_id not in active_evidence_ids:
                continue
            active_counts[evidence.kind.value] += 1
            issue = DecisionIntelligenceAgent._evidence_support_issue(
                evidence
            )
            factual_support_eligible = (
                evidence.kind in _ELIGIBLE_EVIDENCE_KINDS and issue is None
            )
            if factual_support_eligible:
                eligible_evidence_ids.append(evidence_id)
            elif issue is not None:
                issues.append({
                    "evidence_id": evidence_id,
                    "declared_kind": evidence.kind.value,
                    "provenance_source_statuses": issue[
                        "provenance_source_statuses"
                    ],
                    "issue": issue["code"],
                    "message": (
                        f"Evidence {evidence_id!r} declares kind "
                        f"{evidence.kind.value!r}, but its provenance source "
                        f"status does not consistently confirm that kind; "
                        "the evidence was preserved but excluded from factual "
                        "support and risk assessment."
                    ),
                })
            has_category = isinstance(
                evidence.provenance.get("category"), str
            )
            has_field_path = isinstance(
                evidence.provenance.get("field_path"), str
            )
            provenance_by_id[evidence_id] = {
                "status": (
                    "inconsistent"
                    if issue
                    else (
                        "complete"
                        if has_category and has_field_path
                        else "partial"
                    )
                ),
                "source_id": evidence.source_id,
                "source_name": evidence.source_name,
                "has_category": has_category,
                "has_field_path": has_field_path,
                "factual_support_eligible": factual_support_eligible,
                "eligibility_issue": issue["code"] if issue else None,
            }
        active_provenance = list(provenance_by_id.values())
        if not active_provenance:
            provenance_status = "unavailable"
        elif all(item["status"] == "complete" for item in active_provenance):
            provenance_status = "complete"
        else:
            provenance_status = "partial"
        direct_count = len(eligible_evidence_ids)
        return {
            "provided_evidence_counts_by_kind": counts,
            "active_evidence_counts_by_kind": active_counts,
            "active_direct_evidence_count": direct_count,
            "provenance_status": provenance_status,
            "provenance_by_evidence_id": provenance_by_id,
            "factual_support_eligible_evidence_ids": eligible_evidence_ids,
            "issues": issues,
            "inferred_and_reference_evidence_are_not_direct_support": True,
        }

    @staticmethod
    def _evidence_support_issue(
        evidence: EvidenceItem,
    ) -> dict[str, Any] | None:
        if evidence.kind not in _ELIGIBLE_EVIDENCE_KINDS:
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

    @staticmethod
    def _find_evidence_conflicts(
        evidence_by_id: Mapping[str, EvidenceItem],
        active_evidence_ids: set[str],
        eligible_evidence_ids: set[str],
    ) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str], list[tuple[str, EvidenceItem]]] = {}
        for evidence_id, evidence in evidence_by_id.items():
            if (
                evidence_id not in active_evidence_ids
                or evidence_id not in eligible_evidence_ids
            ):
                continue
            category = evidence.provenance.get("category")
            field_path = evidence.provenance.get("field_path")
            if not isinstance(category, str) or not isinstance(field_path, str):
                continue
            groups.setdefault((category, field_path), []).append(
                (evidence_id, evidence)
            )

        conflicts = []
        for (category, field_path), observations in groups.items():
            distinct_values = {
                _canonical(evidence.value)
                for _, evidence in observations
            }
            if len(distinct_values) < 2:
                continue
            conflicts.append({
                "category": category,
                "field_path": field_path,
                "observations": [
                    {
                        "evidence_id": evidence_id,
                        "kind": evidence.kind.value,
                        "source_id": evidence.source_id,
                        "source_name": evidence.source_name,
                        "value": evidence.value,
                    }
                    for evidence_id, evidence in observations
                ],
            })
        return conflicts

    @staticmethod
    def _collect_threat_claims(
        reports_by_agent: Mapping[str, AgentReport],
        report_evidence_maps: Mapping[str, Mapping[str, str]],
        evidence_by_id: Mapping[str, EvidenceItem],
        eligible_evidence_ids: set[str],
    ) -> tuple[list[dict[str, Any]], list[str]]:
        claims = []
        limitations = []
        for agent_id in _SPECIALIST_AGENT_IDS:
            report = reports_by_agent.get(agent_id)
            if report is None or report.status is ReportStatus.FAILED:
                continue
            evidence_map = report_evidence_maps[agent_id]
            source_evidence = {
                item.evidence_id: item for item in report.evidence
            }
            for finding in report.findings:
                if finding.attributes.get("decision_target") != "threat_activity":
                    continue
                if finding.status not in {
                    FindingStatus.SUPPORTED,
                    FindingStatus.REFUTED,
                }:
                    limitations.append(
                        f"Threat claim {agent_id}:{finding.finding_id} was "
                        "not used because its finding status is not supported "
                        "or refuted."
                    )
                    continue
                linked_ids = [
                    evidence_map[evidence_id]
                    for evidence_id in finding.evidence_ids
                    if evidence_map[evidence_id] in eligible_evidence_ids
                ]
                if not linked_ids:
                    limitations.append(
                        f"Threat claim {agent_id}:{finding.finding_id} was "
                        "not used because it has no linked observed or "
                        "analyst-supplied evidence."
                    )
                    continue
                claims.append({
                    "agent_id": agent_id,
                    "finding_id": finding.finding_id,
                    "claim_id": finding.attributes.get("claim_id"),
                    "status": finding.status.value,
                    "statement": finding.statement,
                    "evidence_ids": list(_unique(linked_ids)),
                    "attributes": dict(finding.attributes),
                })
        return claims, limitations

    @staticmethod
    def _find_claim_disagreements(
        claims: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        by_claim_id: dict[str, list[Mapping[str, Any]]] = {}
        for claim in claims:
            claim_id = claim.get("claim_id")
            if isinstance(claim_id, str) and claim_id.strip():
                by_claim_id.setdefault(claim_id, []).append(claim)
        disagreements = []
        for claim_id, related_claims in by_claim_id.items():
            statuses = {claim["status"] for claim in related_claims}
            if len(statuses) < 2:
                continue
            disagreements.append({
                "claim_id": claim_id,
                "claims": [
                    {
                        "agent_id": claim["agent_id"],
                        "finding_id": claim["finding_id"],
                        "status": claim["status"],
                        "evidence_ids": list(claim["evidence_ids"]),
                    }
                    for claim in related_claims
                ],
                "evidence_ids": list(_unique(tuple(
                    evidence_id
                    for claim in related_claims
                    for evidence_id in claim["evidence_ids"]
                ))),
            })
        return disagreements

    @staticmethod
    def _confidence_assessment(
        claims: Sequence[Mapping[str, Any]],
        evidence_by_id: Mapping[str, EvidenceItem],
        evidence_quality: Mapping[str, Any],
        missing_information: Sequence[str],
        conflicts: Sequence[str],
        profiles: Mapping[str, AgentReliabilityProfile],
    ) -> dict[str, Any]:
        claim_evidence_ids = _unique(tuple(
            evidence_id
            for claim in claims
            for evidence_id in claim["evidence_ids"]
        ))
        source_ids = {
            evidence_by_id[evidence_id].source_id
            for evidence_id in claim_evidence_ids
        }
        supporting_agents = {claim["agent_id"] for claim in claims}
        provenance_complete = all(
            evidence_quality["provenance_by_evidence_id"].get(
                evidence_id, {}
            ).get("status") == "complete"
            for evidence_id in claim_evidence_ids
        )
        basis = []
        if not claims:
            level = "insufficient_evidence"
            basis.append(
                "No supported or refuted threat_activity claim with eligible "
                "evidence was supplied."
            )
        elif conflicts or missing_information:
            level = "insufficient_evidence"
            if conflicts:
                basis.append("Unresolved evidence or report conflicts remain.")
            if missing_information:
                basis.append("Relevant context gaps remain.")
        elif not provenance_complete:
            level = "low"
            basis.append("At least one supporting evidence item has partial provenance.")
        elif len(source_ids) < 2 or len(supporting_agents) < 2:
            level = "low"
            basis.append(
                "The claim lacks corroboration from multiple evidence sources "
                "and specialist agents."
            )
        else:
            tiers = {
                profiles[agent_id].tier
                if agent_id in profiles
                else ReliabilityTier.UNRATED
                for agent_id in supporting_agents
            }
            if ReliabilityTier.LIMITED in tiers:
                level = "low"
                basis.append(
                    "At least one supporting agent has a limited reliability profile."
                )
            elif tiers == {ReliabilityTier.ESTABLISHED}:
                level = "high"
                basis.append(
                    "Independent direct sources corroborate the claim, "
                    "provenance is complete, no material gaps/conflicts remain, "
                    "and all supporting agents have established profiles."
                )
            else:
                level = "moderate"
                basis.append(
                    "Independent direct sources corroborate the claim with "
                    "complete provenance and no material gaps/conflicts."
                )
                if ReliabilityTier.UNRATED in tiers:
                    basis.append(
                        "At least one supporting agent is unrated; high "
                        "confidence is therefore not assigned."
                    )
        return {
            "target": "explicit threat_activity claim",
            "level": level,
            "is_probability": False,
            "basis": basis,
            "evidence_ids": list(claim_evidence_ids),
            "supporting_agents": sorted(supporting_agents),
            "independent_source_count": len(source_ids),
            "method": "qualitative evidence-sufficiency rules",
        }

    @staticmethod
    def _validated_risk_assessment(
        report: AgentReport | None,
        evidence_map: Mapping[str, str],
        eligible_evidence_ids: set[str],
        structured_conflicts: Sequence[Mapping[str, Any]],
    ) -> tuple[dict[str, Any], list[str]]:
        unassessed = {
            "priority": "unassessed",
            "risk_index": None,
            "method": None,
            "evidence_ids": [],
            "rationale": "No complete, unconflicted Risk Assessment result was available.",
            "dimensions": {},
            "conflicted_dimensions": [],
            "evidence_conflicts": [],
        }
        if report is None:
            return unassessed, []
        raw = report.metadata.get("risk_assessment")
        if report.status is not ReportStatus.COMPLETED or not isinstance(
            raw, Mapping
        ):
            return unassessed, [
                "Risk priority was left unassessed because the Risk Assessment "
                "report was incomplete or lacked its structured assessment."
            ]
        if (
            raw.get("risk_index_method") != "severity * likelihood * impact"
            or raw.get("risk_index_interpretation")
            != "uncalibrated_ordinal_index"
        ):
            return unassessed, [
                "Risk priority was left unassessed because the supplied risk "
                "method or interpretation was not recognized."
            ]
        dimensions = raw.get("dimensions")
        if not isinstance(dimensions, Mapping):
            return unassessed, [
                "Risk priority was left unassessed because risk dimensions "
                "were malformed."
            ]

        ratings = []
        evidence_ids = []
        dimension_summaries = {}
        conflicted_dimensions = []
        risk_evidence_conflicts = []
        conflict_evidence_ids = {
            observation["evidence_id"]
            for conflict in structured_conflicts
            for observation in conflict["observations"]
        }
        evidence_by_id = {
            item.evidence_id: item for item in report.evidence
        }
        for dimension in _RISK_DIMENSIONS:
            detail = dimensions.get(dimension)
            if not isinstance(detail, Mapping) or detail.get("status") != "assessed":
                return unassessed, [
                    "Risk priority was left unassessed because one or more "
                    "dimensions were missing or conflicted."
                ]
            rating = detail.get("rating")
            if (
                isinstance(rating, bool)
                or not isinstance(rating, int)
                or not 1 <= rating <= 5
            ):
                return unassessed, [
                    f"Risk priority was left unassessed because {dimension} "
                    "was not a valid 1-5 ordinal rating."
                ]
            raw_ids = detail.get("evidence_ids")
            if not isinstance(raw_ids, list) or not raw_ids:
                return unassessed, [
                    f"Risk priority was left unassessed because {dimension} "
                    "had no evidence references."
                ]
            for evidence_id in raw_ids:
                evidence = evidence_by_id.get(evidence_id)
                if (
                    evidence is None
                    or evidence_map[evidence_id] not in eligible_evidence_ids
                ):
                    return unassessed, [
                        f"Risk priority was left unassessed because {dimension} "
                        "referenced missing or ineligible evidence."
                    ]
            mapped_ids = [evidence_map[evidence_id] for evidence_id in raw_ids]
            dimension_conflicts = [
                conflict for conflict in structured_conflicts
                if any(
                    observation["evidence_id"] in mapped_ids
                    for observation in conflict["observations"]
                )
            ]
            evidence_ids.extend(mapped_ids)
            ratings.append(rating)
            if dimension_conflicts:
                conflicted_dimensions.append(dimension)
                dimension_summaries[dimension] = {
                    "status": "conflicted",
                    "rating": None,
                    "evidence_ids": list(_unique(mapped_ids)),
                    "conflict_evidence_ids": list(_unique(tuple(
                        observation["evidence_id"]
                        for conflict in dimension_conflicts
                        for observation in conflict["observations"]
                    ))),
                }
                for conflict in dimension_conflicts:
                    if conflict not in risk_evidence_conflicts:
                        risk_evidence_conflicts.append(conflict)
            else:
                dimension_summaries[dimension] = {
                    "status": "assessed",
                    "rating": rating,
                    "evidence_ids": list(_unique(mapped_ids)),
                }

        if conflicted_dimensions:
            return {
                **unassessed,
                "rationale": (
                    "Priority was left unassessed because evidence supporting "
                    "one or more risk dimensions is materially conflicted."
                ),
                "evidence_ids": list(_unique(evidence_ids)),
                "dimensions": dimension_summaries,
                "conflicted_dimensions": conflicted_dimensions,
                "evidence_conflicts": risk_evidence_conflicts,
            }, [
                "Risk priority was left unassessed because supporting evidence "
                "for the following dimensions is conflicted: "
                f"{', '.join(conflicted_dimensions)}."
            ]

        risk_index = raw.get("risk_index")
        expected_index = ratings[0] * ratings[1] * ratings[2]
        if (
            isinstance(risk_index, bool)
            or not isinstance(risk_index, int)
            or risk_index != expected_index
        ):
            return unassessed, [
                "Risk priority was left unassessed because its ordinal index "
                "did not match the supplied dimensions."
            ]
        expected_priority = _priority_for(risk_index)
        if raw.get("priority") != expected_priority:
            return unassessed, [
                "Risk priority was left unassessed because its label did not "
                "match the documented ordinal bands."
            ]
        return {
            "priority": expected_priority,
            "risk_index": risk_index,
            "method": "uncalibrated ordinal index; not a probability",
            "evidence_ids": list(_unique(evidence_ids)),
            "dimensions": dimension_summaries,
            "conflicted_dimensions": [],
            "evidence_conflicts": [],
            "rationale": (
                "Reused from the completed Risk Assessment report after "
                "validating all three evidence-linked dimensions."
            ),
        }, []

    @staticmethod
    def _recommend_action(
        structured_conflicts: Sequence[Mapping[str, Any]],
        claim_disagreements: Sequence[Mapping[str, Any]],
        conflicts: Sequence[str],
        missing_information: Sequence[str],
        claims: Sequence[Mapping[str, Any]],
        evidence_by_id: Mapping[str, EvidenceItem],
        active_evidence_ids: set[str],
        priority: str,
    ) -> dict[str, Any]:
        direct_ids = [
            evidence_id for evidence_id, evidence in evidence_by_id.items()
            if (
                evidence_id in active_evidence_ids
                and evidence.kind in _ELIGIBLE_EVIDENCE_KINDS
            )
        ]
        if conflicts:
            conflict_ids = [
                observation["evidence_id"]
                for conflict in structured_conflicts
                for observation in conflict["observations"]
            ]
            conflict_ids.extend(
                evidence_id
                for disagreement in claim_disagreements
                for evidence_id in disagreement["evidence_ids"]
            )
            return {
                "action": "review_conflicting_evidence",
                "description": (
                    "Have an analyst review the conflicting source values and "
                    "collect independent corroboration before taking action."
                ),
                "rationale": (
                    "Input reports or structured evidence contain unresolved "
                    "conflicts; no side was selected."
                ),
                "evidence_ids": _unique(
                    conflict_ids if conflict_ids else direct_ids
                ),
            }
        if priority in {"high", "critical"}:
            return {
                "action": "human_review_high_priority",
                "description": (
                    "Escalate the ordinal risk priority to an analyst; do not "
                    "execute an automated containment action."
                ),
                "rationale": (
                    "The validated Risk Assessment report assigned a high or "
                    "critical ordinal priority."
                ),
                "evidence_ids": direct_ids,
            }
        if not claims and missing_information:
            return {
                "action": "collect_missing_context",
                "description": (
                    "Collect the reported missing telemetry and reassess; "
                    "do not infer that the alert is benign."
                ),
                "rationale": (
                    "No eligible supported threat claim was available and "
                    "context gaps remain."
                ),
                "evidence_ids": direct_ids,
            }
        if not claims:
            references = [
                evidence_id for evidence_id, evidence in evidence_by_id.items()
                if (
                    evidence_id in active_evidence_ids
                    and evidence.kind is EvidenceKind.RETRIEVED_REFERENCE
                )
            ]
            return {
                "action": (
                    "verify_reference_candidates"
                    if references
                    else "analyst_review"
                ),
                "description": (
                    "Compare retrieved ATT&CK candidates with collected "
                    "observations; candidates are hypotheses, not findings."
                    if references
                    else "Have an analyst determine what additional evidence is needed."
                ),
                "rationale": (
                    "Retrieved references do not establish that a technique occurred."
                    if references
                    else "No supported threat-activity claim was provided."
                ),
                "evidence_ids": references,
            }
        return {
            "action": "analyst_review_assessment",
            "description": (
                "Have an analyst review the supported assessment and its "
                "underlying evidence before operational action."
            ),
            "rationale": "Decision support does not authorize autonomous response.",
            "evidence_ids": direct_ids,
        }

    @staticmethod
    def _decision_findings(
        structured_conflicts: Sequence[Mapping[str, Any]],
        claim_disagreements: Sequence[Mapping[str, Any]],
        claims: Sequence[Mapping[str, Any]],
        risk_assessment: Mapping[str, Any],
        recommendation: Mapping[str, Any],
        evidence_by_id: Mapping[str, EvidenceItem],
    ) -> list[AgentFinding]:
        findings = []
        for index, conflict in enumerate(structured_conflicts):
            evidence_ids = _unique(tuple(
                observation["evidence_id"]
                for observation in conflict["observations"]
            ))
            findings.append(AgentFinding(
                finding_id=f"decision-conflict-{index}",
                statement=(
                    f"Direct evidence disagrees for "
                    f"{conflict['category']}.{conflict['field_path']}; "
                    "neither value was selected."
                ),
                status=FindingStatus.CONFLICTED,
                evidence_ids=evidence_ids,
                attributes={
                    "category": conflict["category"],
                    "field_path": conflict["field_path"],
                    "observations": list(conflict["observations"]),
                },
            ))
        for index, disagreement in enumerate(claim_disagreements):
            findings.append(AgentFinding(
                finding_id=f"decision-claim-conflict-{index}",
                statement=(
                    f"Specialists disagreed on threat claim "
                    f"{disagreement['claim_id']!r}; neither status was selected."
                ),
                status=FindingStatus.CONFLICTED,
                evidence_ids=tuple(disagreement["evidence_ids"]),
                attributes={
                    "claim_id": disagreement["claim_id"],
                    "claims": list(disagreement["claims"]),
                },
            ))
        for index, claim in enumerate(claims):
            findings.append(AgentFinding(
                finding_id=f"decision-threat-claim-{index}",
                statement=(
                    f"{claim['agent_id']} reported a "
                    f"{claim['status']} threat-activity claim: "
                    f"{claim['statement']}"
                ),
                status=(
                    FindingStatus.SUPPORTED
                    if claim["status"] == FindingStatus.SUPPORTED.value
                    else FindingStatus.REFUTED
                ),
                evidence_ids=tuple(claim["evidence_ids"]),
                attributes={
                    "decision_target": "threat_activity",
                    "source_agent_id": claim["agent_id"],
                    "source_finding_id": claim["finding_id"],
                    "claim_id": claim["claim_id"],
                },
            ))
        if risk_assessment["risk_index"] is not None:
            evidence_ids = tuple(risk_assessment["evidence_ids"])
            if evidence_ids and all(
                evidence_by_id[evidence_id].kind in _ELIGIBLE_EVIDENCE_KINDS
                for evidence_id in evidence_ids
            ):
                findings.append(AgentFinding(
                    finding_id="decision-risk-priority",
                    statement=(
                        f"The Risk Assessment Agent reported "
                        f"{risk_assessment['priority']} ordinal priority "
                        f"(index {risk_assessment['risk_index']}); this is "
                        "not a probability or threat verdict."
                    ),
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=evidence_ids,
                    attributes={
                        "priority": risk_assessment["priority"],
                        "risk_index": risk_assessment["risk_index"],
                        "interpretation": "uncalibrated_ordinal_index",
                    },
                ))
        recommendation_evidence_ids = tuple(
            evidence_id for evidence_id in recommendation["evidence_ids"]
            if (
                evidence_id in evidence_by_id
                and evidence_by_id[evidence_id].kind
                in _ELIGIBLE_EVIDENCE_KINDS
            )
        )
        findings.append(AgentFinding(
            finding_id="decision-recommendation",
            statement=(
                f"Recommended action: {recommendation['action']}. "
                f"{recommendation['description']}"
            ),
            status=FindingStatus.INSUFFICIENT_INFORMATION,
            evidence_ids=_unique(recommendation_evidence_ids),
            attributes={
                "action": recommendation["action"],
                "rationale": recommendation["rationale"],
            },
        ))
        return findings

    @staticmethod
    def _report_summary(
        report: AgentReport,
        evidence_map: Mapping[str, str],
    ) -> dict[str, Any]:
        return {
            "agent_id": report.agent_id,
            "agent_version": report.agent_version,
            "timestamp": report.timestamp.isoformat().replace("+00:00", "Z"),
            "status": report.status.value,
            "findings": [
                {
                    "finding_id": finding.finding_id,
                    "statement": finding.statement,
                    "status": finding.status.value,
                    "evidence_ids": [
                        evidence_map[evidence_id]
                        for evidence_id in finding.evidence_ids
                    ],
                    "attributes": dict(finding.attributes),
                }
                for finding in report.findings
            ],
            "evidence_id_map": dict(evidence_map),
            "missing_information": list(report.missing_information),
            "conflicts": list(report.conflicts),
            "limitations": list(report.limitations),
            "metadata": dict(report.metadata),
        }

    @staticmethod
    def _report_status(
        reports_by_agent: Mapping[str, AgentReport],
        missing_information: Sequence[str],
        conflicts: Sequence[str],
    ) -> ReportStatus:
        if not reports_by_agent:
            return ReportStatus.INSUFFICIENT_INFORMATION
        if (
            len(reports_by_agent) == len(_SPECIALIST_AGENT_IDS)
            and all(
                report.status is ReportStatus.COMPLETED
                for report in reports_by_agent.values()
            )
            and not missing_information
            and not conflicts
        ):
            return ReportStatus.COMPLETED
        return ReportStatus.PARTIAL
