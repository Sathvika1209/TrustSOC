"""Conservative decision synthesis over validated TrustSOC agent reports.

Threat claims are considered only when a supported or refuted finding is
explicitly tagged with ``attributes["decision_target"] == "threat_activity"``.
This convention is not currently emitted by the specialist agents, so their
existing reports cannot produce a malicious/benign verdict. Eligible claims
receive bounded reliability weights; weighted preferences never resolve
conflicts or change evidence confidence.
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
    ChallengeCategory,
    ChallengeMateriality,
    ChallengeRecord,
    EvidenceItem,
    EvidenceKind,
    EvidenceSufficiencyStatus,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
    SufficiencyAssessment,
    evidence_support_issue,
)
from policy.conflicts import PolicyConflictError, detect_policy_conflicts
from policy.models import (
    DEFAULT_ORG_ID,
    EvidenceRequirements,
    OrganizationPolicy,
    RiskConfiguration,
    build_default_policy,
)
from policy.validation import require_valid_policy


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
_NEUTRAL_RELIABILITY_INDEX = 50.0
_MIN_RELIABILITY_WEIGHT = 0.4
_MAX_RELIABILITY_WEIGHT = 1.6


class ReliabilityTier(str, Enum):
    UNRATED = "unrated"
    LIMITED = "limited"
    MODERATE = "moderate"
    ESTABLISHED = "established"


@dataclass(frozen=True)
class AgentReliabilityProfile:
    """Explicit, qualitative reliability input; not a probability."""

    agent_id: str
    tier: ReliabilityTier | str
    basis: str
    sample_count: int
    profile_version: str
    reliability_index: float | None = None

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
                "tier must be unrated, limited, moderate, or established."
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
        if tier is ReliabilityTier.UNRATED and self.sample_count >= 5:
            raise ValueError(
                "profiles with five or more eligible events must be rated."
            )
        if tier is not ReliabilityTier.UNRATED and self.sample_count < 5:
            raise ValueError(
                "rated profiles require at least five eligible events."
            )
        if self.reliability_index is not None:
            if (
                isinstance(self.reliability_index, bool)
                or not isinstance(self.reliability_index, (int, float))
                or not 20 <= self.reliability_index <= 80
            ):
                raise ValueError(
                    "reliability_index must be between 20 and 80."
                )
            if tier is ReliabilityTier.UNRATED:
                raise ValueError("unrated profiles must not have an index.")
            if (
                tier is ReliabilityTier.LIMITED
                and self.reliability_index > 35
            ) or (
                tier is ReliabilityTier.MODERATE
                and not 35 < self.reliability_index < 65
            ) or (
                tier is ReliabilityTier.ESTABLISHED
                and self.reliability_index < 65
            ):
                raise ValueError(
                    "reliability_index does not match the declared tier."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "tier": self.tier.value,
            "basis": self.basis,
            "sample_count": self.sample_count,
            "profile_version": self.profile_version,
            "reliability_index": self.reliability_index,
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


class DecisionIntelligenceAgent:
    """Synthesize specialist evidence with explainable trust-weighted claims."""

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
        *,
        policy: OrganizationPolicy | None = None,
    ) -> AgentReport:
        effective_policy = (
            require_valid_policy(policy)
            if policy is not None
            else build_default_policy()
        )
        policy_conflicts = detect_policy_conflicts(effective_policy)
        if policy_conflicts.has_conflicts:
            raise PolicyConflictError(policy_conflicts.conflicts)
        allowed_evidence_kinds = {
            EvidenceKind(kind)
            for kind in effective_policy.evidence.allowed_evidence_kinds
        } & _ELIGIBLE_EVIDENCE_KINDS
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
            evidence_by_id,
            active_evidence_ids,
            allowed_evidence_kinds=allowed_evidence_kinds,
        )
        for issue in evidence_quality["issues"]:
            limitations.append(issue["message"])
        for excluded_id in evidence_quality.get("policy_excluded_evidence_ids", ()):
            limitations.append(
                f"Evidence {excluded_id!r} was preserved but excluded from factual "
                "support by organization policy allowed_evidence_kinds."
            )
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

        threat_claims, claim_limitations, excluded_claims = self._collect_threat_claims(
            reports_by_agent,
            report_evidence_maps,
            evidence_by_id,
            eligible_evidence_ids,
        )
        limitations.extend(claim_limitations)
        claim_disagreements = self._find_claim_disagreements(threat_claims)
        for disagreement in claim_disagreements:
            claim_description = (
                f"claim {disagreement['claim_id']!r}"
                if disagreement["claim_id"] is not None
                else f"subject {disagreement['claim_subject']!r}"
            )
            conflicts.append(
                f"Conflicting specialist statuses for threat {claim_description}."
            )
        risk_assessment, risk_limitations = self._validated_risk_assessment(
            reports_by_agent.get("risk_assessment"),
            report_evidence_maps.get("risk_assessment", {}),
            eligible_evidence_ids,
            structured_conflicts,
            risk_config=effective_policy.risk,
        )
        limitations.extend(risk_limitations)

        conflicted_evidence_ids = {
            observation["evidence_id"]
            for conflict in structured_conflicts
            for observation in conflict["observations"]
        }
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
                    "reliability_index": None,
                }
            )
            for agent_id in _SPECIALIST_AGENT_IDS
        }
        trust_weighted_consensus = self._trust_weighted_consensus(
            threat_claims,
            excluded_claims,
            reliability_summary,
            conflicted_evidence_ids,
        )
        contributing_agents = {
            agent_id
            for agent_id, contribution
            in trust_weighted_consensus["agent_contributions"].items()
            if contribution["eligible_claim_count"] > 0
        }
        unique_missing_info = list(_unique(missing_information))
        unique_conflicts = list(_unique(conflicts))
        independent_challenges = self._run_independent_challenges(
            context=context,
            reports_by_agent=reports_by_agent,
            report_evidence_maps=report_evidence_maps,
            missing_agents=missing_agents,
            evidence_by_id=evidence_by_id,
            active_evidence_ids=active_evidence_ids,
            evidence_quality=evidence_quality,
            eligible_evidence_ids=eligible_evidence_ids,
            structured_conflicts=structured_conflicts,
            threat_claims=threat_claims,
            excluded_claims=excluded_claims,
            claim_disagreements=claim_disagreements,
            risk_assessment=risk_assessment,
            missing_information=unique_missing_info,
            evidence_policy=effective_policy.evidence,
            escalation_priorities=set(effective_policy.risk.escalation_priorities),
        )
        for challenge in independent_challenges:
            for gap in challenge.missing_context_categories:
                if gap.startswith("missing_required_context:"):
                    missing_information.append(gap)
        unique_missing_info = list(_unique(missing_information))
        material_challenges = [
            challenge
            for challenge in independent_challenges
            if challenge.materiality is ChallengeMateriality.MATERIAL
        ]
        blocking_challenge_ids = [
            challenge.challenge_id for challenge in material_challenges
        ]
        evidence_sufficiency = self._assess_evidence_sufficiency(
            context=context,
            reports_by_agent=reports_by_agent,
            report_evidence_maps=report_evidence_maps,
            missing_agents=missing_agents,
            evidence_by_id=evidence_by_id,
            active_evidence_ids=active_evidence_ids,
            evidence_quality=evidence_quality,
            eligible_evidence_ids=eligible_evidence_ids,
            conflicted_evidence_ids=conflicted_evidence_ids,
            threat_claims=threat_claims,
            excluded_claims=excluded_claims,
            claim_disagreements=claim_disagreements,
            risk_assessment=risk_assessment,
            missing_information=unique_missing_info,
            challenges=independent_challenges,
            evidence_policy=effective_policy.evidence,
        )
        confidence = self._confidence_assessment(
            threat_claims,
            evidence_by_id,
            evidence_quality,
            unique_missing_info,
            unique_conflicts,
            independent_challenges,
        )

        priority = risk_assessment["priority"]
        escalation_priorities = set(effective_policy.risk.escalation_priorities)
        mandatory_conditions = set(effective_policy.review.mandatory_review_conditions)
        high_impact_actions = set(effective_policy.review.high_impact_actions)
        recommendation = self._recommend_action(
            structured_conflicts,
            claim_disagreements,
            unique_conflicts,
            unique_missing_info,
            threat_claims,
            evidence_by_id,
            active_evidence_ids,
            priority,
            escalation_priorities=escalation_priorities,
        )
        recommendation["evidence_ids"] = list(_unique(
            recommendation["evidence_ids"]
        ))

        review_reasons = []
        if missing_agents:
            review_reasons.append("one_or_more_specialist_reports_missing")
        if unique_conflicts and "unresolved_conflicts" in mandatory_conditions:
            review_reasons.append("unresolved_evidence_or_report_conflicts")
        if unique_missing_info and "context_gaps" in mandatory_conditions:
            review_reasons.append("material_context_gaps_reported")
        if (
            confidence["level"] == "insufficient_evidence"
            and "insufficient_evidence" in mandatory_conditions
        ):
            review_reasons.append("no_sufficient_supported_threat_assessment")
        elif confidence["level"] == "low" and "low_confidence" in mandatory_conditions:
            review_reasons.append("low_confidence_requires_analyst_review")
        elif (
            confidence["level"] == "unassessed"
            and "unassessed_confidence" in mandatory_conditions
        ):
            review_reasons.append("unassessed_confidence_requires_analyst_review")
        if priority in escalation_priorities:
            if "high_or_critical_priority" in mandatory_conditions:
                review_reasons.append("high_or_critical_investigation_priority")
            if confidence["level"] in {"low", "insufficient_evidence"}:
                review_reasons.append("high_risk_low_confidence_disagreement")
        if blocking_challenge_ids:
            review_reasons.append("unresolved_material_challenges")
        if (
            recommendation.get("action") in high_impact_actions
            and "high_impact_action" in mandatory_conditions
        ):
            review_reasons.append("configured_high_impact_recommendation")
        limited_reliability_agents = [
            agent_id
            for agent_id in _SPECIALIST_AGENT_IDS
            if (
                agent_id in contributing_agents
                and reliability_summary[agent_id]["tier"]
                == ReliabilityTier.LIMITED.value
            )
        ]
        if limited_reliability_agents:
            review_reasons.append(
                "supporting_agent_reliability_is_limited"
            )
        review_reasons = list(_unique(review_reasons))
        human_review_required = bool(review_reasons) or bool(blocking_challenge_ids)
        if not effective_policy.review.require_human_approval and not blocking_challenge_ids:
            # Policies may omit non-blocking human approval only when no triggers fire.
            human_review_required = bool(review_reasons)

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
                    "organization_id": effective_policy.organization_id,
                    "policy": {
                        **effective_policy.provenance_dict(),
                        "policy_snapshot": effective_policy.to_dict(),
                    },
                    "human_review": {
                        "required": human_review_required,
                        "reasons": review_reasons,
                        "limited_reliability_agents": (
                            limited_reliability_agents
                        ),
                        "blocking_challenge_ids": blocking_challenge_ids,
                        "require_human_approval": effective_policy.review.require_human_approval,
                        "escalation_priorities": list(effective_policy.risk.escalation_priorities),
                        "high_impact_actions": list(effective_policy.review.high_impact_actions),
                        "sla": {
                            "due_hours": effective_policy.review.due_hours,
                            "expiry_hours": effective_policy.review.expiry_hours,
                            "expiring_notice_hours": effective_policy.review.expiring_notice_hours,
                        },
                    },
                    "evidence_sufficiency": evidence_sufficiency,
                    "independent_challenges": [
                        challenge.to_dict()
                        for challenge in independent_challenges
                    ],
                    "evidence_quality": evidence_quality,
                    "structured_conflicts": structured_conflicts,
                    "claim_disagreements": claim_disagreements,
                    "trust_weighted_consensus": trust_weighted_consensus,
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
        *,
        allowed_evidence_kinds: set[EvidenceKind] | None = None,
    ) -> dict[str, Any]:
        permitted_kinds = (
            (allowed_evidence_kinds & _ELIGIBLE_EVIDENCE_KINDS)
            if allowed_evidence_kinds is not None
            else _ELIGIBLE_EVIDENCE_KINDS
        )
        counts = {kind.value: 0 for kind in EvidenceKind}
        active_counts = {kind.value: 0 for kind in EvidenceKind}
        provenance_by_id = {}
        eligible_evidence_ids = []
        policy_excluded_evidence_ids = []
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
                evidence.kind in permitted_kinds and issue is None
            )
            if factual_support_eligible:
                eligible_evidence_ids.append(evidence_id)
            elif evidence.kind in _ELIGIBLE_EVIDENCE_KINDS and issue is None:
                policy_excluded_evidence_ids.append(evidence_id)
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
            confirmed_source = DecisionIntelligenceAgent._confirmed_source_identity(
                evidence
            )
            has_valid_source = (
                confirmed_source is not None
                or evidence.kind not in _ELIGIBLE_EVIDENCE_KINDS
            )
            provenance_by_id[evidence_id] = {
                "status": (
                    "inconsistent"
                    if issue
                    else (
                        "complete"
                        if has_category and has_field_path and has_valid_source
                        else "partial"
                    )
                ),
                "source_id": evidence.source_id,
                "source_name": evidence.source_name,
                "has_category": has_category,
                "has_field_path": has_field_path,
                "has_valid_source": has_valid_source,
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
            "policy_excluded_evidence_ids": policy_excluded_evidence_ids,
            "issues": issues,
            "inferred_and_reference_evidence_are_not_direct_support": True,
        }

    _evidence_support_issue = staticmethod(evidence_support_issue)

    @staticmethod
    def _confirmed_source_identity(evidence: EvidenceItem) -> str | None:
        if (
            evidence.kind not in _ELIGIBLE_EVIDENCE_KINDS
            or evidence_support_issue(evidence) is not None
        ):
            return None
        source_id = evidence.source_id.strip() if isinstance(evidence.source_id, str) else ""
        if not source_id or source_id.casefold() in {"unknown", "unavailable", "none", "null"}:
            return None
        field_prov = evidence.provenance.get("field_provenance")
        cat_prov = evidence.provenance.get("category_provenance")
        sources_in_precedence = (
            evidence.provenance.get("source"),
            field_prov.get("source") if isinstance(field_prov, Mapping) else None,
            cat_prov.get("source") if isinstance(cat_prov, Mapping) else None,
        )
        effective_source = next(
            (src for src in sources_in_precedence if isinstance(src, Mapping)),
            None,
        )
        if not isinstance(effective_source, Mapping):
            return None
        raw_val = effective_source.get("value")
        if not isinstance(raw_val, str) or raw_val.strip().casefold() in {
            "", "unknown", "unavailable", "none", "null",
        }:
            return None
        if raw_val.strip() != source_id:
            return None
        return source_id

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
    ) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
        claims = []
        limitations = []
        excluded_claims = []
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
                linked_ids = [
                    evidence_map[evidence_id]
                    for evidence_id in finding.evidence_ids
                ]
                if finding.status not in {
                    FindingStatus.SUPPORTED,
                    FindingStatus.REFUTED,
                }:
                    excluded_claims.append({
                        "agent_id": agent_id,
                        "finding_id": finding.finding_id,
                        "status": finding.status.value,
                        "evidence_ids": linked_ids,
                        "reason": "finding_status_not_supported_or_refuted",
                    })
                    limitations.append(
                        f"Threat claim {agent_id}:{finding.finding_id} was "
                        "not used because its finding status is not supported "
                        "or refuted."
                    )
                    continue
                eligible_linked_ids = [
                    evidence_id
                    for evidence_id in linked_ids
                    if evidence_id in eligible_evidence_ids
                ]
                if not eligible_linked_ids:
                    excluded_claims.append({
                        "agent_id": agent_id,
                        "finding_id": finding.finding_id,
                        "status": finding.status.value,
                        "evidence_ids": linked_ids,
                        "reason": (
                            "no_linked_observed_or_analyst_supplied_evidence"
                        ),
                    })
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
                    "claim_subject": DecisionIntelligenceAgent._normalized_claim_subject(
                        finding.statement
                    ),
                    "status": finding.status.value,
                    "statement": finding.statement,
                    "evidence_ids": list(_unique(eligible_linked_ids)),
                    "attributes": dict(finding.attributes),
                })
        return claims, limitations, excluded_claims

    @staticmethod
    def _trust_weighted_consensus(
        claims: Sequence[Mapping[str, Any]],
        excluded_claims: Sequence[Mapping[str, Any]],
        reliability_summary: Mapping[str, Mapping[str, Any]],
        conflicted_evidence_ids: set[str],
    ) -> dict[str, Any]:
        weights: dict[str, float] = {}
        agent_contributions = {}
        for agent_id in _SPECIALIST_AGENT_IDS:
            profile = reliability_summary[agent_id]
            reliability_index = profile["reliability_index"]
            if (
                profile["tier"] == ReliabilityTier.UNRATED.value
                or reliability_index is None
            ):
                weight = 1.0
                explanation = (
                    "Neutral weight 1.0: reliability is unrated or has no "
                    "numeric index."
                )
            else:
                weight = min(
                    _MAX_RELIABILITY_WEIGHT,
                    max(
                        _MIN_RELIABILITY_WEIGHT,
                        float(reliability_index)
                        / _NEUTRAL_RELIABILITY_INDEX,
                    ),
                )
                explanation = (
                    f"Reliability index {reliability_index:g} divided by "
                    f"neutral index {_NEUTRAL_RELIABILITY_INDEX:g}, bounded "
                    f"to [{_MIN_RELIABILITY_WEIGHT:g}, "
                    f"{_MAX_RELIABILITY_WEIGHT:g}]."
                )
            weight = round(weight, 4)
            weights[agent_id] = weight
            agent_contributions[agent_id] = {
                "reliability_tier": profile["tier"],
                "reliability_index": reliability_index,
                "weight": weight,
                "weight_explanation": explanation,
                "eligible_claim_count": 0,
                "weighted_support": 0.0,
                "weighted_refute": 0.0,
                "eligible_claims": [],
                "excluded_claims": [],
            }

        for claim in excluded_claims:
            agent_contributions[claim["agent_id"]]["excluded_claims"].append({
                **dict(claim),
                "weight": weights[claim["agent_id"]],
                "used_in_consensus": False,
            })

        claim_groups: list[list[Mapping[str, Any]]] = []
        for claim in claims:
            matching_groups = [
                index
                for index, group in enumerate(claim_groups)
                if any(
                    DecisionIntelligenceAgent._claims_comparable(claim, other)
                    for other in group
                )
            ]
            if not matching_groups:
                claim_groups.append([claim])
                continue
            first_index = matching_groups[0]
            claim_groups[first_index].append(claim)
            for index in reversed(matching_groups[1:]):
                claim_groups[first_index].extend(claim_groups.pop(index))

        consensus_claims = []
        for group in claim_groups:
            weighted_support = 0.0
            weighted_refute = 0.0
            included_statuses = set()
            all_statuses = {claim["status"] for claim in group}
            claim_contributions = []
            claims_by_agent: dict[str, list[Mapping[str, Any]]] = {}
            for claim in group:
                claims_by_agent.setdefault(claim["agent_id"], []).append(claim)

            for agent_id, agent_claims in claims_by_agent.items():
                weight = weights[agent_id]
                agent_statuses = {claim["status"] for claim in agent_claims}
                if len(agent_statuses) > 1:
                    for claim in agent_claims:
                        excluded = {
                            "agent_id": agent_id,
                            "finding_id": claim["finding_id"],
                            "status": claim["status"],
                            "evidence_ids": list(claim["evidence_ids"]),
                            "weight": weight,
                            "used_in_consensus": False,
                            "reason": "agent_internal_disagreement",
                        }
                        agent_contributions[agent_id]["excluded_claims"].append(
                            excluded
                        )
                        claim_contributions.append({
                            **excluded,
                            "exclusion_reason": (
                                "one agent supplied opposing statuses for "
                                "the same comparable claim"
                            ),
                        })
                    continue

                status = next(iter(agent_statuses))
                usable_claims = []
                for claim in agent_claims:
                    if conflicted_evidence_ids.intersection(
                        claim["evidence_ids"]
                    ):
                        excluded = {
                            "agent_id": agent_id,
                            "finding_id": claim["finding_id"],
                            "status": claim["status"],
                            "evidence_ids": list(claim["evidence_ids"]),
                            "weight": weight,
                            "used_in_consensus": False,
                            "reason": "conflicted_evidence",
                        }
                        agent_contributions[agent_id]["excluded_claims"].append(
                            excluded
                        )
                        claim_contributions.append({
                            **excluded,
                            "exclusion_reason": (
                                "claim cites evidence with unresolved direct "
                                "conflicts"
                            ),
                        })
                    else:
                        usable_claims.append(claim)

                if not usable_claims:
                    continue

                evidence_ids = list(_unique(tuple(
                    evidence_id
                    for claim in usable_claims
                    for evidence_id in claim["evidence_ids"]
                )))
                finding_ids = [
                    claim["finding_id"] for claim in usable_claims
                ]
                signed_weight = (
                    weight
                    if status == FindingStatus.SUPPORTED.value
                    else -weight
                )
                contribution = {
                    "agent_id": agent_id,
                    "finding_ids": finding_ids,
                    "status": status,
                    "evidence_ids": evidence_ids,
                    "weight": weight,
                    "weighted_contribution": round(signed_weight, 4),
                    "used_in_consensus": True,
                }
                claim_contributions.append(contribution)
                included_statuses.add(status)
                if status == FindingStatus.SUPPORTED.value:
                    weighted_support += weight
                    agent_contributions[agent_id]["weighted_support"] += weight
                else:
                    weighted_refute += weight
                    agent_contributions[agent_id]["weighted_refute"] += weight
                agent_contributions[agent_id]["eligible_claim_count"] += 1
                agent_contributions[agent_id]["eligible_claims"].append(
                    contribution
                )

            total_weight = weighted_support + weighted_refute
            weighted_balance = (
                (weighted_support - weighted_refute) / total_weight
                if total_weight
                else None
            )
            if weighted_balance is None:
                preference = "not_assessed"
            elif weighted_balance > 0:
                preference = "support"
            elif weighted_balance < 0:
                preference = "refute"
            else:
                preference = "balanced"

            has_conflicting_positions = (
                FindingStatus.SUPPORTED.value in all_statuses
                and FindingStatus.REFUTED.value in all_statuses
            )
            if has_conflicting_positions:
                consensus_status = "unresolved_conflict"
            elif not included_statuses:
                consensus_status = "no_eligible_claims"
            elif FindingStatus.SUPPORTED.value in included_statuses:
                consensus_status = "support_only"
            else:
                consensus_status = "refute_only"

            first_claim = group[0]
            same_claim_id = (
                isinstance(first_claim.get("claim_id"), str)
                and bool(first_claim["claim_id"].strip())
                and all(
                    claim.get("claim_id") == first_claim["claim_id"]
                    for claim in group
                )
            )
            consensus_claims.append({
                "claim_id": first_claim["claim_id"] if same_claim_id else None,
                "claim_subject": first_claim["statement"],
                "consensus_status": consensus_status,
                "weighted_preference": preference,
                "weighted_balance": (
                    round(weighted_balance, 6)
                    if weighted_balance is not None
                    else None
                ),
                "support_weight": round(weighted_support, 4),
                "refute_weight": round(weighted_refute, 4),
                "total_weight": round(total_weight, 4),
                "claims": claim_contributions,
                "explanation": (
                    "Opposing specialist claims remain unresolved; the "
                    "weighted preference is explanatory only and does not "
                    "select a winning claim."
                    if has_conflicting_positions
                    else (
                        "Only provenance-eligible claims contribute, with "
                        "one contribution per agent per comparable claim. "
                        "The weighted balance is a directional summary, not "
                        "a probability or evidence-confidence score."
                    )
                ),
            })

        for contribution in agent_contributions.values():
            contribution["weighted_support"] = round(
                contribution["weighted_support"], 4
            )
            contribution["weighted_refute"] = round(
                contribution["weighted_refute"], 4
            )
        return {
            "method": (
                "(weighted supported claims - weighted refuted claims) / "
                "total eligible claim weight"
            ),
            "weight_policy": {
                "rated_weight_formula": (
                    "clamp(reliability_index / 50, 0.4, 1.6)"
                ),
                "unrated_weight": 1.0,
                "minimum_weight": _MIN_RELIABILITY_WEIGHT,
                "maximum_weight": _MAX_RELIABILITY_WEIGHT,
                "one_contribution_per_agent_per_comparable_claim": True,
                "evidence_confidence_is_independent": True,
                "conflicts_are_automatically_resolved": False,
            },
            "agent_contributions": agent_contributions,
            "claims": consensus_claims,
        }

    @staticmethod
    def _normalized_claim_subject(statement: str) -> str:
        return " ".join(statement.split()).casefold()

    @staticmethod
    def _claims_comparable(
        left: Mapping[str, Any],
        right: Mapping[str, Any],
    ) -> bool:
        left_id = left.get("claim_id")
        right_id = right.get("claim_id")
        same_id = (
            isinstance(left_id, str)
            and bool(left_id.strip())
            and left_id == right_id
        )
        left_subject = left.get("claim_subject")
        right_subject = right.get("claim_subject")
        same_subject = (
            isinstance(left_subject, str)
            and bool(left_subject)
            and left_subject == right_subject
        )
        return same_id or same_subject

    @staticmethod
    def _find_claim_disagreements(
        claims: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        disagreements = []
        for index, left in enumerate(claims):
            for right in claims[index + 1:]:
                if (
                    left["status"] == right["status"]
                    or not DecisionIntelligenceAgent._claims_comparable(
                        left, right
                    )
                ):
                    continue
                same_id = (
                    isinstance(left.get("claim_id"), str)
                    and bool(left["claim_id"].strip())
                    and left["claim_id"] == right.get("claim_id")
                )
                same_subject = (
                    left["claim_subject"] == right["claim_subject"]
                )
                disagreements.append({
                    "claim_id": left["claim_id"] if same_id else None,
                    "claim_subject": (
                        left["statement"] if same_subject else None
                    ),
                    "claims": [
                        {
                            "agent_id": claim["agent_id"],
                            "finding_id": claim["finding_id"],
                            "claim_id": claim["claim_id"],
                            "statement": claim["statement"],
                            "status": claim["status"],
                            "evidence_ids": list(claim["evidence_ids"]),
                        }
                        for claim in (left, right)
                    ],
                    "claim_refs": [
                        [claim["agent_id"], claim["finding_id"]]
                        for claim in (left, right)
                    ],
                    "evidence_ids": list(_unique(tuple(
                        left["evidence_ids"] + right["evidence_ids"]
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
        challenges: Sequence[ChallengeRecord] = (),
    ) -> dict[str, Any]:
        supported_claims = [
            claim
            for claim in claims
            if claim["status"] == FindingStatus.SUPPORTED.value
        ]
        corroborated_claims: dict[tuple[str, str], Mapping[str, Any]] = {}
        for index, left in enumerate(supported_claims):
            left_sources_list = [
                DecisionIntelligenceAgent._confirmed_source_identity(
                    evidence_by_id[evidence_id]
                )
                for evidence_id in left["evidence_ids"]
            ]
            if not left_sources_list or any(src is None for src in left_sources_list):
                continue
            left_sources = {src for src in left_sources_list if src is not None}
            for right in supported_claims[index + 1:]:
                right_sources_list = [
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        evidence_by_id[evidence_id]
                    )
                    for evidence_id in right["evidence_ids"]
                ]
                if not right_sources_list or any(src is None for src in right_sources_list):
                    continue
                right_sources = {src for src in right_sources_list if src is not None}
                if (
                    left["agent_id"] != right["agent_id"]
                    and left_sources.isdisjoint(right_sources)
                    and DecisionIntelligenceAgent._claims_comparable(
                        left, right
                    )
                ):
                    corroborated_claims[
                        (left["agent_id"], left["finding_id"])
                    ] = left
                    corroborated_claims[
                        (right["agent_id"], right["finding_id"])
                    ] = right
        confidence_claims = list(corroborated_claims.values())
        evidence_claims = confidence_claims or supported_claims
        claim_evidence_ids = _unique(tuple(
            evidence_id
            for claim in evidence_claims
            for evidence_id in claim["evidence_ids"]
        ))
        source_ids = {
            src
            for evidence_id in claim_evidence_ids
            for src in (
                DecisionIntelligenceAgent._confirmed_source_identity(
                    evidence_by_id[evidence_id]
                ),
            )
            if src is not None
        }
        supporting_agents = {
            claim["agent_id"] for claim in evidence_claims
        }
        provenance_complete = all(
            evidence_quality["provenance_by_evidence_id"].get(
                evidence_id, {}
            ).get("status") == "complete"
            for evidence_id in claim_evidence_ids
        )
        material_challenges = [
            challenge
            for challenge in challenges
            if challenge.materiality is ChallengeMateriality.MATERIAL
        ]
        blocking_challenge_ids = [
            challenge.challenge_id for challenge in material_challenges
        ]
        basis = []
        if not supported_claims:
            level = "insufficient_evidence"
            basis.append(
                "No supported threat_activity claim with eligible evidence "
                "was supplied."
            )
        elif conflicts or missing_information:
            level = "insufficient_evidence"
            if conflicts:
                basis.append("Unresolved evidence or report conflicts remain.")
            if missing_information:
                basis.append("Relevant context gaps remain.")
        elif material_challenges:
            level = "low"
            basis.append(
                "Unresolved material challenges prevent a high-confidence "
                "conclusion."
            )
        elif not provenance_complete:
            level = "low"
            basis.append("At least one supporting evidence item has partial provenance.")
        elif (
            not confidence_claims
            or len(source_ids) < 2
            or len(supporting_agents) < 2
        ):
            level = "low"
            basis.append(
                "No comparable supported claim has corroboration from "
                "independent evidence sources and specialist agents."
            )
        else:
            level = "high"
            basis.append(
                "Independent direct sources corroborate the claim, provenance "
                "is complete, and no material gaps or conflicts remain. "
                "Agent reliability is reported separately and does not affect "
                "this evidence-confidence assessment."
            )
        return {
            "target": "explicit threat_activity claim",
            "level": level,
            "is_probability": False,
            "basis": basis,
            "evidence_ids": list(claim_evidence_ids),
            "supporting_agents": sorted(supporting_agents),
            "independent_source_count": len(source_ids),
            "unresolved_material_challenge_count": len(material_challenges),
            "blocking_challenge_ids": blocking_challenge_ids,
            "method": "qualitative evidence-sufficiency rules",
        }

    @staticmethod
    def _validated_risk_assessment(
        report: AgentReport | None,
        evidence_map: Mapping[str, str],
        eligible_evidence_ids: set[str],
        structured_conflicts: Sequence[Mapping[str, Any]],
        *,
        risk_config: RiskConfiguration | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        effective_risk = risk_config or build_default_policy().risk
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
        if (
            report.status is ReportStatus.FAILED
            or not isinstance(raw, Mapping)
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

        assessed_ratings: dict[str, int] = {}
        evidence_ids: list[str] = []
        dimension_summaries: dict[str, dict[str, Any]] = {}
        conflicted_dimensions: list[str] = []
        risk_evidence_conflicts: list[Mapping[str, Any]] = []
        partial_limitations: list[str] = []
        any_missing_or_invalid = False
        evidence_by_id = {
            item.evidence_id: item for item in report.evidence
        }
        for dimension in _RISK_DIMENSIONS:
            detail = dimensions.get(dimension)
            if not isinstance(detail, Mapping):
                any_missing_or_invalid = True
                dimension_summaries[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "evidence_ids": [],
                }
                partial_limitations.append(
                    f"Risk dimension {dimension} was malformed and left unassessed."
                )
                continue
            dim_status = detail.get("status")
            if dim_status == "unassessed":
                any_missing_or_invalid = True
                entry = {
                    "status": "unassessed",
                    "rating": None,
                    "evidence_ids": [],
                }
                if isinstance(detail.get("rationale"), str) and detail["rationale"].strip():
                    entry["rationale"] = detail["rationale"]
                rules = [
                    r for r in detail.get("rules", ())
                    if isinstance(r, str) and r.strip()
                ] if isinstance(detail.get("rules"), list) else []
                if rules:
                    entry["rules"] = rules
                dimension_summaries[dimension] = entry
                continue
            if dim_status == "conflicted":
                raw_ids = detail.get("evidence_ids")
                valid_ids = [
                    evidence_map[eid]
                    for eid in (raw_ids if isinstance(raw_ids, list) else [])
                    if eid in evidence_by_id
                    and evidence_map[eid] in eligible_evidence_ids
                ]
                conflicted_dimensions.append(dimension)
                evidence_ids.extend(valid_ids)
                entry: dict[str, Any] = {
                    "status": "conflicted",
                    "rating": None,
                    "evidence_ids": list(_unique(valid_ids)),
                }
                competing = detail.get("competing_ratings")
                if isinstance(competing, list):
                    entry["competing_ratings"] = [
                        val for val in competing
                        if not isinstance(val, bool) and isinstance(val, int) and 1 <= val <= 5
                    ]
                if isinstance(detail.get("rationale"), str) and detail["rationale"].strip():
                    entry["rationale"] = detail["rationale"]
                rules = [
                    r for r in detail.get("rules", ())
                    if isinstance(r, str) and r.strip()
                ] if isinstance(detail.get("rules"), list) else []
                if rules:
                    entry["rules"] = rules
                dimension_summaries[dimension] = entry
                continue
            if dim_status != "assessed":
                any_missing_or_invalid = True
                dimension_summaries[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "evidence_ids": [],
                }
                partial_limitations.append(
                    f"Risk dimension {dimension} had unrecognized status {dim_status!r}."
                )
                continue
            rating = detail.get("rating")
            if (
                isinstance(rating, bool)
                or not isinstance(rating, int)
                or not 1 <= rating <= 5
            ):
                any_missing_or_invalid = True
                dimension_summaries[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "evidence_ids": [],
                }
                partial_limitations.append(
                    f"Risk priority was left unassessed because {dimension} "
                    "was not a valid 1-5 ordinal rating."
                )
                continue
            raw_ids = detail.get("evidence_ids")
            if not isinstance(raw_ids, list) or not raw_ids:
                any_missing_or_invalid = True
                dimension_summaries[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "evidence_ids": [],
                }
                partial_limitations.append(
                    f"Risk priority was left unassessed because {dimension} "
                    "had no evidence references."
                )
                continue
            missing_or_ineligible = [
                eid for eid in raw_ids
                if evidence_by_id.get(eid) is None
                or evidence_map[eid] not in eligible_evidence_ids
            ]
            if missing_or_ineligible:
                any_missing_or_invalid = True
                dimension_summaries[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "evidence_ids": [],
                }
                partial_limitations.append(
                    f"Risk priority was left unassessed because {dimension} "
                    "referenced missing or ineligible evidence."
                )
                continue
            mapped_ids = [evidence_map[evidence_id] for evidence_id in raw_ids]
            dimension_conflicts = [
                conflict for conflict in structured_conflicts
                if any(
                    observation["evidence_id"] in mapped_ids
                    for observation in conflict["observations"]
                )
            ]
            evidence_ids.extend(mapped_ids)
            if dimension_conflicts:
                conflicted_dimensions.append(dimension)
                entry = {
                    "status": "conflicted",
                    "rating": None,
                    "evidence_ids": list(_unique(mapped_ids)),
                    "conflict_evidence_ids": list(_unique(tuple(
                        observation["evidence_id"]
                        for conflict in dimension_conflicts
                        for observation in conflict["observations"]
                    ))),
                }
                if isinstance(detail.get("rationale"), str) and detail["rationale"].strip():
                    entry["rationale"] = detail["rationale"]
                rules = [
                    r for r in detail.get("rules", ())
                    if isinstance(r, str) and r.strip()
                ] if isinstance(detail.get("rules"), list) else []
                if rules:
                    entry["rules"] = rules
                dimension_summaries[dimension] = entry
                for conflict in dimension_conflicts:
                    if conflict not in risk_evidence_conflicts:
                        risk_evidence_conflicts.append(conflict)
            else:
                assessed_ratings[dimension] = rating
                summary = {
                    "status": "assessed",
                    "rating": rating,
                    "evidence_ids": list(_unique(mapped_ids)),
                }
                if isinstance(detail.get("rationale"), str) and detail["rationale"].strip():
                    summary["rationale"] = detail["rationale"]
                if isinstance(detail.get("rules"), list):
                    rules = [
                        r for r in detail["rules"]
                        if isinstance(r, str) and r.strip()
                    ]
                    if rules:
                        summary["rules"] = rules
                dimension_summaries[dimension] = summary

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
                f"{', '.join(conflicted_dimensions)}.",
                *partial_limitations,
            ]

        if (
            report.status is not ReportStatus.COMPLETED
            or any_missing_or_invalid
            or len(assessed_ratings) != len(_RISK_DIMENSIONS)
        ):
            partial_rationale = (
                raw.get("rationale")
                if isinstance(raw.get("rationale"), str) and raw["rationale"].strip()
                else (
                    "Priority was left unassessed because one or more risk "
                    "dimensions were missing, invalid, or unassessed."
                )
            )
            return {
                **unassessed,
                "rationale": partial_rationale,
                "evidence_ids": list(_unique(evidence_ids)),
                "dimensions": dimension_summaries,
                "conflicted_dimensions": [],
                "evidence_conflicts": [],
            }, list(_unique(tuple(partial_limitations or [
                "Risk priority was left unassessed because one or more "
                "dimensions were missing or conflicted."
            ])))

        ratings = [assessed_ratings[dimension] for dimension in _RISK_DIMENSIONS]
        risk_index = raw.get("risk_index")
        expected_index = ratings[0] * ratings[1] * ratings[2]
        if (
            isinstance(risk_index, bool)
            or not isinstance(risk_index, int)
            or risk_index != expected_index
        ):
            return {
                **unassessed,
                "evidence_ids": list(_unique(evidence_ids)),
                "dimensions": dimension_summaries,
            }, [
                "Risk priority was left unassessed because its ordinal index "
                "did not match the supplied dimensions."
            ]
        expected_priority = effective_risk.priority_for(risk_index)
        raw_bands = raw.get("priority_bands")
        expected_bands = effective_risk.priority_band_ranges()
        if isinstance(raw_bands, Mapping) and dict(raw_bands) != expected_bands:
            return {
                **unassessed,
                "evidence_ids": list(_unique(evidence_ids)),
                "dimensions": dimension_summaries,
            }, [
                "Risk priority was left unassessed because Risk Assessment "
                "priority bands did not match the governing organization policy."
            ]
        if raw.get("priority") != expected_priority:
            return {
                **unassessed,
                "evidence_ids": list(_unique(evidence_ids)),
                "dimensions": dimension_summaries,
            }, [
                "Risk priority was left unassessed because its label did not "
                "match the documented ordinal bands."
            ]
        return {
            "priority": expected_priority,
            "risk_index": risk_index,
            "priority_bands": expected_bands,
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
        *,
        escalation_priorities: set[str] | None = None,
    ) -> dict[str, Any]:
        active_escalation_priorities = (
            set(escalation_priorities)
            if escalation_priorities is not None
            else {"high", "critical"}
        )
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
        if priority in active_escalation_priorities:
            return {
                "action": "human_review_high_priority",
                "description": (
                    "Escalate the ordinal risk priority to an analyst; do not "
                    "execute an automated containment action."
                ),
                "rationale": (
                    "The validated Risk Assessment report assigned an escalation "
                    "ordinal priority under governing policy."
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
            claim_description = (
                f"claim {disagreement['claim_id']!r}"
                if disagreement["claim_id"] is not None
                else f"subject {disagreement['claim_subject']!r}"
            )
            findings.append(AgentFinding(
                finding_id=f"decision-claim-conflict-{index}",
                statement=(
                    f"Specialists disagreed on threat {claim_description}; "
                    "neither status was selected."
                ),
                status=FindingStatus.CONFLICTED,
                evidence_ids=tuple(disagreement["evidence_ids"]),
                attributes={
                    "claim_id": disagreement["claim_id"],
                    "claim_subject": disagreement["claim_subject"],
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
            set(reports_by_agent) == set(_SPECIALIST_AGENT_IDS)
            and all(
                report.status is ReportStatus.COMPLETED
                for report in reports_by_agent.values()
            )
            and not missing_information
            and not conflicts
        ):
            return ReportStatus.COMPLETED
        return ReportStatus.PARTIAL

    _DUAL_USE_COMMAND_REGEX = re.compile(
        r"(?<![a-z0-9_.-])(?:"
        r"ipconfig|netstat|whoami|hostname|systeminfo|tasklist|nltest|"
        r"arp|route|ping|nslookup|tracert|curl|wget|powershell|pwsh|"
        r"cmd|wmic|schtasks|sc|reg|net|certutil|bitsadmin|ssh|scp|"
        r"rsync|python|python3|bash|sh"
        r")(?:\.exe)?(?![a-z0-9_-])",
        re.IGNORECASE,
    )
    _ALWAYS_SHALLOW_LEAVES = frozenset({
        "severity",
        "alert_id",
        "rule_name",
        "detection_reason",
        "source_alert",
        "priority",
        "destination_port",
        "source_port",
        "port",
        "protocol",
        "software",
        "software_version",
        "affected_product",
        "cve_id",
        "asset",
        "asset_id",
        "asset_criticality",
        "criticality",
        "duration",
        "flow_duration",
        "bytes_per_second",
        "packets_per_second",
        "packet_count",
        "byte_count",
    })
    _UNRELATED_CORROBORATION_LEAVES = frozenset({
        "pid",
        "ppid",
        "process_id",
        "parent_pid",
        "parent_process_id",
        "tid",
        "thread_id",
        "uid",
        "gid",
        "sid",
        "user_id",
        "username",
        "user",
        "account",
        "account_name",
        "account_id",
        "hostname",
        "host",
        "host_id",
        "device_id",
        "os",
        "os_version",
        "src_ip",
        "dst_ip",
        "source_ip",
        "destination_ip",
        "mac",
        "timestamp",
    })
    _REFUTATION_CONTEXT_KEYS = frozenset({
        "authorized_activity",
        "authorized_scanner",
        "approved_maintenance",
        "maintenance_window",
        "allowlisted",
        "scanner_role",
        "authorized",
        "benign_maintenance",
    })
    _CRITICAL_CONTEXT_CATEGORIES = frozenset({
        "security_event_context",
        "endpoint_telemetry",
        "identity_telemetry",
        "asset_and_vulnerability_context",
        "network_flow",
    })

    @staticmethod
    def _group_comparable_claims(
        claims: Sequence[Mapping[str, Any]],
    ) -> list[list[Mapping[str, Any]]]:
        claim_groups: list[list[Mapping[str, Any]]] = []
        for claim in claims:
            matched_group = None
            for group in claim_groups:
                if any(
                    DecisionIntelligenceAgent._claims_comparable(
                        existing, claim
                    )
                    for existing in group
                ):
                    matched_group = group
                    break
            if matched_group is None:
                claim_groups.append([claim])
            else:
                matched_group.append(claim)
        return claim_groups

    @staticmethod
    def _claim_group_target_id(group: Sequence[Mapping[str, Any]]) -> str:
        for item in group:
            claim_id = item.get("claim_id")
            if isinstance(claim_id, str) and claim_id.strip():
                return claim_id.strip()
        for item in group:
            subject = item.get("claim_subject")
            if isinstance(subject, str) and subject.strip():
                return subject.strip()
        return str(group[0].get("finding_id") or "threat_claim")

    @staticmethod
    def _has_refutation_authorization_signal(evidence: EvidenceItem) -> bool:
        field_path = str(evidence.provenance.get("field_path") or "").casefold()
        leaf = field_path.rsplit(".", 1)[-1] if field_path else ""
        if leaf in DecisionIntelligenceAgent._REFUTATION_CONTEXT_KEYS:
            return evidence.value is not False
        if isinstance(evidence.value, Mapping):
            for key, val in evidence.value.items():
                if (
                    str(key).casefold()
                    in DecisionIntelligenceAgent._REFUTATION_CONTEXT_KEYS
                    and val not in (False, None, "", 0)
                ):
                    return True
        return False

    @staticmethod
    def _evidence_substantively_supports_claim(
        evidence: EvidenceItem,
        *,
        claim_status: str = FindingStatus.SUPPORTED.value,
        allow_corroborated_event_type: bool = False,
    ) -> bool:
        category = str(evidence.provenance.get("category") or "").casefold()
        field_path = str(evidence.provenance.get("field_path") or "").casefold()
        leaf = field_path.rsplit(".", 1)[-1] if field_path else ""
        if (
            claim_status == FindingStatus.REFUTED.value
            and DecisionIntelligenceAgent._has_refutation_authorization_signal(
                evidence
            )
        ):
            return True
        if leaf in DecisionIntelligenceAgent._ALWAYS_SHALLOW_LEAVES:
            return False
        if leaf in DecisionIntelligenceAgent._UNRELATED_CORROBORATION_LEAVES:
            if isinstance(evidence.value, Mapping):
                # Allow non-metadata behavioral subkeys if nested in dict
                non_metadata_keys = {
                    str(k).casefold()
                    for k, v in evidence.value.items()
                    if v is not None
                    and str(k).casefold()
                    not in DecisionIntelligenceAgent._UNRELATED_CORROBORATION_LEAVES
                    and str(k).casefold()
                    not in DecisionIntelligenceAgent._ALWAYS_SHALLOW_LEAVES
                }
                return bool(non_metadata_keys)
            return False
        if category == "asset_and_vulnerability_context":
            return False
        if leaf in {"event_type", "detection_name"}:
            return allow_corroborated_event_type
        return True

    @staticmethod
    def _extract_missing_context_categories(
        context: InvestigationContext,
        missing_information: Sequence[str],
    ) -> list[str]:
        categories: list[str] = []
        for item in missing_information:
            if not isinstance(item, str) or not item.strip():
                continue
            text = item.strip()
            lowered = text.casefold()
            if lowered.startswith("missing_category:"):
                cat = text.split(":", 1)[1].strip()
                if cat:
                    categories.append(cat)
            elif lowered.startswith("missing_specialist_report:"):
                continue
            elif "identity" in lowered:
                categories.append("identity_telemetry")
            elif "network" in lowered:
                categories.append("network_flow")
            elif "endpoint" in lowered:
                categories.append("endpoint_telemetry")
            elif "asset" in lowered or "vulnerability" in lowered:
                categories.append("asset_and_vulnerability_context")
            elif "security_event" in lowered:
                categories.append("security_event_context")
            else:
                categories.append(text)
        for cat, prov in context.provenance.items():
            if not isinstance(prov, Mapping):
                continue
            if cat not in DecisionIntelligenceAgent._CRITICAL_CONTEXT_CATEGORIES:
                continue
            availability = str(
                prov.get("availability") or prov.get("status") or ""
            ).casefold()
            if availability in {"unavailable", "not_supplied", "missing"}:
                categories.append(str(cat))
        return list(_unique(categories))

    @staticmethod
    def _dual_use_telemetry_hits(
        evidence_by_id: Mapping[str, EvidenceItem],
        eligible_evidence_ids: set[str],
    ) -> tuple[list[str], list[str]]:
        hit_ids: list[str] = []
        matched_tools: list[str] = []
        for evidence_id in eligible_evidence_ids:
            evidence = evidence_by_id.get(evidence_id)
            if evidence is None:
                continue
            category = str(
                evidence.provenance.get("category") or ""
            ).casefold()
            field_path = str(
                evidence.provenance.get("field_path") or ""
            ).casefold()
            if category != "endpoint_telemetry" and not any(
                token in field_path
                for token in (
                    "command_line",
                    "process",
                    "process_tree",
                    "endpoint_events",
                )
            ):
                continue
            texts = DecisionIntelligenceAgent._extract_strings(evidence.value)
            matched = [
                match.group(0).casefold()
                for text in texts
                for match in DecisionIntelligenceAgent._DUAL_USE_COMMAND_REGEX.finditer(
                    text
                )
            ]
            if matched:
                hit_ids.append(evidence_id)
                matched_tools.extend(matched)
        return list(_unique(hit_ids)), list(_unique(matched_tools))

    @staticmethod
    def _extract_strings(value: Any) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, Mapping):
            items: list[str] = []
            for child in value.values():
                items.extend(DecisionIntelligenceAgent._extract_strings(child))
            return items
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            items = []
            for child in value:
                items.extend(DecisionIntelligenceAgent._extract_strings(child))
            return items
        return []

    @staticmethod
    def _run_independent_challenges(
        *,
        context: InvestigationContext,
        reports_by_agent: Mapping[str, AgentReport],
        report_evidence_maps: Mapping[str, Mapping[str, str]],
        missing_agents: Sequence[str],
        evidence_by_id: Mapping[str, EvidenceItem],
        active_evidence_ids: set[str],
        evidence_quality: Mapping[str, Any],
        eligible_evidence_ids: set[str],
        structured_conflicts: Sequence[Mapping[str, Any]],
        threat_claims: Sequence[Mapping[str, Any]],
        excluded_claims: Sequence[Mapping[str, Any]],
        claim_disagreements: Sequence[Mapping[str, Any]],
        risk_assessment: Mapping[str, Any],
        missing_information: Sequence[str],
        evidence_policy: EvidenceRequirements | None = None,
        escalation_priorities: set[str] | None = None,
    ) -> list[ChallengeRecord]:
        active_evidence_policy = evidence_policy or EvidenceRequirements()
        min_sources = active_evidence_policy.min_independent_sources
        active_escalation = (
            set(escalation_priorities)
            if escalation_priorities is not None
            else {"high", "critical"}
        )
        challenges: list[ChallengeRecord] = []
        seen_ids: set[str] = set()

        def add_challenge(record: ChallengeRecord) -> None:
            if record.challenge_id not in seen_ids:
                seen_ids.add(record.challenge_id)
                challenges.append(record)

        claim_groups = DecisionIntelligenceAgent._group_comparable_claims(
            threat_claims
        )
        observed_categories = {
            str(evidence_by_id[eid].provenance.get("category"))
            for eid in eligible_evidence_ids
            if isinstance(evidence_by_id[eid].provenance.get("category"), str)
        }
        active_confirmed_sources = {
            src
            for eid in eligible_evidence_ids
            for src in (
                DecisionIntelligenceAgent._confirmed_source_identity(
                    evidence_by_id[eid]
                ),
            )
            if src is not None
        }
        missing_categories = (
            DecisionIntelligenceAgent._extract_missing_context_categories(
                context, missing_information
            )
        )

        # 1. Contradictory evidence (direct telemetry conflicts + claim disagreements).
        for conflict in structured_conflicts:
            obs_ids = [
                obs["evidence_id"] for obs in conflict["observations"]
            ]
            matching_claims = [
                c
                for c in threat_claims
                if any(eid in obs_ids for eid in c["evidence_ids"])
            ]
            if matching_claims:
                target_scope = "claim"
                target_id = str(
                    matching_claims[0].get("claim_id")
                    or matching_claims[0]["claim_subject"]
                )
                finding_refs = [
                    f"{c['agent_id']}:{c['finding_id']}"
                    for c in matching_claims
                ]
            elif any(
                conflict in risk_assessment.get("evidence_conflicts", ())
                for _ in (0,)
            ) and risk_assessment.get("conflicted_dimensions"):
                target_scope = "risk_dimension"
                target_id = str(risk_assessment["conflicted_dimensions"][0])
                finding_refs = [f"risk_assessment:risk-{target_id}"]
            else:
                target_scope = "investigation"
                target_id = context.investigation_id
                finding_refs = []
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.CONTRADICTORY_EVIDENCE,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope=target_scope,
                target_id=target_id,
                affected_conclusion=(
                    f"Competing observations for "
                    f"{conflict['category']}.{conflict['field_path']}"
                ),
                challenged_assumption=(
                    "Assumed single consistent observed state for "
                    f"{conflict['category']}.{conflict['field_path']}."
                ),
                materiality_rationale=(
                    "Material because directly conflicting source observations "
                    "cannot be reconciled without analyst adjudication."
                ),
                challenged_finding_refs=tuple(finding_refs),
                supporting_evidence_ids=tuple(obs_ids),
            ))

        for disagreement in claim_disagreements:
            claim_target = str(
                disagreement.get("claim_id") or disagreement["claim_subject"]
            )
            finding_refs = tuple(
                f"{entry['agent_id']}:{entry['finding_id']}"
                for entry in disagreement["claims"]
            )
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.CONTRADICTORY_EVIDENCE,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope="claim",
                target_id=claim_target,
                affected_conclusion=(
                    f"Comparable threat claim {claim_target!r} has both "
                    "supporting and refuting specialist statuses."
                ),
                challenged_assumption=(
                    f"Assumed specialist agreement on threat claim "
                    f"{claim_target!r}."
                ),
                materiality_rationale=(
                    "Material because opposing supported and refuted claims "
                    "represent an unresolved conflict across agents."
                ),
                challenged_finding_refs=finding_refs,
                supporting_evidence_ids=tuple(disagreement["evidence_ids"]),
            ))

        for excluded in excluded_claims:
            if (
                excluded.get("status") == FindingStatus.CONFLICTED.value
                and excluded.get("evidence_ids")
            ):
                add_challenge(ChallengeRecord(
                    category=ChallengeCategory.CONTRADICTORY_EVIDENCE,
                    materiality=ChallengeMateriality.MATERIAL,
                    target_scope="claim",
                    target_id=f"{excluded['agent_id']}:{excluded['finding_id']}",
                    affected_conclusion=(
                        "Specialist finding was explicitly marked conflicted."
                    ),
                    challenged_assumption=(
                        "Assumed unconflicted evidence for specialist finding."
                    ),
                    materiality_rationale=(
                        "Material because explicit specialist conflict blocks "
                        "confident threat attribution."
                    ),
                    challenged_finding_refs=(
                        f"{excluded['agent_id']}:{excluded['finding_id']}",
                    ),
                    supporting_evidence_ids=tuple(excluded["evidence_ids"]),
                ))

        # 2. Shared-source dependence & circular corroboration.
        for group in claim_groups:
            agents = _unique(tuple(c["agent_id"] for c in group))
            group_evidence_ids = list(_unique(tuple(
                eid for c in group for eid in c["evidence_ids"]
            )))
            group_sources = {
                src
                for eid in group_evidence_ids
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        evidence_by_id[eid]
                    ),
                )
                if src is not None
            }
            finding_refs = tuple(
                f"{c['agent_id']}:{c['finding_id']}" for c in group
            )
            claim_target = DecisionIntelligenceAgent._claim_group_target_id(
                group
            )
            if len(agents) >= 2 and len(group_sources) <= 1 and group_evidence_ids:
                add_challenge(ChallengeRecord(
                    category=ChallengeCategory.SHARED_SOURCE_DEPENDENCE,
                    materiality=ChallengeMateriality.MATERIAL,
                    target_scope="investigation",
                    target_id=context.investigation_id,
                    affected_conclusion=(
                        f"Multi-agent agreement on claim {claim_target!r} "
                        "relies on a single confirmed telemetry source."
                    ),
                    challenged_assumption=(
                        "Multiple specialist agents provide independent "
                        "corroboration for the same conclusion."
                    ),
                    materiality_rationale=(
                        "Material because apparent multi-agent agreement derives "
                        "from shared single-source telemetry rather than "
                        "independent corroboration."
                    ),
                    challenged_finding_refs=finding_refs,
                    supporting_evidence_ids=tuple(group_evidence_ids),
                ))
            elif (
                min_sources > 1
                and group_evidence_ids
                and len(group_sources) < min_sources
            ):
                add_challenge(ChallengeRecord(
                    category=ChallengeCategory.SHARED_SOURCE_DEPENDENCE,
                    materiality=ChallengeMateriality.MATERIAL,
                    target_scope="investigation",
                    target_id=context.investigation_id,
                    affected_conclusion=(
                        f"Claim {claim_target!r} has {len(group_sources)} independent "
                        f"source(s), below organization policy minimum ({min_sources})."
                    ),
                    challenged_assumption=(
                        "Available telemetry satisfies the organization policy's "
                        "minimum independent source requirement."
                    ),
                    materiality_rationale=(
                        f"Material because organization policy requires at least "
                        f"{min_sources} independent confirmed evidence sources."
                    ),
                    challenged_finding_refs=finding_refs,
                    supporting_evidence_ids=tuple(group_evidence_ids),
                ))
            elif (
                len(agents) == 1
                and len(group_evidence_ids) >= 2
                and len(group_sources) == 1
                and len(active_confirmed_sources) < 2
            ):
                add_challenge(ChallengeRecord(
                    category=ChallengeCategory.SHARED_SOURCE_DEPENDENCE,
                    materiality=ChallengeMateriality.ADVISORY,
                    target_scope="investigation",
                    target_id=context.investigation_id,
                    affected_conclusion=(
                        f"Claim {claim_target!r} cites multiple fields from one "
                        "sensor."
                    ),
                    challenged_assumption=(
                        "Multiple telemetry attributes from a single sensor do "
                        "not increase independent source count."
                    ),
                    materiality_rationale=(
                        "Advisory because only one agent asserted the narrow "
                        "single-source claim without inflating confidence."
                    ),
                    challenged_finding_refs=finding_refs,
                    supporting_evidence_ids=tuple(group_evidence_ids),
                ))

        # 3. Conclusion exceeds available evidence (shallow metadata / overclaiming).
        for group in claim_groups:
            group_evidence_ids = list(_unique(tuple(
                eid for c in group for eid in c["evidence_ids"]
            )))
            if not group_evidence_ids:
                continue
            group_sources = {
                src
                for eid in group_evidence_ids
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        evidence_by_id[eid]
                    ),
                )
                if src is not None
            }
            corroborated_event = len(group_sources) >= 2
            group_statuses = {c["status"] for c in group}
            primary_status = (
                FindingStatus.SUPPORTED.value
                if FindingStatus.SUPPORTED.value in group_statuses
                else next(iter(group_statuses))
            )
            if not any(
                DecisionIntelligenceAgent._evidence_substantively_supports_claim(
                    evidence_by_id[eid],
                    claim_status=primary_status,
                    allow_corroborated_event_type=corroborated_event,
                )
                for eid in group_evidence_ids
            ):
                claim_target = DecisionIntelligenceAgent._claim_group_target_id(
                    group
                )
                add_challenge(ChallengeRecord(
                    category=ChallengeCategory.CONCLUSION_EXCEEDS_EVIDENCE,
                    materiality=ChallengeMateriality.MATERIAL,
                    target_scope="claim",
                    target_id=claim_target,
                    affected_conclusion=(
                        f"Threat claim {claim_target!r} asserts a conclusion "
                        "from shallow metadata or unrelated attributes alone."
                    ),
                    challenged_assumption=(
                        "Shallow detection/inventory labels or unrelated "
                        "identifying fields establish threat activity."
                    ),
                    materiality_rationale=(
                        "Material because shallow metadata or unrelated "
                        "identifying attributes cannot substitute for relevant "
                        "behavioral or contextual proof."
                    ),
                    challenged_finding_refs=tuple(
                        f"{c['agent_id']}:{c['finding_id']}" for c in group
                    ),
                    supporting_evidence_ids=tuple(group_evidence_ids),
                ))

        # 4. Unverified references or inferences (retrieved ATT&CK/CVE or inferred/invalid provenance).
        excluded_factual_ref_ids: set[str] = set()
        for agent_id, report in reports_by_agent.items():
            if report.status is ReportStatus.FAILED:
                continue
            ev_map = report_evidence_maps.get(agent_id, {})
            for finding in report.findings:
                mapped_ids = [ev_map[eid] for eid in finding.evidence_ids]
                if not mapped_ids:
                    if finding.status in {
                        FindingStatus.SUPPORTED,
                        FindingStatus.REFUTED,
                    }:
                        # Flag unsupported specialist assertion using missing/context marker
                        add_challenge(ChallengeRecord(
                            category=ChallengeCategory.CONCLUSION_EXCEEDS_EVIDENCE,
                            materiality=ChallengeMateriality.MATERIAL,
                            target_scope="specialist_report",
                            target_id=f"{agent_id}:{finding.finding_id}",
                            affected_conclusion=(
                                f"{agent_id}:{finding.finding_id} emitted "
                                f"{finding.status.value} without evidence links."
                            ),
                            challenged_assumption=(
                                "Supported or refuted specialist conclusions "
                                "can stand without linked evidence IDs."
                            ),
                            materiality_rationale=(
                                "Material because unsupported conclusions lack "
                                "traceable observed or analyst-supplied evidence."
                            ),
                            challenged_finding_refs=(
                                f"{agent_id}:{finding.finding_id}",
                            ),
                            missing_context_categories=(
                                f"missing_evidence_for:{agent_id}:{finding.finding_id}",
                            ),
                        ))
                    continue

                unverified_ids = [
                    eid
                    for eid in mapped_ids
                    if eid in evidence_by_id and eid not in eligible_evidence_ids
                ]
                has_eligible = any(
                    eid in eligible_evidence_ids for eid in mapped_ids
                )
                if unverified_ids and finding.status in {
                    FindingStatus.SUPPORTED,
                    FindingStatus.REFUTED,
                }:
                    excluded_factual_ref_ids.update(unverified_ids)
                    add_challenge(ChallengeRecord(
                        category=ChallengeCategory.UNVERIFIED_REFERENCE_OR_INFERENCE,
                        materiality=ChallengeMateriality.MATERIAL,
                        target_scope="claim",
                        target_id=str(
                            finding.attributes.get("claim_id")
                            or f"{agent_id}:{finding.finding_id}"
                        ),
                        affected_conclusion=(
                            f"{agent_id}:{finding.finding_id} relies on "
                            "retrieved references, inferred items, or "
                            "provenance-ineligible evidence."
                        ),
                        challenged_assumption=(
                            "Retrieved ATT&CK/CVE documents, inferences, or "
                            "provenance-inconsistent items can act as observed "
                            "proof for a conclusive finding."
                        ),
                        materiality_rationale=(
                            "Material because conclusive threat or risk "
                            "assertions cannot rest on unverified references or "
                            "ineligible provenance."
                        ),
                        challenged_finding_refs=(
                            f"{agent_id}:{finding.finding_id}",
                        ),
                        supporting_evidence_ids=tuple(unverified_ids),
                    ))
                elif (
                    unverified_ids
                    and not has_eligible
                    and finding.status is FindingStatus.CANDIDATE
                ):
                    excluded_factual_ref_ids.update(unverified_ids)
                    add_challenge(ChallengeRecord(
                        category=ChallengeCategory.UNVERIFIED_REFERENCE_OR_INFERENCE,
                        materiality=ChallengeMateriality.ADVISORY,
                        target_scope="claim",
                        target_id=f"{agent_id}:{finding.finding_id}",
                        affected_conclusion=(
                            f"Hypothesis {agent_id}:{finding.finding_id} cites "
                            "unverified reference or inferred evidence."
                        ),
                        challenged_assumption=(
                            "Candidate references remain hypotheses rather than "
                            "observed threat facts."
                        ),
                        materiality_rationale=(
                            "Advisory because candidate findings remain "
                            "explicitly non-conclusive unless promoted without "
                            "observed proof."
                        ),
                        challenged_finding_refs=(
                            f"{agent_id}:{finding.finding_id}",
                        ),
                        supporting_evidence_ids=tuple(unverified_ids),
                    ))

        # Check active provenance issues not already cited by a finding
        for issue in evidence_quality.get("issues", ()):
            eid = issue.get("evidence_id")
            if isinstance(eid, str) and eid not in excluded_factual_ref_ids:
                add_challenge(ChallengeRecord(
                    category=ChallengeCategory.UNVERIFIED_REFERENCE_OR_INFERENCE,
                    materiality=ChallengeMateriality.MATERIAL,
                    target_scope="investigation",
                    target_id=context.investigation_id,
                    affected_conclusion=(
                        f"Evidence {eid!r} has inconsistent provenance ({issue.get('issue')})."
                    ),
                    challenged_assumption=(
                        "Declared observation provenance matches underlying "
                        "sensor/source attribution."
                    ),
                    materiality_rationale=(
                        "Material because provenance inconsistencies invalidate "
                        "factual reliance until clarified."
                    ),
                    supporting_evidence_ids=(eid,),
                ))

        # 5. Plausible benign alternative (dual-use tools evaluated conservatively with context).
        dual_use_ids, matched_tools = DecisionIntelligenceAgent._dual_use_telemetry_hits(
            evidence_by_id, eligible_evidence_ids
        )
        if dual_use_ids and (
            threat_claims
            or any(
                f.status is FindingStatus.CANDIDATE
                and any(
                    report_evidence_maps.get(agent_id, {}).get(eid) in dual_use_ids
                    for eid in f.evidence_ids
                )
                for agent_id, rep in reports_by_agent.items()
                for f in rep.findings
            )
        ):
            tool_label = ", ".join(matched_tools[:4])
            relevant_missing_dual_use = [
                cat
                for cat in missing_categories
                if cat in {
                    "identity_telemetry",
                    "network_flow",
                    "endpoint_telemetry",
                    "security_event_context",
                }
            ]
            dual_use_missing: list[str] = list(relevant_missing_dual_use)
            if "identity_telemetry" not in observed_categories:
                dual_use_missing.append("identity_telemetry")
            if "network_flow" not in observed_categories:
                dual_use_missing.append("network_flow")
            dual_use_missing = list(_unique(dual_use_missing))

            has_supported_threat_claim = any(
                c["status"] == FindingStatus.SUPPORTED.value
                for c in threat_claims
            )
            observed_auth_ids = [
                eid
                for eid in eligible_evidence_ids
                if DecisionIntelligenceAgent._has_refutation_authorization_signal(
                    evidence_by_id[eid]
                )
            ]
            has_unaddressed_auth_alt = bool(
                has_supported_threat_claim and observed_auth_ids
            )
            is_material_dual_use = bool(
                dual_use_missing or has_unaddressed_auth_alt
            )
            claim_target = (
                DecisionIntelligenceAgent._claim_group_target_id(claim_groups[0])
                if claim_groups
                else context.investigation_id
            )
            claim_scope = "claim" if claim_groups else "investigation"
            supporting_for_dual_use = tuple(
                _unique(tuple(dual_use_ids) + tuple(observed_auth_ids))
            )
            if dual_use_missing:
                rationale = (
                    "Material because dual-use administrative execution cannot "
                    "be disambiguated while required identity or network context "
                    "is missing or unavailable."
                )
            elif has_unaddressed_auth_alt:
                rationale = (
                    "Material because observed authorized-activity or "
                    "maintenance telemetry directly supports a plausible benign "
                    "explanation against the supported threat claim."
                )
            else:
                rationale = (
                    "Advisory because observed dual-use execution is "
                    "accompanied by complete observed identity and network "
                    "context without telemetry gaps."
                )
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.PLAUSIBLE_BENIGN_ALTERNATIVE,
                materiality=(
                    ChallengeMateriality.MATERIAL
                    if is_material_dual_use
                    else ChallengeMateriality.ADVISORY
                ),
                target_scope=claim_scope,
                target_id=claim_target,
                affected_conclusion=(
                    f"Activity involving dual-use utility ({tool_label}) "
                    "could reflect legitimate administration."
                ),
                challenged_assumption=(
                    f"Presence of dual-use tool ({tool_label}) indicates "
                    "malicious activity without ruling out benign administration."
                ),
                materiality_rationale=rationale,
                challenged_finding_refs=tuple(
                    f"{c['agent_id']}:{c['finding_id']}"
                    for c in threat_claims
                    if c["status"] == FindingStatus.SUPPORTED.value
                ),
                supporting_evidence_ids=supporting_for_dual_use,
                missing_context_categories=tuple(dual_use_missing),
            ))

        # 6. Missing critical context (gaps from missing_agents / missing_information / partial provenance;
        # never triggered on ordinary COMPLETED report limitations alone).
        if missing_agents:
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope="investigation",
                target_id=context.investigation_id,
                affected_conclusion=(
                    "Investigation synthesized without all specialist agents."
                ),
                challenged_assumption=(
                    "Complete four-agent assessment is available."
                ),
                materiality_rationale=(
                    "Material because missing specialist agent reports prevent "
                    "complete cross-domain validation."
                ),
                missing_context_categories=tuple(
                    f"missing_specialist_report:{agent_id}"
                    for agent_id in missing_agents
                ),
            ))

        if missing_categories and (
            threat_claims
            or risk_assessment.get("priority") in active_escalation
            or active_evidence_ids
            or reports_by_agent
        ):
            supporting_for_gap = tuple(
                eid
                for c in threat_claims
                for eid in c["evidence_ids"]
            )
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope="investigation",
                target_id=context.investigation_id,
                affected_conclusion=(
                    "Investigation has explicit missing telemetry or context "
                    "gaps."
                ),
                challenged_assumption=(
                    "Available telemetry is sufficient without the missing "
                    "context categories."
                ),
                materiality_rationale=(
                    "Material because missing telemetry categories remain "
                    "unobserved and cannot be treated as benign or supportive."
                ),
                challenged_finding_refs=tuple(
                    f"{c['agent_id']}:{c['finding_id']}" for c in threat_claims
                ),
                supporting_evidence_ids=supporting_for_gap,
                missing_context_categories=tuple(missing_categories),
            ))

        provenance_by_id = evidence_quality.get("provenance_by_evidence_id", {})
        satisfied_categories = {
            str(evidence_by_id[eid].provenance.get("category")).strip().casefold()
            for eid in eligible_evidence_ids
            if provenance_by_id.get(eid, {}).get("status") == "complete"
            and isinstance(evidence_by_id[eid].provenance.get("category"), str)
            and evidence_by_id[eid].provenance.get("category").strip()
        }
        missing_policy_categories = tuple(
            cat
            for cat in active_evidence_policy.required_context_categories
            if cat.strip().casefold() not in satisfied_categories
        )
        if missing_policy_categories:
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope="investigation",
                target_id=context.investigation_id,
                affected_conclusion=(
                    "Investigation lacks required context categories mandated "
                    "by organization policy."
                ),
                challenged_assumption=(
                    "Investigation satisfies all organization-mandated context "
                    "telemetry categories."
                ),
                materiality_rationale=(
                    "Material because organization policy requires verified "
                    f"telemetry for: {', '.join(missing_policy_categories)}."
                ),
                challenged_finding_refs=tuple(
                    f"{c['agent_id']}:{c['finding_id']}" for c in threat_claims
                ),
                supporting_evidence_ids=tuple(
                    eid for c in threat_claims for eid in c["evidence_ids"]
                ),
                missing_context_categories=missing_policy_categories,
            ))

        # Flag partial provenance on factual evidence supporting active claims
        partial_claim_evidence = [
            eid
            for c in threat_claims
            for eid in c["evidence_ids"]
            if evidence_quality.get("provenance_by_evidence_id", {})
            .get(eid, {})
            .get("status")
            == "partial"
        ]
        if partial_claim_evidence:
            add_challenge(ChallengeRecord(
                category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope="investigation",
                target_id=context.investigation_id,
                affected_conclusion=(
                    "Supporting factual evidence lacks complete provenance "
                    "metadata."
                ),
                challenged_assumption=(
                    "Supporting evidence carries full category, field_path, "
                    "and source attribution."
                ),
                materiality_rationale=(
                    "Material because partial provenance prevents independent "
                    "traceability of supporting observations."
                ),
                challenged_finding_refs=tuple(
                    f"{c['agent_id']}:{c['finding_id']}" for c in threat_claims
                ),
                supporting_evidence_ids=tuple(_unique(partial_claim_evidence)),
                missing_context_categories=("complete_evidence_provenance",),
            ))

        return challenges

    @staticmethod
    def _assess_evidence_sufficiency(
        *,
        context: InvestigationContext,
        reports_by_agent: Mapping[str, AgentReport],
        report_evidence_maps: Mapping[str, Mapping[str, str]],
        missing_agents: Sequence[str],
        evidence_by_id: Mapping[str, EvidenceItem],
        active_evidence_ids: set[str],
        evidence_quality: Mapping[str, Any],
        eligible_evidence_ids: set[str],
        conflicted_evidence_ids: set[str],
        threat_claims: Sequence[Mapping[str, Any]],
        excluded_claims: Sequence[Mapping[str, Any]],
        claim_disagreements: Sequence[Mapping[str, Any]],
        risk_assessment: Mapping[str, Any],
        missing_information: Sequence[str],
        challenges: Sequence[ChallengeRecord],
        evidence_policy: EvidenceRequirements | None = None,
    ) -> dict[str, Any]:
        active_evidence_policy = evidence_policy or EvidenceRequirements()
        min_sources = active_evidence_policy.min_independent_sources
        provenance_by_id = evidence_quality.get(
            "provenance_by_evidence_id", {}
        )
        material_challenges = [
            c
            for c in challenges
            if c.materiality is ChallengeMateriality.MATERIAL
        ]

        # 1. Claim-level sufficiency (comparable active claims + excluded/candidate claims).
        claim_assessments: list[SufficiencyAssessment] = []
        claim_groups = DecisionIntelligenceAgent._group_comparable_claims(
            threat_claims
        )
        disagreement_targets = {
            str(d.get("claim_id") or d["claim_subject"])
            for d in claim_disagreements
        }
        covered_finding_refs: set[str] = set()
        required_claim_targets: set[str] = set()

        for group in claim_groups:
            target_id = DecisionIntelligenceAgent._claim_group_target_id(group)
            required_claim_targets.add(target_id)
            for c in group:
                covered_finding_refs.add(f"{c['agent_id']}:{c['finding_id']}")
            ev_ids = list(_unique(tuple(
                eid for c in group for eid in c["evidence_ids"]
            )))
            # Collect any original raw evidence_ids referenced by those findings
            raw_linked: list[str] = []
            for c in group:
                rep = reports_by_agent.get(c["agent_id"])
                ev_map = report_evidence_maps.get(c["agent_id"], {})
                if rep is None:
                    continue
                for f in rep.findings:
                    if f.finding_id == c["finding_id"]:
                        raw_linked.extend(
                            ev_map[eid]
                            for eid in f.evidence_ids
                            if eid in ev_map
                        )
            ineligible_ids = [
                eid
                for eid in _unique(raw_linked)
                if eid not in eligible_evidence_ids
            ]
            conflict_ids = [
                eid for eid in ev_ids if eid in conflicted_evidence_ids
            ]
            sources = {
                src
                for eid in ev_ids
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        evidence_by_id[eid]
                    ),
                )
                if src is not None
            }
            group_refs = {f"{c['agent_id']}:{c['finding_id']}" for c in group}
            claim_challenges = [
                c
                for c in material_challenges
                if c.target_scope == "claim"
                and (
                    c.target_id == target_id
                    or bool(group_refs.intersection(c.challenged_finding_refs))
                )
            ]
            partial_or_inconsistent = [
                eid
                for eid in ev_ids
                if provenance_by_id.get(eid, {}).get("status") != "complete"
            ]
            contradictory = (
                bool(conflict_ids)
                or target_id in disagreement_targets
                or any(
                    c.category is ChallengeCategory.CONTRADICTORY_EVIDENCE
                    for c in claim_challenges
                )
            )
            unverifiable = (
                not ev_ids
                or bool(ineligible_ids)
                or bool(partial_or_inconsistent)
                or any(
                    c.category
                    is ChallengeCategory.UNVERIFIED_REFERENCE_OR_INFERENCE
                    for c in claim_challenges
                )
            )
            blocking_ids = tuple(c.challenge_id for c in claim_challenges)
            missing_reqs = list(_unique(tuple(
                gap
                for c in claim_challenges
                for gap in c.missing_context_categories
            )))
            if partial_or_inconsistent:
                missing_reqs.append("complete_evidence_provenance")
                missing_reqs = list(_unique(missing_reqs))
            below_source_minimum = len(sources) < min_sources
            if below_source_minimum:
                missing_reqs.append(f"minimum_independent_sources:{min_sources}")
                missing_reqs = list(_unique(missing_reqs))

            if contradictory:
                status = EvidenceSufficiencyStatus.CONFLICTING
                rationale = (
                    "Claim relies on conflicted observations or has opposing "
                    "specialist positions."
                )
            elif unverifiable:
                status = EvidenceSufficiencyStatus.UNVERIFIABLE
                rationale = (
                    "Claim lacks complete, provenance-consistent factual "
                    "evidence for independent verification."
                )
            elif claim_challenges or below_source_minimum:
                status = EvidenceSufficiencyStatus.INSUFFICIENT
                rationale = (
                    f"Claim has {len(sources)} independent source(s), below "
                    f"policy minimum ({min_sources})."
                    if below_source_minimum and not claim_challenges
                    else "Eligible evidence does not satisfy all sufficiency "
                    "requirements due to unresolved material challenges."
                )
            else:
                status = EvidenceSufficiencyStatus.SUFFICIENT
                rationale = (
                    "Claim is backed by complete-provenance factual evidence "
                    "appropriate for its scope without material contradictions "
                    "or blockers."
                )
            claim_assessments.append(SufficiencyAssessment(
                target_scope="claim",
                target_id=target_id,
                status=status,
                rationale=rationale,
                supporting_evidence_ids=tuple(ev_ids),
                contradicting_evidence_ids=tuple(conflict_ids),
                ineligible_evidence_ids=tuple(
                    _unique(ineligible_ids + partial_or_inconsistent)
                ),
                missing_requirements=tuple(missing_reqs),
                independent_source_count=len(sources),
                blocking_challenge_ids=blocking_ids,
            ))

        # Include excluded threat claims or non-threat reference-only candidates so they remain explicit
        for excluded in excluded_claims:
            ref = f"{excluded['agent_id']}:{excluded['finding_id']}"
            if ref in covered_finding_refs:
                continue
            covered_finding_refs.add(ref)
            if excluded.get("status") != FindingStatus.CANDIDATE.value:
                required_claim_targets.add(ref)
            linked = tuple(excluded.get("evidence_ids") or ())
            if excluded.get("status") == FindingStatus.CONFLICTED.value:
                st = EvidenceSufficiencyStatus.CONFLICTING
                rat = "Specialist finding was reported as conflicted."
            elif linked and all(
                eid not in eligible_evidence_ids for eid in linked
            ):
                st = EvidenceSufficiencyStatus.UNVERIFIABLE
                rat = (
                    "Claim cites only retrieved references, inferences, or "
                    "provenance-ineligible evidence."
                )
            else:
                st = EvidenceSufficiencyStatus.INSUFFICIENT
                rat = "Claim was not sufficiently supported or verified."
            blocking_for_excluded = tuple(
                c.challenge_id
                for c in material_challenges
                if ref in c.challenged_finding_refs
            )
            claim_assessments.append(SufficiencyAssessment(
                target_scope="claim",
                target_id=ref,
                status=st,
                rationale=rat,
                ineligible_evidence_ids=linked,
                blocking_challenge_ids=blocking_for_excluded,
            ))

        # Always surface ATT&CK / CVE candidate hypotheses independently without promoting them
        seen_candidate_evidence_sets: set[tuple[str, ...]] = set()
        for existing in claim_assessments:
            if existing.target_id not in required_claim_targets and existing.ineligible_evidence_ids:
                seen_candidate_evidence_sets.add(tuple(sorted(existing.ineligible_evidence_ids)))
        for agent_id, rep in reports_by_agent.items():
            if rep.status is ReportStatus.FAILED:
                continue
            ev_map = report_evidence_maps.get(agent_id, {})
            for finding in rep.findings:
                if finding.status is not FindingStatus.CANDIDATE:
                    continue
                ref = f"{agent_id}:{finding.finding_id}"
                if ref in covered_finding_refs:
                    continue
                mapped = tuple(dict.fromkeys(
                    ev_map[eid]
                    for eid in finding.evidence_ids
                    if eid in ev_map
                ))
                canonical_mapped = tuple(sorted(mapped))
                if canonical_mapped and canonical_mapped in seen_candidate_evidence_sets:
                    continue
                covered_finding_refs.add(ref)
                if canonical_mapped:
                    seen_candidate_evidence_sets.add(canonical_mapped)
                cand_eligible = tuple(
                    eid for eid in mapped if eid in eligible_evidence_ids
                )
                cand_ineligible = tuple(
                    eid for eid in mapped if eid not in eligible_evidence_ids
                )
                claim_assessments.append(SufficiencyAssessment(
                    target_scope="claim",
                    target_id=ref,
                    status=(
                        EvidenceSufficiencyStatus.UNVERIFIABLE
                        if cand_ineligible
                        else EvidenceSufficiencyStatus.INSUFFICIENT
                    ),
                    rationale=(
                        "Candidate hypothesis cites reference or non-factual "
                        "evidence and is not independently verified."
                        if cand_ineligible
                        else "Candidate hypothesis lacks sufficient verified support."
                    ),
                    supporting_evidence_ids=cand_eligible,
                    ineligible_evidence_ids=cand_ineligible,
                ))

        # 2. Risk-dimension-level sufficiency.
        raw_risk_dims: Mapping[str, Any] = {}
        risk_rep = reports_by_agent.get("risk_assessment")
        risk_map = report_evidence_maps.get("risk_assessment", {})
        if (
            risk_rep is not None
            and isinstance(risk_rep.metadata.get("risk_assessment"), Mapping)
            and isinstance(
                risk_rep.metadata["risk_assessment"].get("dimensions"), Mapping
            )
        ):
            raw_risk_dims = risk_rep.metadata["risk_assessment"]["dimensions"]

        dimension_assessments: dict[str, dict[str, Any]] = {}
        required_dimensions: list[str] = []
        for dimension in _RISK_DIMENSIONS:
            detail = risk_assessment.get("dimensions", {}).get(dimension, {})
            dim_status = detail.get("status", "unassessed")
            mapped_ids = list(detail.get("evidence_ids") or ())
            conflict_ids = list(detail.get("conflict_evidence_ids") or ())
            raw_detail = raw_risk_dims.get(dimension)
            raw_mapped = []
            if isinstance(raw_detail, Mapping) and isinstance(
                raw_detail.get("evidence_ids"), Sequence
            ):
                raw_mapped = [
                    risk_map[eid]
                    for eid in raw_detail["evidence_ids"]
                    if isinstance(eid, str) and eid in risk_map
                ]
            is_inapplicable = isinstance(raw_detail, Mapping) and (
                str(raw_detail.get("status") or "").casefold()
                in {"inapplicable", "not_applicable"}
                or raw_detail.get("applicable") is False
            )
            is_optional = (
                isinstance(raw_detail, Mapping)
                and raw_detail.get("optional") is True
            )
            is_required_dim = not (is_inapplicable or is_optional)
            if is_required_dim:
                required_dimensions.append(dimension)
            dim_challenges = [
                c
                for c in material_challenges
                if c.target_scope == "risk_dimension"
                and c.target_id == dimension
            ]
            sources = {
                src
                for eid in mapped_ids
                for src in (
                    DecisionIntelligenceAgent._confirmed_source_identity(
                        evidence_by_id[eid]
                    ),
                )
                if eid in evidence_by_id and src is not None
            }
            if dim_status == "conflicted":
                status = EvidenceSufficiencyStatus.CONFLICTING
                rationale = (
                    f"Evidence supporting risk dimension {dimension} is "
                    "materially conflicted."
                )
                ineligible = ()
                missing_reqs = ()
            elif dim_status == "assessed":
                ineligible = tuple(
                    eid
                    for eid in mapped_ids
                    if eid not in eligible_evidence_ids
                    or provenance_by_id.get(eid, {}).get("status") != "complete"
                )
                if not mapped_ids or ineligible:
                    status = EvidenceSufficiencyStatus.UNVERIFIABLE
                    rationale = (
                        f"Risk dimension {dimension} lacks complete-provenance "
                        "eligible supporting evidence."
                    )
                    missing_reqs = ("complete_evidence_provenance",)
                elif dim_challenges:
                    status = EvidenceSufficiencyStatus.INSUFFICIENT
                    rationale = (
                        f"Risk dimension {dimension} has unresolved material "
                        "challenges."
                    )
                    missing_reqs = ()
                else:
                    status = EvidenceSufficiencyStatus.SUFFICIENT
                    rationale = (
                        f"Risk dimension {dimension} is backed by eligible "
                        "observed or analyst-supplied evidence."
                    )
                    missing_reqs = ()
            else:
                ineligible = tuple(
                    eid for eid in raw_mapped if eid not in eligible_evidence_ids
                )
                if ineligible:
                    status = EvidenceSufficiencyStatus.UNVERIFIABLE
                    rationale = (
                        f"Evidence linked to risk dimension {dimension} failed "
                        "eligibility or provenance verification."
                    )
                    missing_reqs = (f"valid_evidence_for:{dimension}",)
                elif is_inapplicable or is_optional:
                    status = EvidenceSufficiencyStatus.INSUFFICIENT
                    rationale = (
                        f"Risk dimension {dimension} is explicitly marked "
                        f"{'inapplicable' if is_inapplicable else 'optional'} "
                        "and is not treated as missing."
                    )
                    missing_reqs = ()
                else:
                    status = EvidenceSufficiencyStatus.INSUFFICIENT
                    rationale = (
                        f"No eligible evidence was available to assess risk "
                        f"dimension {dimension}."
                    )
                    missing_reqs = (f"risk_dimension_evidence:{dimension}",)

            dim_dict = SufficiencyAssessment(
                target_scope="risk_dimension",
                target_id=dimension,
                status=status,
                rationale=rationale,
                supporting_evidence_ids=tuple(mapped_ids),
                contradicting_evidence_ids=tuple(conflict_ids),
                ineligible_evidence_ids=ineligible,
                missing_requirements=missing_reqs,
                independent_source_count=len(sources),
                blocking_challenge_ids=tuple(
                    c.challenge_id for c in dim_challenges
                ),
            ).to_dict()
            dim_dict["applicability"] = (
                "inapplicable"
                if is_inapplicable
                else ("optional" if is_optional else "required")
            )
            dimension_assessments[dimension] = dim_dict

        # 3. Overall investigation sufficiency.
        all_supporting_ids = list(_unique(tuple(
            eid for c in threat_claims for eid in c["evidence_ids"]
        )))
        all_sources = {
            src
            for eid in eligible_evidence_ids
            for src in (
                DecisionIntelligenceAgent._confirmed_source_identity(
                    evidence_by_id[eid]
                ),
            )
            if src is not None
        }
        ineligible_active = [
            eid
            for eid in active_evidence_ids
            if eid not in eligible_evidence_ids
        ]
        sufficient_claims = [
            c
            for c in claim_assessments
            if c.status is EvidenceSufficiencyStatus.SUFFICIENT
        ]
        required_insufficient_claims = [
            c
            for c in claim_assessments
            if c.target_id in required_claim_targets
            and c.status is EvidenceSufficiencyStatus.INSUFFICIENT
        ]
        conflicting_claims = [
            c
            for c in claim_assessments
            if c.status is EvidenceSufficiencyStatus.CONFLICTING
        ]
        unverifiable_claims = [
            c
            for c in claim_assessments
            if c.status is EvidenceSufficiencyStatus.UNVERIFIABLE
        ]
        required_unverifiable_claims = [
            c
            for c in unverifiable_claims
            if c.target_id in required_claim_targets
        ]
        conflicting_dims = [
            d
            for d in dimension_assessments.values()
            if d["status"] == EvidenceSufficiencyStatus.CONFLICTING.value
        ]
        required_unverifiable_dims = [
            dimension_assessments[dim]
            for dim in required_dimensions
            if dimension_assessments[dim]["status"]
            == EvidenceSufficiencyStatus.UNVERIFIABLE.value
        ]
        all_required_dims_sufficient = all(
            dimension_assessments[dim]["status"]
            == EvidenceSufficiencyStatus.SUFFICIENT.value
            for dim in required_dimensions
        )
        satisfied_categories = {
            str(evidence_by_id[eid].provenance.get("category")).strip().casefold()
            for eid in eligible_evidence_ids
            if provenance_by_id.get(eid, {}).get("status") == "complete"
            and isinstance(evidence_by_id[eid].provenance.get("category"), str)
            and evidence_by_id[eid].provenance.get("category").strip()
        }
        missing_policy_categories = [
            f"missing_required_context:{cat}"
            for cat in active_evidence_policy.required_context_categories
            if cat.strip().casefold() not in satisfied_categories
        ]
        below_overall_source_min = len(all_sources) < min_sources
        source_min_reqs = (
            [f"minimum_independent_sources:{min_sources}"]
            if below_overall_source_min
            else []
        )
        missing_reqs = list(_unique(tuple(
            [f"missing_specialist_report:{a}" for a in missing_agents]
            + DecisionIntelligenceAgent._extract_missing_context_categories(
                context, missing_information
            )
            + missing_policy_categories
            + source_min_reqs
            + [
                f"unassessed_risk_dimension:{dim}"
                for dim in required_dimensions
                if dimension_assessments[dim]["status"]
                != EvidenceSufficiencyStatus.SUFFICIENT.value
            ]
        )))
        blocking_ids = tuple(c.challenge_id for c in material_challenges)

        # Precedence: 1. CONFLICTING > 2. UNVERIFIABLE > 3. SUFFICIENT (only when all required components pass) > 4. INSUFFICIENT
        if (
            conflicting_claims
            or conflicting_dims
            or conflicted_evidence_ids
            or any(
                c.category is ChallengeCategory.CONTRADICTORY_EVIDENCE
                for c in material_challenges
            )
        ):
            overall_status = EvidenceSufficiencyStatus.CONFLICTING
            overall_rationale = (
                "Investigation contains unresolved conflicting evidence or "
                "opposing specialist claims."
            )
        elif (
            required_unverifiable_claims
            or required_unverifiable_dims
            or (
                evidence_quality.get("issues")
                and not sufficient_claims
            )
            or (
                not sufficient_claims
                and not missing_information
                and not missing_agents
                and (
                    unverifiable_claims
                    or (
                        active_evidence_ids
                        and not eligible_evidence_ids
                    )
                )
            )
        ):
            overall_status = EvidenceSufficiencyStatus.UNVERIFIABLE
            overall_rationale = (
                "One or more required investigation components cite only "
                "retrieved references, inferences, or provenance-inconsistent "
                "evidence."
            )
        elif (
            sufficient_claims
            and not required_insufficient_claims
            and all_required_dims_sufficient
            and not missing_agents
            and not missing_information
            and not material_challenges
            and not missing_policy_categories
            and not below_overall_source_min
        ):
            overall_status = EvidenceSufficiencyStatus.SUFFICIENT
            overall_rationale = (
                "All required claims and risk dimensions are sufficiently "
                "supported with complete provenance and no unresolved material "
                "challenges."
            )
        else:
            overall_status = EvidenceSufficiencyStatus.INSUFFICIENT
            overall_rationale = (
                "Missing required claims, risk dimensions, context, or "
                "unresolved material challenges leave overall investigation "
                "sufficiency incomplete."
            )

        overall_assessment = SufficiencyAssessment(
            target_scope="investigation",
            target_id=context.investigation_id,
            status=overall_status,
            rationale=overall_rationale,
            supporting_evidence_ids=tuple(all_supporting_ids),
            contradicting_evidence_ids=tuple(sorted(conflicted_evidence_ids)),
            ineligible_evidence_ids=tuple(ineligible_active),
            missing_requirements=tuple(missing_reqs),
            independent_source_count=len(all_sources),
            blocking_challenge_ids=blocking_ids,
        ).to_dict()

        return {
            "claims": [assessment.to_dict() for assessment in claim_assessments],
            "risk_dimensions": dimension_assessments,
            "overall": overall_assessment,
        }
