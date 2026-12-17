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
from policy.conflicts import PolicyConflictError, detect_policy_conflicts
from policy.models import OrganizationPolicy, build_default_policy
from policy.validation import require_valid_policy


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
_LIKELIHOOD_ORDINAL_MAP = {
    "very_unlikely": 1,
    "very unlikely": 1,
    "unlikely": 2,
    "plausible": 3,
    "possible": 3,
    "likely": 4,
    "very_likely": 5,
    "very likely": 5,
}
_IMPACT_ORDINAL_MAP = {
    "negligible": 1,
    "informational": 1,
    "dev": 1,
    "sandbox": 1,
    "test": 1,
    "low": 2,
    "tier_3": 2,
    "tier-3": 2,
    "tier 3": 2,
    "non_critical": 2,
    "medium": 3,
    "moderate": 3,
    "tier_2": 3,
    "tier-2": 3,
    "tier 2": 3,
    "standard": 3,
    "internal": 3,
    "high": 4,
    "tier_1": 4,
    "tier-1": 4,
    "tier 1": 4,
    "production_critical": 4,
    "sensitive": 4,
    "confidential": 4,
    "critical": 5,
    "tier_0": 5,
    "tier-0": 5,
    "tier 0": 5,
    "mission_critical": 5,
    "crown_jewel": 5,
    "restricted": 5,
}
_CRITICAL_ASSET_ROLE_IMPACT = {
    "domain_controller": 5,
    "identity_provider": 5,
    "idp": 5,
    "pki_root": 5,
    "root_ca": 5,
    "production_database": 4,
    "database_server": 4,
    "payment_processor": 4,
    "backup_server": 4,
}
_EXPLICIT_LIKELIHOOD_FIELDS = {
    "security_event_context.likelihood",
    "asset_and_vulnerability_context.likelihood",
    "risk_input.likelihood",
    "likelihood",
}
_EXPLICIT_IMPACT_FIELDS = {
    "security_event_context.impact",
    "asset_and_vulnerability_context.impact",
    "asset.impact",
    "asset.criticality",
    "asset.asset_criticality",
    "asset.business_impact",
    "asset.tier",
    "asset.sensitivity",
    "asset.data_sensitivity",
    "host.impact",
    "host.criticality",
    "host.asset_criticality",
    "host.business_impact",
    "host.tier",
    "host.sensitivity",
    "host.data_sensitivity",
    "risk_input.impact",
    "impact",
}
_CRITICAL_ROLE_FIELDS = {
    "asset.role",
    "asset.asset_role",
    "host.role",
    "host.asset_role",
}
_EXPLOITATION_CONFIRMATION_CATEGORIES = {
    "security_event_context.exploitation_confirmed": {"security_event_context"},
    "security_event_context.intrusion_confirmed": {"security_event_context"},
    "endpoint_events.execution_confirmed": {"endpoint_telemetry"},
    "process.execution_confirmed": {"endpoint_telemetry"},
}
_VERIFIED_EXPOSURE_CATEGORIES = {
    "asset.internet_facing": {"asset_and_vulnerability_context"},
    "asset.externally_exposed": {"asset_and_vulnerability_context"},
    "host.internet_facing": {"asset_and_vulnerability_context"},
    "host.externally_exposed": {"asset_and_vulnerability_context"},
    "vulnerability.verified": {"asset_and_vulnerability_context"},
    "asset_and_vulnerability_context.vulnerability_verified": {"asset_and_vulnerability_context"},
    "security_event_context.lateral_movement_observed": {"security_event_context"},
}
_BASELINE_ASSET_IMPACT_FIELDS = {
    "asset.impact",
    "asset.criticality",
    "asset.asset_criticality",
    "asset.business_impact",
    "asset.tier",
    "asset.sensitivity",
    "asset.data_sensitivity",
    "host.impact",
    "host.criticality",
    "host.asset_criticality",
    "host.business_impact",
    "host.tier",
    "host.sensitivity",
    "host.data_sensitivity",
}
_CONFIRMED_EVENT_IMPACT_RATINGS = {
    "security_event_context.data_exfiltration_confirmed": (5, "confirmed-exfiltration", "data exfiltration"),
    "security_event_context.privilege_escalation_confirmed": (4, "confirmed-priv-esc", "privilege escalation"),
}


def _unique(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


class RiskAssessmentAgent:
    """Assess explicit, evidence-linked ordinal risk ratings."""

    agent_id = "risk_assessment"
    agent_version = AGENT_VERSION

    def assess(
        self,
        context: InvestigationContext,
        reports: Sequence[AgentReport] = (),
        *,
        policy: OrganizationPolicy | None = None,
        timestamp: datetime | None = None,
    ) -> AgentReport:
        effective_policy = (
            require_valid_policy(policy)
            if policy is not None
            else build_default_policy()
        )
        policy_conflicts = detect_policy_conflicts(effective_policy)
        if policy_conflicts.has_conflicts:
            raise PolicyConflictError(policy_conflicts.conflicts)
        permitted_evidence_kinds = {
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
        policy_excluded_evidence_ids: list[str] = []
        for evidence_id, item in evidence_by_id.items():
            if item.kind not in _ELIGIBLE_EVIDENCE_KINDS:
                continue
            if item.kind not in permitted_evidence_kinds:
                ineligible_evidence_ids.add(evidence_id)
                policy_excluded_evidence_ids.append(evidence_id)
                limitations.append(
                    f"Evidence {evidence_id!r} ({item.kind.value}) was preserved "
                    "but excluded from risk ratings by organization policy "
                    "allowed_evidence_kinds."
                )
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

        # Tuple: (rating, eligible_evidence_ids, finding_or_rule_id, agent_id, rule_name, rationale)
        ratings: dict[
            str, list[tuple[int, tuple[str, ...], str, str, str, str]]
        ] = {
            dimension: [] for dimension in _DIMENSIONS
        }
        baseline_impact_candidates: list[tuple[int, tuple[str, ...], str, str, str, str]] = []
        realized_impact_candidates: list[tuple[int, tuple[str, ...], str, str, str, str]] = []
        confirmed_impact_events: list[tuple[int, str, str, str]] = []
        exposure_evidence_ids: list[str] = []
        exploitation_evidence_ids: list[str] = []
        boolean_signal_states: dict[str, list[tuple[str, bool]]] = {}

        def _record_boolean_signal(signal_key: str, eid: str, value: Any) -> bool:
            if isinstance(value, bool):
                boolean_signal_states.setdefault(signal_key, []).append((eid, value))
                return value
            limitations.append(
                f"Evidence {eid!r} for boolean signal {signal_key!r} had non-boolean value "
                f"{value!r} and was ignored."
            )
            return False

        for evidence_id, item in evidence_by_id.items():
            if (
                item.kind not in permitted_evidence_kinds
                or evidence_id in ineligible_evidence_ids
            ):
                continue
            provenance = (
                item.provenance if isinstance(item.provenance, Mapping) else {}
            )
            category = provenance.get("category")
            field_path = provenance.get("field_path")
            if not isinstance(field_path, str):
                field_path = ""
            if (
                category == "security_event_context"
                and field_path in _SEVERITY_FIELD_PATHS
            ):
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
                    "observed_severity_scale",
                    (
                        f"Mapped eligible {item.kind.value} severity {item.value!r} "
                        f"to ordinal {mapped_rating}/5 "
                        f"({_DIMENSION_LABELS['severity'][mapped_rating]})."
                    ),
                ))
            elif field_path in _EXPLICIT_LIKELIHOOD_FIELDS and category in {
                "security_event_context",
                "asset_and_vulnerability_context",
            }:
                norm_lik = (
                    " ".join(item.value.split()).strip().lower()
                    if isinstance(item.value, str)
                    else ""
                )
                mapped_lik = _LIKELIHOOD_ORDINAL_MAP.get(norm_lik)
                if mapped_lik is None:
                    limitations.append(
                        f"Observed likelihood evidence {evidence_id!r} could not "
                        "be mapped to the 1-5 ordinal scale and was left "
                        "unassessed."
                    )
                    continue
                ratings["likelihood"].append((
                    mapped_lik,
                    (evidence_id,),
                    "observed-likelihood",
                    self.agent_id,
                    "explicit_likelihood_evidence",
                    (
                        f"Mapped eligible {item.kind.value} likelihood "
                        f"{item.value!r} to ordinal {mapped_lik}/5 "
                        f"({_DIMENSION_LABELS['likelihood'][mapped_lik]})."
                    ),
                ))
            elif field_path in _EXPLICIT_IMPACT_FIELDS and category in {
                "security_event_context",
                "asset_and_vulnerability_context",
            }:
                norm_imp = (
                    " ".join(item.value.split()).strip().lower()
                    if isinstance(item.value, str)
                    else ""
                )
                mapped_imp = _IMPACT_ORDINAL_MAP.get(norm_imp)
                if mapped_imp is None:
                    limitations.append(
                        f"Observed impact/criticality evidence {evidence_id!r} "
                        "could not be mapped to the 1-5 ordinal scale and was "
                        "left unassessed."
                    )
                    continue
                target_bucket = (
                    baseline_impact_candidates
                    if field_path in _BASELINE_ASSET_IMPACT_FIELDS
                    else realized_impact_candidates
                )
                target_bucket.append((
                    mapped_imp,
                    (evidence_id,),
                    "observed-impact",
                    self.agent_id,
                    "explicit_impact_or_asset_criticality",
                    (
                        f"Mapped eligible {item.kind.value} {field_path} "
                        f"{item.value!r} to ordinal {mapped_imp}/5 "
                        f"({_DIMENSION_LABELS['impact'][mapped_imp]})."
                    ),
                ))
            elif field_path in _CRITICAL_ROLE_FIELDS and category == "asset_and_vulnerability_context":
                if not isinstance(item.value, str):
                    limitations.append(
                        f"Asset role evidence {evidence_id!r} was not a string and was ignored."
                    )
                else:
                    norm_role = " ".join(item.value.split()).strip().lower().replace(" ", "_")
                    role_imp = _CRITICAL_ASSET_ROLE_IMPACT.get(norm_role)
                    if role_imp is not None:
                        baseline_impact_candidates.append((
                            role_imp,
                            (evidence_id,),
                            "critical-asset-role",
                            self.agent_id,
                            "documented_critical_asset_role",
                            (
                                f"Mapped documented critical asset role {item.value!r} "
                                f"to ordinal {role_imp}/5 "
                                f"({_DIMENSION_LABELS['impact'][role_imp]})."
                            ),
                        ))
            elif field_path in _CONFIRMED_EVENT_IMPACT_RATINGS:
                if category != "security_event_context":
                    limitations.append(
                        f"Impact confirmation field {field_path!r} on {evidence_id!r} "
                        f"used unexpected category {category!r} and was ignored."
                    )
                elif _record_boolean_signal(field_path, evidence_id, item.value):
                    ev_rating, ev_rule_id, ev_label = _CONFIRMED_EVENT_IMPACT_RATINGS[field_path]
                    confirmed_impact_events.append((ev_rating, evidence_id, ev_rule_id, ev_label))

            if field_path in _EXPLOITATION_CONFIRMATION_CATEGORIES:
                allowed_cats = _EXPLOITATION_CONFIRMATION_CATEGORIES[field_path]
                if category not in allowed_cats:
                    limitations.append(
                        f"Exploitation confirmation field {field_path!r} on {evidence_id!r} "
                        f"used unexpected category {category!r} (expected {sorted(allowed_cats)}) "
                        "and was ignored."
                    )
                elif _record_boolean_signal(field_path, evidence_id, item.value):
                    exploitation_evidence_ids.append(evidence_id)
            if field_path in _VERIFIED_EXPOSURE_CATEGORIES:
                allowed_cats = _VERIFIED_EXPOSURE_CATEGORIES[field_path]
                if category not in allowed_cats:
                    limitations.append(
                        f"Exposure field {field_path!r} on {evidence_id!r} "
                        f"used unexpected category {category!r} (expected {sorted(allowed_cats)}) "
                        "and was ignored."
                    )
                elif _record_boolean_signal(field_path, evidence_id, item.value):
                    exposure_evidence_ids.append(evidence_id)

        conflicted_boolean_fields: set[str] = set()
        for signal_key, observations in boolean_signal_states.items():
            distinct_bools = {val for _, val in observations}
            if len(distinct_bools) > 1:
                conflicted_boolean_fields.add(signal_key)
                obs_ids = ", ".join(eid for eid, _ in observations)
                conflicts.append(
                    f"Conflicting boolean observations for {signal_key!r} ({obs_ids}); "
                    "excluded from risk elevation."
                )
        if conflicted_boolean_fields:
            exploitation_evidence_ids = [
                eid for eid in exploitation_evidence_ids
                if evidence_by_id[eid].provenance.get("field_path") not in conflicted_boolean_fields
            ]
            exposure_evidence_ids = [
                eid for eid in exposure_evidence_ids
                if evidence_by_id[eid].provenance.get("field_path") not in conflicted_boolean_fields
            ]
            confirmed_impact_events = [
                entry for entry in confirmed_impact_events
                if evidence_by_id[entry[1]].provenance.get("field_path") not in conflicted_boolean_fields
            ]

        supported_threat_claims: list[dict[str, Any]] = []
        refuted_threat_claims: list[dict[str, Any]] = []
        conflicted_threat_claims: list[dict[str, Any]] = []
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
                if finding.attributes.get("decision_target") == "threat_activity":
                    mapped_claim_ids = tuple(
                        evidence_map[eid]
                        for eid in finding.evidence_ids
                        if source_evidence[eid].kind in permitted_evidence_kinds
                        and evidence_map[eid] not in ineligible_evidence_ids
                    )
                    raw_subject = finding.attributes.get("claim_subject")
                    claim_subject = DecisionIntelligenceAgent._normalized_claim_subject(
                        raw_subject
                        if isinstance(raw_subject, str) and raw_subject.strip()
                        else finding.statement
                    )
                    claim_record = {
                        "agent_id": report.agent_id,
                        "finding_id": finding.finding_id,
                        "claim_id": finding.attributes.get("claim_id"),
                        "claim_subject": claim_subject,
                        "evidence_ids": mapped_claim_ids,
                    }
                    if finding.status is FindingStatus.CONFLICTED:
                        conflicted_threat_claims.append(claim_record)
                    elif mapped_claim_ids:
                        if finding.status is FindingStatus.SUPPORTED:
                            supported_threat_claims.append(claim_record)
                        elif finding.status is FindingStatus.REFUTED:
                            refuted_threat_claims.append(claim_record)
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
                    in permitted_evidence_kinds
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
                    candidate_entry = (
                        value,
                        eligible_ids,
                        finding.finding_id,
                        report.agent_id,
                        "explicit_upstream_risk_dimension",
                        (
                            f"Reused validated ordinal {dimension} rating ({value}/5) "
                            f"from {report.agent_id}:{finding.finding_id}."
                        ),
                    )
                    if dimension == "impact":
                        realized_impact_candidates.append(candidate_entry)
                    else:
                        ratings[dimension].append(candidate_entry)

        # Resolve baseline asset criticality vs realized confirmed event impact cleanly
        baseline_or_explicit_impact = [
            *baseline_impact_candidates,
            *realized_impact_candidates,
        ]
        if baseline_or_explicit_impact and confirmed_impact_events:
            distinct_base_values = {entry[0] for entry in baseline_or_explicit_impact}
            if len(distinct_base_values) > 1:
                # Preserve genuine contradiction within baseline/explicit criticality inputs.
                ratings["impact"].extend(baseline_or_explicit_impact)
                for ev_rating, ev_id, ev_rule_id, ev_label in confirmed_impact_events:
                    ratings["impact"].append((
                        ev_rating,
                        (ev_id,),
                        ev_rule_id,
                        self.agent_id,
                        "confirmed_impact_event_evidence",
                        f"Confirmed {ev_label} floor ({ev_rating}/5).",
                    ))
            else:
                base_val = next(iter(distinct_base_values))
                max_event_rating = max(entry[0] for entry in confirmed_impact_events)
                combined_eids = _unique((
                    *(eid for entry in baseline_or_explicit_impact for eid in entry[1]),
                    *(entry[1] for entry in confirmed_impact_events),
                ))
                resolved_impact = max(base_val, max_event_rating)
                event_names = ", ".join(dict.fromkeys(entry[3] for entry in confirmed_impact_events))
                base_rationale = " ".join(dict.fromkeys(entry[5] for entry in baseline_or_explicit_impact))
                if max_event_rating > base_val:
                    precedence_note = (
                        f"Confirmed {event_names} impact ({max_event_rating}/5) superseded "
                        f"baseline asset criticality ({base_val}/5)."
                    )
                else:
                    precedence_note = (
                        f"Baseline asset/explicit criticality ({base_val}/5) retained alongside "
                        f"confirmed {event_names} impact ({max_event_rating}/5)."
                    )
                ratings["impact"].append((
                    resolved_impact,
                    combined_eids,
                    "impact-precedence",
                    self.agent_id,
                    "confirmed_impact_event_evidence",
                    f"{base_rationale} {precedence_note}".strip(),
                ))
        elif baseline_or_explicit_impact:
            ratings["impact"].extend(baseline_or_explicit_impact)
        elif confirmed_impact_events:
            max_event_rating = max(entry[0] for entry in confirmed_impact_events)
            ev_ids = _unique(tuple(entry[1] for entry in confirmed_impact_events))
            event_names = ", ".join(dict.fromkeys(entry[3] for entry in confirmed_impact_events))
            ratings["impact"].append((
                max_event_rating,
                ev_ids,
                "confirmed-impact-events",
                self.agent_id,
                "confirmed_impact_event_evidence",
                f"Mapped confirmed {event_names} observation to ordinal {max_event_rating}/5 "
                f"({_DIMENSION_LABELS['impact'][max_event_rating]}).",
            ))

        threat_claim_conflict = bool(
            conflicted_threat_claims
            or (supported_threat_claims and refuted_threat_claims)
        )
        if conflicted_threat_claims:
            conflicts.append(
                "Upstream threat-activity claim is conflicted; likelihood elevation withheld."
            )
        if exploitation_evidence_ids and not refuted_threat_claims and not conflicted_threat_claims:
            ratings["likelihood"].append((
                5,
                _unique(tuple(exploitation_evidence_ids)),
                "confirmed-exploitation",
                self.agent_id,
                "confirmed_exploitation_evidence",
                "Observed confirmed exploitation/execution evidence maps likelihood to ordinal 5/5 (very likely).",
            ))
        elif exploitation_evidence_ids and (refuted_threat_claims or conflicted_threat_claims):
            conflicts.append(
                "Observed exploitation confirmation conflicts with upstream threat refutation or conflict."
            )
            limitations.append(
                "Observed exploitation evidence did not elevate likelihood because threat-activity "
                "claims are conflicted or refuted."
            )

        if not threat_claim_conflict and not exploitation_evidence_ids:
            if supported_threat_claims:
                corroborated_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
                for idx, left in enumerate(supported_threat_claims):
                    left_sources_list = [
                        DecisionIntelligenceAgent._confirmed_source_identity(evidence_by_id[eid])
                        for eid in left["evidence_ids"]
                    ]
                    if not left_sources_list or any(src is None for src in left_sources_list):
                        continue
                    left_sources = {src for src in left_sources_list if src is not None}
                    for right in supported_threat_claims[idx + 1:]:
                        if left["agent_id"] == right["agent_id"]:
                            continue
                        right_sources_list = [
                            DecisionIntelligenceAgent._confirmed_source_identity(evidence_by_id[eid])
                            for eid in right["evidence_ids"]
                        ]
                        if not right_sources_list or any(src is None for src in right_sources_list):
                            continue
                        right_sources = {src for src in right_sources_list if src is not None}
                        if (
                            left_sources.isdisjoint(right_sources)
                            and DecisionIntelligenceAgent._claims_comparable(left, right)
                        ):
                            corroborated_pairs.append((left, right))

                if corroborated_pairs:
                    corroborated_ids = _unique(tuple(
                        eid
                        for pair in corroborated_pairs
                        for claim in pair
                        for eid in claim["evidence_ids"]
                    ))
                    ratings["likelihood"].append((
                        4,
                        corroborated_ids,
                        "corroborated-threat-claims",
                        self.agent_id,
                        "multi_source_corroborated_threat_claim",
                        (
                            "Comparable supported threat-activity claims corroborated across "
                            "independent specialist sources map likelihood to ordinal 4/5 (likely)."
                        ),
                    ))
                elif exposure_evidence_ids:
                    all_claim_ids = _unique(tuple(
                        eid
                        for claim in supported_threat_claims
                        for eid in claim["evidence_ids"]
                    ))
                    ratings["likelihood"].append((
                        3,
                        _unique((*all_claim_ids, *exposure_evidence_ids)),
                        "claim-plus-exposure",
                        self.agent_id,
                        "supported_claim_with_verified_exposure",
                        (
                            "Supported threat-activity claim combined with eligible "
                            "verified exposure evidence maps likelihood to ordinal 3/5 (plausible)."
                        ),
                    ))
            elif refuted_threat_claims:
                refuted_ids = _unique(tuple(
                    eid
                    for claim in refuted_threat_claims
                    for eid in claim["evidence_ids"]
                ))
                ratings["likelihood"].append((
                    1,
                    refuted_ids,
                    "unconflicted-threat-refutation",
                    self.agent_id,
                    "unconflicted_threat_refutation",
                    (
                        "Unconflicted benign/authorized evidence refuting threat activity "
                        "maps likelihood to ordinal 1/5 (very unlikely)."
                    ),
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
                for entry in candidates
                for evidence_id in entry[1]
            ))
            risk_evidence_ids.extend(evidence_ids)
            if len(values) > 1:
                conflict = (
                    f"Conflicting supported {dimension} ratings were "
                    f"provided: {', '.join(map(str, values))}."
                )
                conflicts.append(conflict)
                rules = sorted({entry[4] for entry in candidates})
                conflict_rationale = (
                    f"Conflicting {dimension} evidence produced competing ordinal "
                    f"ratings ({', '.join(map(str, values))}); neither rating was selected."
                )
                resolved[dimension] = {
                    "status": "conflicted",
                    "rating": None,
                    "label": None,
                    "evidence_ids": list(evidence_ids),
                    "competing_ratings": values,
                    "rules": rules,
                    "rationale": conflict_rationale,
                    "assessment_type": "ordinal_judgment_not_calibrated_probability",
                }
                findings.append(AgentFinding(
                    finding_id=f"risk-{dimension}",
                    statement=conflict,
                    status=FindingStatus.CONFLICTED,
                    evidence_ids=evidence_ids,
                    attributes={
                        "dimension": dimension,
                        "competing_ratings": values,
                        "rules": rules,
                        "rationale": conflict_rationale,
                    },
                ))
            elif values:
                any_rating = True
                rating = values[0]
                label = _DIMENSION_LABELS[dimension][rating]
                rules = sorted({entry[4] for entry in candidates})
                rationales = list(dict.fromkeys(entry[5] for entry in candidates))
                rationale_text = " ".join(rationales)
                evidence_kinds = sorted({
                    evidence_by_id[eid].kind.value for eid in evidence_ids
                    if eid in evidence_by_id
                })
                resolved[dimension] = {
                    "status": "assessed",
                    "rating": rating,
                    "label": label,
                    "evidence_ids": list(evidence_ids),
                    "evidence_kinds": evidence_kinds,
                    "sources": sorted({
                        f"{entry[3]}:{entry[2]}"
                        for entry in candidates
                    }),
                    "rules": rules,
                    "rationale": rationale_text,
                    "assessment_type": "ordinal_judgment_not_calibrated_probability",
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
                        "rules": rules,
                        "rationale": rationale_text,
                    },
                ))
            else:
                missing_rationale = (
                    "Likelihood remained unassessed because specialist threat-activity claims or exploitation evidence are conflicted."
                    if dimension == "likelihood" and (
                        threat_claim_conflict or bool(exploitation_evidence_ids and refuted_threat_claims)
                    )
                    else (
                        f"{dimension.capitalize()} is unassessed because no valid "
                        "evidence-backed rule input was available."
                    )
                )
                resolved[dimension] = {
                    "status": "unassessed",
                    "rating": None,
                    "label": None,
                    "evidence_ids": [],
                    "rationale": missing_rationale,
                    "assessment_type": "ordinal_judgment_not_calibrated_probability",
                }
                findings.append(AgentFinding(
                    finding_id=f"risk-{dimension}",
                    statement=(
                        f"{dimension.capitalize()} is unassessed because no "
                        "valid supported rating linked to eligible evidence "
                        "was available."
                    ),
                    status=FindingStatus.INSUFFICIENT_INFORMATION,
                    attributes={
                        "dimension": dimension,
                        "rating": None,
                        "rationale": missing_rationale,
                    },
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
        priority = (
            effective_policy.risk.priority_for(risk_index)
            if risk_index is not None
            else "unassessed"
        )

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

        assessed_dimensions = [
            dimension for dimension in _DIMENSIONS
            if resolved[dimension]["status"] == "assessed"
        ]
        missing_dimensions = [
            dimension for dimension in _DIMENSIONS
            if resolved[dimension]["status"] == "unassessed"
        ]
        conflicted_dimensions = [
            dimension for dimension in _DIMENSIONS
            if resolved[dimension]["status"] == "conflicted"
        ]
        if risk_index is not None:
            overall_rationale = (
                f"Ordinal risk index {risk_index}/125 ({priority}) derived from all three "
                "evidence-backed dimensions; not a calibrated probability or response command."
            )
        elif conflicted_dimensions:
            overall_rationale = (
                "Risk index and priority remained unassessed because supporting evidence is "
                f"conflicted for: {', '.join(conflicted_dimensions)}."
            )
        else:
            overall_rationale = (
                "Risk index and priority remained unassessed because missing dimensions remain: "
                f"{', '.join(missing_dimensions)}."
            )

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
                    "assessed_dimensions": assessed_dimensions,
                    "missing_dimensions": missing_dimensions,
                    "conflicted_dimensions": conflicted_dimensions,
                    "risk_index": risk_index,
                    "risk_index_method": "severity * likelihood * impact",
                    "priority": priority,
                    "priority_bands": effective_policy.risk.priority_band_ranges(),
                    "policy": effective_policy.provenance_dict(),
                    "policy_excluded_evidence_ids": policy_excluded_evidence_ids,
                    "risk_index_interpretation": (
                        "uncalibrated_ordinal_index"
                    ),
                    "rationale": overall_rationale,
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
