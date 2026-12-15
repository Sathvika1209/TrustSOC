"""Standalone, evidence-preserving Context Analysis Agent."""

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

_CONTEXT_CATEGORIES = (
    "network_flow",
    "endpoint",
    "identity",
    "asset",
    "software",
    "vulnerability",
    "security_event_context",
)
_CATEGORY_LABELS = {
    "network_flow": "network-flow",
    "endpoint": "endpoint",
    "identity": "identity",
    "asset": "asset",
    "software": "software",
    "vulnerability": "vulnerability",
    "security_event_context": "security-event",
    "unclassified_context": "unclassified",
}
_SOURCE_GAP_NAMES = {
    "network_flow": "network_flow",
    "endpoint": "endpoint_telemetry",
    "identity": "identity_telemetry",
    "asset": "asset context",
    "software": "software context",
    "vulnerability": "vulnerability context",
    "security_event_context": "security_event_context",
}
_SOURCE_CATEGORY_MAP = {
    "network_flow": ("network_flow",),
    "endpoint_telemetry": ("endpoint",),
    "identity_telemetry": ("identity",),
    "asset_and_vulnerability_context": (
        "asset",
        "software",
        "vulnerability",
    ),
    "security_event_context": ("security_event_context",),
}
def _unique(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _category_for(evidence: EvidenceItem) -> str | None:
    source_category = evidence.provenance.get("category")
    if source_category == "network_flow":
        return "network_flow"
    if source_category == "endpoint_telemetry":
        return "endpoint"
    if source_category == "identity_telemetry":
        return "identity"
    if source_category == "security_event_context":
        return "security_event_context"
    if source_category == "asset_and_vulnerability_context":
        field_path = evidence.provenance.get("field_path")
        if not isinstance(field_path, str):
            return "unclassified_context"
        roots = set(field_path.split("."))
        if roots & {"asset"}:
            return "asset"
        if roots & {"software", "software_version"}:
            return "software"
        if roots & {"cve_id", "affected_product"}:
            return "vulnerability"
        return "unclassified_context"
    return None


class ContextAnalysisAgent:
    """Summarize supplied context without deriving unsupported environment facts."""

    agent_id = "context_analysis"
    agent_version = AGENT_VERSION

    def analyze(
        self,
        context: InvestigationContext,
        reports: Sequence[AgentReport] = (),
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

        evidence_by_id: dict[str, EvidenceItem] = {}
        conflicts = list(context.conflicts)
        limitations = list(context.limitations)
        missing_information = list(context.missing_information)
        context_evidence_map = {
            item.evidence_id: self._preserve_evidence(
                item, "context", evidence_by_id, conflicts
            )
            for item in context.evidence
        }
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
        ineligible_by_category: dict[str, list[str]] = {}
        for evidence_id, item in evidence_by_id.items():
            if item.kind not in {
                EvidenceKind.OBSERVED,
                EvidenceKind.ANALYST_SUPPLIED,
            }:
                continue
            issue = evidence_support_issue(item)
            if issue is None:
                continue
            ineligible_evidence_ids.add(evidence_id)
            category = _category_for(item)
            if category is not None:
                ineligible_by_category.setdefault(category, []).append(
                    evidence_id
                )
            limitations.append(
                f"Evidence {evidence_id!r} was preserved but excluded from "
                f"factual context because its declared kind conflicts with "
                f"or is not confirmed by provenance ({issue['code']})."
            )

        grouped: dict[str, dict[str, list[str]]] = {
            category: {
                kind.value: [] for kind in EvidenceKind
            }
            for category in (*_CONTEXT_CATEGORIES, "unclassified_context")
        }
        item_by_output_id = evidence_by_id
        for original_id, output_id in context_evidence_map.items():
            item = item_by_output_id[output_id]
            self._add_to_group(
                grouped, item, output_id, ineligible_evidence_ids
            )
        for report, evidence_map in zip(reports, report_evidence_maps):
            for item in report.evidence:
                self._add_to_group(
                    grouped,
                    item,
                    evidence_map[item.evidence_id],
                    ineligible_evidence_ids,
                )

        availability = self._provenance_availability(context.provenance)
        unclassified_prov = context.provenance.get("unclassified_context")
        if isinstance(unclassified_prov, Mapping):
            unclassified_avail = unclassified_prov.get("availability")
            if isinstance(unclassified_avail, str):
                availability["unclassified_context"] = unclassified_avail
        categories_to_evaluate = list(_CONTEXT_CATEGORIES)
        if (
            any(grouped["unclassified_context"].values())
            or ineligible_by_category.get("unclassified_context")
            or availability.get("unclassified_context") in {
                "unavailable",
                "not_supplied",
            }
        ):
            categories_to_evaluate.append("unclassified_context")

        findings: list[AgentFinding] = []
        category_details: dict[str, dict[str, Any]] = {}
        any_context_evidence = False

        for category in categories_to_evaluate:
            item_groups = grouped[category]
            observed_ids = item_groups[EvidenceKind.OBSERVED.value]
            analyst_ids = item_groups[EvidenceKind.ANALYST_SUPPLIED.value]
            inferred_ids = item_groups[EvidenceKind.INFERRED.value]
            reference_ids = item_groups[EvidenceKind.RETRIEVED_REFERENCE.value]
            factual_ids = _unique((*observed_ids, *analyst_ids))
            all_ids = _unique((
                *factual_ids,
                *inferred_ids,
                *reference_ids,
            ))
            any_context_evidence = any_context_evidence or bool(all_ids)
            detail = {
                "observed_evidence_ids": list(_unique(observed_ids)),
                "analyst_supplied_evidence_ids": list(_unique(analyst_ids)),
                "inferred_evidence_ids": list(_unique(inferred_ids)),
                "retrieved_reference_ids": list(_unique(reference_ids)),
                "ineligible_evidence_ids": list(_unique(
                    ineligible_by_category.get(category, ())
                )),
                "evidence_ids": list(all_ids),
                "availability": availability.get(category),
            }

            if factual_ids:
                kinds = []
                if observed_ids:
                    kinds.append("observed")
                if analyst_ids:
                    kinds.append("analyst_supplied")
                label = _CATEGORY_LABELS[category]
                findings.append(AgentFinding(
                    finding_id=f"context-{category}",
                    statement=(
                        f"Source-backed {label} context is available from "
                        f"{' and '.join(kinds)} evidence; this summarizes "
                        "supplied context and does not infer missing "
                        "environment details."
                    ),
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=factual_ids,
                    attributes={
                        "context_category": category,
                        "evidence_kinds": kinds,
                        "field_paths": self._field_paths(
                            factual_ids, evidence_by_id
                        ),
                    },
                ))
                detail["state"] = "available"
            elif inferred_ids:
                missing_information.append(_SOURCE_GAP_NAMES.get(
                    category, "verified context"
                ))
                label = _CATEGORY_LABELS[category]
                findings.append(AgentFinding(
                    finding_id=f"context-{category}-inferred",
                    statement=(
                        f"Inferred {label} context is available but remains "
                        "unverified; it is not treated as an observation."
                    ),
                    status=FindingStatus.INSUFFICIENT_INFORMATION,
                    evidence_ids=_unique(inferred_ids),
                    attributes={
                        "context_category": category,
                        "evidence_kind": EvidenceKind.INFERRED.value,
                    },
                ))
                detail["state"] = "inferred_only"
            else:
                category_availability = availability.get(category)
                gap_name = _SOURCE_GAP_NAMES.get(
                    category, "unclassified context"
                )
                missing_information.append(gap_name)
                category_ineligible_ids = detail["ineligible_evidence_ids"]
                if category_ineligible_ids:
                    detail["state"] = "evidence_excluded"
                    statement = (
                        f"Supplied {category} evidence was excluded because "
                        "its declared kind was not confirmed by provenance; "
                        "the context remains unassessed."
                    )
                elif category_availability in {
                    "unavailable",
                    "not_supplied",
                }:
                    detail["state"] = category_availability
                    statement = (
                        f"No {category} evidence was supplied; provenance "
                        f"marks it {category_availability}. This is a data "
                        "gap, not evidence that the context is absent."
                    )
                else:
                    detail["state"] = "no_evidence"
                    statement = (
                        f"No {category} evidence was supplied and its "
                        "availability is not established."
                    )
                findings.append(AgentFinding(
                    finding_id=f"context-{category}-gap",
                    statement=statement,
                    status=FindingStatus.INSUFFICIENT_INFORMATION,
                    attributes={
                        "context_category": category,
                        "availability": category_availability,
                        "retrieved_reference_ids": list(
                            _unique(reference_ids)
                        ),
                    },
                ))

            if inferred_ids:
                limitations.append(
                    f"Inferred {category} evidence was retained as uncertain "
                    "context and not presented as observed."
                )
            category_details[category] = detail

        for source_category, details in context.provenance.items():
            if not isinstance(details, Mapping):
                continue
            category_names = _SOURCE_CATEGORY_MAP.get(source_category)
            if category_names is None:
                continue
            category_availability = details.get("availability")
            if not isinstance(category_availability, str) or (
                category_availability not in {"unavailable", "not_supplied"}
            ):
                continue
            missing_information.append(source_category)
            limitations.append(
                f"Provenance declares {source_category} "
                f"{category_availability}; no negative finding was inferred."
            )
            for category in category_names:
                category_details[category]["provenance_availability"] = (
                    category_availability
                )

        unknown_evidence = [
            item.evidence_id for item in evidence_by_id.values()
            if (
                item.kind is not EvidenceKind.RETRIEVED_REFERENCE
                and _category_for(item) is None
            )
        ]
        if unknown_evidence:
            limitations.append(
                "Some evidence lacked a recognized context category and was "
                "preserved without assigning it to an environmental fact."
            )
        if any(
            evidence.kind is EvidenceKind.RETRIEVED_REFERENCE
            for evidence in evidence_by_id.values()
        ):
            limitations.append(
                "Retrieved references, including MITRE ATT&CK candidates, "
                "were preserved but not used as environmental context facts."
            )
        if "unclassified_context" in category_details and any(
            grouped["unclassified_context"][kind.value]
            for kind in EvidenceKind
        ):
            limitations.append(
                "Asset/software/vulnerability evidence without a recognized "
                "field path was kept unclassified."
            )

        self._append_contextual_threat_claim(
            findings=findings,
            reports=reports,
            report_evidence_maps=report_evidence_maps,
            evidence_by_id=evidence_by_id,
            ineligible_evidence_ids=ineligible_evidence_ids,
            category_details=category_details,
            conflicts=conflicts,
        )

        missing_information = list(_unique(missing_information))
        conflicts = list(_unique(conflicts))
        limitations = list(_unique(limitations))
        if all(
            category_details[category]["state"] == "available"
            for category in _CONTEXT_CATEGORIES
        ):
            status = ReportStatus.COMPLETED
        elif any_context_evidence:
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
            missing_information=tuple(missing_information),
            conflicts=tuple(conflicts),
            limitations=tuple(limitations),
            metadata={
                "context_categories": category_details,
                "context_provenance": dict(context.provenance),
                "upstream_reports": [
                    {
                        "agent_id": report.agent_id,
                        "status": report.status.value,
                    }
                    for report in reports
                ],
            },
        )

    @staticmethod
    def _add_to_group(
        grouped: dict[str, dict[str, list[str]]],
        evidence: EvidenceItem,
        evidence_id: str,
        ineligible_evidence_ids: set[str],
    ) -> None:
        if evidence_id in ineligible_evidence_ids:
            return
        if evidence.kind is EvidenceKind.RETRIEVED_REFERENCE:
            return
        category = _category_for(evidence)
        if category is None:
            return
        if category not in grouped:
            category = "unclassified_context"
        grouped[category][evidence.kind.value].append(evidence_id)

    @staticmethod
    def _field_paths(
        evidence_ids: Sequence[str],
        evidence_by_id: Mapping[str, EvidenceItem],
    ) -> list[str]:
        paths = []
        for evidence_id in evidence_ids:
            value = evidence_by_id[evidence_id].provenance.get("field_path")
            if isinstance(value, str) and value:
                paths.append(value)
        return list(_unique(paths))

    @staticmethod
    def _provenance_availability(
        provenance: Mapping[str, Any],
    ) -> dict[str, str]:
        result = {}
        for source_category, category_details in provenance.items():
            if not isinstance(category_details, Mapping):
                continue
            category_names = _SOURCE_CATEGORY_MAP.get(source_category, ())
            availability = category_details.get("availability")
            if not isinstance(availability, str):
                continue
            for category in category_names:
                result[category] = availability
        return result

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
        new_id = f"{original_id}::context-analysis-{owner}"
        suffix = 2
        while new_id in evidence_by_id:
            new_id = (
                f"{original_id}::context-analysis-{owner}-{suffix}"
            )
            suffix += 1
        provenance = dict(evidence.provenance)
        remappings = provenance.get("context_analysis_id_remappings", [])
        if not isinstance(remappings, list):
            remappings = [{"preserved_value": remappings}]
        remappings.append({
            "original_evidence_id": original_id,
            "remapped_evidence_id": new_id,
        })
        provenance["context_analysis_id_remappings"] = remappings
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
    def _append_contextual_threat_claim(
        *,
        findings: list[AgentFinding],
        reports: Sequence[AgentReport],
        report_evidence_maps: Sequence[Mapping[str, str]],
        evidence_by_id: Mapping[str, EvidenceItem],
        ineligible_evidence_ids: set[str],
        category_details: Mapping[str, Mapping[str, Any]],
        conflicts: Sequence[str],
    ) -> None:
        upstream_supported: list[tuple[AgentFinding, set[str]]] = []
        for report, evidence_map in zip(reports, report_evidence_maps):
            if report.status is ReportStatus.FAILED:
                continue
            for finding in report.findings:
                if (
                    finding.attributes.get("decision_target") == "threat_activity"
                    and finding.status is FindingStatus.SUPPORTED
                ):
                    source_ids = {
                        evidence_by_id[evidence_map[eid]].source_id
                        for eid in finding.evidence_ids
                        if eid in evidence_map
                        and evidence_map[eid] in evidence_by_id
                        and evidence_map[eid] not in ineligible_evidence_ids
                    }
                    if source_ids:
                        upstream_supported.append((finding, source_ids))

        benign_dispositions = {
            "false_positive",
            "benign",
            "authorized",
            "authorized_activity",
            "expected_maintenance",
        }
        str_fields = {
            "verdict", "disposition", "resolution",
            "assessment", "status", "classification", "conclusion",
        }
        bool_fields = {
            "allowlisted", "authorized", "authorized_activity",
            "false_positive", "benign",
        }
        contradiction_ids: list[str] = []
        for evidence_id, item in evidence_by_id.items():
            if (
                evidence_id in ineligible_evidence_ids
                or item.kind not in {EvidenceKind.OBSERVED, EvidenceKind.ANALYST_SUPPLIED}
            ):
                continue
            field_path = item.provenance.get("field_path") or ""
            leaf = str(field_path).split(".")[-1].casefold()
            val = item.value
            if (
                leaf in str_fields
                and isinstance(val, str)
                and val.strip().casefold() in benign_dispositions
            ) or (leaf in bool_fields and val is True):
                contradiction_ids.append(evidence_id)

        if contradiction_ids:
            if upstream_supported:
                claim_id = upstream_supported[0][0].attributes.get("claim_id") or "threat_activity:detection"
                findings.append(AgentFinding(
                    finding_id="context-threat-claim-refuted",
                    statement=(
                        "Observed or analyst-supplied contextual evidence explicitly "
                        "contradicts malicious threat activity for the primary detection claim."
                    ),
                    status=FindingStatus.REFUTED,
                    evidence_ids=_unique(tuple(contradiction_ids)),
                    attributes={
                        "decision_target": "threat_activity",
                        "claim_id": claim_id,
                        "claim_role": "contextual_refutation",
                    },
                ))
            return

        if not upstream_supported or conflicts:
            return

        upstream_finding, upstream_sources = upstream_supported[0]
        claim_id = upstream_finding.attributes.get("claim_id") or "threat_activity:detection"
        context_factual_ids: list[str] = []
        for cat in ("endpoint", "identity", "asset", "software", "vulnerability", "security_event_context"):
            detail = category_details.get(cat, {})
            context_factual_ids.extend(detail.get("observed_evidence_ids", ()))
            context_factual_ids.extend(detail.get("analyst_supplied_evidence_ids", ()))
        context_factual_ids = list(_unique(tuple(context_factual_ids)))
        if not context_factual_ids:
            return

        disjoint_ids = [
            eid for eid in context_factual_ids
            if evidence_by_id[eid].source_id not in upstream_sources
        ]
        if disjoint_ids:
            chosen_ids = tuple(disjoint_ids)
        else:
            has_endpoint_or_identity = bool(
                category_details.get("endpoint", {}).get("observed_evidence_ids")
                or category_details.get("endpoint", {}).get("analyst_supplied_evidence_ids")
                or category_details.get("identity", {}).get("observed_evidence_ids")
                or category_details.get("identity", {}).get("analyst_supplied_evidence_ids")
            )
            if not has_endpoint_or_identity:
                return
            chosen_ids = tuple(context_factual_ids)

        findings.append(AgentFinding(
            finding_id="context-threat-claim-corroborated",
            statement=upstream_finding.statement,
            status=FindingStatus.SUPPORTED,
            evidence_ids=chosen_ids,
            attributes={
                "decision_target": "threat_activity",
                "claim_id": claim_id,
                "claim_role": "contextual_corroboration",
                "independent_sources": bool(disjoint_ids),
            },
        ))
