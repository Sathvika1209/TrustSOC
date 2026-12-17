"""Unit tests for TrustSOC Phase 5A organization policy models, validation, and conflicts."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from decision.contracts import EvidenceKind
from policy import (
    DEFAULT_HIGH_IMPACT_ACTIONS,
    DEFAULT_ORG_ID,
    DEFAULT_POLICY_ID,
    DEFAULT_PRIORITY_BANDS_SPEC,
    DEFAULT_REVIEW_DUE_HOURS,
    DEFAULT_REVIEW_EXPIRING_NOTICE_HOURS,
    DEFAULT_REVIEW_EXPIRY_HOURS,
    SCHEMA_VERSION,
    ChallengeRequirements,
    EvidenceRequirements,
    HumanReviewConfiguration,
    OrganizationPolicy,
    PolicyConflictError,
    PolicyStatus,
    PolicyValidationError,
    PriorityBand,
    RetentionConfiguration,
    RiskConfiguration,
    ThreatIntelConfiguration,
    ThreatIntelSourceId,
    ThreatIntelSourcePolicy,
    build_default_policy,
    canonical_policy_json,
    detect_policy_conflicts,
    evaluate_policy,
    require_valid_policy,
    validate_policy,
    validate_policy_payload,
)


def _ts(hour: int = 12) -> datetime:
    return datetime(2026, 5, 1, hour, 0, tzinfo=timezone.utc)


def _custom_policy(**overrides) -> OrganizationPolicy:
    base = dict(
        policy_id="org-acme-v2",
        organization_id="org-acme",
        version=2,
        status=PolicyStatus.ACTIVE,
        effective_from=_ts(10),
        created_at=_ts(9),
        created_by="secops-admin",
        supersedes_policy_version=1,
        schema_version=SCHEMA_VERSION,
        evidence=EvidenceRequirements(
            min_independent_sources=2,
            required_context_categories=("network_flow", "endpoint_telemetry"),
            require_sufficiency_evaluation=True,
            allowed_evidence_kinds=(
                EvidenceKind.OBSERVED.value,
                EvidenceKind.ANALYST_SUPPLIED.value,
            ),
            promote_candidate_findings=False,
        ),
        risk=RiskConfiguration(
            priority_bands=(
                PriorityBand(24, "low"),
                PriorityBand(59, "moderate"),
                PriorityBand(89, "high"),
                PriorityBand(125, "critical"),
            ),
            escalation_priorities=("high", "critical"),
        ),
        review=HumanReviewConfiguration(
            high_impact_actions=("isolate_host", "disable_account"),
            mandatory_review_conditions=("low_confidence", "unresolved_material_challenges"),
            require_human_approval=True,
            due_hours=12,
            expiry_hours=48,
            expiring_notice_hours=12,
        ),
        challenges=ChallengeRequirements(
            enable_material_challenges=True,
            allow_approval_with_unresolved_material_challenges=False,
            min_resolution_evidence_items=2,
            min_independent_resolution_sources=2,
            allowed_resolution_evidence_kinds=(
                EvidenceKind.OBSERVED.value,
                EvidenceKind.ANALYST_SUPPLIED.value,
            ),
        ),
        threat_intel=ThreatIntelConfiguration(
            sources=(
                ThreatIntelSourcePolicy(
                    source_id=ThreatIntelSourceId.MITRE_ATTACK.value,
                    enabled=True,
                    treat_as_factual_evidence=False,
                ),
                ThreatIntelSourcePolicy(
                    source_id=ThreatIntelSourceId.NVD_CVE.value,
                    enabled=True,
                    treat_as_factual_evidence=False,
                ),
            )
        ),
        retention=RetentionConfiguration(
            decision_retention_days=180,
            audit_retention_days=365,
            audit_hold=False,
        ),
    )
    base.update(overrides)
    return OrganizationPolicy(**base)


class PolicyDomainModelTests(unittest.TestCase):
    def test_default_policy_preserves_existing_trustsoc_defaults(self) -> None:
        policy = build_default_policy()
        self.assertEqual(policy.organization_id, DEFAULT_ORG_ID)
        self.assertEqual(policy.policy_id, DEFAULT_POLICY_ID)
        self.assertEqual(policy.version, 1)
        self.assertEqual(policy.status, PolicyStatus.ACTIVE)

        self.assertEqual(
            tuple((b.upper_bound, b.priority) for b in policy.risk.priority_bands),
            DEFAULT_PRIORITY_BANDS_SPEC,
        )
        self.assertEqual(policy.review.high_impact_actions, DEFAULT_HIGH_IMPACT_ACTIONS)
        self.assertEqual(policy.review.due_hours, DEFAULT_REVIEW_DUE_HOURS)
        self.assertEqual(policy.review.expiry_hours, DEFAULT_REVIEW_EXPIRY_HOURS)
        self.assertEqual(
            policy.review.expiring_notice_hours, DEFAULT_REVIEW_EXPIRING_NOTICE_HOURS
        )
        self.assertTrue(policy.threat_intel.is_source_approved("mitre_attack"))
        self.assertFalse(policy.threat_intel.is_source_approved("nvd_cve"))
        self.assertTrue(all(not s.treat_as_factual_evidence for s in policy.threat_intel.sources))

        evaluation = evaluate_policy(policy)
        self.assertTrue(evaluation.valid)
        self.assertEqual(evaluation.validation.errors, ())
        self.assertEqual(evaluation.conflicts.conflicts, ())
        self.assertEqual(evaluation.conflicts.warnings, ())

    def test_custom_org_policy_roundtrip_and_evaluation(self) -> None:
        policy = _custom_policy()
        evaluation = evaluate_policy(policy)
        self.assertTrue(evaluation.valid)
        self.assertEqual(evaluation.validation.errors, ())
        self.assertEqual(evaluation.conflicts.conflicts, ())

        serialized = policy.to_dict()
        restored = OrganizationPolicy.from_dict(serialized)
        self.assertEqual(restored, policy)
        self.assertEqual(restored.content_hash, policy.content_hash)
        self.assertTrue(restored.verify_content_hash())

    def test_organization_isolation_and_identifier_validation(self) -> None:
        acme = _custom_policy(organization_id="org-acme")
        beta = _custom_policy(organization_id="org-beta", policy_id="org-beta-v2")

        acme.assert_belongs_to_organization("org-acme")
        with self.assertRaises(PermissionError):
            acme.assert_belongs_to_organization("org-beta")
        with self.assertRaises(PermissionError):
            beta.assert_belongs_to_organization("org-acme")

        bad_ids = replace(acme, organization_id="org acme!", policy_id="../bad-id").with_computed_hash()
        report = validate_policy(bad_ids)
        self.assertFalse(report.valid)
        codes = {issue.code for issue in report.errors}
        self.assertIn("INVALID_ORGANIZATION_ID", codes)
        self.assertIn("INVALID_POLICY_ID", codes)

        # Identical rule configuration across two organizations or two versions yields distinct hashes
        same_rules_beta = _custom_policy(organization_id="org-beta")
        self.assertNotEqual(acme.content_hash, same_rules_beta.content_hash)

        same_org_v3 = _custom_policy(organization_id="org-acme", version=3, supersedes_policy_version=2)
        self.assertNotEqual(acme.content_hash, same_org_v3.content_hash)

        # Copying and changing organization_id or version without updating hash invalidates digest
        copied_org_payload = acme.to_dict()
        copied_org_payload["organization_id"] = "org-beta"
        _, org_swap_report = validate_policy_payload(copied_org_payload, require_content_hash=True)
        self.assertFalse(org_swap_report.valid)
        self.assertIn("CONTENT_HASH_MISMATCH", {e.code for e in org_swap_report.errors})

        copied_ver_payload = acme.to_dict()
        copied_ver_payload["version"] = 99
        _, ver_swap_report = validate_policy_payload(copied_ver_payload, require_content_hash=True)
        self.assertFalse(ver_swap_report.valid)
        self.assertIn("CONTENT_HASH_MISMATCH", {e.code for e in ver_swap_report.errors})

    def test_immutability_enforced_across_all_policy_objects(self) -> None:
        policy = _custom_policy()
        with self.assertRaises(FrozenInstanceError):
            policy.version = 99  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            policy.evidence.min_independent_sources = 10  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            policy.challenges.enable_material_challenges = False  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            policy.risk.priority_bands[0].upper_bound = 50  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            policy.review.due_hours = 1  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            policy.threat_intel.sources[0].enabled = False  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            policy.retention.audit_hold = True  # type: ignore[misc]

        for seq in (
            policy.evidence.required_context_categories,
            policy.evidence.allowed_evidence_kinds,
            policy.risk.priority_bands,
            policy.risk.escalation_priorities,
            policy.review.high_impact_actions,
            policy.review.mandatory_review_conditions,
            policy.challenges.allowed_resolution_evidence_kinds,
            policy.threat_intel.sources,
        ):
            self.assertIsInstance(seq, tuple)
            with self.assertRaises(AttributeError):
                seq.append("mutated")  # type: ignore[attr-defined]

    def test_deterministic_hashing_and_tamper_detection(self) -> None:
        policy = _custom_policy()
        as_dict = policy.to_dict()

        # Permute top-level and nested key order cleanly
        reordered = {
            "retention": dict(reversed(list(as_dict["retention"].items()))),
            "threat_intel": as_dict["threat_intel"],
            "challenges": dict(reversed(list(as_dict["challenges"].items()))),
            "review": dict(reversed(list(as_dict["review"].items()))),
            "risk": dict(reversed(list(as_dict["risk"].items()))),
            "evidence": dict(reversed(list(as_dict["evidence"].items()))),
            "created_by": as_dict["created_by"],
            "created_at": as_dict["created_at"],
            "effective_from": as_dict["effective_from"],
            "status": as_dict["status"],
            "version": as_dict["version"],
            "organization_id": as_dict["organization_id"],
            "policy_id": as_dict["policy_id"],
            "schema_version": as_dict["schema_version"],
            "supersedes_policy_version": as_dict["supersedes_policy_version"],
            "content_hash": "completely-different-sentinel",
        }
        reloaded, report = validate_policy_payload(reordered, require_content_hash=True)
        self.assertIsNotNone(reloaded)
        self.assertFalse(report.valid)
        self.assertIn("CONTENT_HASH_MISMATCH", {e.code for e in report.errors})

        # Same hash when content_hash omitted or recomputed after key permutation
        reordered_no_hash = {k: v for k, v in reordered.items() if k != "content_hash"}
        rebuilt = OrganizationPolicy.from_dict(reordered_no_hash)
        self.assertEqual(rebuilt.content_hash, policy.content_hash)
        self.assertEqual(
            canonical_policy_json(rebuilt.hashable_dict()),
            canonical_policy_json(policy.hashable_dict()),
        )

        # Missing content_hash flagged when require_content_hash=True
        _, missing_hash_report = validate_policy_payload(
            reordered_no_hash, require_content_hash=True
        )
        self.assertFalse(missing_hash_report.valid)
        self.assertIn("MISSING_CONTENT_HASH", {e.code for e in missing_hash_report.errors})

        # Mutating an underlying field invalidates stored hash
        tampered = OrganizationPolicy(
            **{
                **{
                    k: getattr(policy, k)
                    for k in (
                        "policy_id",
                        "organization_id",
                        "version",
                        "status",
                        "effective_from",
                        "created_at",
                        "created_by",
                        "supersedes_policy_version",
                        "schema_version",
                        "evidence",
                        "risk",
                        "review",
                        "challenges",
                        "threat_intel",
                    )
                },
                "retention": RetentionConfiguration(decision_retention_days=90, audit_retention_days=365),
                "content_hash": policy.content_hash,
            }
        )
        self.assertFalse(tampered.verify_content_hash())
        self.assertIn("CONTENT_HASH_MISMATCH", {e.code for e in validate_policy(tampered).errors})

        # Equivalent UTC instants expressed with non-UTC offsets normalize to the exact same hash
        offset_payload = policy.to_dict()
        offset_payload["effective_from"] = "2026-05-01T12:00:00+02:00"
        offset_payload["created_at"] = "2026-05-01T11:00:00+02:00"
        offset_payload.pop("content_hash")
        offset_policy, offset_report = validate_policy_payload(offset_payload)
        self.assertTrue(offset_report.valid)
        self.assertIsNotNone(offset_policy)
        assert offset_policy is not None
        self.assertEqual(offset_policy.content_hash, policy.content_hash)


class PolicyValidationInvariantTests(unittest.TestCase):
    def test_cannot_weaken_evidence_or_challenge_invariants(self) -> None:
        weak_cases = [
            (
                "DISALLOWED_FACTUAL_EVIDENCE_KIND",
                replace(
                    _custom_policy(),
                    evidence=EvidenceRequirements(
                        allowed_evidence_kinds=("observed", "inferred")
                    ),
                ).with_computed_hash(),
            ),
            (
                "DISALLOWED_FACTUAL_EVIDENCE_KIND",
                replace(
                    _custom_policy(),
                    evidence=EvidenceRequirements(
                        allowed_evidence_kinds=("observed", "retrieved_reference")
                    ),
                ).with_computed_hash(),
            ),
            (
                "CANDIDATE_PROMOTION_FORBIDDEN",
                replace(
                    _custom_policy(),
                    evidence=EvidenceRequirements(promote_candidate_findings=True),
                ).with_computed_hash(),
            ),
            (
                "SUFFICIENCY_EVALUATION_DISABLED",
                replace(
                    _custom_policy(),
                    evidence=EvidenceRequirements(require_sufficiency_evaluation=False),
                ).with_computed_hash(),
            ),
            (
                "MATERIAL_CHALLENGES_DISABLED",
                replace(
                    _custom_policy(),
                    challenges=ChallengeRequirements(enable_material_challenges=False),
                ).with_computed_hash(),
            ),
            (
                "UNRESOLVED_CHALLENGE_APPROVAL_FORBIDDEN",
                replace(
                    _custom_policy(),
                    challenges=ChallengeRequirements(
                        allow_approval_with_unresolved_material_challenges=True
                    ),
                ).with_computed_hash(),
            ),
            (
                "DISALLOWED_RESOLUTION_EVIDENCE_KIND",
                replace(
                    _custom_policy(),
                    challenges=ChallengeRequirements(
                        allowed_resolution_evidence_kinds=("analyst_supplied", "inferred")
                    ),
                ).with_computed_hash(),
            ),
            (
                "DISALLOWED_RESOLUTION_EVIDENCE_KIND",
                replace(
                    _custom_policy(),
                    challenges=ChallengeRequirements(
                        allowed_resolution_evidence_kinds=("observed", "retrieved_reference")
                    ),
                ).with_computed_hash(),
            ),
            (
                "THREAT_INTEL_AS_FACTUAL_FORBIDDEN",
                replace(
                    _custom_policy(),
                    threat_intel=ThreatIntelConfiguration(
                        sources=(
                            ThreatIntelSourcePolicy(
                                source_id="mitre_attack",
                                enabled=True,
                                treat_as_factual_evidence=True,
                            ),
                        )
                    ),
                ).with_computed_hash(),
            ),
        ]

        for expected_code, broken_policy in weak_cases:
            with self.subTest(expected_code=expected_code):
                report = validate_policy(broken_policy)
                self.assertFalse(report.valid)
                self.assertIn(expected_code, {e.code for e in report.errors})
                with self.assertRaises(PolicyValidationError):
                    require_valid_policy(broken_policy)

                # Same enforcement via serialized JSON/dict payload deserialization
                payload = broken_policy.to_dict()
                parsed_policy, payload_report = validate_policy_payload(
                    payload, require_content_hash=True
                )
                self.assertIsNotNone(parsed_policy)
                self.assertFalse(payload_report.valid)
                self.assertIn(expected_code, {e.code for e in payload_report.errors})
                with self.assertRaises(PolicyValidationError):
                    require_valid_policy(payload, require_content_hash=True)

    def test_invalid_risk_thresholds_and_priority_bands(self) -> None:
        bad_range = replace(
            _custom_policy(),
            risk=RiskConfiguration(
                priority_bands=(PriorityBand(0, "low"), PriorityBand(130, "critical")),
                escalation_priorities=("critical",),
            ),
        ).with_computed_hash()
        codes = {e.code for e in validate_policy(bad_range).errors}
        self.assertIn("PRIORITY_BAND_OUT_OF_RANGE", codes)
        self.assertIn("INCOMPLETE_RISK_INDEX_COVERAGE", codes)

        bad_order = replace(
            _custom_policy(),
            risk=RiskConfiguration(
                priority_bands=(
                    PriorityBand(40, "low"),
                    PriorityBand(40, "moderate"),
                    PriorityBand(100, "high"),
                ),
                escalation_priorities=("missing_tier",),
            ),
        ).with_computed_hash()
        order_codes = {e.code for e in validate_policy(bad_order).errors}
        self.assertIn("NON_ASCENDING_PRIORITY_BANDS", order_codes)
        self.assertIn("INCOMPLETE_RISK_INDEX_COVERAGE", order_codes)
        self.assertIn("UNKNOWN_ESCALATION_PRIORITY", order_codes)

        empty_bands = replace(
            _custom_policy(),
            risk=RiskConfiguration(priority_bands=(), escalation_priorities=("high",)),
        ).with_computed_hash()
        self.assertIn("EMPTY_PRIORITY_BANDS", {e.code for e in validate_policy(empty_bands).errors})

    def test_invalid_sla_version_context_and_ti_sources(self) -> None:
        bad = replace(
            _custom_policy(),
            version=0,
            supersedes_policy_version=2,
            schema_version=99,
            evidence=EvidenceRequirements(
                min_independent_sources=0,
                required_context_categories=("network_flow", "unknown_category"),
            ),
            review=HumanReviewConfiguration(
                due_hours=0,
                expiry_hours=0,
                expiring_notice_hours=0,
            ),
            challenges=ChallengeRequirements(
                min_resolution_evidence_items=0,
                min_independent_resolution_sources=0,
            ),
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy(source_id="custom_untrusted_feed", enabled=True),
                    ThreatIntelSourcePolicy(source_id="mitre_attack", enabled=True),
                    ThreatIntelSourcePolicy(source_id="mitre_attack", enabled=False),
                )
            ),
            retention=RetentionConfiguration(
                decision_retention_days=0,
                audit_retention_days=0,
            ),
        ).with_computed_hash()

        codes = {e.code for e in validate_policy(bad).errors}
        for expected in (
            "INVALID_POLICY_VERSION",
            "INVALID_SUPERCEDED_VERSION",
            "UNSUPPORTED_SCHEMA_VERSION",
            "INVALID_MIN_INDEPENDENT_SOURCES",
            "UNSUPPORTED_CONTEXT_CATEGORY",
            "INVALID_REVIEW_DUE_HOURS",
            "INVALID_REVIEW_EXPIRY_HOURS",
            "INVALID_REVIEW_EXPIRING_NOTICE_HOURS",
            "INVALID_REVIEW_SLA_ORDER",
            "INVALID_REVIEW_EXPIRING_NOTICE",
            "INVALID_MIN_RESOLUTION_EVIDENCE_ITEMS",
            "INVALID_MIN_RESOLUTION_SOURCES",
            "UNKNOWN_THREAT_INTEL_SOURCE",
            "DUPLICATE_THREAT_INTEL_SOURCE",
            "INVALID_DECISION_RETENTION_DAYS",
            "INVALID_AUDIT_RETENTION_DAYS",
        ):
            self.assertIn(expected, codes)

    def test_validate_policy_payload_rejects_malformed_types_and_naive_timestamps(self) -> None:
        _, missing_report = validate_policy_payload({"policy_id": "p1"})
        self.assertFalse(missing_report.valid)
        self.assertIn("MISSING_REQUIRED_FIELD", {e.code for e in missing_report.errors})

        naive_payload = _custom_policy().to_dict()
        naive_payload["created_at"] = "2026-05-01T09:00:00"
        _, naive_report = validate_policy_payload(naive_payload)
        self.assertFalse(naive_report.valid)
        self.assertIn("INVALID_POLICY_PAYLOAD", {e.code for e in naive_report.errors})

        bool_int_payload = _custom_policy().to_dict()
        bool_int_payload["evidence"]["min_independent_sources"] = True
        _, bool_report = validate_policy_payload(bool_int_payload)
        self.assertFalse(bool_report.valid)
        self.assertIn("INVALID_POLICY_PAYLOAD", {e.code for e in bool_report.errors})


class PolicyConflictEngineTests(unittest.TestCase):
    def test_detects_all_semantic_conflicts_and_warnings(self) -> None:
        conflicted = replace(
            build_default_policy(status=PolicyStatus.DRAFT),
            evidence=EvidenceRequirements(
                min_independent_sources=3,
                required_context_categories=("network_flow",),
                require_sufficiency_evaluation=False,
            ),
            risk=RiskConfiguration(
                priority_bands=(
                    PriorityBand(50, "low"),
                    PriorityBand(50, "low"),
                    PriorityBand(90, "high"),
                ),
                escalation_priorities=("critical",),
            ),
            review=HumanReviewConfiguration(
                high_impact_actions=("isolate_host",),
                mandatory_review_conditions=(),
                require_human_approval=False,
                due_hours=48,
                expiry_hours=24,
                expiring_notice_hours=24,
            ),
            challenges=ChallengeRequirements(
                min_resolution_evidence_items=1,
                min_independent_resolution_sources=3,
            ),
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy(source_id="mitre_attack", enabled=False),
                    ThreatIntelSourcePolicy(source_id="mitre_attack", enabled=True),
                )
            ),
            retention=RetentionConfiguration(
                decision_retention_days=180,
                audit_retention_days=90,
                audit_hold=True,
            ),
        ).with_computed_hash()

        report = detect_policy_conflicts(conflicted)
        self.assertTrue(report.has_conflicts)
        conflict_codes = {c.code for c in report.conflicts}
        warning_codes = {w.code for w in report.warnings}

        for expected_conflict in (
            "REVIEW_EXPIRY_NOT_AFTER_DUE",
            "EXPIRING_NOTICE_EXCEEDS_EXPIRY",
            "HIGH_IMPACT_ACTIONS_WITHOUT_APPROVAL",
            "REQUIRED_CONTEXT_WITHOUT_SUFFICIENCY",
            "CHALLENGE_SOURCES_EXCEED_ITEMS",
            "RETENTION_AUDIT_SHORTER_THAN_DECISION",
            "CONFLICTING_THREAT_INTEL_SOURCES",
            "OVERLAPPING_OR_UNORDERED_PRIORITY_BANDS",
            "DUPLICATE_PRIORITY_BAND_LABEL",
            "INCOMPLETE_PRIORITY_BAND_COVERAGE",
            "ESCALATION_PRIORITY_UNDEFINED",
        ):
            self.assertIn(expected_conflict, conflict_codes)

        for expected_warning in (
            "SHORT_RETENTION_UNDER_AUDIT_HOLD",
            "INACTIVE_DEFAULT_ORG_POLICY",
            "STRICT_INDEPENDENT_SOURCE_THRESHOLD",
        ):
            self.assertIn(expected_warning, warning_codes)

        # Also verify evaluate_policy surfaces both validation errors and conflicts without masking either
        evaluation = evaluate_policy(conflicted)
        self.assertFalse(evaluation.valid)
        self.assertFalse(evaluation.validation.valid)
        self.assertTrue(evaluation.conflicts.has_conflicts)
        self.assertIn("SUFFICIENCY_EVALUATION_DISABLED", {e.code for e in evaluation.validation.errors})

        # Verify conflict detection still runs cleanly on deserialized payloads
        deserialized, payload_report = validate_policy_payload(conflicted.to_dict(), require_content_hash=True)
        assert deserialized is not None
        self.assertFalse(payload_report.valid)
        self.assertTrue(detect_policy_conflicts(deserialized).has_conflicts)

        # Verify conflict error wrapper
        err = PolicyConflictError(report.conflicts)
        self.assertIn("REVIEW_EXPIRY_NOT_AFTER_DUE", str(err))

    def test_warnings_do_not_invalidate_otherwise_valid_policy(self) -> None:
        warned_policy = replace(
            _custom_policy(),
            evidence=EvidenceRequirements(min_independent_sources=3),
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy(source_id="mitre_attack", enabled=False),
                    ThreatIntelSourcePolicy(source_id="nvd_cve", enabled=False),
                )
            ),
            retention=RetentionConfiguration(
                decision_retention_days=180,
                audit_retention_days=365,
                audit_hold=True,
            ),
        ).with_computed_hash()

        evaluation = evaluate_policy(warned_policy)
        self.assertTrue(evaluation.valid)
        self.assertTrue(evaluation.validation.valid)
        self.assertFalse(evaluation.conflicts.has_conflicts)
        warning_codes = {w.code for w in evaluation.conflicts.warnings}
        self.assertIn("ALL_THREAT_INTEL_SOURCES_DISABLED", warning_codes)
        self.assertIn("SHORT_RETENTION_UNDER_AUDIT_HOLD", warning_codes)
        self.assertIn("STRICT_INDEPENDENT_SOURCE_THRESHOLD", warning_codes)

    def test_approval_required_with_no_triggers_and_all_sources_disabled(self) -> None:
        policy = replace(
            _custom_policy(),
            risk=RiskConfiguration(
                priority_bands=(PriorityBand(125, "critical"),),
                escalation_priorities=(),
            ),
            review=HumanReviewConfiguration(
                high_impact_actions=(),
                mandatory_review_conditions=(),
                require_human_approval=True,
                due_hours=12,
                expiry_hours=48,
                expiring_notice_hours=12,
            ),
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy(source_id="mitre_attack", enabled=False),
                    ThreatIntelSourcePolicy(source_id="nvd_cve", enabled=False),
                )
            ),
        ).with_computed_hash()

        report = detect_policy_conflicts(policy)
        self.assertTrue(report.has_conflicts)
        self.assertIn("APPROVAL_REQUIRED_WITH_NO_TRIGGERS", {c.code for c in report.conflicts})
        self.assertIn("ALL_THREAT_INTEL_SOURCES_DISABLED", {w.code for w in report.warnings})
        self.assertIn("EMPTY_ESCALATION_PRIORITIES", {w.code for w in report.warnings})


if __name__ == "__main__":
    unittest.main()
