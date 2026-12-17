"""Focused tests for TrustSOC Phase 5C policy persistence, loading, and enforcement."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _path in (str(ROOT), str(SCRIPTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def _import_threat_and_workflow():
    stubs = {}
    for name in ("numpy", "pandas", "faiss", "sentence_transformers"):
        if name in sys.modules:
            continue
        try:
            __import__(name)
        except ImportError:
            if name == "numpy":
                module = types.SimpleNamespace(bool_=bool, asarray=lambda v, dtype=None: v)
            elif name == "pandas":
                module = types.SimpleNamespace(isna=lambda _v: False)
            elif name == "sentence_transformers":
                module = types.SimpleNamespace(SentenceTransformer=object)
            else:
                module = types.ModuleType(name)
            stubs[name] = module
            sys.modules[name] = module
    try:
        import demo_threat_intel as demo_mod  # noqa: E402
        from agents import threat_intel as threat_intel_mod  # noqa: E402
        from agents.threat_intel import ThreatIntelAgent  # noqa: E402
        from scripts.run_trustsoc import (  # noqa: E402
            persist_workflow_decision,
            run_full_workflow,
        )
        return (
            demo_mod,
            threat_intel_mod,
            ThreatIntelAgent,
            persist_workflow_decision,
            run_full_workflow,
        )
    finally:
        for name in stubs:
            sys.modules.pop(name, None)


(
    demo_mod,
    threat_intel_mod,
    ThreatIntelAgent,
    persist_workflow_decision,
    run_full_workflow,
) = _import_threat_and_workflow()

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)
from feedback.models import (  # noqa: E402
    Action,
    AnalystFeedbackEvent,
    ChallengeResolution,
    ChallengeResolutionStatus,
    DecisionAuditRecord,
)
from feedback.reviews import ReviewService, ReviewState  # noqa: E402
from feedback.service import FeedbackService  # noqa: E402
from feedback.store import CURRENT_SCHEMA_VERSION, FeedbackStore  # noqa: E402
from policy import (  # noqa: E402
    DEFAULT_ORG_ID,
    ChallengeRequirements,
    EvidenceRequirements,
    HumanReviewConfiguration,
    OrganizationPolicy,
    PolicyAmbiguityError,
    PolicyConflictError,
    PolicyIntegrityError,
    PolicyLoadError,
    PolicyNotFoundError,
    PolicyStatus,
    PolicyValidationError,
    PriorityBand,
    RetentionConfiguration,
    RiskConfiguration,
    ThreatIntelConfiguration,
    ThreatIntelSourcePolicy,
    build_default_policy,
    extract_policy_snapshot_from_decision_report,
    load_effective_policy,
)


T0 = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(hours=1)
T2 = T0 + timedelta(hours=2)
T3 = T0 + timedelta(hours=3)


def _obs(
    evidence_id: str,
    *,
    category: str = "endpoint_telemetry",
    field_path: str = "process.command_line",
    value: object = "whoami.exe",
    source_id: str = "edr-sensor-1",
    kind: EvidenceKind = EvidenceKind.OBSERVED,
) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,
        value=value,
        source_id=source_id,
        source_name="Sensor",
        provenance={
            "category": category,
            "field_path": field_path,
            "source": {"status": kind.value, "value": source_id},
        },
        relevance="Phase 5C test telemetry.",
    )


def _custom_org_policy(
    *,
    organization_id: str = "org-acme",
    policy_id: str = "acme-policy",
    version: int = 1,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    effective_from: datetime = T0,
    supersedes_policy_version: int | None = None,
    evidence: EvidenceRequirements | None = None,
    risk: RiskConfiguration | None = None,
    review: HumanReviewConfiguration | None = None,
    challenges: ChallengeRequirements | None = None,
    threat_intel: ThreatIntelConfiguration | None = None,
) -> OrganizationPolicy:
    return OrganizationPolicy(
        policy_id=policy_id,
        organization_id=organization_id,
        version=version,
        status=status,
        effective_from=effective_from,
        created_at=T0,
        created_by="secops-admin",
        supersedes_policy_version=supersedes_policy_version,
        evidence=evidence or EvidenceRequirements(),
        risk=risk or RiskConfiguration(),
        review=review or HumanReviewConfiguration(),
        challenges=challenges or ChallengeRequirements(),
        threat_intel=threat_intel or ThreatIntelConfiguration(),
        retention=RetentionConfiguration(),
    )


class _StubThreatAgent:
    def __init__(self, *, capture_mitre=None):
        self.calls = []
        self.capture_mitre = capture_mitre

    def analyze_alert(self, alert, top_k=5, *, policy=None):
        self.calls.append(policy)
        mitre_enabled = True if policy is None else policy.threat_intel.is_source_approved("mitre_attack")
        cve_enabled = False if policy is None else policy.threat_intel.is_source_approved("nvd_cve")
        candidates = (
            [{"technique_id": "T1059", "technique_name": "Command and Scripting", "source": "MITRE ATT&CK", "retrieval_status": "candidate_retrieved"}]
            if mitre_enabled
            else []
        )
        if self.capture_mitre is not None and mitre_enabled:
            self.capture_mitre.append(alert.get("alert_id"))
        cve_candidates = (
            [{"cve_id": "CVE-2024-1001", "match_classification": "exact"}]
            if cve_enabled
            else []
        )
        return {
            "alert_id": alert.get("alert_id"),
            "agent": "Threat Intelligence Agent",
            "overall_assessment": "completed",
            "observed_telemetry": {"endpoint_telemetry": True, "security_event_context": True},
            "evidence_provenance": alert.get("evidence_provenance", {}),
            "missing_context": [],
            "mitre_candidates": candidates,
            "mitre_enrichment": {"status": "enabled" if mitre_enabled else "disabled_by_policy"},
            "cve_candidates": cve_candidates,
            "cve_enrichment": {"status": "matched" if cve_enabled else "disabled_by_policy", "corpus_suitable": cve_enabled, "blockers": []},
            "threat_claims": [
                {
                    "finding_id": "ti-claim-1",
                    "claim_id": "threat_activity:detection",
                    "status": "supported",
                    "statement": "Observed execution and detection signal.",
                    "evidence_ids": [ev_id for ev_id in ("ev-det", "ev-cmd") if any(
                        isinstance(v, dict) or True for v in (alert,)
                    )][:1],
                }
            ],
        }


class PolicyPersistenceAndLoaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "policies.sqlite3"
        self.store = FeedbackStore(self.db_path)
        self.store.create_organization("org-alpha", name="Alpha")
        self.store.create_organization("org-beta", name="Beta")

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def test_policy_persistence_immutability_isolation_and_timestamps(self) -> None:
        # Default org gets seeded v1 policy in v4 DB
        default_v1 = self.store.get_policy_version_for_org(DEFAULT_ORG_ID, 1)
        self.assertIsNotNone(default_v1)
        assert default_v1 is not None
        self.assertEqual(default_v1.content_hash, build_default_policy().content_hash)

        v1 = _custom_org_policy(organization_id="org-alpha", policy_id="alpha-pol", version=1, effective_from=T1)
        v2_draft = _custom_org_policy(
            organization_id="org-alpha",
            policy_id="alpha-pol",
            version=2,
            status=PolicyStatus.DRAFT,
            effective_from=T1,
            supersedes_policy_version=1,
        )
        v3_active = _custom_org_policy(
            organization_id="org-alpha",
            policy_id="alpha-pol",
            version=3,
            status=PolicyStatus.ACTIVE,
            effective_from=T3,
            supersedes_policy_version=1,
            review=HumanReviewConfiguration(due_hours=6, expiry_hours=18, expiring_notice_hours=3),
        )
        self.store.save_policy_for_org("org-alpha", v1)
        self.store.save_policy_for_org("org-alpha", v2_draft)
        self.store.save_policy_for_org("org-alpha", v3_active)

        # Duplicate version within same org blocked
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.store.save_policy_for_org("org-alpha", v1)

        # Same policy_id and version=1 allowed cleanly in org-beta
        beta_v1 = _custom_org_policy(organization_id="org-beta", policy_id="alpha-pol", version=1, effective_from=T0)
        self.store.save_policy_for_org("org-beta", beta_v1)
        self.assertEqual(self.store.get_policy_version_for_org("org-beta", 1).organization_id, "org-beta")
        self.assertIsNone(self.store.get_policy_version_for_org("org-beta", 3))

        # Cross-org save and cross-org supersedes rejected
        with self.assertRaises(PermissionError):
            self.store.save_policy_for_org("org-beta", v1)
        cross_supersede = _custom_org_policy(
            organization_id="org-beta", version=4, supersedes_policy_version=3
        )
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.store.save_policy_for_org("org-beta", cross_supersede)

        # Effective timestamp rules (draft v2 excluded, T0 before T1 missing, T2 -> v1, T3 -> v3)
        with self.assertRaises(PolicyNotFoundError):
            load_effective_policy(organization_id="org-alpha", store=self.store, effective_at=T0)
        loaded_t2 = load_effective_policy(organization_id="org-alpha", store=self.store, effective_at=T2)
        self.assertEqual(loaded_t2.version, 1)
        loaded_t3 = load_effective_policy(organization_id="org-alpha", store=self.store, effective_at=T3)
        self.assertEqual(loaded_t3.version, 3)

        # Ambiguous active policies on same timestamp without supersedes fail closed
        self.store.save_policy_for_org(
            "org-beta",
            _custom_org_policy(organization_id="org-beta", policy_id="beta-v2", version=2, effective_from=T0),
        )
        with self.assertRaises(PolicyAmbiguityError):
            load_effective_policy(organization_id="org-beta", store=self.store, effective_at=T1)

        # DB update trigger prevents modifying persisted policy rows
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._connection.execute(
                "UPDATE organization_policies SET status = 'archived' "
                "WHERE organization_id = 'org-alpha' AND version = 1"
            )

    def test_missing_suspended_invalid_and_tampered_policy_fail_safely(self) -> None:
        self.store.create_organization("org-empty", name="No Policies Yet")
        with self.assertRaises(PolicyNotFoundError):
            load_effective_policy(organization_id="org-empty", store=self.store, effective_at=T1)

        with self.assertRaises(PolicyNotFoundError):
            load_effective_policy(organization_id="org-unregistered", store=self.store, effective_at=T1)

        for bad_org in ("", "   ", "../bad"):
            with self.assertRaises(PolicyLoadError):
                load_effective_policy(organization_id=bad_org, store=self.store)

        self.store.update_organization("org-alpha", status="suspended")
        with self.assertRaisesRegex(PolicyLoadError, "suspended"):
            load_effective_policy(organization_id="org-alpha", store=self.store, effective_at=T1)

        # Direct SQL tamper of policy_json triggers PolicyIntegrityError on read
        self.store.save_policy_for_org(
            "org-beta",
            _custom_org_policy(organization_id="org-beta", version=1, effective_from=T0),
        )
        row = self.store._connection.execute(
            "SELECT * FROM organization_policies WHERE organization_id = 'org-beta' AND version = 1"
        ).fetchone()
        tampered_json = json.loads(row["policy_json"])
        tampered_json["retention"]["decision_retention_days"] = 9999
        self.store._connection.execute("DROP TRIGGER prevent_organization_policies_mutation")
        self.store._connection.execute(
            "UPDATE organization_policies SET policy_json = ? "
            "WHERE organization_id = 'org-beta' AND version = 1",
            (json.dumps(tampered_json),),
        )
        with self.assertRaises(PolicyIntegrityError):
            self.store.get_policy_version_for_org("org-beta", 1)

    def test_v3_database_migrates_to_v4_with_default_policy_and_preserved_data(self) -> None:
        v3_path = Path(self.tmpdir.name) / "v3-db.sqlite3"
        conn = sqlite3.connect(v3_path)
        conn.executescript("""
            CREATE TABLE organizations (
                organization_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE decision_audit (
                organization_id TEXT NOT NULL REFERENCES organizations(organization_id),
                decision_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, decision_id)
            );
            CREATE TABLE analysts (organization_id TEXT NOT NULL, analyst_id TEXT NOT NULL, role TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, analyst_id));
            CREATE TABLE feedback_events (organization_id TEXT NOT NULL, feedback_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, decision_id TEXT NOT NULL, event_json TEXT NOT NULL, event_hash TEXT NOT NULL, semantic_fingerprint TEXT NOT NULL, event_outcomes_json TEXT NOT NULL, supersedes_feedback_id TEXT, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, feedback_id));
            CREATE TABLE reliability_projection (organization_id TEXT NOT NULL, agent_id TEXT NOT NULL, eligible_event_count INTEGER NOT NULL, outcome_sum REAL NOT NULL, reliability_index REAL, tier TEXT NOT NULL, basis TEXT NOT NULL, policy_version TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (organization_id, agent_id));
            CREATE TABLE reliability_update_events (update_id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id TEXT NOT NULL, feedback_id TEXT NOT NULL, agent_id TEXT NOT NULL, previous_state_json TEXT, new_state_json TEXT NOT NULL, explanation TEXT NOT NULL, created_at TEXT NOT NULL, content_hash TEXT NOT NULL);
            CREATE TABLE review_records (organization_id TEXT NOT NULL, decision_id TEXT NOT NULL, review_json TEXT NOT NULL, content_hash TEXT NOT NULL, PRIMARY KEY (organization_id, decision_id));
            CREATE TABLE review_events (organization_id TEXT NOT NULL, event_id TEXT NOT NULL, decision_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, actor_id TEXT, event_json TEXT NOT NULL, content_hash TEXT NOT NULL, created_at TEXT NOT NULL, sequence INTEGER NOT NULL, PRIMARY KEY (organization_id, event_id));
            CREATE TABLE notifications (organization_id TEXT NOT NULL, notification_id TEXT NOT NULL, dedupe_key TEXT NOT NULL, recipient_id TEXT NOT NULL, decision_id TEXT NOT NULL, event TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL, delivery_status TEXT NOT NULL, delivery_error TEXT, read_at TEXT, PRIMARY KEY (organization_id, notification_id));
        """)
        conn.execute(
            "INSERT INTO organizations VALUES (?, ?, 'active', ?, ?)",
            (DEFAULT_ORG_ID, "Default Organization", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        conn.execute("PRAGMA user_version = 3")
        conn.commit()
        conn.close()

        upgraded = FeedbackStore(v3_path)
        try:
            self.assertEqual(
                upgraded._connection.execute("PRAGMA user_version").fetchone()[0],
                CURRENT_SCHEMA_VERSION,
            )
            default_pol = upgraded.get_effective_policy_for_org(DEFAULT_ORG_ID)
            self.assertEqual(default_pol.content_hash, build_default_policy().content_hash)
        finally:
            upgraded.close()


class PolicyAgentAndReviewEnforcementTests(unittest.TestCase):
    def _risk_evidence(self) -> tuple[EvidenceItem, ...]:
        # severity = 4 (High), likelihood = 5 (exploitation_confirmed=True), impact = 2 (tier_3 -> low) => index = 40
        # Wait: tier_3 => impact 2, high => severity 4, exploitation => likelihood 4 => 4*4*2 = 32 (moderate under default, high under custom!)
        # Actually let's check: high severity (4) + exploitation_confirmed (5) + tier_3 (2) -> 4*5*2 = 40!
        # Even simpler: medium severity (3) + internet_facing + execution_confirmed? Use medium(3) * plausible + asset_criticality tier_2 (3)
        return (
            _obs("ev-sev", category="security_event_context", field_path="severity", value="high", source_id="siem-1"),
            _obs("ev-like", category="security_event_context", field_path="security_event_context.exploitation_confirmed", value=True, source_id="siem-1"),
            _obs("ev-imp", category="asset_and_vulnerability_context", field_path="asset.tier", value="tier_3", source_id="cmdb-1"),
            _obs("ev-cmd", category="endpoint_telemetry", field_path="process.command_line", value="dropper_payload.exe --run", source_id="edr-1"),
        )

    def test_shared_priority_bands_and_escalation_across_risk_and_decision_agents(self) -> None:
        evidence = self._risk_evidence()
        # risk_index = 4 (severity) * 5 (likelihood: exploitation_confirmed=True? Let's read actual index from report) * 2 (impact)
        ctx = InvestigationContext(investigation_id="INV-BANDS", evidence=evidence)
        ti_report = AgentReport(
            investigation_id="INV-BANDS",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=T1,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="ti-1",
                    statement="Confirmed threat execution.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=("ev-like", "ev-cmd"),
                    attributes={"decision_target": "threat_activity", "claim_id": "threat_activity:exec"},
                ),
            ),
            evidence=evidence,
        )
        ctx_report = ContextAnalysisAgent().analyze(ctx, (ti_report,), timestamp=T1)

        custom_bands_policy = _custom_org_policy(
            organization_id="org-acme",
            risk=RiskConfiguration(
                priority_bands=(
                    PriorityBand(10, "low"),
                    PriorityBand(20, "moderate"),
                    PriorityBand(60, "high"),
                    PriorityBand(125, "critical"),
                ),
                escalation_priorities=("high", "critical"),
            ),
        )

        # Default policy: risk_index in [20..49] => moderate
        default_risk = RiskAssessmentAgent().assess(ctx, (ti_report, ctx_report), timestamp=T1)
        default_decision = DecisionIntelligenceAgent().decide(ctx, (ti_report, ctx_report, default_risk), timestamp=T1)
        default_ra = default_risk.metadata["risk_assessment"]
        default_di = default_decision.metadata["decision"]["investigation_priority"]
        self.assertGreaterEqual(default_ra["risk_index"], 21)
        self.assertLessEqual(default_ra["risk_index"], 49)
        self.assertEqual(default_ra["priority"], "moderate")
        self.assertEqual(default_di["priority"], "moderate")

        # Custom org policy: same risk_index maps to "high" in BOTH agents and triggers escalation
        custom_risk = RiskAssessmentAgent().assess(
            ctx, (ti_report, ctx_report), policy=custom_bands_policy, timestamp=T1
        )
        custom_decision = DecisionIntelligenceAgent().decide(
            ctx, (ti_report, ctx_report, custom_risk), policy=custom_bands_policy, timestamp=T1
        )
        custom_ra = custom_risk.metadata["risk_assessment"]
        custom_di = custom_decision.metadata["decision"]["investigation_priority"]
        self.assertEqual(custom_ra["risk_index"], default_ra["risk_index"])
        self.assertEqual(custom_ra["priority"], "high")
        self.assertEqual(custom_di["priority"], "high")
        self.assertEqual(
            custom_decision.metadata["decision"]["recommended_action"]["action"],
            "human_review_high_priority",
        )
        self.assertIn(
            "high_or_critical_investigation_priority",
            custom_decision.metadata["decision"]["human_review"]["reasons"],
        )

        # Mismatched risk policy vs decision policy is caught safely (never trusts stale priority label)
        mismatched = DecisionIntelligenceAgent().decide(
            ctx, (ti_report, ctx_report, custom_risk), policy=build_default_policy(), timestamp=T1
        )
        self.assertEqual(mismatched.metadata["decision"]["investigation_priority"]["priority"], "unassessed")

    def test_custom_evidence_sufficiency_min_sources_required_categories_and_allowed_kinds(self) -> None:
        ev_single = (
            _obs("ev-det", category="security_event_context", field_path="severity", value="high", source_id="edr-1"),
            _obs("ev-cmd", category="endpoint_telemetry", field_path="process.command_line", value="dropper_payload.exe --exec", source_id="edr-1"),
            _obs("ev-imp", category="asset_and_vulnerability_context", field_path="asset.tier", value="tier_1", source_id="edr-1"),
            _obs("ev-like", category="security_event_context", field_path="security_event_context.exploitation_confirmed", value=True, source_id="edr-1"),
        )
        ctx = InvestigationContext(investigation_id="INV-SUFF", evidence=ev_single)
        ti_report = AgentReport(
            investigation_id="INV-SUFF",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=T1,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="ti-1",
                    statement="Execution detection.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=("ev-det", "ev-cmd"),
                    attributes={"decision_target": "threat_activity", "claim_id": "threat_activity:exec"},
                ),
            ),
            evidence=ev_single,
        )
        ctx_report = ContextAnalysisAgent().analyze(ctx, (ti_report,), timestamp=T1)
        risk_report = RiskAssessmentAgent().assess(ctx, (ti_report, ctx_report), timestamp=T1)

        # Default policy (min_independent_sources=1) allows claim sufficiency
        default_dec = DecisionIntelligenceAgent().decide(ctx, (ti_report, ctx_report, risk_report), timestamp=T1)
        default_claims = default_dec.metadata["decision"]["evidence_sufficiency"]["claims"]
        self.assertEqual(default_claims[0]["status"], "sufficient")

        # Strict org policy requiring 2 sources + network_flow category
        strict_policy = _custom_org_policy(
            organization_id="org-strict",
            evidence=EvidenceRequirements(
                min_independent_sources=2,
                required_context_categories=("network_flow", "endpoint_telemetry"),
                allowed_evidence_kinds=("observed",),
            ),
        )
        strict_dec = DecisionIntelligenceAgent().decide(
            ctx, (ti_report, ctx_report, risk_report), policy=strict_policy, timestamp=T1
        ).metadata["decision"]
        self.assertEqual(strict_dec["evidence_sufficiency"]["claims"][0]["status"], "insufficient")
        self.assertIn(
            "minimum_independent_sources:2",
            strict_dec["evidence_sufficiency"]["claims"][0]["missing_requirements"],
        )
        self.assertEqual(strict_dec["evidence_sufficiency"]["overall"]["status"], "insufficient")
        self.assertIn(
            "missing_required_context:network_flow",
            strict_dec["evidence_sufficiency"]["overall"]["missing_requirements"],
        )
        # Strict allowed_evidence_kinds=("observed",) excludes analyst_supplied evidence while preserving observed
        analyst_ev = _obs(
            "ev-analyst",
            category="network_flow",
            field_path="flow.destination_port",
            value=443,
            source_id="analyst-1",
            kind=EvidenceKind.ANALYST_SUPPLIED,
        )
        ctx2 = InvestigationContext(investigation_id="INV-SUFF2", evidence=(*ev_single, analyst_ev))
        dec2 = DecisionIntelligenceAgent().decide(ctx2, (), policy=strict_policy, timestamp=T1).metadata["decision"]
        self.assertIn("ev-analyst", dec2["evidence_quality"]["policy_excluded_evidence_ids"])

    def test_cannot_weaken_factual_evidence_safeguards_at_runtime(self) -> None:
        tampered = replace(
            build_default_policy(),
            evidence=EvidenceRequirements(allowed_evidence_kinds=("observed", "retrieved_reference")),
        ).with_computed_hash()
        for fn, args in (
            (RiskAssessmentAgent().assess, (InvestigationContext(investigation_id="I1"), ())),
            (DecisionIntelligenceAgent().decide, (InvestigationContext(investigation_id="I2"), ())),
        ):
            with self.assertRaises(PolicyValidationError):
                fn(*args, policy=tampered)

        # Even if a candidate reference exists under a valid policy enabling NVD CVE, it stays RETRIEVED_REFERENCE
        cve_ref = EvidenceItem(
            evidence_id="retrieved-cve-reference:CVE-2024-1001",
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value={"cve_id": "CVE-2024-1001"},
            source_id="nvd_cve",
            source_name="NVD CVE",
            provenance={"reference_type": "NVD CVE candidate"},
            relevance="Candidate reference only.",
        )
        ctx = InvestigationContext(investigation_id="INV-REF", evidence=(cve_ref,))
        cve_pol = _custom_org_policy(
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy("mitre_attack", enabled=True, treat_as_factual_evidence=False),
                    ThreatIntelSourcePolicy("nvd_cve", enabled=True, treat_as_factual_evidence=False),
                )
            )
        )
        dec = DecisionIntelligenceAgent().decide(ctx, (), policy=cve_pol, timestamp=T1).metadata["decision"]
        self.assertEqual(dec["evidence_quality"]["active_direct_evidence_count"], 0)
        self.assertEqual(dec["evidence_quality"]["factual_support_eligible_evidence_ids"], [])

    def test_threat_intel_source_filtering_disables_mitre_retrieval_without_bypass(self) -> None:
        # Disable mitre_attack in policy and confirm ThreatIntelAgent skips FAISS retrieval completely
        agent = ThreatIntelAgent.__new__(ThreatIntelAgent)
        agent.documents = []
        agent.model = None
        agent.index = None
        agent.detection_evidence = {}
        agent.cve_documents = None
        agent.cve_corpus_status = {"suitable": False, "blockers": ["Pilot excluded."]}

        no_ti_policy = _custom_org_policy(
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy("mitre_attack", enabled=False),
                    ThreatIntelSourcePolicy("nvd_cve", enabled=False),
                )
            )
        )
        with patch.object(threat_intel_mod.demo, "retrieve_mitre_evidence") as retrieve_mock:
            output = agent.analyze_alert({"event_id": "ALERT-NO-TI", "severity": "high"}, policy=no_ti_policy)
        retrieve_mock.assert_not_called()
        self.assertEqual(output["mitre_candidates"], [])
        self.assertEqual(output["mitre_enrichment"]["status"], "disabled_by_policy")
        self.assertEqual(output["cve_candidates"], [])
        self.assertEqual(output["cve_enrichment"]["status"], "disabled_by_policy")

        # When nvd_cve is enabled AND a curated corpus is suitable, candidates emit without becoming factual proof
        suitable_doc = [{
            "cve_id": "CVE-2024-1001",
            "description": "Edge gateway auth bypass.",
            "affected_products": [{"vendor": "acme", "product": "acmegateway", "version": "2.3.1"}],
        }]
        agent.cve_documents = suitable_doc
        agent.cve_corpus_status = {"suitable": True, "blockers": []}
        cve_only_policy = _custom_org_policy(
            threat_intel=ThreatIntelConfiguration(
                sources=(
                    ThreatIntelSourcePolicy("mitre_attack", enabled=False),
                    ThreatIntelSourcePolicy("nvd_cve", enabled=True),
                )
            )
        )
        cve_out = agent.analyze_alert(
            {
                "event_id": "ALERT-CVE-ON",
                "affected_product": "AcmeGateway",
                "software_version": "2.3.1",
                "cve_id": "CVE-2024-1001",
            },
            policy=cve_only_policy,
        )
        self.assertEqual(cve_out["mitre_enrichment"]["status"], "disabled_by_policy")
        self.assertEqual(cve_out["cve_enrichment"]["status"], "matched")
        self.assertEqual(len(cve_out["cve_candidates"]), 1)

    def test_end_to_end_provenance_challenge_sla_and_historical_reproducibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "e2e-5c.sqlite3"
            store = FeedbackStore(db_path)
            store.create_organization("org-acme", name="Acme Corp")
            store.put_analyst_for_org("org-acme", "analyst-1", "reviewer", "s", "h", T0.isoformat())
            store.put_analyst_for_org("org-acme", "mgr-1", "review_manager", "s", "h", T0.isoformat())

            # Version 1: 4h due, 12h expiry, 2h notice, 2 independent challenge resolution items/sources
            pol_v1 = _custom_org_policy(
                organization_id="org-acme",
                policy_id="acme-v1",
                version=1,
                effective_from=T0,
                review=HumanReviewConfiguration(
                    high_impact_actions=("isolate_host", "custom_block"),
                    due_hours=4,
                    expiry_hours=12,
                    expiring_notice_hours=2,
                ),
                challenges=ChallengeRequirements(
                    min_resolution_evidence_items=2,
                    min_independent_resolution_sources=2,
                    allowed_resolution_evidence_kinds=("observed", "analyst_supplied"),
                ),
            )
            store.save_policy_for_org("org-acme", pol_v1)
            store.close()

            alert_v1 = {
                "event_id": "EVENT-V1",
                "source_type": "generic_siem_json",
                "timestamp": T1.isoformat(),
                "severity": "high",
                "process": {"command_line": "certutil.exe -decode a b"},
                "source_id": "siem-1",
            }
            capture = []
            wf_v1 = run_full_workflow(
                alert=alert_v1,
                feedback_database_path=db_path,
                organization_id="org-acme",
                threat_agent=_StubThreatAgent(capture_mitre=capture),
                timestamp=T1,
            )
            self.assertEqual(capture, ["EVENT-V1"])

            persisted_v1 = persist_workflow_decision(wf_v1, db_path, "dec-acme-v1")
            prov, has_pol = extract_policy_snapshot_from_decision_report(persisted_v1.record.decision_report)
            self.assertTrue(has_pol)
            assert prov is not None
            self.assertEqual(prov.organization_id, "org-acme")
            self.assertEqual(prov.version, 1)
            self.assertEqual(prov.content_hash, pol_v1.content_hash)

            # Update org-acme policy to v2 with completely different SLA (48h / 96h / 12h)
            store = FeedbackStore(db_path)
            try:
                pol_v2 = _custom_org_policy(
                    organization_id="org-acme",
                    policy_id="acme-v2",
                    version=2,
                    effective_from=T2,
                    supersedes_policy_version=1,
                    review=HumanReviewConfiguration(due_hours=48, expiry_hours=96, expiring_notice_hours=12),
                )
                store.save_policy_for_org("org-acme", pol_v2)

                scoped = store.for_organization("org-acme")
                reviews = ReviewService(scoped)
                r_v1 = reviews.ensure_review(persisted_v1.record, now=T1)
                # Historical dec-v1 (T1=11:00Z) MUST enforce pol_v1's 4h due (15:00Z) / 12h expiry (23:00Z)
                self.assertEqual(r_v1["due_at"], (T1 + timedelta(hours=4)).isoformat().replace("+00:00", "Z"))
                self.assertEqual(r_v1["expires_at"], (T1 + timedelta(hours=12)).isoformat().replace("+00:00", "Z"))

                # Verify expiring notice honors pol_v1's 2h lead time (at expires_at - 1.5h -> notified!)
                notice_time = T1 + timedelta(hours=10, minutes=30)
                reviews.process_time_events(now=notice_time)
                self.assertTrue(
                    any(n["event"] == "review_expiring" for n in reviews.notifications("mgr-1"))
                )

                # Claim & start dec-acme-v1, verify ChallengeRequirements (min 2 items & 2 sources)
                reviews.assign("dec-acme-v1", {"analyst_id": "mgr-1", "role": "review_manager"}, "analyst-1", "idem-asg-1", now=T1)
                reviews.start("dec-acme-v1", {"analyst_id": "analyst-1", "role": "reviewer"}, "idem-start-1", now=T1)
                challenges = persisted_v1.record.decision_report.metadata["decision"]["independent_challenges"]
                material_id = next(c["challenge_id"] for c in challenges if c["materiality"] == "material")

                # Only 1 evidence item fails policy min_resolution_evidence_items=2
                one_item = _obs(
                    "analyst-ev-1",
                    category="endpoint_telemetry",
                    field_path="process.command_line",
                    value="certutil.exe verified",
                    source_id="src-A",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                )
                bad_fb = AnalystFeedbackEvent(
                    feedback_id="fb-one-item",
                    decision_id="dec-acme-v1",
                    analyst_id="analyst-1",
                    action=Action.APPROVE,
                    selected_action="analyst_review_assessment",
                    rationale="Trying with 1 item.",
                    recorded_at=T2,
                    idempotency_key="idem-fb-1",
                    analyst_evidence=(one_item,),
                    challenge_resolutions=(
                        ChallengeResolution(
                            challenge_id=material_id,
                            status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            supporting_evidence_ids=("analyst-ev-1",),
                            rationale="One source.",
                        ),
                    ),
                )
                with self.assertRaisesRegex(ValueError, "at least 2"):
                    reviews.submit_feedback("dec-acme-v1", {"analyst_id": "analyst-1", "role": "reviewer"}, bad_fb, now=T2)

                # 2 items from same source fails min_independent_resolution_sources=2
                same_src_ev2 = _obs(
                    "analyst-ev-2",
                    category="identity_telemetry",
                    field_path="authentication_events.status",
                    value="success",
                    source_id="src-A",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                )
                same_src_fb = replace(
                    bad_fb,
                    feedback_id="fb-same-src",
                    idempotency_key="idem-fb-2",
                    analyst_evidence=(one_item, same_src_ev2),
                    challenge_resolutions=(
                        ChallengeResolution(
                            challenge_id=material_id,
                            status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            supporting_evidence_ids=("analyst-ev-1", "analyst-ev-2"),
                            rationale="Same source twice.",
                        ),
                    ),
                )
                with self.assertRaisesRegex(ValueError, "at least 2 independent confirmed"):
                    reviews.submit_feedback("dec-acme-v1", {"analyst_id": "analyst-1", "role": "reviewer"}, same_src_fb, now=T2)

                # Resolve all material challenges with distinct items from independent sources
                second_src_ev = _obs(
                    "analyst-ev-diff-src",
                    category="identity_telemetry",
                    field_path="authentication_events.status",
                    value="success",
                    source_id="src-B",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                )
                third_src_ev = _obs(
                    "analyst-ev-third-src",
                    category="network_flow",
                    field_path="flow.destination_port",
                    value=443,
                    source_id="src-C",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                )
                adj_ev = _obs(
                    "analyst-ev-adj",
                    category="security_event_context",
                    field_path="specialist_adjudication",
                    value={"risk_assessment": "confirmed", "severity": "high", "likelihood": 4, "impact": 3},
                    source_id="src-D",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                )
                asset_ev = _obs(
                    "analyst-ev-asset",
                    category="asset_and_vulnerability_context",
                    field_path="asset.tier",
                    value="tier_2",
                    source_id="src-E",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                )
                valid_fb = replace(
                    bad_fb,
                    feedback_id="fb-valid-multi",
                    idempotency_key="idem-fb-3",
                    analyst_evidence=(one_item, second_src_ev, third_src_ev, adj_ev, asset_ev),
                    challenge_resolutions=tuple(
                        ChallengeResolution(
                            challenge_id=c["challenge_id"],
                            status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            supporting_evidence_ids=(
                                "analyst-ev-1",
                                "analyst-ev-diff-src",
                                "analyst-ev-third-src",
                                "analyst-ev-adj",
                                "analyst-ev-asset",
                            ),
                            rationale="Verified across independent sources.",
                        )
                        for c in challenges
                        if c["materiality"] == "material"
                    ),
                )
                resolved_review, _ = reviews.submit_feedback(
                    "dec-acme-v1",
                    {"analyst_id": "analyst-1", "role": "reviewer"},
                    valid_fb,
                    now=T2,
                )
                self.assertEqual(resolved_review["status"], ReviewState.RESOLVED.value)
            finally:
                store.close()
            wf_v2 = run_full_workflow(
                alert={**alert_v1, "event_id": "EVENT-V2", "timestamp": T2.isoformat()},
                feedback_database_path=db_path,
                organization_id="org-acme",
                threat_agent=_StubThreatAgent(),
                timestamp=T2,
            )
            persisted_v2 = persist_workflow_decision(wf_v2, db_path, "dec-acme-v2")
            store = FeedbackStore(db_path)
            try:
                r_v2 = ReviewService(store.for_organization("org-acme")).ensure_review(persisted_v2.record, now=T2)
                self.assertEqual(r_v2["due_at"], (T2 + timedelta(hours=48)).isoformat().replace("+00:00", "Z"))
                self.assertEqual(r_v2["expires_at"], (T2 + timedelta(hours=96)).isoformat().replace("+00:00", "Z"))
                # Default-org reliability remains completely isolated from org-acme's reliability update
                self.assertIsNone(store.get_projection_for_org(DEFAULT_ORG_ID, "threat_intelligence"))
            finally:
                store.close()


class PolicyAuditRemediationTests(unittest.TestCase):
    """Focused adversarial and boundary tests from the Phase 5C audit."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "audit-remediation.sqlite3"
        self.store = FeedbackStore(self.db_path)
        self.store.create_organization("org-alpha", name="Alpha")
        self.store.create_organization("org-beta", name="Beta")

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def test_organization_scoped_store_policy_methods_and_delete_immutability(self) -> None:
        scoped_alpha = self.store.for_organization("org-alpha")
        scoped_beta = self.store.for_organization("org-beta")

        alpha_v1 = _custom_org_policy(
            organization_id="org-alpha",
            policy_id="alpha-pol",
            version=1,
            status=PolicyStatus.ACTIVE,
            effective_from=T1,
        )
        alpha_v2_draft = _custom_org_policy(
            organization_id="org-alpha",
            policy_id="alpha-pol",
            version=2,
            status=PolicyStatus.DRAFT,
            effective_from=T1,
            supersedes_policy_version=1,
        )
        alpha_v3_archived = _custom_org_policy(
            organization_id="org-alpha",
            policy_id="alpha-pol",
            version=3,
            status=PolicyStatus.ARCHIVED,
            effective_from=T1,
            supersedes_policy_version=1,
        )
        alpha_v4_superseding = _custom_org_policy(
            organization_id="org-alpha",
            policy_id="alpha-pol",
            version=4,
            status=PolicyStatus.ACTIVE,
            effective_from=T1,
            supersedes_policy_version=1,
            review=HumanReviewConfiguration(due_hours=8, expiry_hours=32, expiring_notice_hours=4),
        )
        beta_v1 = _custom_org_policy(
            organization_id="org-beta",
            policy_id="beta-pol",
            version=1,
            status=PolicyStatus.ACTIVE,
            effective_from=T0,
        )

        # Save, retrieve, list, and load via OrganizationScopedStore
        self.assertEqual(scoped_alpha.save_policy(alpha_v1).version, 1)
        scoped_alpha.save_policy(alpha_v2_draft)
        scoped_alpha.save_policy(alpha_v3_archived)
        scoped_beta.save_policy(beta_v1)

        fetched_v1 = scoped_alpha.get_policy_version(1)
        self.assertIsNotNone(fetched_v1)
        assert fetched_v1 is not None
        self.assertEqual(fetched_v1.content_hash, alpha_v1.content_hash)

        self.assertEqual(len(scoped_alpha.list_policies()), 3)
        self.assertEqual(len(scoped_alpha.list_policies(status=PolicyStatus.DRAFT)), 1)
        self.assertEqual(len(scoped_alpha.list_policies(status=PolicyStatus.ARCHIVED)), 1)

        # Inclusive effective_from == effective_at check; DRAFT and ARCHIVED excluded
        eff_at_t1 = scoped_alpha.get_effective_policy(effective_at=T1)
        self.assertEqual(eff_at_t1.version, 1)
        loader_eff = load_effective_policy(
            organization_id="org-alpha",
            store=scoped_alpha,
            effective_at=T1,
        )
        self.assertEqual(loader_eff.content_hash, alpha_v1.content_hash)

        # Same effective_from tie-breaking selects highest superseding version cleanly
        scoped_alpha.save_policy(alpha_v4_superseding)
        eff_superseding = scoped_alpha.get_effective_policy(effective_at=T1)
        self.assertEqual(eff_superseding.version, 4)

        # Cross-organization save/read/load rejected
        with self.assertRaises(PermissionError):
            scoped_alpha.save_policy(beta_v1)
        self.assertIsNone(scoped_beta.get_policy_version(4))
        with self.assertRaises(PolicyIntegrityError):
            load_effective_policy(
                organization_id="org-beta",
                store=scoped_alpha,
                effective_at=T1,
            )

        # Direct SQL UPDATE and DELETE are both aborted on organization_policies
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._connection.execute(
                "UPDATE organization_policies SET status = 'archived' "
                "WHERE organization_id = 'org-alpha' AND version = 1"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._connection.execute(
                "DELETE FROM organization_policies "
                "WHERE organization_id = 'org-alpha' AND version = 1"
            )
        self.assertIsNotNone(scoped_alpha.get_policy_version(1))

    def test_risk_and_decision_enforce_allowed_evidence_kinds_consistently(self) -> None:
        analyst_only_risk_evidence = (
            _obs(
                "ev-a-sev",
                category="security_event_context",
                field_path="severity",
                value="high",
                source_id="analyst-1",
                kind=EvidenceKind.ANALYST_SUPPLIED,
            ),
            _obs(
                "ev-a-like",
                category="security_event_context",
                field_path="security_event_context.exploitation_confirmed",
                value=True,
                source_id="analyst-1",
                kind=EvidenceKind.ANALYST_SUPPLIED,
            ),
            _obs(
                "ev-a-imp",
                category="asset_and_vulnerability_context",
                field_path="asset.tier",
                value="tier_1",
                source_id="analyst-1",
                kind=EvidenceKind.ANALYST_SUPPLIED,
            ),
        )
        observed_supporting = _obs(
            "ev-o-cmd",
            category="endpoint_telemetry",
            field_path="process.command_line",
            value="whoami.exe",
            source_id="edr-1",
            kind=EvidenceKind.OBSERVED,
        )
        retrieved_ref = EvidenceItem(
            evidence_id="ev-ref-1",
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value={"technique_id": "T1059"},
            source_id="mitre_attack",
            source_name="MITRE ATT&CK",
            provenance={"reference_type": "MITRE ATT&CK candidate"},
            relevance="Candidate reference only.",
        )
        inferred_ev = EvidenceItem(
            evidence_id="ev-inf-1",
            kind=EvidenceKind.INFERRED,
            value={"severity": "critical"},
            source_id="heuristic-1",
            source_name="Heuristic",
            provenance={"category": "security_event_context", "field_path": "severity"},
            relevance="Inferred only.",
        )
        evidence = (*analyst_only_risk_evidence, observed_supporting, retrieved_ref, inferred_ev)
        ctx = InvestigationContext(investigation_id="INV-POL-KIND", evidence=evidence)
        ti_report = AgentReport(
            investigation_id="INV-POL-KIND",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=T1,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="ti-1",
                    statement="Execution detected.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=("ev-o-cmd",),
                    attributes={"decision_target": "threat_activity", "claim_id": "threat_activity:exec"},
                ),
            ),
            evidence=(observed_supporting, retrieved_ref),
        )
        ctx_report = ContextAnalysisAgent().analyze(ctx, (ti_report,), timestamp=T1)

        # Default policy permits analyst_supplied -> both Risk Assessment and Decision Intelligence assess risk
        default_risk = RiskAssessmentAgent().assess(ctx, (ti_report, ctx_report), timestamp=T1)
        default_dec = DecisionIntelligenceAgent().decide(
            ctx, (ti_report, ctx_report, default_risk), timestamp=T1
        )
        self.assertEqual(default_risk.metadata["risk_assessment"]["priority"], "critical")
        self.assertEqual(default_dec.metadata["decision"]["investigation_priority"]["priority"], "critical")
        self.assertEqual(default_risk.metadata["risk_assessment"]["policy_excluded_evidence_ids"], [])

        # Policy restricting factual evidence to observed ONLY excludes analyst_supplied in BOTH agents
        observed_only_policy = _custom_org_policy(
            organization_id="org-alpha",
            evidence=EvidenceRequirements(allowed_evidence_kinds=("observed",)),
        )
        strict_risk = RiskAssessmentAgent().assess(
            ctx, (ti_report, ctx_report), policy=observed_only_policy, timestamp=T1
        )
        strict_dec = DecisionIntelligenceAgent().decide(
            ctx, (ti_report, ctx_report, strict_risk), policy=observed_only_policy, timestamp=T1
        )

        strict_ra = strict_risk.metadata["risk_assessment"]
        strict_di_risk = strict_dec.metadata["decision"]["investigation_priority"]
        self.assertEqual(strict_ra["priority"], "unassessed")
        self.assertIsNone(strict_ra["risk_index"])
        self.assertEqual(strict_di_risk["priority"], "unassessed")
        self.assertIsNone(strict_di_risk["risk_index"])
        for dim in ("severity", "likelihood", "impact"):
            self.assertEqual(strict_ra["dimensions"][dim]["status"], "unassessed")
            self.assertEqual(strict_di_risk["dimensions"][dim]["status"], "unassessed")
        for analyst_eid in ("ev-a-sev", "ev-a-like", "ev-a-imp"):
            self.assertIn(analyst_eid, strict_ra["policy_excluded_evidence_ids"])
            self.assertIn(
                analyst_eid,
                strict_dec.metadata["decision"]["evidence_quality"]["policy_excluded_evidence_ids"],
            )
        self.assertTrue(
            any("allowed_evidence_kinds" in msg for msg in strict_risk.limitations)
        )
        # Observed evidence still passes and retrieved/inferred stay excluded
        self.assertEqual(
            strict_dec.metadata["decision"]["evidence_quality"]["factual_support_eligible_evidence_ids"],
            ["ev-o-cmd"],
        )

    def test_cross_org_decision_persistence_and_tampered_snapshots_rejected(self) -> None:
        alpha_pol = _custom_org_policy(organization_id="org-alpha", version=1, effective_from=T0)
        self.store.save_policy_for_org("org-alpha", alpha_pol)

        alert = {
            "event_id": "EVT-CROSS-ORG",
            "source_type": "generic_siem_json",
            "timestamp": T1.isoformat(),
            "severity": "high",
            "process": {"command_line": "whoami.exe"},
            "asset": {"tier": "tier_2"},
            "source_id": "siem-1",
        }
        wf_alpha = run_full_workflow(
            alert=alert,
            feedback_database_path=self.db_path,
            organization_id="org-alpha",
            threat_agent=_StubThreatAgent(),
            timestamp=T1,
        )
        self.store.close()
        persisted = persist_workflow_decision(wf_alpha, self.db_path, "dec-alpha-ok")
        self.assertTrue(persisted.newly_saved)

        # Persisting alpha workflow into org-beta via persist_workflow_decision fails
        with self.assertRaises(PermissionError):
            persist_workflow_decision(
                wf_alpha,
                self.db_path,
                "dec-alpha-into-beta",
                organization_id="org-beta",
            )

        self.store = FeedbackStore(self.db_path)
        scoped_alpha = self.store.for_organization("org-alpha")
        scoped_beta = self.store.for_organization("org-beta")
        alpha_record = DecisionAuditRecord(
            decision_id="dec-alpha-direct",
            created_at=persisted.record.created_at,
            context=persisted.record.context,
            source_reports=persisted.record.source_reports,
            decision_report=persisted.record.decision_report,
        )

        # Direct FeedbackStore and FeedbackService reject alpha snapshot into beta, leaving 0 beta rows
        with self.assertRaises(PermissionError):
            self.store.record_decision_for_org("org-beta", alpha_record)
        with self.assertRaises(PermissionError):
            FeedbackService(scoped_beta).record_decision(alpha_record)
        self.assertEqual(self.store.list_decisions_for_org("org-beta")[1], 0)

        # Direct alpha persistence accepts
        self.assertTrue(FeedbackService(scoped_alpha).record_decision(alpha_record))

        # Tampered embedded policy variants all raise PolicyIntegrityError and leave no rows
        base_dict = alpha_record.to_dict()
        tampered_variants = []

        # 1. Tampered content hash inside snapshot
        bad_hash = json.loads(json.dumps(base_dict))
        bad_hash["decision_report"]["metadata"]["decision"]["policy"]["policy_snapshot"]["review"]["due_hours"] = 999
        tampered_variants.append(("bad-hash", bad_hash))

        # 2. Mismatched outer policy organization_id
        bad_org = json.loads(json.dumps(base_dict))
        bad_org["decision_report"]["metadata"]["decision"]["policy"]["organization_id"] = "org-beta"
        tampered_variants.append(("bad-org", bad_org))

        # 3. Mismatched outer policy version
        bad_ver = json.loads(json.dumps(base_dict))
        bad_ver["decision_report"]["metadata"]["decision"]["policy"]["policy_version"] = 99
        tampered_variants.append(("bad-ver", bad_ver))

        # 4. Missing policy_snapshot
        missing_snap = json.loads(json.dumps(base_dict))
        missing_snap["decision_report"]["metadata"]["decision"]["policy"].pop("policy_snapshot")
        tampered_variants.append(("missing-snap", missing_snap))

        for label, payload in tampered_variants:
            payload["decision_id"] = f"dec-tamper-{label}"
            tampered_rec = DecisionAuditRecord.from_dict(payload)
            with self.assertRaises(PolicyIntegrityError, msg=label):
                self.store.record_decision_for_org("org-alpha", tampered_rec)
            with self.assertRaises(PolicyIntegrityError, msg=label):
                FeedbackService(scoped_alpha).record_decision(tampered_rec)
            with self.assertRaises(PolicyIntegrityError, msg=label):
                ReviewService(scoped_alpha).ensure_review(tampered_rec, now=T1)
            self.assertIsNone(scoped_alpha.get_decision(payload["decision_id"]))

        # Backward compatibility: pre-5C decision lacking decision.policy still persists in any org
        legacy_payload = json.loads(json.dumps(base_dict))
        legacy_payload["decision_id"] = "dec-pre5c-legacy"
        legacy_payload["decision_report"]["metadata"]["decision"].pop("policy", None)
        legacy_rec = DecisionAuditRecord.from_dict(legacy_payload)
        self.assertTrue(self.store.record_decision_for_org("org-beta", legacy_rec))

    def test_review_high_impact_action_override_and_escalation_condition_consistency(self) -> None:
        # Clean, single-claim, well-attributed default-org decision recommending no high-impact action
        obs_ev = (
            _obs("ev-cmd", category="endpoint_telemetry", field_path="process.command_line", value="whoami.exe", source_id="edr-1"),
            _obs("ev-sev", category="security_event_context", field_path="severity", value="low", source_id="siem-1"),
            _obs("ev-like", category="security_event_context", field_path="security_event_context.exploitation_confirmed", value=False, source_id="siem-1"),
            _obs("ev-imp", category="asset_and_vulnerability_context", field_path="asset.tier", value="tier_4", source_id="cmdb-1"),
            _obs("ev-net", category="network_flow", field_path="flow.destination_port", value=443, source_id="net-1"),
            _obs("ev-usr", category="identity_telemetry", field_path="user.username", value="alice", source_id="idp-1"),
        )
        ctx = InvestigationContext(investigation_id="INV-OVERRIDE", evidence=obs_ev)
        ti_rep = AgentReport(
            investigation_id="INV-OVERRIDE",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=T1,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="ti-1",
                    statement="Benign command observation.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=("ev-cmd",),
                    attributes={"decision_target": "threat_activity", "claim_id": "threat_activity:exec"},
                ),
            ),
            evidence=obs_ev,
        )
        ctx_rep = ContextAnalysisAgent().analyze(ctx, (ti_rep,), timestamp=T1)
        risk_rep = RiskAssessmentAgent().assess(ctx, (ti_rep, ctx_rep), timestamp=T1)
        dec_rep = DecisionIntelligenceAgent().decide(ctx, (ti_rep, ctx_rep, risk_rep), timestamp=T1)
        rec_action = dec_rep.metadata["decision"]["recommended_action"]["action"]
        record_default = DecisionAuditRecord(
            decision_id="dec-default-override",
            created_at=T1,
            context=ctx,
            source_reports=(ti_rep, ctx_rep, risk_rep),
            decision_report=dec_rep,
        )

        # Default high_impact_actions does not flag this recommendation as high-impact
        scoped_default = self.store.for_organization(DEFAULT_ORG_ID)
        scoped_default.record_decision(record_default)
        default_review = ReviewService(scoped_default).ensure_review(record_default, now=T1)
        self.assertNotIn("configured_high_impact_recommendation", default_review["reasons"])

        # Explicit ReviewService override on default-org v1 decision IS respected
        custom_review_svc = ReviewService(
            scoped_default, high_impact_actions=frozenset({rec_action})
        )
        record_default_2 = DecisionAuditRecord(
            decision_id="dec-default-override-2",
            created_at=T1,
            context=ctx,
            source_reports=(ti_rep, ctx_rep, risk_rep),
            decision_report=dec_rep,
        )
        scoped_default.record_decision(record_default_2)
        overridden_review = custom_review_svc.ensure_review(record_default_2, now=T1)
        self.assertTrue(overridden_review["required"])
        self.assertIn("configured_high_impact_recommendation", overridden_review["reasons"])

        # Escalation condition consistency: moderate priority WITH vs WITHOUT high_or_critical_priority
        mod_risk_ev = (
            _obs("m-sev", category="security_event_context", field_path="severity", value="high", source_id="siem-1"),
            _obs("m-like", category="security_event_context", field_path="security_event_context.exploitation_confirmed", value=True, source_id="edr-1"),
            _obs("m-imp", category="asset_and_vulnerability_context", field_path="asset.tier", value="tier_3", source_id="cmdb-1"),
            _obs("m-cmd", category="endpoint_telemetry", field_path="process.command_line", value="whoami.exe", source_id="edr-1"),
            _obs("m-net", category="network_flow", field_path="flow.destination_port", value=443, source_id="net-1"),
            _obs("m-usr", category="identity_telemetry", field_path="user.username", value="alice", source_id="idp-1"),
        )
        mod_ctx = InvestigationContext(investigation_id="INV-ESC", evidence=mod_risk_ev)
        mod_ti = AgentReport(
            investigation_id="INV-ESC",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=T1,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="ti-1",
                    statement="Execution signal.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=("m-cmd",),
                    attributes={"decision_target": "threat_activity", "claim_id": "threat_activity:exec"},
                ),
            ),
            evidence=mod_risk_ev,
        )
        mod_c = ContextAnalysisAgent().analyze(mod_ctx, (mod_ti,), timestamp=T1)

        # Case 1: escalation_priorities=("moderate", "high", "critical") WITH high_or_critical_priority
        pol_with_cond = _custom_org_policy(
            organization_id="org-alpha",
            version=1,
            risk=RiskConfiguration(escalation_priorities=("moderate", "high", "critical")),
            review=HumanReviewConfiguration(
                high_impact_actions=("isolate_host",),
                mandatory_review_conditions=("low_confidence", "high_or_critical_priority", "unresolved_material_challenges"),
            ),
        )
        r_with = RiskAssessmentAgent().assess(mod_ctx, (mod_ti, mod_c), policy=pol_with_cond, timestamp=T1)
        d_with = DecisionIntelligenceAgent().decide(mod_ctx, (mod_ti, mod_c, r_with), policy=pol_with_cond, timestamp=T1)
        self.assertEqual(r_with.metadata["risk_assessment"]["priority"], "moderate")
        self.assertIn(
            "high_or_critical_investigation_priority",
            d_with.metadata["decision"]["human_review"]["reasons"],
        )

        # Case 2: escalation_priorities=("moderate", "high", "critical") WITHOUT high_or_critical_priority
        pol_without_cond = _custom_org_policy(
            organization_id="org-alpha",
            version=2,
            supersedes_policy_version=1,
            risk=RiskConfiguration(escalation_priorities=("moderate", "high", "critical")),
            review=HumanReviewConfiguration(
                high_impact_actions=("isolate_host",),
                mandatory_review_conditions=("low_confidence", "unresolved_material_challenges"),
            ),
        )
        r_without = RiskAssessmentAgent().assess(mod_ctx, (mod_ti, mod_c), policy=pol_without_cond, timestamp=T1)
        d_without = DecisionIntelligenceAgent().decide(mod_ctx, (mod_ti, mod_c, r_without), policy=pol_without_cond, timestamp=T1)
        self.assertNotIn(
            "high_or_critical_investigation_priority",
            d_without.metadata["decision"]["human_review"]["reasons"],
        )
        scoped_alpha = self.store.for_organization("org-alpha")
        rec_with = DecisionAuditRecord("dec-esc-with", T1, mod_ctx, (mod_ti, mod_c, r_with), d_with)
        rec_without = DecisionAuditRecord("dec-esc-without", T1, mod_ctx, (mod_ti, mod_c, r_without), d_without)
        scoped_alpha.record_decision(rec_with)
        scoped_alpha.record_decision(rec_without)
        # Constructor high_impact_actions override does NOT override custom org policy
        rev_with = ReviewService(scoped_alpha, high_impact_actions=frozenset({"never_matches"})).ensure_review(rec_with, now=T1)
        rev_without = ReviewService(scoped_alpha, high_impact_actions=frozenset({rec_action})).ensure_review(rec_without, now=T1)
        self.assertIn("high_or_critical_investigation_priority", rev_with["reasons"])
        self.assertNotIn("high_or_critical_investigation_priority", rev_without["reasons"])
        self.assertEqual(
            set(rev_without["reasons"]),
            set(d_without.metadata["decision"]["human_review"]["reasons"]),
        )

    def test_fail_fast_conflicting_direct_policy_archived_history_and_suspended_org(self) -> None:
        # Fail-fast conflict validation before ANY specialist agent runs
        called = []

        class _FailIfCalledThreat:
            def analyze_alert(self, alert, top_k=5, *, policy=None):
                called.append("threat")
                raise AssertionError("Threat agent must not execute on conflicting policy")

        conflicting_policy = _custom_org_policy(
            organization_id="org-alpha",
            review=HumanReviewConfiguration(
                require_human_approval=True,
                high_impact_actions=(),
                mandatory_review_conditions=(),
            ),
        )
        with self.assertRaises(PolicyConflictError):
            run_full_workflow(
                alert={"event_id": "E-CONF", "source_type": "generic_siem_json"},
                policy=conflicting_policy,
                threat_agent=_FailIfCalledThreat(),
            )
        self.assertEqual(called, [])

        # Archived policy + suspended org: historical review/feedback continue from snapshot while new workflows fail
        pol_active = _custom_org_policy(
            organization_id="org-alpha",
            version=1,
            status=PolicyStatus.ACTIVE,
            effective_from=T0,
            review=HumanReviewConfiguration(due_hours=5, expiry_hours=15, expiring_notice_hours=3),
        )
        pol_archived_v2 = _custom_org_policy(
            organization_id="org-alpha",
            version=2,
            status=PolicyStatus.ARCHIVED,
            effective_from=T1,
            supersedes_policy_version=1,
            review=HumanReviewConfiguration(due_hours=7, expiry_hours=21, expiring_notice_hours=2),
        )
        self.store.save_policy_for_org("org-alpha", pol_active)
        self.store.save_policy_for_org("org-alpha", pol_archived_v2)
        self.store.put_analyst_for_org("org-alpha", "rev-1", "reviewer", "s", "h", T0.isoformat())
        self.store.put_analyst_for_org("org-alpha", "mgr-1", "review_manager", "s", "h", T0.isoformat())

        # Create historical decision directly under pol_archived_v2 snapshot, then suspend org
        ev_hist = (
            _obs("h-cmd", category="endpoint_telemetry", field_path="process.command_line", value="certutil.exe -decode", source_id="edr-1"),
            _obs("h-sev", category="security_event_context", field_path="severity", value="high", source_id="siem-1"),
        )
        ctx_hist = InvestigationContext(investigation_id="INV-HIST", evidence=ev_hist)
        ti_hist = AgentReport(
            investigation_id="INV-HIST",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=T1,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="ti-1",
                    statement="Dual-use certutil signal.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=("h-cmd",),
                    attributes={"decision_target": "threat_activity", "claim_id": "threat_activity:exec"},
                ),
            ),
            evidence=ev_hist,
        )
        ctx_rep = ContextAnalysisAgent().analyze(ctx_hist, (ti_hist,), timestamp=T1)
        risk_rep = RiskAssessmentAgent().assess(ctx_hist, (ti_hist, ctx_rep), policy=pol_archived_v2, timestamp=T1)
        dec_rep = DecisionIntelligenceAgent().decide(ctx_hist, (ti_hist, ctx_rep, risk_rep), policy=pol_archived_v2, timestamp=T1)
        hist_record = DecisionAuditRecord("dec-hist-arch", T1, ctx_hist, (ti_hist, ctx_rep, risk_rep), dec_rep)

        scoped_alpha = self.store.for_organization("org-alpha")
        scoped_alpha.record_decision(hist_record)
        self.store.update_organization("org-alpha", status="suspended")
        self.store.close()

        # New workflow fails closed on suspended org
        with self.assertRaisesRegex(PolicyLoadError, "suspended"):
            run_full_workflow(
                alert={"event_id": "E-SUSP", "source_type": "generic_siem_json"},
                feedback_database_path=self.db_path,
                organization_id="org-alpha",
                threat_agent=_StubThreatAgent(),
                timestamp=T2,
            )

        # Historical review continues working strictly from its embedded archived policy snapshot
        self.store = FeedbackStore(self.db_path)
        scoped_alpha = self.store.for_organization("org-alpha")
        reviews = ReviewService(scoped_alpha)
        hist_review = reviews.ensure_review(hist_record, now=T1)
        self.assertEqual(hist_review["due_at"], (T1 + timedelta(hours=7)).isoformat().replace("+00:00", "Z"))
        self.assertEqual(hist_review["expires_at"], (T1 + timedelta(hours=21)).isoformat().replace("+00:00", "Z"))
        reviews.assign("dec-hist-arch", {"analyst_id": "mgr-1", "role": "review_manager"}, "rev-1", "asg-hist", now=T1)
        in_rev = reviews.start("dec-hist-arch", {"analyst_id": "rev-1", "role": "reviewer"}, "start-hist", now=T1)
        ch_id = in_rev["blocking_challenge_ids"][0]
        # Resolving non-blocking or requesting more evidence works with embedded snapshot while org suspended
        req_more = AnalystFeedbackEvent(
            feedback_id="fb-hist-1",
            decision_id="dec-hist-arch",
            analyst_id="rev-1",
            action=Action.REQUEST_MORE_EVIDENCE,
            selected_action="request_more_evidence",
            rationale="Historical review continues under embedded archived snapshot.",
            recorded_at=T2,
            idempotency_key="idem-hist-1",
            challenge_resolutions=(
                ChallengeResolution(ch_id, ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST, "Awaiting network logs."),
            ),
        )
        updated, _ = reviews.submit_feedback("dec-hist-arch", {"analyst_id": "rev-1", "role": "reviewer"}, req_more, now=T2)
        self.assertEqual(updated["status"], ReviewState.MORE_EVIDENCE_REQUESTED.value)

    def test_v3_to_v4_migration_rollback_on_foreign_key_failure(self) -> None:
        corrupt_v3 = Path(self.tmpdir.name) / "corrupt-v3.sqlite3"
        conn = sqlite3.connect(corrupt_v3)
        conn.executescript("""
            CREATE TABLE organizations (
                organization_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE decision_audit (
                organization_id TEXT NOT NULL REFERENCES organizations(organization_id),
                decision_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, decision_id)
            );
            CREATE TABLE analysts (organization_id TEXT NOT NULL, analyst_id TEXT NOT NULL, role TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, analyst_id));
            CREATE TABLE feedback_events (organization_id TEXT NOT NULL, feedback_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, decision_id TEXT NOT NULL, event_json TEXT NOT NULL, event_hash TEXT NOT NULL, semantic_fingerprint TEXT NOT NULL, event_outcomes_json TEXT NOT NULL, supersedes_feedback_id TEXT, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, feedback_id));
            CREATE TABLE reliability_projection (organization_id TEXT NOT NULL, agent_id TEXT NOT NULL, eligible_event_count INTEGER NOT NULL, outcome_sum REAL NOT NULL, reliability_index REAL, tier TEXT NOT NULL, basis TEXT NOT NULL, policy_version TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (organization_id, agent_id));
            CREATE TABLE reliability_update_events (update_id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id TEXT NOT NULL, feedback_id TEXT NOT NULL, agent_id TEXT NOT NULL, previous_state_json TEXT, new_state_json TEXT NOT NULL, explanation TEXT NOT NULL, created_at TEXT NOT NULL, content_hash TEXT NOT NULL);
            CREATE TABLE review_records (organization_id TEXT NOT NULL, decision_id TEXT NOT NULL, review_json TEXT NOT NULL, content_hash TEXT NOT NULL, PRIMARY KEY (organization_id, decision_id));
            CREATE TABLE review_events (organization_id TEXT NOT NULL, event_id TEXT NOT NULL, decision_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, actor_id TEXT, event_json TEXT NOT NULL, content_hash TEXT NOT NULL, created_at TEXT NOT NULL, sequence INTEGER NOT NULL, PRIMARY KEY (organization_id, event_id));
            CREATE TABLE notifications (organization_id TEXT NOT NULL, notification_id TEXT NOT NULL, dedupe_key TEXT NOT NULL, recipient_id TEXT NOT NULL, decision_id TEXT NOT NULL, event TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL, delivery_status TEXT NOT NULL, delivery_error TEXT, read_at TEXT, PRIMARY KEY (organization_id, notification_id));
        """)
        # Insert orphaned decision_audit referencing a nonexistent organization_id so FK check fails
        conn.execute(
            "INSERT INTO decision_audit VALUES (?, ?, ?, ?, ?)",
            ("missing-org", "dec-orphan", "{}", "hash", "2026-01-01T00:00:00Z"),
        )
        conn.execute("PRAGMA user_version = 3")
        conn.commit()
        conn.close()

        with self.assertRaises(sqlite3.IntegrityError):
            FeedbackStore(corrupt_v3)

        # Verify transaction rolled back completely: version remains 3 and organization_policies was not created
        verify = sqlite3.connect(corrupt_v3)
        try:
            self.assertEqual(verify.execute("PRAGMA user_version").fetchone()[0], 3)
            pol_table = verify.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='organization_policies'"
            ).fetchone()
            self.assertIsNone(pol_table)
        finally:
            verify.close()


if __name__ == "__main__":
    unittest.main()
