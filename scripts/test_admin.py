"""Focused tests for TrustSOC Phase 5D administrative services, tenant isolation, and schema v5."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from feedback.admin import (  # noqa: E402
    AdminAuthorizationError,
    AdminConflictError,
    AdminNotFoundError,
    AdminService,
    AdminValidationError,
    authenticate_analyst_credentials,
    bootstrap_default_org_analysts,
    hash_password,
)
from feedback.store import CURRENT_SCHEMA_VERSION, FeedbackStore  # noqa: E402
from policy.models import DEFAULT_ORG_ID, build_default_policy  # noqa: E402


T0 = datetime(2026, 7, 1, 10, 0, tzinfo=timezone.utc)


def _valid_custom_policy_payload(
    *,
    policy_id: str = "acme-policy",
    status: str = "draft",
    version: int | None = None,
    effective_from: str | None = None,
    due_hours: int = 8,
    expiry_hours: int = 36,
    expiring_notice_hours: int = 4,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "policy_id": policy_id,
        "status": status,
        "evidence": {
            "min_independent_sources": 2,
            "required_context_categories": ["network_flow", "endpoint_telemetry"],
            "require_sufficiency_evaluation": True,
            "allowed_evidence_kinds": ["observed", "analyst_supplied"],
            "promote_candidate_findings": False,
        },
        "risk": {
            "priority_bands": [
                {"upper_bound": 19, "priority": "low"},
                {"upper_bound": 49, "priority": "moderate"},
                {"upper_bound": 79, "priority": "high"},
                {"upper_bound": 125, "priority": "critical"},
            ],
            "escalation_priorities": ["high", "critical"],
        },
        "review": {
            "high_impact_actions": ["isolate_host", "disable_account"],
            "mandatory_review_conditions": [
                "low_confidence",
                "high_or_critical_priority",
                "high_impact_action",
                "unresolved_material_challenges",
            ],
            "require_human_approval": True,
            "due_hours": due_hours,
            "expiry_hours": expiry_hours,
            "expiring_notice_hours": expiring_notice_hours,
        },
        "challenges": {
            "enable_material_challenges": True,
            "allow_approval_with_unresolved_material_challenges": False,
            "min_resolution_evidence_items": 1,
            "min_independent_resolution_sources": 1,
            "allowed_resolution_evidence_kinds": ["observed", "analyst_supplied"],
        },
        "threat_intel": {
            "sources": [
                {
                    "source_id": "mitre_attack",
                    "enabled": True,
                    "treat_as_factual_evidence": False,
                },
                {
                    "source_id": "nvd_cve",
                    "enabled": False,
                    "treat_as_factual_evidence": False,
                },
            ]
        },
    }
    if version is not None:
        payload["version"] = version
    if effective_from is not None:
        payload["effective_from"] = effective_from
    return payload


class AdminServiceAndSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "admin.sqlite3"
        self.store = FeedbackStore(self.db_path)
        for analyst_id, role, password in (
            ("platform-admin", "admin", "platform-secret-1"),
            ("default-manager", "review_manager", "manager-secret-1"),
            ("default-reviewer", "reviewer", "reviewer-secret-1"),
        ):
            salt_hex, hash_hex = hash_password(password)
            self.store.put_analyst(analyst_id, role, salt_hex, hash_hex, T0.isoformat())
        self.admin = AdminService(self.store)
        self.platform_actor = {
            "analyst_id": "platform-admin",
            "role": "admin",
            "organization_id": DEFAULT_ORG_ID,
        }

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def test_v4_database_migrates_to_v5_preserving_legacy_analysts_and_audit_immutability(self) -> None:
        v4_path = Path(self.tmpdir.name) / "v4-legacy.sqlite3"
        conn = sqlite3.connect(v4_path)
        conn.executescript("""
            CREATE TABLE organizations (
                organization_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE decision_audit (organization_id TEXT NOT NULL REFERENCES organizations(organization_id), decision_id TEXT NOT NULL, record_json TEXT NOT NULL, content_hash TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, decision_id));
            CREATE TABLE analysts (organization_id TEXT NOT NULL, analyst_id TEXT NOT NULL, role TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, analyst_id));
            CREATE TABLE feedback_events (organization_id TEXT NOT NULL, feedback_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, decision_id TEXT NOT NULL, event_json TEXT NOT NULL, event_hash TEXT NOT NULL, semantic_fingerprint TEXT NOT NULL, event_outcomes_json TEXT NOT NULL, supersedes_feedback_id TEXT, created_at TEXT NOT NULL, PRIMARY KEY (organization_id, feedback_id));
            CREATE TABLE reliability_projection (organization_id TEXT NOT NULL, agent_id TEXT NOT NULL, eligible_event_count INTEGER NOT NULL, outcome_sum REAL NOT NULL, reliability_index REAL, tier TEXT NOT NULL, basis TEXT NOT NULL, policy_version TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (organization_id, agent_id));
            CREATE TABLE reliability_update_events (update_id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id TEXT NOT NULL, feedback_id TEXT NOT NULL, agent_id TEXT NOT NULL, previous_state_json TEXT, new_state_json TEXT NOT NULL, explanation TEXT NOT NULL, created_at TEXT NOT NULL, content_hash TEXT NOT NULL);
            CREATE TABLE review_records (organization_id TEXT NOT NULL, decision_id TEXT NOT NULL, review_json TEXT NOT NULL, content_hash TEXT NOT NULL, PRIMARY KEY (organization_id, decision_id));
            CREATE TABLE review_events (organization_id TEXT NOT NULL, event_id TEXT NOT NULL, decision_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, actor_id TEXT, event_json TEXT NOT NULL, content_hash TEXT NOT NULL, created_at TEXT NOT NULL, sequence INTEGER NOT NULL, PRIMARY KEY (organization_id, event_id));
            CREATE TABLE notifications (organization_id TEXT NOT NULL, notification_id TEXT NOT NULL, dedupe_key TEXT NOT NULL, recipient_id TEXT NOT NULL, decision_id TEXT NOT NULL, event TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL, delivery_status TEXT NOT NULL, delivery_error TEXT, read_at TEXT, PRIMARY KEY (organization_id, notification_id));
            CREATE TABLE organization_policies (organization_id TEXT NOT NULL REFERENCES organizations(organization_id), policy_id TEXT NOT NULL, version INTEGER NOT NULL, status TEXT NOT NULL, effective_from TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL, supersedes_policy_version INTEGER, schema_version INTEGER NOT NULL, policy_json TEXT NOT NULL, content_hash TEXT NOT NULL, PRIMARY KEY (organization_id, version));
        """)
        default_pol = build_default_policy()
        salt_hex, hash_hex = hash_password("legacy-password-99")
        conn.execute(
            "INSERT INTO organizations VALUES (?, ?, 'active', ?, ?)",
            (DEFAULT_ORG_ID, "Default Organization", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO analysts VALUES (?, ?, ?, ?, ?, 1, ?)",
            (DEFAULT_ORG_ID, "legacy-analyst", "reviewer", salt_hex, hash_hex, "2026-01-01T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO organization_policies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                default_pol.organization_id,
                default_pol.policy_id,
                default_pol.version,
                default_pol.status.value,
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
                "system",
                None,
                default_pol.schema_version,
                json.dumps(default_pol.to_dict()),
                default_pol.content_hash,
            ),
        )
        conn.execute("PRAGMA user_version = 4")
        conn.commit()
        conn.close()

        upgraded = FeedbackStore(v4_path)
        try:
            self.assertEqual(
                upgraded._connection.execute("PRAGMA user_version").fetchone()[0],
                CURRENT_SCHEMA_VERSION,
            )
            auth = authenticate_analyst_credentials(
                upgraded, "legacy-analyst", "legacy-password-99"
            )
            self.assertIsNotNone(auth)
            assert auth is not None
            self.assertEqual(auth["role"], "reviewer")
            self.assertEqual(auth["organization_id"], DEFAULT_ORG_ID)

            event = upgraded.append_admin_audit_event(
                organization_id=DEFAULT_ORG_ID,
                event_id="evt-v5-check",
                actor_organization_id=DEFAULT_ORG_ID,
                actor_id="system",
                actor_role="admin",
                action="migration.check",
                resource_type="organization",
                resource_id=DEFAULT_ORG_ID,
                details={"password": "must_be_redacted", "note": "ok"},
                created_at="2026-07-01T10:00:00Z",
            )
            self.assertNotIn("password", event["details"])
            self.assertEqual(event["details"], {"note": "ok"})
            with self.assertRaises(sqlite3.IntegrityError):
                upgraded._connection.execute(
                    "UPDATE admin_audit_events SET action = 'tampered' WHERE event_id = 'evt-v5-check'"
                )
            with self.assertRaises(sqlite3.IntegrityError):
                upgraded._connection.execute(
                    "DELETE FROM admin_audit_events WHERE event_id = 'evt-v5-check'"
                )
        finally:
            upgraded.close()

    def test_authorization_blocks_reviewers_managers_forged_actors_and_cross_tenant_admin(self) -> None:
        self.admin.create_organization(
            self.platform_actor, organization_id="org-alpha", name="Alpha"
        )
        self.admin.create_organization(
            self.platform_actor, organization_id="org-beta", name="Beta"
        )
        self.admin.provision_analyst(
            self.platform_actor,
            "org-alpha",
            analyst_id="alpha-admin",
            role="admin",
            password="alpha-admin-password",
        )
        self.admin.provision_analyst(
            self.platform_actor,
            "org-beta",
            analyst_id="beta-admin",
            role="admin",
            password="beta-admin-password",
        )

        alpha_admin = {"analyst_id": "alpha-admin", "role": "admin", "organization_id": "org-alpha"}
        reviewer_actor = {"analyst_id": "default-reviewer", "role": "reviewer", "organization_id": DEFAULT_ORG_ID}
        manager_actor = {"analyst_id": "default-manager", "role": "review_manager", "organization_id": DEFAULT_ORG_ID}
        forged_actor = {"analyst_id": "default-reviewer", "role": "admin", "organization_id": DEFAULT_ORG_ID}

        for non_admin in (reviewer_actor, manager_actor, forged_actor, {}):
            with self.assertRaises(AdminAuthorizationError):
                self.admin.list_organizations(non_admin)
            with self.assertRaises(AdminAuthorizationError):
                self.admin.list_analysts(non_admin, "org-alpha")
            with self.assertRaises(AdminAuthorizationError):
                self.admin.list_policies(non_admin, "org-alpha")

        # Tenant admin cannot create orgs, list all orgs, suspend/activate orgs, or manage other orgs
        with self.assertRaises(AdminAuthorizationError):
            self.admin.create_organization(alpha_admin, organization_id="org-gamma", name="Gamma")
        with self.assertRaises(AdminAuthorizationError):
            self.admin.list_organizations(alpha_admin)
        with self.assertRaises(AdminAuthorizationError):
            self.admin.set_organization_status(alpha_admin, "org-beta", "suspended")
        with self.assertRaises(AdminAuthorizationError):
            self.admin.get_organization(alpha_admin, "org-beta")
        with self.assertRaises(AdminAuthorizationError):
            self.admin.list_analysts(alpha_admin, "org-beta")
        with self.assertRaises(AdminAuthorizationError):
            self.admin.provision_analyst(
                alpha_admin, "org-beta", analyst_id="evil", role="admin", password="password123"
            )
        with self.assertRaises(AdminAuthorizationError):
            self.admin.list_policies(alpha_admin, "org-beta")
        with self.assertRaises(AdminAuthorizationError):
            self.admin.create_policy_version(alpha_admin, "default-org", _valid_custom_policy_payload())
        with self.assertRaises(AdminAuthorizationError):
            self.admin.list_admin_audit_events(alpha_admin, "org-beta")

        # Own-org operations succeed cleanly for alpha_admin
        self.assertEqual(self.admin.get_organization(alpha_admin, "org-alpha")["name"], "Alpha")
        self.assertEqual(len(self.admin.list_analysts(alpha_admin, "org-alpha")), 1)

    def test_organization_analyst_and_policy_lifecycles_with_audit_and_immutability(self) -> None:
        org = self.admin.create_organization(
            self.platform_actor, organization_id="org-acme", name="Acme Security"
        )
        self.assertEqual(org["status"], "active")
        with self.assertRaises(AdminConflictError):
            self.admin.create_organization(self.platform_actor, organization_id="org-acme", name="Dup")
        with self.assertRaises(AdminValidationError):
            self.admin.create_organization(self.platform_actor, organization_id="../bad", name="Bad")
        with self.assertRaises(AdminConflictError):
            self.admin.set_organization_status(self.platform_actor, DEFAULT_ORG_ID, "suspended")

        # Suspend and reactivate lifecycle
        suspended = self.admin.set_organization_status(self.platform_actor, "org-acme", "suspended")
        self.assertEqual(suspended["status"], "suspended")
        activated = self.admin.set_organization_status(self.platform_actor, "org-acme", "active")
        self.assertEqual(activated["status"], "active")

        # Provision analysts in org-acme; duplicate blocked; credentials sanitized
        acme_admin_rec = self.admin.provision_analyst(
            self.platform_actor,
            "org-acme",
            analyst_id="acme-admin",
            role="admin",
            password="initial-password-1",
            display_name="Acme Admin",
        )
        acme_rev_rec = self.admin.provision_analyst(
            {"analyst_id": "acme-admin", "role": "admin", "organization_id": "org-acme"},
            "org-acme",
            analyst_id="acme-rev",
            role="reviewer",
            password="reviewer-password-1",
            display_name="Acme Reviewer",
        )
        for rec in (acme_admin_rec, acme_rev_rec):
            self.assertNotIn("password_hash", rec)
            self.assertNotIn("password_salt", rec)
        with self.assertRaises(AdminConflictError):
            self.admin.provision_analyst(
                self.platform_actor,
                "org-acme",
                analyst_id="acme-rev",
                role="reviewer",
                password="another-password-1",
            )

        acme_actor = {"analyst_id": "acme-admin", "role": "admin", "organization_id": "org-acme"}
        # Role escalation and self-deactivation blocked
        with self.assertRaises(AdminAuthorizationError):
            self.admin.update_analyst(acme_actor, "org-acme", "acme-rev", role="admin")
        with self.assertRaises(AdminAuthorizationError):
            self.admin.update_analyst(acme_actor, "org-acme", "acme-rev", role="review_manager")
        with self.assertRaises(AdminConflictError):
            self.admin.update_analyst(acme_actor, "org-acme", "acme-admin", enabled=False)

        # Password rotation + deactivate/activate work without exposing credentials
        rotated = self.admin.update_analyst(
            acme_actor, "org-acme", "acme-rev", password="rotated-password-2", display_name="Senior Reviewer"
        )
        self.assertEqual(rotated["display_name"], "Senior Reviewer")
        self.assertIsNone(
            authenticate_analyst_credentials(self.store, "acme-rev", "reviewer-password-1", organization_id="org-acme")
        )
        self.assertIsNotNone(
            authenticate_analyst_credentials(self.store, "acme-rev", "rotated-password-2", organization_id="org-acme")
        )
        self.admin.update_analyst(acme_actor, "org-acme", "acme-rev", enabled=False)
        self.assertIsNone(
            authenticate_analyst_credentials(self.store, "acme-rev", "rotated-password-2", organization_id="org-acme")
        )
        self.admin.update_analyst(acme_actor, "org-acme", "acme-rev", enabled=True)
        self.assertIsNotNone(
            authenticate_analyst_credentials(self.store, "acme-rev", "rotated-password-2", organization_id="org-acme")
        )

        # Policy validation & conflict checks reject weak/conflicting payloads without persistence
        bad_kind_payload = _valid_custom_policy_payload()
        bad_kind_payload["evidence"]["allowed_evidence_kinds"] = ["observed", "inferred"]  # type: ignore[index]
        val_report = self.admin.validate_policy_submission(acme_actor, "org-acme", bad_kind_payload)
        self.assertFalse(val_report["valid"])
        with self.assertRaises(AdminValidationError):
            self.admin.create_policy_version(acme_actor, "org-acme", bad_kind_payload)

        conflict_payload = _valid_custom_policy_payload()
        conflict_payload["review"]["require_human_approval"] = True  # type: ignore[index]
        conflict_payload["review"]["high_impact_actions"] = []  # type: ignore[index]
        conflict_payload["review"]["mandatory_review_conditions"] = []  # type: ignore[index]
        conf_report = self.admin.validate_policy_submission(acme_actor, "org-acme", conflict_payload)
        self.assertFalse(conf_report["valid"])
        self.assertTrue(conf_report["conflicts"]["has_conflicts"])
        with self.assertRaises(AdminValidationError):
            self.admin.create_policy_version(acme_actor, "org-acme", conflict_payload)
        self.assertEqual(len(self.admin.list_policies(acme_actor, "org-acme")), 0)

        # Create draft v1 -> not effective -> publish -> immutable v2 ACTIVE supersedes draft v1
        draft_v1 = self.admin.create_policy_version(
            acme_actor, "org-acme", _valid_custom_policy_payload(status="draft")
        )
        self.assertEqual(draft_v1["version"], 1)
        self.assertEqual(draft_v1["status"], "draft")
        with self.assertRaises(AdminNotFoundError):
            self.admin.get_effective_policy(acme_actor, "org-acme")

        # Overwriting version 1 fails with AdminConflictError
        with self.assertRaises(AdminConflictError):
            self.admin.create_policy_version(
                acme_actor, "org-acme", _valid_custom_policy_payload(version=1, status="active")
            )

        pub_v2 = self.admin.publish_policy_version(acme_actor, "org-acme", 1, effective_from=T0)
        self.assertEqual(pub_v2["version"], 2)
        self.assertEqual(pub_v2["status"], "active")
        self.assertEqual(pub_v2["supersedes_policy_version"], 1)
        self.assertEqual(pub_v2["created_by"], "acme-admin")
        self.assertEqual(self.admin.get_policy_version(acme_actor, "org-acme", 1)["status"], "draft")
        self.assertEqual(self.admin.get_effective_policy(acme_actor, "org-acme")["version"], 2)

        # Create draft v3 and publish v4 -> effective becomes v4, historical v2 preserved intact
        self.admin.create_policy_version(
            acme_actor, "org-acme", _valid_custom_policy_payload(status="draft", due_hours=12, expiry_hours=48)
        )
        pub_v4 = self.admin.publish_policy_version(
            acme_actor, "org-acme", 3, effective_from=T0 + timedelta(hours=1)
        )
        self.assertEqual(pub_v4["version"], 4)
        self.assertEqual(pub_v4["supersedes_policy_version"], 2)
        self.assertEqual(self.admin.get_effective_policy(acme_actor, "org-acme")["version"], 4)
        self.assertEqual(
            self.admin.get_effective_policy(acme_actor, "org-acme", effective_at=T0)["version"], 2
        )
        self.assertEqual(self.admin.get_policy_version(acme_actor, "org-acme", 2)["review"]["due_hours"], 8)

        # Verify append-only admin audit events contain all actions and zero secrets
        events, total = self.admin.list_admin_audit_events(acme_actor, "org-acme")
        self.assertGreaterEqual(total, 10)
        actions = {e["action"] for e in events}
        self.assertTrue({
            "organization.created",
            "organization.suspended",
            "organization.activated",
            "analyst.provisioned",
            "analyst.updated",
            "analyst.deactivated",
            "analyst.activated",
            "policy.created",
            "policy.published",
        } <= actions)
        serialized_events = json.dumps(events)
        self.assertNotIn("initial-password-1", serialized_events)
        self.assertNotIn("rotated-password-2", serialized_events)

    def test_suspended_org_preserves_historical_decisions_reviews_and_policies(self) -> None:
        import types as _types
        from feedback.reviews import ReviewService  # noqa: E402

        stubs = {}
        for name in ("numpy", "pandas", "faiss", "sentence_transformers"):
            if name in sys.modules:
                continue
            try:
                __import__(name)
            except ImportError:
                if name == "numpy":
                    mod = _types.SimpleNamespace(bool_=bool, asarray=lambda v, dtype=None: v)
                elif name == "pandas":
                    mod = _types.SimpleNamespace(isna=lambda _v: False)
                elif name == "sentence_transformers":
                    mod = _types.SimpleNamespace(SentenceTransformer=object)
                else:
                    mod = _types.ModuleType(name)
                stubs[name] = mod
                sys.modules[name] = mod
        try:
            from scripts.run_trustsoc import (  # noqa: E402
                persist_workflow_decision,
                run_full_workflow,
            )
        finally:
            for name in stubs:
                sys.modules.pop(name, None)

        class _ThreatStub:
            def analyze_alert(self, alert, top_k=5, *, policy=None):
                return {
                    "alert_id": alert.get("alert_id"),
                    "agent": "Threat Intelligence Agent",
                    "overall_assessment": "completed",
                    "observed_telemetry": {"endpoint_telemetry": True, "security_event_context": True},
                    "evidence_provenance": alert.get("evidence_provenance", {}),
                    "missing_context": [],
                    "mitre_candidates": [],
                    "mitre_enrichment": {"status": "disabled_by_policy"},
                    "cve_candidates": [],
                    "cve_enrichment": {"status": "disabled_by_policy", "corpus_suitable": False, "blockers": []},
                    "threat_claims": [
                        {
                            "finding_id": "ti-claim-susp-1",
                            "claim_id": "threat_activity:detection",
                            "status": "supported",
                            "statement": "Observed execution signal.",
                            "evidence_ids": [],
                        }
                    ],
                }

        self.admin.create_organization(
            self.platform_actor, organization_id="org-suspend", name="Suspend Org"
        )
        self.admin.provision_analyst(
            self.platform_actor,
            "org-suspend",
            analyst_id="susp-admin",
            role="admin",
            password="susp-admin-password",
        )
        susp_actor = {"analyst_id": "susp-admin", "role": "admin", "organization_id": "org-suspend"}
        self.admin.create_policy_version(
            susp_actor, "org-suspend", _valid_custom_policy_payload(status="draft", due_hours=6)
        )
        self.admin.publish_policy_version(susp_actor, "org-suspend", 1, effective_from=T0)

        alert = {
            "alert_id": "SUSP-WF-1",
            "event_id": "evt-susp-1",
            "source_type": "generic_siem_json",
            "source_system": "splunk",
            "timestamp": T0.isoformat(),
            "host": {"hostname": "srv-susp-1"},
            "process": {"command_line": "powershell.exe -enc AAAA"},
            "source_id": "siem-1",
        }
        wf = run_full_workflow(
            alert=alert,
            feedback_database_path=self.db_path,
            organization_id="org-suspend",
            threat_agent=_ThreatStub(),
            timestamp=T0,
        )
        self.store.close()
        persisted = persist_workflow_decision(
            wf, self.db_path, "dec-susp-1", organization_id="org-suspend"
        )
        self.assertTrue(persisted.newly_saved)

        self.store = FeedbackStore(self.db_path)
        self.admin = AdminService(self.store)
        ReviewService(self.store.for_organization("org-suspend")).ensure_review(
            persisted.record, now=T0
        )

        # Suspend org -> new authentication/API alert ingestion blocked, historical reads intact
        suspended = self.admin.set_organization_status(
            self.platform_actor, "org-suspend", "suspended"
        )
        self.assertEqual(suspended["status"], "suspended")
        self.assertIsNotNone(
            self.store.get_decision_for_org("org-suspend", "dec-susp-1")
        )
        self.assertEqual(
            self.admin.get_policy_version(susp_actor, "org-suspend", 2)["version"],
            2,
        )
        reviews = ReviewService(
            self.store.for_organization("org-suspend")
        ).list_reviews()
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["decision_id"], "dec-susp-1")

    def test_policy_and_audit_timestamps_ignore_client_created_at(self) -> None:
        self.admin.create_organization(
            self.platform_actor, organization_id="org-ts", name="Timestamp Org"
        )
        self.admin.provision_analyst(
            self.platform_actor,
            "org-ts",
            analyst_id="ts-admin",
            role="admin",
            password="ts-admin-password",
        )
        ts_actor = {"analyst_id": "ts-admin", "role": "admin", "organization_id": "org-ts"}

        for label, status_val, fake_created_at in (
            ("past-draft", "draft", "1999-01-01T00:00:00Z"),
            ("future-active", "active", "2099-01-01T00:00:00Z"),
        ):
            payload = _valid_custom_policy_payload(
                policy_id=f"ts-{label}",
                status=status_val,
            )
            payload["created_at"] = fake_created_at
            before = datetime.now(timezone.utc) - timedelta(seconds=5)
            created = self.admin.create_policy_version(ts_actor, "org-ts", payload)
            after = datetime.now(timezone.utc) + timedelta(seconds=5)

            self.assertNotEqual(created["created_at"], fake_created_at)
            parsed_created = datetime.fromisoformat(
                str(created["created_at"]).replace("Z", "+00:00")
            )
            self.assertGreaterEqual(parsed_created, before)
            self.assertLessEqual(parsed_created, after)

            events, _ = self.admin.list_admin_audit_events(ts_actor, "org-ts")
            latest_event = events[0]
            self.assertEqual(latest_event["resource_version"], created["version"])
            self.assertNotEqual(latest_event["created_at"], fake_created_at)
            parsed_event_ts = datetime.fromisoformat(
                str(latest_event["created_at"]).replace("Z", "+00:00")
            )
            self.assertGreaterEqual(parsed_event_ts, before)
            self.assertLessEqual(parsed_event_ts, after)

        # Reading historical stored records preserves their stored created_at intact
        default_v1 = self.admin.get_policy_version(
            self.platform_actor, DEFAULT_ORG_ID, 1
        )
        self.assertEqual(
            datetime.fromisoformat(str(default_v1["created_at"]).replace("Z", "+00:00")),
            build_default_policy().created_at,
        )

    def test_bootstrap_default_org_analysts_preserves_admin_changes_on_restart(self) -> None:
        cfg = {
            "platform-admin": {"password": "bootstrap-admin-pw", "role": "admin"},
            "seed-user": {"password": "bootstrap-seed-pw", "role": "reviewer"},
        }
        # Re-running bootstrap on already existing platform-admin does not overwrite its password
        bootstrap_default_org_analysts(self.store, cfg)
        self.assertIsNotNone(
            authenticate_analyst_credentials(self.store, "platform-admin", "platform-secret-1")
        )
        self.assertIsNone(
            authenticate_analyst_credentials(self.store, "platform-admin", "bootstrap-admin-pw")
        )
        # Missing account seed-user was provisioned
        self.assertIsNotNone(
            authenticate_analyst_credentials(self.store, "seed-user", "bootstrap-seed-pw")
        )

        # Admin rotates password and deactivates seed-user
        self.admin.update_analyst(
            self.platform_actor,
            DEFAULT_ORG_ID,
            "seed-user",
            password="rotated-seed-pw-2",
            enabled=False,
        )
        # Simulate restart with original config + a new account added
        cfg_restart = {
            **cfg,
            "seed-user-2": {"password": "bootstrap-seed-pw-2", "role": "review_manager"},
        }
        bootstrap_default_org_analysts(self.store, cfg_restart)

        # seed-user stays disabled and password rotation is preserved
        self.assertIsNone(
            authenticate_analyst_credentials(self.store, "seed-user", "bootstrap-seed-pw")
        )
        self.assertIsNone(
            authenticate_analyst_credentials(self.store, "seed-user", "rotated-seed-pw-2")
        )
        self.admin.update_analyst(
            self.platform_actor, DEFAULT_ORG_ID, "seed-user", enabled=True
        )
        self.assertIsNone(
            authenticate_analyst_credentials(self.store, "seed-user", "bootstrap-seed-pw")
        )
        self.assertIsNotNone(
            authenticate_analyst_credentials(self.store, "seed-user", "rotated-seed-pw-2")
        )
        self.assertIsNotNone(
            authenticate_analyst_credentials(self.store, "seed-user-2", "bootstrap-seed-pw-2")
        )

    def test_archived_organization_rejects_mutations_and_validate_rejects_archived_policy(self) -> None:
        self.admin.create_organization(
            self.platform_actor, organization_id="org-arch", name="Archived Org"
        )
        self.admin.provision_analyst(
            self.platform_actor,
            "org-arch",
            analyst_id="arch-rev",
            role="reviewer",
            password="arch-password-1",
        )
        draft = self.admin.create_policy_version(
            self.platform_actor, "org-arch", _valid_custom_policy_payload(status="draft")
        )
        # Dry-run validation must agree with create_policy_version on archived status
        archived_report = self.admin.validate_policy_submission(
            self.platform_actor,
            "org-arch",
            _valid_custom_policy_payload(status="archived"),
        )
        self.assertFalse(archived_report["valid"])
        self.assertIn(
            "DIRECT_ARCHIVED_POLICY_FORBIDDEN",
            {item["code"] for item in archived_report["validation"]["errors"]},
        )

        # Mark organization archived directly in storage (matches archived lifecycle state)
        self.store.update_organization("org-arch", status="archived")

        with self.assertRaises(AdminConflictError):
            self.admin.set_organization_status(self.platform_actor, "org-arch", "active")
        with self.assertRaises(AdminConflictError):
            self.admin.provision_analyst(
                self.platform_actor,
                "org-arch",
                analyst_id="arch-new",
                role="reviewer",
                password="arch-password-2",
            )
        with self.assertRaises(AdminConflictError):
            self.admin.update_analyst(
                self.platform_actor,
                "org-arch",
                "arch-rev",
                display_name="Blocked Update",
            )
        with self.assertRaises(AdminConflictError):
            self.admin.create_policy_version(
                self.platform_actor,
                "org-arch",
                _valid_custom_policy_payload(status="draft"),
            )
        with self.assertRaises(AdminConflictError):
            self.admin.publish_policy_version(
                self.platform_actor, "org-arch", draft["version"]
            )

        # Historical read access remains intact for archived organizations
        self.assertEqual(
            self.admin.get_organization(self.platform_actor, "org-arch")["status"],
            "archived",
        )
        self.assertEqual(len(self.admin.list_analysts(self.platform_actor, "org-arch")), 1)
        self.assertEqual(
            self.admin.get_policy_version(
                self.platform_actor, "org-arch", draft["version"]
            )["version"],
            draft["version"],
        )
        events, total = self.admin.list_admin_audit_events(self.platform_actor, "org-arch")
        self.assertGreaterEqual(total, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
