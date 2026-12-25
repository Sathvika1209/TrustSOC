"""SQLite persistence for organization-isolated decision, feedback, and reliability audit data."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from itertools import count
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any, Iterator

from feedback.models import (
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    ReliabilityState,
    canonical_json,
)
from policy.conflicts import PolicyConflictError, detect_policy_conflicts
from policy.loader import (
    PolicyIntegrityError,
    extract_policy_snapshot_from_decision_report,
    resolve_effective_policy_from_versions,
)
from policy.models import (
    DEFAULT_ORG_ID,
    DEFAULT_POLICY_TIMESTAMP,
    OrganizationPolicy,
    PolicyStatus,
    build_default_policy,
    canonical_policy_json,
    format_utc_timestamp,
    is_valid_identifier,
)
from policy.validation import require_valid_policy


_AGENT_IDS = (
    "threat_intelligence",
    "risk_assessment",
    "context_analysis",
    "decision_intelligence",
)
_TENANT_TABLES = (
    "decision_audit",
    "analysts",
    "feedback_events",
    "reliability_projection",
    "reliability_update_events",
    "review_records",
    "review_events",
    "notifications",
)
_VALID_ORGANIZATION_STATUSES = frozenset({"active", "suspended", "archived"})
_VALID_INGESTION_JOB_STATUSES = frozenset({
    "queued",
    "processing",
    "retrying",
    "completed",
    "failed",
    "dead_letter",
})
_ADMIN_AUDIT_REDACT_KEYS = frozenset({"password", "password_hash", "password_salt", "secret", "token"})
_UNSET = object()
CURRENT_SCHEMA_VERSION = 6
_MAX_JOB_ERROR_LEN = 512


def _digest(serialized: str) -> str:
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _utc_now_iso() -> str:
    return format_utc_timestamp(datetime.now(timezone.utc))


def _require_organization_id(organization_id: Any) -> str:
    if not isinstance(organization_id, str) or not organization_id:
        raise ValueError("organization_id must be a non-empty valid identifier.")
    if organization_id.strip() != organization_id or not is_valid_identifier(organization_id):
        raise ValueError(
            "organization_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ "
            "without surrounding whitespace."
        )
    return organization_id


def _assert_payload_org_alignment(
    payload: dict[str, Any], organization_id: str, label: str
) -> None:
    if "organization_id" in payload and payload["organization_id"] != organization_id:
        raise ValueError(
            f"{label} organization_id {payload['organization_id']!r} does not "
            f"match target organization {organization_id!r}."
        )


class OrganizationScopedStore:
    """Explicit organization-bound view over FeedbackStore preventing cross-tenant queries."""

    def __init__(self, store: "FeedbackStore", organization_id: str):
        if not isinstance(store, FeedbackStore):
            raise TypeError("store must be a FeedbackStore instance.")
        self._store = store
        self._organization_id = _require_organization_id(organization_id)

    @property
    def organization_id(self) -> str:
        return self._organization_id

    @property
    def agent_ids(self) -> tuple[str, ...]:
        return self._store.agent_ids

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._store.transaction() as connection:
            yield connection

    def close(self) -> None:
        self._store.close()

    def get_organization(self) -> dict[str, Any] | None:
        return self._store.get_organization(self._organization_id)

    def save_policy(self, policy: OrganizationPolicy) -> OrganizationPolicy:
        return self._store.save_policy_for_org(self._organization_id, policy)

    def get_policy_version(self, version: int) -> OrganizationPolicy | None:
        return self._store.get_policy_version_for_org(self._organization_id, version)

    def list_policies(
        self, *, status: PolicyStatus | str | None = None
    ) -> tuple[OrganizationPolicy, ...]:
        return self._store.list_policies_for_org(self._organization_id, status=status)

    def get_effective_policy(
        self, effective_at: datetime | None = None
    ) -> OrganizationPolicy:
        return self._store.get_effective_policy_for_org(
            self._organization_id, effective_at=effective_at
        )

    def put_analyst(
        self,
        analyst_id: str,
        role: str,
        password_salt: str,
        password_hash: str,
        created_at: str,
    ) -> None:
        self._store.put_analyst_for_org(
            self._organization_id,
            analyst_id,
            role,
            password_salt,
            password_hash,
            created_at,
        )

    def create_analyst(
        self,
        analyst_id: str,
        role: str,
        password_salt: str,
        password_hash: str,
        created_at: str,
        *,
        display_name: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        return self._store.create_analyst_for_org(
            self._organization_id,
            analyst_id,
            role,
            password_salt,
            password_hash,
            created_at,
            display_name=display_name,
            enabled=enabled,
        )

    def update_analyst(
        self,
        analyst_id: str,
        *,
        display_name: Any = _UNSET,
        password_salt: str | None = None,
        password_hash: str | None = None,
        enabled: bool | None = None,
        updated_at: str | None = None,
    ) -> dict[str, Any] | None:
        return self._store.update_analyst_for_org(
            self._organization_id,
            analyst_id,
            display_name=display_name,
            password_salt=password_salt,
            password_hash=password_hash,
            enabled=enabled,
            updated_at=updated_at,
        )

    def get_analyst(self, analyst_id: str) -> dict[str, Any] | None:
        return self._store.get_analyst_for_org(self._organization_id, analyst_id)

    def list_analysts(
        self, *, include_disabled: bool = False
    ) -> tuple[dict[str, Any], ...]:
        return self._store.list_analysts_for_org(
            self._organization_id, include_disabled=include_disabled
        )

    def disable_analyst(self, analyst_id: str) -> bool:
        return self._store.disable_analyst_for_org(self._organization_id, analyst_id)

    def delete_analyst(self, analyst_id: str) -> bool:
        return self._store.delete_analyst_for_org(self._organization_id, analyst_id)

    def append_admin_audit_event(
        self,
        *,
        event_id: str,
        actor_organization_id: str,
        actor_id: str,
        actor_role: str,
        action: str,
        resource_type: str,
        resource_id: str,
        resource_version: int | None = None,
        details: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        return self._store.append_admin_audit_event(
            organization_id=self._organization_id,
            event_id=event_id,
            actor_organization_id=actor_organization_id,
            actor_id=actor_id,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_version=resource_version,
            details=details,
            created_at=created_at,
        )

    def list_admin_audit_events(
        self, *, limit: int = 100, offset: int = 0
    ) -> tuple[tuple[dict[str, Any], ...], int]:
        return self._store.list_admin_audit_events_for_org(
            self._organization_id, limit=limit, offset=offset
        )

    def create_review(self, decision_id: str, review: dict[str, Any]) -> bool:
        return self._store.create_review_for_org(
            self._organization_id, decision_id, review
        )

    def get_review(self, decision_id: str) -> dict[str, Any] | None:
        return self._store.get_review_for_org(self._organization_id, decision_id)

    def get_reviews_by_ids(
        self, decision_ids: list[str] | tuple[str, ...] | set[str]
    ) -> dict[str, dict[str, Any]]:
        return self._store.get_reviews_by_ids_for_org(
            self._organization_id, decision_ids
        )

    def update_review(self, decision_id: str, review: dict[str, Any]) -> None:
        self._store.update_review_for_org(
            self._organization_id, decision_id, review
        )

    def list_reviews(self) -> tuple[dict[str, Any], ...]:
        return self._store.list_reviews_for_org(self._organization_id)

    def append_review_event(self, event: dict[str, Any]) -> bool:
        return self._store.append_review_event_for_org(self._organization_id, event)

    def find_review_event(self, idempotency_key: str) -> dict[str, Any] | None:
        return self._store.find_review_event_for_org(
            self._organization_id, idempotency_key
        )

    def list_review_events(self, decision_id: str) -> tuple[dict[str, Any], ...]:
        return self._store.list_review_events_for_org(
            self._organization_id, decision_id
        )

    def add_notification(self, notification: dict[str, Any]) -> bool:
        return self._store.add_notification_for_org(
            self._organization_id, notification
        )

    def list_notifications(
        self,
        recipient_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> tuple[dict[str, Any], ...]:
        return self._store.list_notifications_for_org(
            self._organization_id, recipient_id, limit=limit, offset=offset
        )

    def list_notifications_page(
        self,
        recipient_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int, int]:
        return self._store.list_notifications_page_for_org(
            self._organization_id, recipient_id, limit=limit, offset=offset
        )

    def mark_notification_read(
        self, notification_id: str, recipient_id: str, read_at: str
    ) -> bool:
        return self._store.mark_notification_read_for_org(
            self._organization_id, notification_id, recipient_id, read_at
        )

    def delete_notification(self, notification_id: str) -> bool:
        return self._store.delete_notification_for_org(
            self._organization_id, notification_id
        )

    def existing_notification_dedupe_keys(
        self, dedupe_keys: list[str] | tuple[str, ...] | set[str]
    ) -> set[str]:
        return self._store.existing_notification_dedupe_keys_for_org(
            self._organization_id, dedupe_keys
        )

    def max_policy_expiring_notice_hours(self) -> int | None:
        return self._store.max_policy_expiring_notice_hours_for_org(
            self._organization_id
        )

    def count_decisions_and_max_notice_hours(self) -> tuple[int, int | None]:
        return self._store.count_decisions_and_max_notice_hours_for_org(
            self._organization_id
        )

    def record_decision(self, record: DecisionAuditRecord) -> bool:
        return self._store.record_decision_for_org(self._organization_id, record)

    def get_decision(self, decision_id: str) -> DecisionAuditRecord | None:
        return self._store.get_decision_for_org(self._organization_id, decision_id)

    def get_decisions_by_ids(
        self, decision_ids: list[str] | tuple[str, ...] | set[str]
    ) -> dict[str, DecisionAuditRecord]:
        return self._store.get_decisions_by_ids_for_org(
            self._organization_id, decision_ids
        )

    def list_decisions(
        self, *, limit: int = 100, offset: int = 0
    ) -> tuple[tuple[DecisionAuditRecord, ...], int]:
        return self._store.list_decisions_for_org(
            self._organization_id, limit=limit, offset=offset
        )

    def list_decisions_page(
        self, *, limit: int = 100, offset: int = 0
    ) -> tuple[DecisionAuditRecord, ...]:
        return self._store.list_decisions_page_for_org(
            self._organization_id, limit=limit, offset=offset
        )

    def list_all_decisions(self) -> tuple[DecisionAuditRecord, ...]:
        return self._store.list_all_decisions_for_org(self._organization_id)

    def find_decisions_by_investigation(
        self, investigation_id: str
    ) -> tuple[DecisionAuditRecord, ...]:
        return self._store.find_decisions_by_investigation_for_org(
            self._organization_id, investigation_id
        )

    def find_feedback_by_idempotency(
        self, idempotency_key: str
    ) -> sqlite3.Row | None:
        return self._store.find_feedback_by_idempotency_for_org(
            self._organization_id, idempotency_key
        )

    def find_feedback(self, feedback_id: str) -> sqlite3.Row | None:
        return self._store.find_feedback_for_org(self._organization_id, feedback_id)

    def has_correction(self, feedback_id: str) -> bool:
        return self._store.has_correction_for_org(self._organization_id, feedback_id)

    def insert_feedback(
        self,
        event: AnalystFeedbackEvent,
        event_outcomes: dict[str, dict[str, Any]],
    ) -> None:
        self._store.insert_feedback_for_org(
            self._organization_id, event, event_outcomes
        )

    def feedback_rows(self, decision_id: str | None = None) -> tuple[sqlite3.Row, ...]:
        return self._store.feedback_rows_for_org(self._organization_id, decision_id)

    def list_correction_decision_ids(self) -> set[str]:
        return self._store.list_correction_decision_ids_for_org(self._organization_id)

    def feedback_bundle_by_decisions(
        self, decision_ids: list[str] | tuple[str, ...] | set[str]
    ) -> tuple[dict[str, tuple[dict[str, Any], ...]], dict[str, tuple[sqlite3.Row, ...]]]:
        return self._store.feedback_bundle_by_decisions_for_org(
            self._organization_id, decision_ids
        )

    def set_projection(self, state: ReliabilityState) -> None:
        self._store.set_projection_for_org(self._organization_id, state)

    def get_projection(self, agent_id: str) -> ReliabilityState | None:
        return self._store.get_projection_for_org(self._organization_id, agent_id)

    def list_projections(self) -> tuple[ReliabilityState, ...]:
        return self._store.list_projections_for_org(self._organization_id)

    def record_reliability_update(
        self,
        *,
        feedback_id: str,
        agent_id: str,
        previous_state: dict[str, Any] | None,
        new_state: dict[str, Any],
        explanation: str,
        created_at: str,
    ) -> None:
        self._store.record_reliability_update_for_org(
            self._organization_id,
            feedback_id=feedback_id,
            agent_id=agent_id,
            previous_state=previous_state,
            new_state=new_state,
            explanation=explanation,
            created_at=created_at,
        )

    def list_reliability_updates(self, agent_id: str) -> tuple[dict[str, Any], ...]:
        return self._store.list_reliability_updates_for_org(
            self._organization_id, agent_id
        )

    def list_feedback_events(self, decision_id: str) -> tuple[dict[str, Any], ...]:
        return self._store.list_feedback_events_for_org(
            self._organization_id, decision_id
        )

    def enqueue_ingestion_job(
        self,
        *,
        job_id: str,
        source_type: str,
        integration_name: str,
        idempotency_key: str,
        event_id: str | None,
        payload_fingerprint: str,
        canonical_event_json: str,
        top_k: int = 5,
        max_attempts: int = 5,
        received_at: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        return self._store.enqueue_ingestion_job_for_org(
            self._organization_id,
            job_id=job_id,
            source_type=source_type,
            integration_name=integration_name,
            idempotency_key=idempotency_key,
            event_id=event_id,
            payload_fingerprint=payload_fingerprint,
            canonical_event_json=canonical_event_json,
            top_k=top_k,
            max_attempts=max_attempts,
            received_at=received_at,
        )

    def get_ingestion_job(
        self, job_id: str, *, include_payload: bool = False
    ) -> dict[str, Any] | None:
        return self._store.get_ingestion_job_for_org(
            self._organization_id, job_id, include_payload=include_payload
        )

    def list_ingestion_jobs(
        self,
        *,
        status: str | None = None,
        source_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int]:
        return self._store.list_ingestion_jobs_for_org(
            self._organization_id,
            status=status,
            source_type=source_type,
            limit=limit,
            offset=offset,
        )

    def requeue_ingestion_job(self, job_id: str) -> dict[str, Any] | None:
        return self._store.requeue_ingestion_job_for_org(
            self._organization_id, job_id
        )

    def ingestion_job_counts(self, *, source_type: str | None = None) -> dict[str, int]:
        return self._store.ingestion_job_counts_for_org(
            self._organization_id, source_type=source_type
        )


def database_file_identity(path: str | Path) -> tuple[str, int, int] | None:
    """Return `(resolved_path, st_dev, st_ino)` for a non-empty SQLite file."""
    raw_path = str(path)
    if raw_path == ":memory:":
        return None
    try:
        resolved = str(Path(raw_path).resolve())
        details = os.stat(resolved)
    except OSError:
        return None
    if details.st_size == 0:
        return None
    return (resolved, details.st_dev, details.st_ino)


class FeedbackStore:
    """Atomic, organization-isolated SQLite store; callers should close it when finished."""

    def __init__(
        self,
        path: str | Path,
        *,
        compatibility_organization_id: str | None = DEFAULT_ORG_ID,
        initialize: bool = True,
        check_same_thread: bool = True,
    ):
        self.path = str(path)
        self._compatibility_organization_id = (
            None
            if compatibility_organization_id is None
            else _require_organization_id(compatibility_organization_id)
        )
        self._savepoint_counter = count(1)
        self._closed = False
        should_init = initialize or self.path == ":memory:"
        if self.path != ":memory:" and should_init:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            self._secure_sqlite_files(create=True)
        self._connection = sqlite3.connect(
            self.path,
            timeout=30,
            isolation_level=None,
            check_same_thread=check_same_thread,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        try:
            if should_init:
                self._initialize()
                # Avoid a redundant WAL mode write-check when already in WAL mode.
                current_mode = self._connection.execute("PRAGMA journal_mode").fetchone()
                if current_mode is None or str(current_mode[0]).lower() != "wal":
                    self._connection.execute("PRAGMA journal_mode = WAL")
                self._secure_sqlite_files(create=True)
        except Exception:
            self._closed = True
            self._connection.close()
            raise

    def for_organization(self, organization_id: str) -> OrganizationScopedStore:
        """Return a store wrapper strictly bound to one validated organization_id."""
        return OrganizationScopedStore(self, organization_id)

    def _legacy_org_id(self) -> str:
        if self._compatibility_organization_id is None:
            raise ValueError(
                "An explicit organization_id is required; unscoped store access is disabled."
            )
        return self._compatibility_organization_id

    @staticmethod
    def _read_schema_version(connection: sqlite3.Connection) -> int:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])

    def _initialize(self) -> None:
        connection = self._connection
        version = self._read_schema_version(connection)
        if version > CURRENT_SCHEMA_VERSION:
            raise ValueError(
                f"Database schema version {version} is newer than "
                f"supported version {CURRENT_SCHEMA_VERSION}."
            )
        if version == CURRENT_SCHEMA_VERSION:
            return

        # Toggle PRAGMA foreign_keys outside the exclusive transaction cleanly
        # so both fresh creation and concurrent legacy migration behave safely.
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("BEGIN EXCLUSIVE")
        try:
            locked_version = self._read_schema_version(connection)
            if locked_version > CURRENT_SCHEMA_VERSION:
                raise ValueError(
                    f"Database schema version {locked_version} is newer than "
                    f"supported version {CURRENT_SCHEMA_VERSION}."
                )
            if locked_version == CURRENT_SCHEMA_VERSION:
                connection.commit()
                return

            existing_tables = {
                row["name"]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            has_legacy_tables = bool(existing_tables & set(_TENANT_TABLES))
            if not has_legacy_tables:
                self._create_v3_schema(connection)
                self._seed_default_organization(connection)
                self._ensure_v4_policy_schema(connection)
                self._seed_default_policy(connection)
                self._ensure_v5_admin_schema(connection)
                self._ensure_v6_ingestion_jobs_schema(connection)
            else:
                if locked_version < 3:
                    self._ensure_legacy_v2_tables(connection)
                    self._migrate_legacy_to_v3(connection)
                if locked_version < 4:
                    self._ensure_v4_policy_schema(connection)
                    self._seed_default_policy(connection)
                if locked_version < 5:
                    self._ensure_v5_admin_schema(connection)
                if locked_version < 6:
                    self._ensure_v6_ingestion_jobs_schema(connection)
                fk_violations = connection.execute("PRAGMA foreign_key_check").fetchall()
                if fk_violations:
                    raise sqlite3.IntegrityError(
                        "Legacy database failed foreign-key verification during migration."
                    )
            connection.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.execute("PRAGMA foreign_keys = ON")

    @staticmethod
    def _seed_default_organization(connection: sqlite3.Connection) -> None:
        default_stamp = format_utc_timestamp(DEFAULT_POLICY_TIMESTAMP)
        connection.execute(
            """
            INSERT INTO organizations (
                organization_id, name, status, created_at, updated_at
            ) VALUES (?, ?, 'active', ?, ?)
            ON CONFLICT(organization_id) DO NOTHING
            """,
            (DEFAULT_ORG_ID, "Default Organization", default_stamp, default_stamp),
        )

    @staticmethod
    def _seed_default_policy(connection: sqlite3.Connection) -> None:
        default_policy = build_default_policy()
        connection.execute(
            """
            INSERT INTO organization_policies (
                organization_id, policy_id, version, status,
                effective_from, created_at, created_by,
                supersedes_policy_version, schema_version,
                policy_json, content_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(organization_id, version) DO NOTHING
            """,
            (
                default_policy.organization_id,
                default_policy.policy_id,
                default_policy.version,
                default_policy.status.value,
                format_utc_timestamp(default_policy.effective_from),
                format_utc_timestamp(default_policy.created_at),
                default_policy.created_by,
                default_policy.supersedes_policy_version,
                default_policy.schema_version,
                canonical_policy_json(default_policy.to_dict()),
                default_policy.content_hash,
            ),
        )

    @staticmethod
    def _ensure_v4_policy_schema(connection: sqlite3.Connection) -> None:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS organization_policies (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                policy_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('draft', 'active', 'archived')),
                effective_from TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL,
                supersedes_policy_version INTEGER,
                schema_version INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                PRIMARY KEY (organization_id, version),
                UNIQUE (organization_id, policy_id, version),
                FOREIGN KEY (organization_id, supersedes_policy_version)
                    REFERENCES organization_policies(organization_id, version)
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS organization_policies_effective_idx
            ON organization_policies(
                organization_id, status, effective_from DESC, version DESC
            )
        """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_organization_policies_mutation
            BEFORE UPDATE ON organization_policies
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Persisted organization policy versions are immutable and cannot be modified.'
                );
            END
        """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_organization_policies_deletion
            BEFORE DELETE ON organization_policies
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Persisted organization policy versions are immutable and cannot be deleted.'
                );
            END
        """)

    def _ensure_v5_admin_schema(self, connection: sqlite3.Connection) -> None:
        self._ensure_column("analysts", "display_name", "TEXT")
        self._ensure_column("analysts", "updated_at", "TEXT")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS admin_audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                actor_organization_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                resource_version INTEGER,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                content_hash TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS admin_audit_org_seq_idx
            ON admin_audit_events(organization_id, sequence DESC)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS admin_audit_actor_idx
            ON admin_audit_events(actor_organization_id, actor_id, sequence DESC)
        """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_admin_audit_events_mutation
            BEFORE UPDATE ON admin_audit_events
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Administrative audit events are append-only and cannot be modified.'
                );
            END
        """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_admin_audit_events_deletion
            BEFORE DELETE ON admin_audit_events
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Administrative audit events are append-only and cannot be deleted.'
                );
            END
        """)

    def _create_v3_schema(self, connection: sqlite3.Connection) -> None:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS organizations (
                organization_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'suspended', 'archived')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS decision_audit (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                decision_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, decision_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analysts (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                analyst_id TEXT NOT NULL,
                role TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, analyst_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS feedback_events (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                feedback_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                event_json TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                semantic_fingerprint TEXT NOT NULL,
                event_outcomes_json TEXT NOT NULL,
                supersedes_feedback_id TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, feedback_id),
                UNIQUE (organization_id, idempotency_key),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id),
                FOREIGN KEY (organization_id, supersedes_feedback_id)
                    REFERENCES feedback_events(organization_id, feedback_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reliability_projection (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                agent_id TEXT NOT NULL,
                eligible_event_count INTEGER NOT NULL,
                outcome_sum REAL NOT NULL,
                reliability_index REAL,
                tier TEXT NOT NULL,
                basis TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, agent_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reliability_update_events (
                update_id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                feedback_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                previous_state_json TEXT,
                new_state_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                FOREIGN KEY (organization_id, feedback_id)
                    REFERENCES feedback_events(organization_id, feedback_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS review_records (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                decision_id TEXT NOT NULL,
                review_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                PRIMARY KEY (organization_id, decision_id),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS review_events (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                event_id TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                actor_id TEXT,
                event_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                PRIMARY KEY (organization_id, event_id),
                UNIQUE (organization_id, idempotency_key),
                UNIQUE (organization_id, sequence),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id),
                FOREIGN KEY (organization_id, actor_id)
                    REFERENCES analysts(organization_id, analyst_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                notification_id TEXT NOT NULL,
                dedupe_key TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                event TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                delivery_status TEXT NOT NULL,
                delivery_error TEXT,
                read_at TEXT,
                PRIMARY KEY (organization_id, notification_id),
                UNIQUE (organization_id, dedupe_key),
                FOREIGN KEY (organization_id, recipient_id)
                    REFERENCES analysts(organization_id, analyst_id),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id)
            )
        """)
        self._create_v3_indexes_and_triggers(connection)

    @staticmethod
    def _backfill_review_event_sequences(connection: sqlite3.Connection) -> None:
        null_rows = connection.execute(
            "SELECT rowid FROM review_events WHERE sequence IS NULL "
            "ORDER BY created_at, event_id, rowid"
        ).fetchall()
        if not null_rows:
            return
        next_sequence = (
            connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) FROM review_events "
                "WHERE sequence IS NOT NULL"
            ).fetchone()[0]
            + 1
        )
        for row in null_rows:
            connection.execute(
                "UPDATE review_events SET sequence = ? WHERE rowid = ?",
                (next_sequence, row["rowid"]),
            )
            next_sequence += 1

    @staticmethod
    def _create_v3_indexes_and_triggers(connection: sqlite3.Connection) -> None:
        connection.execute("""
            CREATE INDEX IF NOT EXISTS organizations_status_idx
            ON organizations(status, organization_id)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS decision_audit_org_created_idx
            ON decision_audit(organization_id, created_at DESC, decision_id)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS analysts_org_enabled_idx
            ON analysts(organization_id, enabled, analyst_id)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS feedback_decision_idx
            ON feedback_events(organization_id, decision_id, created_at, feedback_id)
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS feedback_single_correction_idx
            ON feedback_events(organization_id, supersedes_feedback_id)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS reliability_update_org_agent_idx
            ON reliability_update_events(organization_id, agent_id, update_id)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS review_events_decision_idx
            ON review_events(organization_id, decision_id, sequence)
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS review_event_sequence_idx
            ON review_events(organization_id, sequence)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS notification_recipient_idx
            ON notifications(organization_id, recipient_id, created_at, notification_id)
        """)
        for table_name in _TENANT_TABLES:
            connection.execute(
                f"""
                CREATE TRIGGER IF NOT EXISTS prevent_{table_name}_org_reassignment
                BEFORE UPDATE OF organization_id ON {table_name}
                WHEN NEW.organization_id IS NOT OLD.organization_id
                BEGIN
                    SELECT RAISE(ABORT, 'organization_id is immutable and cannot be reassigned.');
                END
                """
            )

    def _ensure_legacy_v2_tables(self, connection: sqlite3.Connection) -> None:
        """Normalize v0/v1 databases to v2 shape before multi-org table migration."""
        connection.execute("""
            CREATE TABLE IF NOT EXISTS decision_audit (
                decision_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS feedback_events (
                feedback_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                event_json TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                semantic_fingerprint TEXT NOT NULL,
                event_outcomes_json TEXT NOT NULL,
                supersedes_feedback_id TEXT UNIQUE
                    REFERENCES feedback_events(feedback_id),
                created_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reliability_projection (
                agent_id TEXT PRIMARY KEY,
                eligible_event_count INTEGER NOT NULL,
                outcome_sum REAL NOT NULL,
                reliability_index REAL,
                tier TEXT NOT NULL,
                basis TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reliability_update_events (
                update_id INTEGER PRIMARY KEY AUTOINCREMENT,
                feedback_id TEXT NOT NULL REFERENCES feedback_events(feedback_id),
                agent_id TEXT NOT NULL,
                previous_state_json TEXT,
                new_state_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                content_hash TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analysts (
                analyst_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS review_records (
                decision_id TEXT PRIMARY KEY
                    REFERENCES decision_audit(decision_id),
                review_json TEXT NOT NULL,
                content_hash TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS review_events (
                event_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                idempotency_key TEXT NOT NULL UNIQUE,
                actor_id TEXT REFERENCES analysts(analyst_id),
                event_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                sequence INTEGER
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                notification_id TEXT PRIMARY KEY,
                dedupe_key TEXT NOT NULL UNIQUE,
                recipient_id TEXT NOT NULL REFERENCES analysts(analyst_id),
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                event TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                delivery_status TEXT NOT NULL,
                delivery_error TEXT,
                read_at TEXT
            )
        """)
        self._ensure_column("review_events", "sequence", "INTEGER")
        self._backfill_review_event_sequences(connection)
        self._ensure_column("feedback_events", "supersedes_feedback_id", "TEXT")
        had_reliability_hash = (
            "content_hash" in self._table_columns("reliability_update_events")
        )
        if not had_reliability_hash:
            self._ensure_column("reliability_update_events", "content_hash", "TEXT")
        if not had_reliability_hash or connection.execute(
            "SELECT 1 FROM reliability_update_events "
            "WHERE content_hash IS NULL LIMIT 1"
        ).fetchone():
            self._backfill_reliability_hashes()

    def _migrate_legacy_to_v3(self, connection: sqlite3.Connection) -> None:
        """Backfill legacy rows into default-org and upgrade PKs/FKs atomically."""
        connection.execute("""
            CREATE TABLE IF NOT EXISTS organizations (
                organization_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'suspended', 'archived')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        self._seed_default_organization(connection)

        # Preserve every existing ID, JSON payload, timestamp, and content hash exactly;
        # table swap is required in SQLite to convert single-column PKs/UNIQUEs into
        # composite (organization_id, ...) constraints and cross-table tenant FKs.
        connection.execute("""
            CREATE TABLE decision_audit__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                decision_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, decision_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("decision_audit")
        connection.execute(
            f"""
            INSERT INTO decision_audit__v3_tmp (
                organization_id, decision_id, record_json, content_hash, created_at
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   decision_id, record_json, content_hash, created_at
            FROM decision_audit
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE analysts__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                analyst_id TEXT NOT NULL,
                role TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, analyst_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("analysts")
        connection.execute(
            f"""
            INSERT INTO analysts__v3_tmp (
                organization_id, analyst_id, role, password_salt,
                password_hash, enabled, created_at
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   analyst_id, role, password_salt, password_hash, enabled, created_at
            FROM analysts
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE feedback_events__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                feedback_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                event_json TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                semantic_fingerprint TEXT NOT NULL,
                event_outcomes_json TEXT NOT NULL,
                supersedes_feedback_id TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, feedback_id),
                UNIQUE (organization_id, idempotency_key),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id),
                FOREIGN KEY (organization_id, supersedes_feedback_id)
                    REFERENCES feedback_events(organization_id, feedback_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("feedback_events")
        connection.execute(
            f"""
            INSERT INTO feedback_events__v3_tmp (
                organization_id, feedback_id, idempotency_key, decision_id,
                event_json, event_hash, semantic_fingerprint,
                event_outcomes_json, supersedes_feedback_id, created_at
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   feedback_id, idempotency_key, decision_id,
                   event_json, event_hash, semantic_fingerprint,
                   event_outcomes_json, supersedes_feedback_id, created_at
            FROM feedback_events
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE reliability_projection__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                agent_id TEXT NOT NULL,
                eligible_event_count INTEGER NOT NULL,
                outcome_sum REAL NOT NULL,
                reliability_index REAL,
                tier TEXT NOT NULL,
                basis TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, agent_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("reliability_projection")
        connection.execute(
            f"""
            INSERT INTO reliability_projection__v3_tmp (
                organization_id, agent_id, eligible_event_count, outcome_sum,
                reliability_index, tier, basis, policy_version, updated_at
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   agent_id, eligible_event_count, outcome_sum,
                   reliability_index, tier, basis, policy_version, updated_at
            FROM reliability_projection
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE reliability_update_events__v3_tmp (
                update_id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                feedback_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                previous_state_json TEXT,
                new_state_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                FOREIGN KEY (organization_id, feedback_id)
                    REFERENCES feedback_events(organization_id, feedback_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("reliability_update_events")
        connection.execute(
            f"""
            INSERT INTO reliability_update_events__v3_tmp (
                update_id, organization_id, feedback_id, agent_id,
                previous_state_json, new_state_json, explanation,
                created_at, content_hash
            )
            SELECT update_id,
                   {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   feedback_id, agent_id, previous_state_json,
                   new_state_json, explanation, created_at, content_hash
            FROM reliability_update_events
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE review_records__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                decision_id TEXT NOT NULL,
                review_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                PRIMARY KEY (organization_id, decision_id),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("review_records")
        connection.execute(
            f"""
            INSERT INTO review_records__v3_tmp (
                organization_id, decision_id, review_json, content_hash
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   decision_id, review_json, content_hash
            FROM review_records
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE review_events__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                event_id TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                actor_id TEXT,
                event_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                PRIMARY KEY (organization_id, event_id),
                UNIQUE (organization_id, idempotency_key),
                UNIQUE (organization_id, sequence),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id),
                FOREIGN KEY (organization_id, actor_id)
                    REFERENCES analysts(organization_id, analyst_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("review_events")
        connection.execute(
            f"""
            INSERT INTO review_events__v3_tmp (
                organization_id, event_id, decision_id, idempotency_key,
                actor_id, event_json, content_hash, created_at, sequence
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   event_id, decision_id, idempotency_key,
                   actor_id, event_json, content_hash, created_at,
                   COALESCE(sequence, rowid)
            FROM review_events
            """,
            (DEFAULT_ORG_ID,),
        )

        connection.execute("""
            CREATE TABLE notifications__v3_tmp (
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                notification_id TEXT NOT NULL,
                dedupe_key TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                event TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                delivery_status TEXT NOT NULL,
                delivery_error TEXT,
                read_at TEXT,
                PRIMARY KEY (organization_id, notification_id),
                UNIQUE (organization_id, dedupe_key),
                FOREIGN KEY (organization_id, recipient_id)
                    REFERENCES analysts(organization_id, analyst_id),
                FOREIGN KEY (organization_id, decision_id)
                    REFERENCES decision_audit(organization_id, decision_id)
            )
        """)
        has_org_col = "organization_id" in self._table_columns("notifications")
        connection.execute(
            f"""
            INSERT INTO notifications__v3_tmp (
                organization_id, notification_id, dedupe_key, recipient_id,
                decision_id, event, payload_json, created_at,
                delivery_status, delivery_error, read_at
            )
            SELECT {"COALESCE(organization_id, ?)" if has_org_col else "?"},
                   notification_id, dedupe_key, recipient_id,
                   decision_id, event, payload_json, created_at,
                   delivery_status, delivery_error, read_at
            FROM notifications
            """,
            (DEFAULT_ORG_ID,),
        )

        for table_name in (
            "notifications",
            "review_events",
            "review_records",
            "reliability_update_events",
            "reliability_projection",
            "feedback_events",
            "analysts",
            "decision_audit",
        ):
            connection.execute(f"DROP TABLE {table_name}")
            connection.execute(
                f"ALTER TABLE {table_name}__v3_tmp RENAME TO {table_name}"
            )

        self._create_v3_indexes_and_triggers(connection)

    @staticmethod
    def _backfill_review_event_sequences(connection: sqlite3.Connection) -> None:
        null_rows = connection.execute(
            "SELECT rowid FROM review_events WHERE sequence IS NULL "
            "ORDER BY created_at, event_id, rowid"
        ).fetchall()
        if not null_rows:
            return
        next_sequence = (
            connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) FROM review_events "
                "WHERE sequence IS NOT NULL"
            ).fetchone()[0]
            + 1
        )
        for row in null_rows:
            connection.execute(
                "UPDATE review_events SET sequence = ? WHERE rowid = ?",
                (next_sequence, row["rowid"]),
            )
            next_sequence += 1

    def _table_columns(self, table_name: str) -> set[str]:
        rows = self._connection.execute(
            f"PRAGMA table_info({table_name})"
        ).fetchall()
        return {row["name"] for row in rows}

    def _ensure_column(
        self, table_name: str, column_name: str, declaration: str
    ) -> None:
        if column_name not in self._table_columns(table_name):
            self._connection.execute(
                f"ALTER TABLE {table_name} ADD COLUMN "
                f"{column_name} {declaration}"
            )

    def _backfill_reliability_hashes(self) -> None:
        rows = self._connection.execute("""
            SELECT update_id, feedback_id, agent_id, previous_state_json,
                   new_state_json, explanation, created_at
            FROM reliability_update_events
            WHERE content_hash IS NULL
        """).fetchall()
        for row in rows:
            previous_state = (
                None if row["previous_state_json"] is None
                else json.loads(row["previous_state_json"])
            )
            payload = canonical_json({
                "feedback_id": row["feedback_id"],
                "agent_id": row["agent_id"],
                "previous_state": previous_state,
                "new_state": json.loads(row["new_state_json"]),
                "explanation": row["explanation"],
                "created_at": row["created_at"],
            })
            self._connection.execute(
                "UPDATE reliability_update_events SET content_hash = ? "
                "WHERE update_id = ?",
                (_digest(payload), row["update_id"]),
            )

    def _secure_sqlite_files(self, *, create: bool) -> None:
        if os.name != "posix" or self.path == ":memory:":
            return
        uid = os.geteuid()
        paths = (
            self.path,
            f"{self.path}-wal",
            f"{self.path}-shm",
            f"{self.path}-journal",
        )
        for file_path in paths:
            flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            if create:
                try:
                    descriptor = os.open(
                        file_path,
                        flags | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                except FileExistsError:
                    descriptor = os.open(file_path, flags)
            else:
                try:
                    descriptor = os.open(file_path, flags)
                except FileNotFoundError:
                    continue
            try:
                details = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(details.st_mode)
                    or details.st_uid != uid
                    or details.st_nlink != 1
                ):
                    raise PermissionError(
                        f"SQLite file {file_path!r} must be a regular file "
                        "owned only by the current user."
                    )
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        nested = self._connection.in_transaction
        savepoint = f"sp_{next(self._savepoint_counter)}"
        self._connection.execute(
            f"SAVEPOINT {savepoint}" if nested else "BEGIN IMMEDIATE"
        )
        try:
            yield self._connection
        except Exception:
            if nested:
                self._connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
            else:
                self._connection.rollback()
            self._secure_sqlite_files(create=False)
            raise
        else:
            if nested:
                self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
            else:
                self._connection.commit()
            self._secure_sqlite_files(create=False)

    # ------------------------------------------------------------------
    # Organization lifecycle operations
    # ------------------------------------------------------------------

    def create_organization(
        self,
        organization_id: str,
        *,
        name: str,
        status: str = "active",
        created_at: str | None = None,
        updated_at: str | None = None,
        exist_ok: bool = False,
    ) -> dict[str, Any]:
        org_id = _require_organization_id(organization_id)
        if not isinstance(name, str) or not name.strip():
            raise ValueError("organization name must be a non-empty string.")
        cleaned_name = name.strip()
        if status not in _VALID_ORGANIZATION_STATUSES:
            raise ValueError(
                f"status must be one of {sorted(_VALID_ORGANIZATION_STATUSES)}."
            )
        created_stamp = created_at or _utc_now_iso()
        updated_stamp = updated_at or created_stamp
        with self.transaction() as connection:
            existing = connection.execute(
                "SELECT organization_id, name, status, created_at, updated_at "
                "FROM organizations WHERE organization_id = ?",
                (org_id,),
            ).fetchone()
            if existing is not None:
                if exist_ok:
                    return dict(existing)
                raise ValueError(f"Organization {org_id!r} already exists.")
            connection.execute(
                """
                INSERT INTO organizations (
                    organization_id, name, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (org_id, cleaned_name, status, created_stamp, updated_stamp),
            )
        org = self.get_organization(org_id)
        assert org is not None
        return org

    def get_organization(self, organization_id: str) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT organization_id, name, status, created_at, updated_at "
            "FROM organizations WHERE organization_id = ?",
            (org_id,),
        ).fetchone()
        return None if row is None else dict(row)

    def list_organizations(
        self, *, status: str | None = None
    ) -> tuple[dict[str, Any], ...]:
        if status is not None:
            if status not in _VALID_ORGANIZATION_STATUSES:
                raise ValueError(
                    f"status must be one of {sorted(_VALID_ORGANIZATION_STATUSES)}."
                )
            rows = self._connection.execute(
                "SELECT organization_id, name, status, created_at, updated_at "
                "FROM organizations WHERE status = ? ORDER BY organization_id",
                (status,),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT organization_id, name, status, created_at, updated_at "
                "FROM organizations ORDER BY organization_id"
            ).fetchall()
        return tuple(dict(row) for row in rows)

    def update_organization(
        self,
        organization_id: str,
        *,
        name: str | None = None,
        status: str | None = None,
        updated_at: str | None = None,
    ) -> dict[str, Any]:
        org_id = _require_organization_id(organization_id)
        with self.transaction() as connection:
            existing = connection.execute(
                "SELECT organization_id, name, status, created_at, updated_at "
                "FROM organizations WHERE organization_id = ?",
                (org_id,),
            ).fetchone()
            if existing is None:
                raise ValueError(f"Organization {org_id!r} does not exist.")
            next_name = existing["name"] if name is None else name.strip()
            if not isinstance(next_name, str) or not next_name:
                raise ValueError("organization name must be a non-empty string.")
            next_status = existing["status"] if status is None else status
            if next_status not in _VALID_ORGANIZATION_STATUSES:
                raise ValueError(
                    f"status must be one of {sorted(_VALID_ORGANIZATION_STATUSES)}."
                )
            next_updated = updated_at or _utc_now_iso()
            connection.execute(
                """
                UPDATE organizations
                SET name = ?, status = ?, updated_at = ?
                WHERE organization_id = ?
                """,
                (next_name, next_status, next_updated, org_id),
            )
        updated = self.get_organization(org_id)
        assert updated is not None
        return updated

    # ------------------------------------------------------------------
    # Organization-scoped immutable policy storage
    # ------------------------------------------------------------------

    @staticmethod
    def _deserialize_verified_policy(
        row: sqlite3.Row, organization_id: str
    ) -> OrganizationPolicy:
        try:
            raw = json.loads(row["policy_json"])
        except (TypeError, json.JSONDecodeError) as error:
            raise PolicyIntegrityError(
                f"Stored policy JSON for organization {organization_id!r} "
                f"version {row['version']} is corrupt."
            ) from error
        if not isinstance(raw, dict):
            raise PolicyIntegrityError("Stored policy payload must be a JSON object.")
        if raw.get("content_hash") != row["content_hash"]:
            raise PolicyIntegrityError(
                f"Stored policy hash mismatch for organization {organization_id!r} "
                f"version {row['version']}."
            )
        try:
            policy = require_valid_policy(raw, require_content_hash=True)
            policy.assert_belongs_to_organization(organization_id)
            if (
                policy.policy_id != row["policy_id"]
                or policy.version != row["version"]
                or policy.status.value != row["status"]
                or policy.content_hash != row["content_hash"]
            ):
                raise PolicyIntegrityError(
                    "Stored policy columns do not match serialized policy metadata."
                )
            conflicts = detect_policy_conflicts(policy)
            if conflicts.has_conflicts:
                raise PolicyConflictError(conflicts.conflicts)
        except (
            PermissionError,
            PolicyConflictError,
            TypeError,
            ValueError,
        ) as error:
            raise PolicyIntegrityError(
                f"Stored policy for organization {organization_id!r} version "
                f"{row['version']} failed validation: {error}"
            ) from error
        return policy

    def save_policy_for_org(
        self, organization_id: str, policy: OrganizationPolicy
    ) -> OrganizationPolicy:
        org_id = _require_organization_id(organization_id)
        if not isinstance(policy, OrganizationPolicy):
            raise TypeError("policy must be an OrganizationPolicy instance.")
        policy.assert_belongs_to_organization(org_id)
        validated = require_valid_policy(policy)
        conflicts = detect_policy_conflicts(validated)
        if conflicts.has_conflicts:
            raise PolicyConflictError(conflicts.conflicts)
        if not validated.verify_content_hash():
            raise PolicyIntegrityError(
                "Policy content_hash failed verification before persistence."
            )
        serialized = canonical_policy_json(validated.to_dict())
        with self.transaction() as connection:
            org_row = connection.execute(
                "SELECT 1 FROM organizations WHERE organization_id = ?",
                (org_id,),
            ).fetchone()
            if org_row is None:
                raise ValueError(f"Organization {org_id!r} does not exist.")
            existing = connection.execute(
                "SELECT 1 FROM organization_policies "
                "WHERE organization_id = ? AND version = ?",
                (org_id, validated.version),
            ).fetchone()
            if existing is not None:
                raise ValueError(
                    f"Policy version {validated.version} already exists for "
                    f"organization {org_id!r}."
                )
            if validated.supersedes_policy_version is not None:
                parent_row = connection.execute(
                    "SELECT 1 FROM organization_policies "
                    "WHERE organization_id = ? AND version = ?",
                    (org_id, validated.supersedes_policy_version),
                ).fetchone()
                if parent_row is None:
                    raise ValueError(
                        f"Superseded policy version {validated.supersedes_policy_version} "
                        f"does not exist for organization {org_id!r}."
                    )
            connection.execute(
                """
                INSERT INTO organization_policies (
                    organization_id, policy_id, version, status,
                    effective_from, created_at, created_by,
                    supersedes_policy_version, schema_version,
                    policy_json, content_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    org_id,
                    validated.policy_id,
                    validated.version,
                    validated.status.value,
                    format_utc_timestamp(validated.effective_from),
                    format_utc_timestamp(validated.created_at),
                    validated.created_by,
                    validated.supersedes_policy_version,
                    validated.schema_version,
                    serialized,
                    validated.content_hash,
                ),
            )
        return validated

    def get_policy_version_for_org(
        self, organization_id: str, version: int
    ) -> OrganizationPolicy | None:
        org_id = _require_organization_id(organization_id)
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError("version must be a positive integer.")
        row = self._connection.execute(
            "SELECT * FROM organization_policies "
            "WHERE organization_id = ? AND version = ?",
            (org_id, version),
        ).fetchone()
        if row is None:
            return None
        return self._deserialize_verified_policy(row, org_id)

    def list_policies_for_org(
        self,
        organization_id: str,
        *,
        status: PolicyStatus | str | None = None,
    ) -> tuple[OrganizationPolicy, ...]:
        org_id = _require_organization_id(organization_id)
        if status is not None:
            status_enum = (
                status if isinstance(status, PolicyStatus) else PolicyStatus(status)
            )
            rows = self._connection.execute(
                "SELECT * FROM organization_policies "
                "WHERE organization_id = ? AND status = ? "
                "ORDER BY version ASC",
                (org_id, status_enum.value),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM organization_policies "
                "WHERE organization_id = ? ORDER BY version ASC",
                (org_id,),
            ).fetchall()
        return tuple(
            self._deserialize_verified_policy(row, org_id) for row in rows
        )

    def get_effective_policy_for_org(
        self,
        organization_id: str,
        effective_at: datetime | None = None,
    ) -> OrganizationPolicy:
        org_id = _require_organization_id(organization_id)
        policies = self.list_policies_for_org(org_id)
        if not policies and org_id == DEFAULT_ORG_ID:
            return build_default_policy()
        return resolve_effective_policy_from_versions(
            org_id, policies, effective_at=effective_at
        )

    # ------------------------------------------------------------------
    # Organization-scoped analyst operations
    # ------------------------------------------------------------------

    def put_analyst_for_org(
        self,
        organization_id: str,
        analyst_id: str,
        role: str,
        password_salt: str,
        password_hash: str,
        created_at: str,
    ) -> None:
        org_id = _require_organization_id(organization_id)
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO analysts (
                    organization_id, analyst_id, role, password_salt,
                    password_hash, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(organization_id, analyst_id) DO UPDATE SET
                    role = excluded.role,
                    password_salt = excluded.password_salt,
                    password_hash = excluded.password_hash,
                    enabled = 1,
                    updated_at = excluded.updated_at""",
                (
                    org_id,
                    analyst_id,
                    role,
                    password_salt,
                    password_hash,
                    created_at,
                    created_at,
                ),
            )

    def create_analyst_for_org(
        self,
        organization_id: str,
        analyst_id: str,
        role: str,
        password_salt: str,
        password_hash: str,
        created_at: str,
        *,
        display_name: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        org_id = _require_organization_id(organization_id)
        cleaned_display = (
            display_name.strip()
            if isinstance(display_name, str) and display_name.strip()
            else None
        )
        with self.transaction() as connection:
            org_row = connection.execute(
                "SELECT 1 FROM organizations WHERE organization_id = ?",
                (org_id,),
            ).fetchone()
            if org_row is None:
                raise LookupError(f"Organization {org_id!r} does not exist.")
            existing = connection.execute(
                "SELECT 1 FROM analysts WHERE organization_id = ? AND analyst_id = ?",
                (org_id, analyst_id),
            ).fetchone()
            if existing is not None:
                raise ValueError(
                    f"Analyst {analyst_id!r} already exists in organization {org_id!r}."
                )
            connection.execute(
                """INSERT INTO analysts (
                    organization_id, analyst_id, role, password_salt,
                    password_hash, enabled, display_name, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    org_id,
                    analyst_id,
                    role,
                    password_salt,
                    password_hash,
                    1 if enabled else 0,
                    cleaned_display,
                    created_at,
                    created_at,
                ),
            )
        created = self.get_analyst_for_org(org_id, analyst_id)
        assert created is not None
        return created

    def update_analyst_for_org(
        self,
        organization_id: str,
        analyst_id: str,
        *,
        display_name: Any = _UNSET,
        password_salt: str | None = None,
        password_hash: str | None = None,
        enabled: bool | None = None,
        updated_at: str | None = None,
    ) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        if (password_salt is None) != (password_hash is None):
            raise ValueError("password_salt and password_hash must be updated together.")
        with self.transaction() as connection:
            existing = connection.execute(
                "SELECT organization_id, analyst_id, role, password_salt, password_hash, "
                "enabled, display_name, created_at, updated_at FROM analysts "
                "WHERE organization_id = ? AND analyst_id = ?",
                (org_id, analyst_id),
            ).fetchone()
            if existing is None:
                return None
            next_display = (
                existing["display_name"]
                if display_name is _UNSET
                else (
                    display_name.strip()
                    if isinstance(display_name, str) and display_name.strip()
                    else None
                )
            )
            next_salt = existing["password_salt"] if password_salt is None else password_salt
            next_hash = existing["password_hash"] if password_hash is None else password_hash
            next_enabled = (
                existing["enabled"]
                if enabled is None
                else (1 if enabled else 0)
            )
            next_updated = updated_at or _utc_now_iso()
            connection.execute(
                """
                UPDATE analysts
                SET display_name = ?,
                    password_salt = ?,
                    password_hash = ?,
                    enabled = ?,
                    updated_at = ?
                WHERE organization_id = ? AND analyst_id = ?
                """,
                (
                    next_display,
                    next_salt,
                    next_hash,
                    next_enabled,
                    next_updated,
                    org_id,
                    analyst_id,
                ),
            )
        return self.get_analyst_for_org(org_id, analyst_id)

    def get_analyst_for_org(
        self, organization_id: str, analyst_id: str
    ) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT organization_id, analyst_id, role, password_salt, password_hash, "
            "enabled, display_name, created_at, updated_at FROM analysts "
            "WHERE organization_id = ? AND analyst_id = ?",
            (org_id, analyst_id),
        ).fetchone()
        return None if row is None else dict(row)

    def list_analysts_for_org(
        self,
        organization_id: str,
        *,
        include_disabled: bool = False,
    ) -> tuple[dict[str, Any], ...]:
        org_id = _require_organization_id(organization_id)
        where_clause = (
            "WHERE organization_id = ?"
            if include_disabled
            else "WHERE organization_id = ? AND enabled = 1"
        )
        rows = self._connection.execute(
            "SELECT organization_id, analyst_id, role, enabled, "
            "display_name, created_at, updated_at "
            f"FROM analysts {where_clause} ORDER BY analyst_id",
            (org_id,),
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def disable_analyst_for_org(
        self, organization_id: str, analyst_id: str
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        cursor = self._connection.execute(
            "UPDATE analysts SET enabled = 0, updated_at = ? "
            "WHERE organization_id = ? AND analyst_id = ? AND enabled = 1",
            (_utc_now_iso(), org_id, analyst_id),
        )
        return cursor.rowcount == 1

    def delete_analyst_for_org(
        self, organization_id: str, analyst_id: str
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        cursor = self._connection.execute(
            "DELETE FROM analysts WHERE organization_id = ? AND analyst_id = ?",
            (org_id, analyst_id),
        )
        return cursor.rowcount == 1

    @staticmethod
    def _sanitize_audit_details(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                str(key): FeedbackStore._sanitize_audit_details(item)
                for key, item in value.items()
                if str(key).casefold() not in _ADMIN_AUDIT_REDACT_KEYS
            }
        if isinstance(value, (list, tuple)):
            return [FeedbackStore._sanitize_audit_details(item) for item in value]
        return value

    def append_admin_audit_event(
        self,
        *,
        organization_id: str,
        event_id: str,
        actor_organization_id: str,
        actor_id: str,
        actor_role: str,
        action: str,
        resource_type: str,
        resource_id: str,
        resource_version: int | None = None,
        details: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        org_id = _require_organization_id(organization_id)
        actor_org_id = _require_organization_id(actor_organization_id)
        created_stamp = created_at or _utc_now_iso()
        sanitized_details = (
            self._sanitize_audit_details(dict(details))
            if details is not None
            else {}
        )
        details_json = canonical_json(sanitized_details)
        hash_payload = canonical_json({
            "event_id": event_id,
            "organization_id": org_id,
            "actor_organization_id": actor_org_id,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "resource_version": resource_version,
            "details": sanitized_details,
            "created_at": created_stamp,
        })
        content_hash = _digest(hash_payload)
        with self.transaction() as connection:
            connection.execute(
                """
                INSERT INTO admin_audit_events (
                    event_id, organization_id, actor_organization_id,
                    actor_id, actor_role, action, resource_type,
                    resource_id, resource_version, details_json,
                    created_at, content_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    org_id,
                    actor_org_id,
                    actor_id,
                    actor_role,
                    action,
                    resource_type,
                    resource_id,
                    resource_version,
                    details_json,
                    created_stamp,
                    content_hash,
                ),
            )
            row = connection.execute(
                "SELECT * FROM admin_audit_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
        assert row is not None
        return self._deserialize_verified_admin_audit_event(row)

    @staticmethod
    def _deserialize_verified_admin_audit_event(row: sqlite3.Row) -> dict[str, Any]:
        details = json.loads(row["details_json"])
        expected_hash = _digest(
            canonical_json({
                "event_id": row["event_id"],
                "organization_id": row["organization_id"],
                "actor_organization_id": row["actor_organization_id"],
                "actor_id": row["actor_id"],
                "actor_role": row["actor_role"],
                "action": row["action"],
                "resource_type": row["resource_type"],
                "resource_id": row["resource_id"],
                "resource_version": row["resource_version"],
                "details": details,
                "created_at": row["created_at"],
            })
        )
        if row["content_hash"] != expected_hash:
            raise ValueError(
                f"Admin audit event integrity check failed for {row['event_id']}."
            )
        return {
            "sequence": row["sequence"],
            "event_id": row["event_id"],
            "organization_id": row["organization_id"],
            "actor_organization_id": row["actor_organization_id"],
            "actor_id": row["actor_id"],
            "actor_role": row["actor_role"],
            "action": row["action"],
            "resource_type": row["resource_type"],
            "resource_id": row["resource_id"],
            "resource_version": row["resource_version"],
            "details": details,
            "created_at": row["created_at"],
            "content_hash": row["content_hash"],
        }

    def list_admin_audit_events_for_org(
        self,
        organization_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int]:
        org_id = _require_organization_id(organization_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        total = self._connection.execute(
            "SELECT COUNT(*) FROM admin_audit_events WHERE organization_id = ?",
            (org_id,),
        ).fetchone()[0]
        rows = self._connection.execute(
            "SELECT * FROM admin_audit_events WHERE organization_id = ? "
            "ORDER BY sequence DESC LIMIT ? OFFSET ?",
            (org_id, limit, offset),
        ).fetchall()
        events = tuple(
            self._deserialize_verified_admin_audit_event(row)
            for row in rows
        )
        return events, total

    # ------------------------------------------------------------------
    # Organization-scoped review & notification operations
    # ------------------------------------------------------------------

    def create_review_for_org(
        self, organization_id: str, decision_id: str, review: dict[str, Any]
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        _assert_payload_org_alignment(review, org_id, "Review")
        serialized = canonical_json(review)
        cursor = self._connection.execute(
            "INSERT INTO review_records "
            "(organization_id, decision_id, review_json, content_hash) "
            "VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (org_id, decision_id, serialized, _digest(serialized)),
        )
        return cursor.rowcount == 1

    @staticmethod
    def _chunk_ids(ids: list[str] | tuple[str, ...] | set[str], chunk_size: int = 900) -> list[list[str]]:
        unique = list(dict.fromkeys(ids))
        return [
            unique[idx : idx + chunk_size]
            for idx in range(0, len(unique), chunk_size)
        ]

    @staticmethod
    def _deserialize_review_row(row: sqlite3.Row, decision_id: str) -> dict[str, Any]:
        if _digest(row["review_json"]) != row["content_hash"]:
            raise ValueError(f"Review integrity check failed for {decision_id}.")
        return json.loads(row["review_json"])

    def get_review_for_org(
        self, organization_id: str, decision_id: str
    ) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT review_json, content_hash FROM review_records "
            "WHERE organization_id = ? AND decision_id = ?",
            (org_id, decision_id),
        ).fetchone()
        if row is None:
            return None
        return self._deserialize_review_row(row, decision_id)

    def get_reviews_by_ids_for_org(
        self,
        organization_id: str,
        decision_ids: list[str] | tuple[str, ...] | set[str],
    ) -> dict[str, dict[str, Any]]:
        org_id = _require_organization_id(organization_id)
        if not decision_ids:
            return {}
        results: dict[str, dict[str, Any]] = {}
        for chunk in self._chunk_ids(decision_ids):
            placeholders = ",".join("?" for _ in chunk)
            rows = self._connection.execute(
                "SELECT decision_id, review_json, content_hash FROM review_records "
                f"WHERE organization_id = ? AND decision_id IN ({placeholders})",
                (org_id, *chunk),
            ).fetchall()
            for row in rows:
                results[row["decision_id"]] = self._deserialize_review_row(
                    row, row["decision_id"]
                )
        return results

    def update_review_for_org(
        self, organization_id: str, decision_id: str, review: dict[str, Any]
    ) -> None:
        org_id = _require_organization_id(organization_id)
        _assert_payload_org_alignment(review, org_id, "Review")
        serialized = canonical_json(review)
        cursor = self._connection.execute(
            "UPDATE review_records SET review_json = ?, content_hash = ? "
            "WHERE organization_id = ? AND decision_id = ?",
            (serialized, _digest(serialized), org_id, decision_id),
        )
        if cursor.rowcount != 1:
            raise ValueError(
                f"Review for {decision_id} does not exist in organization {org_id!r}."
            )

    def list_reviews_for_org(
        self, organization_id: str
    ) -> tuple[dict[str, Any], ...]:
        org_id = _require_organization_id(organization_id)
        rows = self._connection.execute(
            "SELECT decision_id, review_json, content_hash FROM review_records "
            "WHERE organization_id = ? ORDER BY decision_id",
            (org_id,),
        ).fetchall()
        return tuple(
            self._deserialize_review_row(row, row["decision_id"])
            for row in rows
        )

    def append_review_event_for_org(
        self, organization_id: str, event: dict[str, Any]
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        _assert_payload_org_alignment(event, org_id, "Review event")
        event_copy = dict(event)
        sequence = self._connection.execute(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM review_events "
            "WHERE organization_id = ?",
            (org_id,),
        ).fetchone()[0]
        event_copy["sequence"] = sequence
        serialized = canonical_json(event_copy)
        cursor = self._connection.execute(
            """INSERT INTO review_events
                (organization_id, event_id, decision_id, idempotency_key,
                 actor_id, event_json, content_hash, created_at, sequence)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT DO NOTHING""",
            (
                org_id,
                event_copy["event_id"],
                event_copy["decision_id"],
                event_copy["idempotency_key"],
                event_copy["actor_id"],
                serialized,
                _digest(serialized),
                event_copy["created_at"],
                sequence,
            ),
        )
        if cursor.rowcount == 1:
            event["sequence"] = sequence
            return True
        return False

    def find_review_event_for_org(
        self, organization_id: str, idempotency_key: str
    ) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT event_json, content_hash FROM review_events "
            "WHERE organization_id = ? AND idempotency_key = ?",
            (org_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        if _digest(row["event_json"]) != row["content_hash"]:
            raise ValueError("Review event integrity verification failed.")
        return json.loads(row["event_json"])

    def list_review_events_for_org(
        self, organization_id: str, decision_id: str
    ) -> tuple[dict[str, Any], ...]:
        org_id = _require_organization_id(organization_id)
        rows = self._connection.execute(
            "SELECT event_json, content_hash FROM review_events "
            "WHERE organization_id = ? AND decision_id = ? ORDER BY sequence",
            (org_id, decision_id),
        ).fetchall()
        events = []
        for row in rows:
            if _digest(row["event_json"]) != row["content_hash"]:
                raise ValueError("Review event integrity verification failed.")
            events.append(json.loads(row["event_json"]))
        return tuple(events)

    def add_notification_for_org(
        self, organization_id: str, notification: dict[str, Any]
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        _assert_payload_org_alignment(notification, org_id, "Notification")
        cursor = self._connection.execute(
            """INSERT INTO notifications
                (organization_id, notification_id, dedupe_key, recipient_id,
                 decision_id, event, payload_json, created_at, delivery_status,
                 delivery_error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT DO NOTHING""",
            (
                org_id,
                notification["notification_id"],
                notification["dedupe_key"],
                notification["recipient_id"],
                notification["decision_id"],
                notification["event"],
                canonical_json(notification["payload"]),
                notification["created_at"],
                notification["delivery_status"],
                notification.get("delivery_error"),
            ),
        )
        return cursor.rowcount == 1

    def list_notifications_for_org(
        self,
        organization_id: str,
        recipient_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> tuple[dict[str, Any], ...]:
        org_id = _require_organization_id(organization_id)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError("limit must be a positive integer.")
            rows = self._connection.execute(
                "SELECT * FROM notifications "
                "WHERE organization_id = ? AND recipient_id = ? "
                "ORDER BY created_at DESC, notification_id DESC "
                "LIMIT ? OFFSET ?",
                (org_id, recipient_id, limit, offset),
            ).fetchall()
        elif offset:
            rows = self._connection.execute(
                "SELECT * FROM notifications "
                "WHERE organization_id = ? AND recipient_id = ? "
                "ORDER BY created_at DESC, notification_id DESC "
                "LIMIT -1 OFFSET ?",
                (org_id, recipient_id, offset),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM notifications "
                "WHERE organization_id = ? AND recipient_id = ? "
                "ORDER BY created_at DESC, notification_id DESC",
                (org_id, recipient_id),
            ).fetchall()
        return tuple({
            "organization_id": row["organization_id"],
            "notification_id": row["notification_id"],
            "recipient_id": row["recipient_id"],
            "decision_id": row["decision_id"],
            "event": row["event"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
            "delivery_status": row["delivery_status"],
            "delivery_error": row["delivery_error"],
            "read_at": row["read_at"],
        } for row in rows)

    def list_notifications_page_for_org(
        self,
        organization_id: str,
        recipient_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int, int]:
        org_id = _require_organization_id(organization_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        counts = self._connection.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN read_at IS NULL THEN 1 ELSE 0 END) AS unread_count "
            "FROM notifications "
            "WHERE organization_id = ? AND recipient_id = ?",
            (org_id, recipient_id),
        ).fetchone()
        total = int(counts["total"]) if counts is not None else 0
        unread_count = (
            int(counts["unread_count"])
            if counts is not None and counts["unread_count"] is not None
            else 0
        )
        items = self.list_notifications_for_org(
            org_id, recipient_id, limit=limit, offset=offset
        )
        return items, total, unread_count

    def mark_notification_read_for_org(
        self,
        organization_id: str,
        notification_id: str,
        recipient_id: str,
        read_at: str,
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        cursor = self._connection.execute(
            "UPDATE notifications SET read_at = COALESCE(read_at, ?) "
            "WHERE organization_id = ? AND notification_id = ? AND recipient_id = ?",
            (read_at, org_id, notification_id, recipient_id),
        )
        return cursor.rowcount == 1

    def delete_notification_for_org(
        self, organization_id: str, notification_id: str
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        cursor = self._connection.execute(
            "DELETE FROM notifications WHERE organization_id = ? AND notification_id = ?",
            (org_id, notification_id),
        )
        return cursor.rowcount == 1

    def existing_notification_dedupe_keys_for_org(
        self,
        organization_id: str,
        dedupe_keys: list[str] | tuple[str, ...] | set[str],
    ) -> set[str]:
        org_id = _require_organization_id(organization_id)
        if not dedupe_keys:
            return set()
        found: set[str] = set()
        for chunk in self._chunk_ids(dedupe_keys):
            placeholders = ",".join("?" for _ in chunk)
            rows = self._connection.execute(
                "SELECT dedupe_key FROM notifications "
                f"WHERE organization_id = ? AND dedupe_key IN ({placeholders})",
                (org_id, *chunk),
            ).fetchall()
            found.update(row["dedupe_key"] for row in rows)
        return found

    def max_policy_expiring_notice_hours_for_org(
        self, organization_id: str
    ) -> int | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT MAX(json_extract(policy_json, '$.review.expiring_notice_hours')) "
            "FROM organization_policies WHERE organization_id = ?",
            (org_id,),
        ).fetchone()
        if row is None or row[0] is None:
            return None
        return int(row[0])

    def count_decisions_and_max_notice_hours_for_org(
        self, organization_id: str
    ) -> tuple[int, int | None]:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT "
            "(SELECT COUNT(*) FROM decision_audit WHERE organization_id = ?) AS total, "
            "(SELECT MAX(json_extract(policy_json, '$.review.expiring_notice_hours')) "
            " FROM organization_policies WHERE organization_id = ?) AS max_notice",
            (org_id, org_id),
        ).fetchone()
        total = int(row["total"]) if row is not None else 0
        max_notice = (
            int(row["max_notice"])
            if row is not None and row["max_notice"] is not None
            else None
        )
        return total, max_notice

    # ------------------------------------------------------------------
    # Organization-scoped decision, feedback & reliability operations
    # ------------------------------------------------------------------

    def record_decision_for_org(
        self, organization_id: str, record: DecisionAuditRecord
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        if not isinstance(record, DecisionAuditRecord):
            raise TypeError("record must be a DecisionAuditRecord.")
        embedded_policy, has_embedded = extract_policy_snapshot_from_decision_report(
            record.decision_report
        )
        if has_embedded and embedded_policy is not None:
            embedded_policy.assert_belongs_to_organization(org_id)
        serialized = canonical_json(record.to_dict())
        content_hash = _digest(serialized)
        with self.transaction() as connection:
            existing = connection.execute(
                "SELECT record_json, content_hash FROM decision_audit "
                "WHERE organization_id = ? AND decision_id = ?",
                (org_id, record.decision_id),
            ).fetchone()
            if existing is not None:
                if _digest(existing["record_json"]) != existing["content_hash"]:
                    raise ValueError(
                        f"Decision audit integrity check failed for "
                        f"{record.decision_id}."
                    )
                if existing["content_hash"] != content_hash:
                    raise ValueError(
                        f"Decision {record.decision_id!r} already exists "
                        "with different content."
                    )
                return False
            connection.execute(
                """
                INSERT INTO decision_audit
                    (organization_id, decision_id, record_json, content_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    org_id,
                    record.decision_id,
                    serialized,
                    content_hash,
                    record.created_at.isoformat(),
                ),
            )
        return True

    @staticmethod
    def _deserialize_decision_row(
        row: sqlite3.Row, decision_id: str
    ) -> DecisionAuditRecord:
        if _digest(row["record_json"]) != row["content_hash"]:
            raise ValueError(f"Decision audit integrity check failed for {decision_id}.")
        return DecisionAuditRecord.from_dict(json.loads(row["record_json"]))

    def get_decision_for_org(
        self, organization_id: str, decision_id: str
    ) -> DecisionAuditRecord | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT record_json, content_hash FROM decision_audit "
            "WHERE organization_id = ? AND decision_id = ?",
            (org_id, decision_id),
        ).fetchone()
        if row is None:
            return None
        return self._deserialize_decision_row(row, decision_id)

    def get_decisions_by_ids_for_org(
        self,
        organization_id: str,
        decision_ids: list[str] | tuple[str, ...] | set[str],
    ) -> dict[str, DecisionAuditRecord]:
        org_id = _require_organization_id(organization_id)
        if not decision_ids:
            return {}
        results: dict[str, DecisionAuditRecord] = {}
        for chunk in self._chunk_ids(decision_ids):
            placeholders = ",".join("?" for _ in chunk)
            rows = self._connection.execute(
                "SELECT decision_id, record_json, content_hash FROM decision_audit "
                f"WHERE organization_id = ? AND decision_id IN ({placeholders})",
                (org_id, *chunk),
            ).fetchall()
            for row in rows:
                results[row["decision_id"]] = self._deserialize_decision_row(
                    row, row["decision_id"]
                )
        return results

    def list_decisions_page_for_org(
        self, organization_id: str, *, limit: int = 100, offset: int = 0
    ) -> tuple[DecisionAuditRecord, ...]:
        org_id = _require_organization_id(organization_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        rows = self._connection.execute(
            "SELECT decision_id, record_json, content_hash FROM decision_audit "
            "WHERE organization_id = ? "
            "ORDER BY created_at DESC, decision_id LIMIT ? OFFSET ?",
            (org_id, limit, offset),
        ).fetchall()
        return tuple(
            self._deserialize_decision_row(row, row["decision_id"])
            for row in rows
        )

    def list_all_decisions_for_org(
        self, organization_id: str
    ) -> tuple[DecisionAuditRecord, ...]:
        org_id = _require_organization_id(organization_id)
        rows = self._connection.execute(
            "SELECT decision_id, record_json, content_hash FROM decision_audit "
            "WHERE organization_id = ? "
            "ORDER BY created_at DESC, decision_id",
            (org_id,),
        ).fetchall()
        return tuple(
            self._deserialize_decision_row(row, row["decision_id"])
            for row in rows
        )

    def list_decisions_for_org(
        self, organization_id: str, *, limit: int = 100, offset: int = 0
    ) -> tuple[tuple[DecisionAuditRecord, ...], int]:
        org_id = _require_organization_id(organization_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        total = self._connection.execute(
            "SELECT COUNT(*) FROM decision_audit WHERE organization_id = ?",
            (org_id,),
        ).fetchone()[0]
        records = self.list_decisions_page_for_org(
            org_id, limit=limit, offset=offset
        )
        return records, total

    def find_decisions_by_investigation_for_org(
        self, organization_id: str, investigation_id: str
    ) -> tuple[DecisionAuditRecord, ...]:
        org_id = _require_organization_id(organization_id)
        if not isinstance(investigation_id, str) or not investigation_id.strip():
            raise ValueError("investigation_id must be a non-empty string.")
        rows = self._connection.execute(
            "SELECT decision_id, record_json, content_hash FROM decision_audit "
            "WHERE organization_id = ? "
            "ORDER BY created_at DESC, decision_id",
            (org_id,),
        ).fetchall()
        matches = []
        for row in rows:
            record = self._deserialize_decision_row(row, row["decision_id"])
            if record.context.investigation_id == investigation_id:
                matches.append(record)
        return tuple(matches)

    def find_feedback_by_idempotency_for_org(
        self, organization_id: str, idempotency_key: str
    ) -> sqlite3.Row | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT * FROM feedback_events "
            "WHERE organization_id = ? AND idempotency_key = ?",
            (org_id, idempotency_key),
        ).fetchone()
        if row is not None:
            self._verify_feedback_row(row)
        return row

    def find_feedback_for_org(
        self, organization_id: str, feedback_id: str
    ) -> sqlite3.Row | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT * FROM feedback_events "
            "WHERE organization_id = ? AND feedback_id = ?",
            (org_id, feedback_id),
        ).fetchone()
        if row is not None:
            self._verify_feedback_row(row)
        return row

    @staticmethod
    def _feedback_integrity_payload(row: sqlite3.Row) -> str:
        return canonical_json({
            "feedback_id": row["feedback_id"],
            "idempotency_key": row["idempotency_key"],
            "decision_id": row["decision_id"],
            "supersedes_feedback_id": row["supersedes_feedback_id"],
            "created_at": row["created_at"],
            "event": json.loads(row["event_json"]),
            "event_outcomes": json.loads(row["event_outcomes_json"]),
        })

    @classmethod
    def _verify_feedback_row(cls, row: sqlite3.Row) -> None:
        if _digest(cls._feedback_integrity_payload(row)) != row["event_hash"]:
            raise ValueError(
                f"Feedback audit integrity check failed for {row['feedback_id']}."
            )

    def has_correction_for_org(
        self, organization_id: str, feedback_id: str
    ) -> bool:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT 1 FROM feedback_events "
            "WHERE organization_id = ? AND supersedes_feedback_id = ? LIMIT 1",
            (org_id, feedback_id),
        ).fetchone()
        return row is not None

    def insert_feedback_for_org(
        self,
        organization_id: str,
        event: AnalystFeedbackEvent,
        event_outcomes: dict[str, dict[str, Any]],
    ) -> None:
        org_id = _require_organization_id(organization_id)
        serialized = canonical_json(event.to_dict())
        fingerprint = _digest(canonical_json(event.fingerprint_payload()))
        outcomes_json = canonical_json(event_outcomes)
        self._connection.execute(
            """
            INSERT INTO feedback_events (
                organization_id, feedback_id, idempotency_key, decision_id,
                event_json, event_hash, semantic_fingerprint,
                event_outcomes_json, supersedes_feedback_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                org_id,
                event.feedback_id,
                event.idempotency_key,
                event.decision_id,
                serialized,
                _digest(canonical_json({
                    "feedback_id": event.feedback_id,
                    "idempotency_key": event.idempotency_key,
                    "decision_id": event.decision_id,
                    "supersedes_feedback_id": event.supersedes_feedback_id,
                    "created_at": event.recorded_at.isoformat(),
                    "event": event.to_dict(),
                    "event_outcomes": event_outcomes,
                })),
                fingerprint,
                outcomes_json,
                event.supersedes_feedback_id,
                event.recorded_at.isoformat(),
            ),
        )

    def feedback_rows_for_org(
        self, organization_id: str, decision_id: str | None = None
    ) -> tuple[sqlite3.Row, ...]:
        org_id = _require_organization_id(organization_id)
        if decision_id is None:
            rows = self._connection.execute(
                "SELECT * FROM feedback_events WHERE organization_id = ? "
                "ORDER BY created_at, rowid",
                (org_id,),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM feedback_events "
                "WHERE organization_id = ? AND decision_id = ? "
                "ORDER BY created_at, rowid",
                (org_id, decision_id),
            ).fetchall()
        for row in rows:
            self._verify_feedback_row(row)
        return tuple(rows)

    def set_projection_for_org(
        self, organization_id: str, state: ReliabilityState
    ) -> None:
        org_id = _require_organization_id(organization_id)
        self._connection.execute(
            """
            INSERT INTO reliability_projection (
                organization_id, agent_id, eligible_event_count, outcome_sum,
                reliability_index, tier, basis, policy_version, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(organization_id, agent_id) DO UPDATE SET
                eligible_event_count = excluded.eligible_event_count,
                outcome_sum = excluded.outcome_sum,
                reliability_index = excluded.reliability_index,
                tier = excluded.tier,
                basis = excluded.basis,
                policy_version = excluded.policy_version,
                updated_at = excluded.updated_at
            """,
            (
                org_id,
                state.agent_id,
                state.eligible_event_count,
                state.outcome_sum,
                state.reliability_index,
                state.tier.value,
                state.basis,
                state.policy_version,
                state.updated_at.isoformat(),
            ),
        )

    def get_projection_for_org(
        self, organization_id: str, agent_id: str
    ) -> ReliabilityState | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            "SELECT * FROM reliability_projection "
            "WHERE organization_id = ? AND agent_id = ?",
            (org_id, agent_id),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_reliability_state(row)

    def list_projections_for_org(
        self, organization_id: str
    ) -> tuple[ReliabilityState, ...]:
        org_id = _require_organization_id(organization_id)
        rows = self._connection.execute(
            "SELECT * FROM reliability_projection "
            "WHERE organization_id = ? ORDER BY agent_id",
            (org_id,),
        ).fetchall()
        return tuple(self._row_to_reliability_state(row) for row in rows)

    @staticmethod
    def _row_to_reliability_state(row: sqlite3.Row) -> ReliabilityState:
        from agents.decision_intelligence import ReliabilityTier

        return ReliabilityState(
            agent_id=row["agent_id"],
            eligible_event_count=row["eligible_event_count"],
            outcome_sum=row["outcome_sum"],
            reliability_index=row["reliability_index"],
            tier=ReliabilityTier(row["tier"]),
            basis=row["basis"],
            policy_version=row["policy_version"],
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    def record_reliability_update_for_org(
        self,
        organization_id: str,
        *,
        feedback_id: str,
        agent_id: str,
        previous_state: dict[str, Any] | None,
        new_state: dict[str, Any],
        explanation: str,
        created_at: str,
    ) -> None:
        org_id = _require_organization_id(organization_id)
        previous_json = (
            None if previous_state is None else canonical_json(previous_state)
        )
        new_json = canonical_json(new_state)
        integrity_payload = canonical_json({
            "feedback_id": feedback_id,
            "agent_id": agent_id,
            "previous_state": previous_state,
            "new_state": new_state,
            "explanation": explanation,
            "created_at": created_at,
        })
        self._connection.execute(
            """
            INSERT INTO reliability_update_events (
                organization_id, feedback_id, agent_id, previous_state_json,
                new_state_json, explanation, created_at, content_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                org_id,
                feedback_id,
                agent_id,
                previous_json,
                new_json,
                explanation,
                created_at,
                _digest(integrity_payload),
            ),
        )

    def list_reliability_updates_for_org(
        self, organization_id: str, agent_id: str
    ) -> tuple[dict[str, Any], ...]:
        org_id = _require_organization_id(organization_id)
        rows = self._connection.execute(
            """
            SELECT organization_id, feedback_id, agent_id, previous_state_json,
                   new_state_json, explanation, created_at, content_hash
            FROM reliability_update_events
            WHERE organization_id = ? AND agent_id = ?
            ORDER BY update_id
            """,
            (org_id, agent_id),
        ).fetchall()
        for row in rows:
            previous_state = (
                None if row["previous_state_json"] is None
                else json.loads(row["previous_state_json"])
            )
            new_state = json.loads(row["new_state_json"])
            payload = canonical_json({
                "feedback_id": row["feedback_id"],
                "agent_id": row["agent_id"],
                "previous_state": previous_state,
                "new_state": new_state,
                "explanation": row["explanation"],
                "created_at": row["created_at"],
            })
            if _digest(payload) != row["content_hash"]:
                raise ValueError(
                    f"Reliability update integrity check failed for "
                    f"{row['feedback_id']}."
                )
        return tuple(
            {
                "organization_id": row["organization_id"],
                "feedback_id": row["feedback_id"],
                "agent_id": row["agent_id"],
                "previous_state": (
                    None if row["previous_state_json"] is None
                    else json.loads(row["previous_state_json"])
                ),
                "new_state": json.loads(row["new_state_json"]),
                "explanation": row["explanation"],
                "created_at": row["created_at"],
            }
            for row in rows
        )

    def list_correction_decision_ids_for_org(
        self, organization_id: str
    ) -> set[str]:
        org_id = _require_organization_id(organization_id)
        rows = self._connection.execute(
            "SELECT DISTINCT decision_id FROM feedback_events "
            "WHERE organization_id = ? AND supersedes_feedback_id IS NOT NULL",
            (org_id,),
        ).fetchall()
        return {row["decision_id"] for row in rows}

    def feedback_bundle_by_decisions_for_org(
        self,
        organization_id: str,
        decision_ids: list[str] | tuple[str, ...] | set[str],
    ) -> tuple[dict[str, tuple[dict[str, Any], ...]], dict[str, tuple[sqlite3.Row, ...]]]:
        org_id = _require_organization_id(organization_id)
        if not decision_ids:
            return {}, {}
        events_grouped: dict[str, list[dict[str, Any]]] = {}
        rows_grouped: dict[str, list[sqlite3.Row]] = {}
        for chunk in self._chunk_ids(decision_ids):
            placeholders = ",".join("?" for _ in chunk)
            rows = self._connection.execute(
                f"""
                SELECT child.feedback_id, child.event_json,
                       child.event_outcomes_json, child.event_hash,
                       child.idempotency_key, child.decision_id,
                       child.created_at,
                       child.supersedes_feedback_id,
                       parent.feedback_id AS superseded_by_feedback_id,
                       child.semantic_fingerprint
                FROM feedback_events AS child
                LEFT JOIN feedback_events AS parent
                  ON parent.organization_id = child.organization_id
                 AND parent.supersedes_feedback_id = child.feedback_id
                WHERE child.organization_id = ? AND child.decision_id IN ({placeholders})
                ORDER BY child.created_at, child.rowid
                """,
                (org_id, *chunk),
            ).fetchall()
            for row in rows:
                event_obj = json.loads(row["event_json"])
                outcomes_obj = json.loads(row["event_outcomes_json"])
                payload = canonical_json({
                    "feedback_id": row["feedback_id"],
                    "idempotency_key": row["idempotency_key"],
                    "decision_id": row["decision_id"],
                    "supersedes_feedback_id": row["supersedes_feedback_id"],
                    "created_at": row["created_at"],
                    "event": event_obj,
                    "event_outcomes": outcomes_obj,
                })
                if _digest(payload) != row["event_hash"]:
                    raise ValueError(
                        f"Feedback audit integrity check failed for {row['feedback_id']}."
                    )
                dec_id = row["decision_id"]
                rows_grouped.setdefault(dec_id, []).append(row)
                events_grouped.setdefault(dec_id, []).append(
                    {
                        **event_obj,
                        "event_outcomes": outcomes_obj,
                        "supersedes_feedback_id": row["supersedes_feedback_id"],
                        "superseded_by_feedback_id": row["superseded_by_feedback_id"],
                        "semantic_fingerprint": row["semantic_fingerprint"],
                    }
                )
        return (
            {dec_id: tuple(items) for dec_id, items in events_grouped.items()},
            {dec_id: tuple(items) for dec_id, items in rows_grouped.items()},
        )

    def list_feedback_events_for_org(
        self, organization_id: str, decision_id: str
    ) -> tuple[dict[str, Any], ...]:
        events_by_dec, _ = self.feedback_bundle_by_decisions_for_org(
            organization_id, (decision_id,)
        )
        return events_by_dec.get(decision_id, ())

    # ------------------------------------------------------------------
    # Explicit compatibility wrappers scoped strictly to compatibility_organization_id
    # (never query across all organizations; raise ValueError when disabled)
    # ------------------------------------------------------------------

    def save_policy(self, policy: OrganizationPolicy) -> OrganizationPolicy:
        return self.save_policy_for_org(self._legacy_org_id(), policy)

    def get_policy_version(self, version: int) -> OrganizationPolicy | None:
        return self.get_policy_version_for_org(self._legacy_org_id(), version)

    def list_policies(
        self, *, status: PolicyStatus | str | None = None
    ) -> tuple[OrganizationPolicy, ...]:
        return self.list_policies_for_org(self._legacy_org_id(), status=status)

    def get_effective_policy(
        self, effective_at: datetime | None = None
    ) -> OrganizationPolicy:
        return self.get_effective_policy_for_org(
            self._legacy_org_id(), effective_at=effective_at
        )

    def put_analyst(
        self,
        analyst_id: str,
        role: str,
        password_salt: str,
        password_hash: str,
        created_at: str,
    ) -> None:
        self.put_analyst_for_org(
            self._legacy_org_id(),
            analyst_id,
            role,
            password_salt,
            password_hash,
            created_at,
        )

    def get_analyst(self, analyst_id: str) -> dict[str, Any] | None:
        return self.get_analyst_for_org(self._legacy_org_id(), analyst_id)

    def list_analysts(self) -> tuple[dict[str, Any], ...]:
        return self.list_analysts_for_org(self._legacy_org_id())

    def create_review(self, decision_id: str, review: dict[str, Any]) -> bool:
        return self.create_review_for_org(
            self._legacy_org_id(), decision_id, review
        )

    def get_review(self, decision_id: str) -> dict[str, Any] | None:
        return self.get_review_for_org(self._legacy_org_id(), decision_id)

    def get_reviews_by_ids(
        self, decision_ids: list[str] | tuple[str, ...] | set[str]
    ) -> dict[str, dict[str, Any]]:
        return self.get_reviews_by_ids_for_org(self._legacy_org_id(), decision_ids)

    def update_review(self, decision_id: str, review: dict[str, Any]) -> None:
        self.update_review_for_org(self._legacy_org_id(), decision_id, review)

    def list_reviews(self) -> tuple[dict[str, Any], ...]:
        return self.list_reviews_for_org(self._legacy_org_id())

    def append_review_event(self, event: dict[str, Any]) -> bool:
        return self.append_review_event_for_org(self._legacy_org_id(), event)

    def find_review_event(self, idempotency_key: str) -> dict[str, Any] | None:
        return self.find_review_event_for_org(self._legacy_org_id(), idempotency_key)

    def list_review_events(self, decision_id: str) -> tuple[dict[str, Any], ...]:
        return self.list_review_events_for_org(self._legacy_org_id(), decision_id)

    def add_notification(self, notification: dict[str, Any]) -> bool:
        return self.add_notification_for_org(self._legacy_org_id(), notification)

    def list_notifications(
        self,
        recipient_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> tuple[dict[str, Any], ...]:
        return self.list_notifications_for_org(
            self._legacy_org_id(), recipient_id, limit=limit, offset=offset
        )

    def list_notifications_page(
        self,
        recipient_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int, int]:
        return self.list_notifications_page_for_org(
            self._legacy_org_id(), recipient_id, limit=limit, offset=offset
        )

    def mark_notification_read(
        self, notification_id: str, recipient_id: str, read_at: str
    ) -> bool:
        return self.mark_notification_read_for_org(
            self._legacy_org_id(), notification_id, recipient_id, read_at
        )

    def existing_notification_dedupe_keys(
        self, dedupe_keys: list[str] | tuple[str, ...] | set[str]
    ) -> set[str]:
        return self.existing_notification_dedupe_keys_for_org(
            self._legacy_org_id(), dedupe_keys
        )

    def max_policy_expiring_notice_hours(self) -> int | None:
        return self.max_policy_expiring_notice_hours_for_org(self._legacy_org_id())

    def count_decisions_and_max_notice_hours(self) -> tuple[int, int | None]:
        return self.count_decisions_and_max_notice_hours_for_org(
            self._legacy_org_id()
        )

    def __enter__(self) -> "FeedbackStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def ping(self) -> None:
        """Run a lightweight read-only check verifying SQLite connectivity."""
        self._connection.execute("SELECT 1").fetchone()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._connection.close()

    def record_decision(self, record: DecisionAuditRecord) -> bool:
        return self.record_decision_for_org(self._legacy_org_id(), record)

    def get_decision(self, decision_id: str) -> DecisionAuditRecord | None:
        return self.get_decision_for_org(self._legacy_org_id(), decision_id)

    def get_decisions_by_ids(
        self, decision_ids: list[str] | tuple[str, ...] | set[str]
    ) -> dict[str, DecisionAuditRecord]:
        return self.get_decisions_by_ids_for_org(self._legacy_org_id(), decision_ids)

    def list_decisions(
        self, *, limit: int = 100, offset: int = 0
    ) -> tuple[tuple[DecisionAuditRecord, ...], int]:
        return self.list_decisions_for_org(
            self._legacy_org_id(), limit=limit, offset=offset
        )

    def list_decisions_page(
        self, *, limit: int = 100, offset: int = 0
    ) -> tuple[DecisionAuditRecord, ...]:
        return self.list_decisions_page_for_org(
            self._legacy_org_id(), limit=limit, offset=offset
        )

    def list_all_decisions(self) -> tuple[DecisionAuditRecord, ...]:
        return self.list_all_decisions_for_org(self._legacy_org_id())

    def find_decisions_by_investigation(
        self, investigation_id: str
    ) -> tuple[DecisionAuditRecord, ...]:
        return self.find_decisions_by_investigation_for_org(
            self._legacy_org_id(), investigation_id
        )

    def find_feedback_by_idempotency(
        self, idempotency_key: str
    ) -> sqlite3.Row | None:
        return self.find_feedback_by_idempotency_for_org(
            self._legacy_org_id(), idempotency_key
        )

    def find_feedback(self, feedback_id: str) -> sqlite3.Row | None:
        return self.find_feedback_for_org(self._legacy_org_id(), feedback_id)

    def has_correction(self, feedback_id: str) -> bool:
        return self.has_correction_for_org(self._legacy_org_id(), feedback_id)

    def insert_feedback(
        self,
        event: AnalystFeedbackEvent,
        event_outcomes: dict[str, dict[str, Any]],
    ) -> None:
        self.insert_feedback_for_org(self._legacy_org_id(), event, event_outcomes)

    def feedback_rows(self, decision_id: str | None = None) -> tuple[sqlite3.Row, ...]:
        return self.feedback_rows_for_org(self._legacy_org_id(), decision_id)

    def list_correction_decision_ids(self) -> set[str]:
        return self.list_correction_decision_ids_for_org(self._legacy_org_id())

    def feedback_bundle_by_decisions(
        self, decision_ids: list[str] | tuple[str, ...] | set[str]
    ) -> tuple[dict[str, tuple[dict[str, Any], ...]], dict[str, tuple[sqlite3.Row, ...]]]:
        return self.feedback_bundle_by_decisions_for_org(
            self._legacy_org_id(), decision_ids
        )

    def set_projection(self, state: ReliabilityState) -> None:
        self.set_projection_for_org(self._legacy_org_id(), state)

    def get_projection(self, agent_id: str) -> ReliabilityState | None:
        return self.get_projection_for_org(self._legacy_org_id(), agent_id)

    def list_projections(self) -> tuple[ReliabilityState, ...]:
        return self.list_projections_for_org(self._legacy_org_id())

    def record_reliability_update(
        self,
        *,
        feedback_id: str,
        agent_id: str,
        previous_state: dict[str, Any] | None,
        new_state: dict[str, Any],
        explanation: str,
        created_at: str,
    ) -> None:
        self.record_reliability_update_for_org(
            self._legacy_org_id(),
            feedback_id=feedback_id,
            agent_id=agent_id,
            previous_state=previous_state,
            new_state=new_state,
            explanation=explanation,
            created_at=created_at,
        )

    def list_reliability_updates(self, agent_id: str) -> tuple[dict[str, Any], ...]:
        return self.list_reliability_updates_for_org(self._legacy_org_id(), agent_id)

    def list_feedback_events(
        self, decision_id: str
    ) -> tuple[dict[str, Any], ...]:
        return self.list_feedback_events_for_org(self._legacy_org_id(), decision_id)

    @staticmethod
    def _ensure_v6_ingestion_jobs_schema(connection: sqlite3.Connection) -> None:
        """Additive, backward-compatible v6 schema for durable ingestion job processing."""
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ingestion_jobs (
                job_id TEXT NOT NULL PRIMARY KEY,
                organization_id TEXT NOT NULL
                    REFERENCES organizations(organization_id),
                source_type TEXT NOT NULL,
                integration_name TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                event_id TEXT,
                payload_fingerprint TEXT NOT NULL,
                canonical_event_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN (
                        'queued', 'processing', 'retrying',
                        'completed', 'failed', 'dead_letter'
                    )),
                attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
                next_attempt_at TEXT,
                locked_by TEXT,
                locked_at TEXT,
                lease_expires_at TEXT,
                decision_id TEXT,
                investigation_id TEXT,
                failure_category TEXT,
                error_message TEXT,
                top_k INTEGER NOT NULL DEFAULT 5 CHECK (top_k >= 1 AND top_k <= 50),
                received_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT,
                UNIQUE (organization_id, source_type, idempotency_key)
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS ingestion_jobs_claim_idx
            ON ingestion_jobs(status, next_attempt_at, received_at)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS ingestion_jobs_org_status_idx
            ON ingestion_jobs(organization_id, status, received_at DESC)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS ingestion_jobs_lease_idx
            ON ingestion_jobs(status, lease_expires_at)
        """)

    @staticmethod
    def _row_to_ingestion_job(
        row: sqlite3.Row, *, include_payload: bool = False
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "job_id": row["job_id"],
            "organization_id": row["organization_id"],
            "source_type": row["source_type"],
            "integration_name": row["integration_name"],
            "idempotency_key": row["idempotency_key"],
            "event_id": row["event_id"],
            "payload_fingerprint": row["payload_fingerprint"],
            "status": row["status"],
            "attempt_count": int(row["attempt_count"]),
            "max_attempts": int(row["max_attempts"]),
            "next_attempt_at": row["next_attempt_at"],
            "locked_by": row["locked_by"],
            "locked_at": row["locked_at"],
            "lease_expires_at": row["lease_expires_at"],
            "decision_id": row["decision_id"],
            "investigation_id": row["investigation_id"],
            "failure_category": row["failure_category"],
            "error_message": row["error_message"],
            "top_k": int(row["top_k"]),
            "received_at": row["received_at"],
            "updated_at": row["updated_at"],
            "completed_at": row["completed_at"],
        }
        if include_payload:
            payload["canonical_event_json"] = row["canonical_event_json"]
        return payload

    def enqueue_ingestion_job_for_org(
        self,
        organization_id: str,
        *,
        job_id: str,
        source_type: str,
        integration_name: str,
        idempotency_key: str,
        event_id: str | None,
        payload_fingerprint: str,
        canonical_event_json: str,
        top_k: int = 5,
        max_attempts: int = 5,
        received_at: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        org_id = _require_organization_id(organization_id)
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string.")
        if not isinstance(source_type, str) or not source_type.strip():
            raise ValueError("source_type must be a non-empty string.")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise ValueError("idempotency_key must be a non-empty string.")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1.")
        if top_k < 1 or top_k > 50:
            raise ValueError("top_k must be between 1 and 50.")
        now_iso = received_at or _utc_now_iso()
        clean_source = source_type.strip().casefold()
        clean_integration = (integration_name or clean_source).strip()
        with self.transaction() as connection:
            cursor = connection.execute(
                """
                INSERT INTO ingestion_jobs (
                    job_id, organization_id, source_type, integration_name,
                    idempotency_key, event_id, payload_fingerprint,
                    canonical_event_json, status, attempt_count, max_attempts,
                    top_k, received_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, ?)
                ON CONFLICT(organization_id, source_type, idempotency_key) DO NOTHING
                """,
                (
                    job_id.strip(),
                    org_id,
                    clean_source,
                    clean_integration,
                    idempotency_key.strip(),
                    event_id.strip() if isinstance(event_id, str) and event_id.strip() else None,
                    payload_fingerprint,
                    canonical_event_json,
                    int(max_attempts),
                    int(top_k),
                    now_iso,
                    now_iso,
                ),
            )
            newly_created = cursor.rowcount == 1
            row = connection.execute(
                """
                SELECT * FROM ingestion_jobs
                WHERE organization_id = ? AND source_type = ? AND idempotency_key = ?
                """,
                (org_id, clean_source, idempotency_key.strip()),
            ).fetchone()
        if row is None:
            raise sqlite3.IntegrityError("Ingestion job failed to persist.")
        return self._row_to_ingestion_job(row, include_payload=False), newly_created

    def claim_next_ingestion_job(
        self,
        worker_id: str,
        *,
        now_iso: str | None = None,
        lease_expires_iso: str,
        source_type: str | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string.")
        now = now_iso or _utc_now_iso()
        source_filter = source_type.strip().casefold() if source_type else None
        with self.transaction() as connection:
            if source_filter:
                candidate = connection.execute(
                    """
                    SELECT job_id, status FROM ingestion_jobs
                    WHERE source_type = ?
                      AND (
                        (status IN ('queued', 'retrying') AND (next_attempt_at IS NULL OR next_attempt_at <= ?))
                        OR (status = 'processing' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                      )
                    ORDER BY received_at ASC, rowid ASC
                    LIMIT 1
                    """,
                    (source_filter, now, now),
                ).fetchone()
            else:
                candidate = connection.execute(
                    """
                    SELECT job_id, status FROM ingestion_jobs
                    WHERE (
                        (status IN ('queued', 'retrying') AND (next_attempt_at IS NULL OR next_attempt_at <= ?))
                        OR (status = 'processing' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                    )
                    ORDER BY received_at ASC, rowid ASC
                    LIMIT 1
                    """,
                    (now, now),
                ).fetchone()
            if candidate is None:
                return None
            cursor = connection.execute(
                """
                UPDATE ingestion_jobs
                SET status = 'processing',
                    attempt_count = attempt_count + 1,
                    locked_by = ?,
                    locked_at = ?,
                    lease_expires_at = ?,
                    updated_at = ?
                WHERE job_id = ? AND status = ?
                """,
                (worker_id.strip(), now, lease_expires_iso, now, candidate["job_id"], candidate["status"]),
            )
            if cursor.rowcount != 1:
                return None
            row = connection.execute(
                "SELECT * FROM ingestion_jobs WHERE job_id = ?",
                (candidate["job_id"],),
            ).fetchone()
        return self._row_to_ingestion_job(row, include_payload=True) if row is not None else None

    def complete_ingestion_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        decision_id: str,
        investigation_id: str,
        completed_at: str | None = None,
    ) -> bool:
        now = completed_at or _utc_now_iso()
        with self.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE ingestion_jobs
                SET status = 'completed',
                    decision_id = ?,
                    investigation_id = ?,
                    failure_category = NULL,
                    error_message = NULL,
                    next_attempt_at = NULL,
                    locked_by = NULL,
                    locked_at = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?,
                    completed_at = ?
                WHERE job_id = ? AND status = 'processing' AND locked_by = ?
                """,
                (decision_id, investigation_id, now, now, job_id, worker_id.strip()),
            )
            return cursor.rowcount == 1

    def fail_or_retry_ingestion_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        new_status: str,
        failure_category: str,
        error_message: str,
        next_attempt_at: str | None = None,
        updated_at: str | None = None,
    ) -> bool:
        if new_status not in {"retrying", "failed", "dead_letter"}:
            raise ValueError(f"Unsupported terminal/retry job status: {new_status!r}.")
        now = updated_at or _utc_now_iso()
        bounded_error = str(error_message or "Processing error.").replace("\r", " ").replace("\n", " ").strip()
        if len(bounded_error) > _MAX_JOB_ERROR_LEN:
            bounded_error = bounded_error[: _MAX_JOB_ERROR_LEN - 3] + "..."
        with self.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE ingestion_jobs
                SET status = ?,
                    failure_category = ?,
                    error_message = ?,
                    next_attempt_at = ?,
                    locked_by = NULL,
                    locked_at = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE job_id = ? AND status = 'processing' AND locked_by = ?
                """,
                (
                    new_status,
                    str(failure_category or "processing_error")[:64],
                    bounded_error,
                    next_attempt_at if new_status == "retrying" else None,
                    now,
                    job_id,
                    worker_id.strip(),
                ),
            )
            return cursor.rowcount == 1

    def release_ingestion_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        updated_at: str | None = None,
    ) -> bool:
        """Return an unfinished job to queued on graceful shutdown without burning an attempt."""
        now = updated_at or _utc_now_iso()
        with self.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE ingestion_jobs
                SET status = 'queued',
                    attempt_count = CASE WHEN attempt_count > 0 THEN attempt_count - 1 ELSE 0 END,
                    locked_by = NULL,
                    locked_at = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE job_id = ? AND status = 'processing' AND locked_by = ?
                """,
                (now, job_id, worker_id.strip()),
            )
            return cursor.rowcount == 1

    def get_ingestion_job_for_org(
        self,
        organization_id: str,
        job_id: str,
        *,
        include_payload: bool = False,
    ) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        row = self._connection.execute(
            """
            SELECT * FROM ingestion_jobs
            WHERE organization_id = ? AND job_id = ?
            """,
            (org_id, job_id),
        ).fetchone()
        return self._row_to_ingestion_job(row, include_payload=include_payload) if row is not None else None

    def list_ingestion_jobs_for_org(
        self,
        organization_id: str,
        *,
        status: str | None = None,
        source_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int]:
        org_id = _require_organization_id(organization_id)
        if status is not None and status not in _VALID_INGESTION_JOB_STATUSES:
            raise ValueError(f"Unsupported ingestion job status filter: {status!r}.")
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        clauses = ["organization_id = ?"]
        params: list[Any] = [org_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if source_type is not None:
            clauses.append("source_type = ?")
            params.append(source_type.strip().casefold())
        where_sql = " AND ".join(clauses)
        total = int(
            self._connection.execute(
                f"SELECT COUNT(*) FROM ingestion_jobs WHERE {where_sql}",
                tuple(params),
            ).fetchone()[0]
        )
        rows = self._connection.execute(
            f"""
            SELECT * FROM ingestion_jobs
            WHERE {where_sql}
            ORDER BY received_at DESC, rowid DESC
            LIMIT ? OFFSET ?
            """,
            (*params, safe_limit, safe_offset),
        ).fetchall()
        return tuple(self._row_to_ingestion_job(row, include_payload=False) for row in rows), total

    def requeue_ingestion_job_for_org(
        self,
        organization_id: str,
        job_id: str,
        *,
        updated_at: str | None = None,
    ) -> dict[str, Any] | None:
        org_id = _require_organization_id(organization_id)
        now = updated_at or _utc_now_iso()
        with self.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE ingestion_jobs
                SET status = 'queued',
                    attempt_count = 0,
                    next_attempt_at = NULL,
                    failure_category = NULL,
                    error_message = NULL,
                    locked_by = NULL,
                    locked_at = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE organization_id = ? AND job_id = ? AND status IN ('failed', 'dead_letter')
                """,
                (now, org_id, job_id),
            )
            if cursor.rowcount != 1:
                return None
            row = connection.execute(
                "SELECT * FROM ingestion_jobs WHERE organization_id = ? AND job_id = ?",
                (org_id, job_id),
            ).fetchone()
        return self._row_to_ingestion_job(row, include_payload=False) if row is not None else None

    def ingestion_job_counts_for_org(
        self,
        organization_id: str,
        *,
        source_type: str | None = None,
    ) -> dict[str, int]:
        org_id = _require_organization_id(organization_id)
        counts = {status_name: 0 for status_name in sorted(_VALID_INGESTION_JOB_STATUSES)}
        if source_type is not None:
            rows = self._connection.execute(
                """
                SELECT status, COUNT(*) AS cnt FROM ingestion_jobs
                WHERE organization_id = ? AND source_type = ?
                GROUP BY status
                """,
                (org_id, source_type.strip().casefold()),
            ).fetchall()
        else:
            rows = self._connection.execute(
                """
                SELECT status, COUNT(*) AS cnt FROM ingestion_jobs
                WHERE organization_id = ?
                GROUP BY status
                """,
                (org_id,),
            ).fetchall()
        for row in rows:
            counts[row["status"]] = int(row["cnt"])
        return counts

    @property
    def agent_ids(self) -> tuple[str, ...]:
        return _AGENT_IDS
