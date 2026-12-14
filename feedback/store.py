"""SQLite persistence for immutable decision, feedback, and reliability audit data."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import hashlib
from itertools import count
import json
import sqlite3
import stat
from typing import Any, Iterator

from feedback.models import (
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    ReliabilityState,
    canonical_json,
)


_AGENT_IDS = (
    "threat_intelligence",
    "risk_assessment",
    "context_analysis",
    "decision_intelligence",
)
CURRENT_SCHEMA_VERSION = 2


def _digest(serialized: str) -> str:
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class FeedbackStore:
    """Atomic SQLite store; callers should close it when finished."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._savepoint_counter = count(1)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            self._secure_sqlite_files(create=True)
        self._connection = sqlite3.connect(
            self.path, timeout=30, isolation_level=None
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        try:
            self._initialize()
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._secure_sqlite_files(create=True)
        except Exception:
            self._connection.close()
            raise

    def _initialize(self) -> None:
        connection = self._connection
        connection.execute("BEGIN EXCLUSIVE")
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > CURRENT_SCHEMA_VERSION:
                raise ValueError(
                    f"Database schema version {version} is newer than "
                    f"supported version {CURRENT_SCHEMA_VERSION}."
                )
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
            self._ensure_column("review_events", "sequence", "INTEGER")
            connection.execute(
                "UPDATE review_events SET sequence = rowid WHERE sequence IS NULL"
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS review_event_sequence_idx "
                "ON review_events(sequence)"
            )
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
            connection.execute("""
                CREATE INDEX IF NOT EXISTS notification_recipient_idx
                ON notifications(recipient_id, created_at, notification_id)
            """)
            self._ensure_column(
                "feedback_events", "supersedes_feedback_id", "TEXT"
            )
            had_reliability_hash = (
                "content_hash"
                in self._table_columns("reliability_update_events")
            )
            if not had_reliability_hash:
                self._ensure_column(
                    "reliability_update_events", "content_hash", "TEXT"
                )
            if not had_reliability_hash or self._connection.execute(
                "SELECT 1 FROM reliability_update_events "
                "WHERE content_hash IS NULL LIMIT 1"
            ).fetchone():
                self._backfill_reliability_hashes()
            connection.execute("""
                CREATE INDEX IF NOT EXISTS feedback_decision_idx
                ON feedback_events(decision_id, created_at, feedback_id)
            """)
            connection.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS feedback_single_correction_idx
                ON feedback_events(supersedes_feedback_id)
            """)
            connection.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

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

    def put_analyst(
        self,
        analyst_id: str,
        role: str,
        password_salt: str,
        password_hash: str,
        created_at: str,
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO analysts
                    (analyst_id, role, password_salt, password_hash, enabled, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(analyst_id) DO UPDATE SET
                    role = excluded.role,
                    password_salt = excluded.password_salt,
                    password_hash = excluded.password_hash,
                    enabled = 1""",
                (analyst_id, role, password_salt, password_hash, created_at),
            )

    def get_analyst(self, analyst_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT analyst_id, role, password_salt, password_hash, enabled, created_at "
            "FROM analysts WHERE analyst_id = ?",
            (analyst_id,),
        ).fetchone()
        return None if row is None else dict(row)

    def list_analysts(self) -> tuple[dict[str, Any], ...]:
        rows = self._connection.execute(
            "SELECT analyst_id, role, enabled, created_at FROM analysts "
            "WHERE enabled = 1 ORDER BY analyst_id"
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def create_review(self, decision_id: str, review: dict[str, Any]) -> bool:
        serialized = canonical_json(review)
        cursor = self._connection.execute(
            "INSERT OR IGNORE INTO review_records "
            "(decision_id, review_json, content_hash) VALUES (?, ?, ?)",
            (decision_id, serialized, _digest(serialized)),
        )
        return cursor.rowcount == 1

    def get_review(self, decision_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT review_json, content_hash FROM review_records "
            "WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        if row is None:
            return None
        if _digest(row["review_json"]) != row["content_hash"]:
            raise ValueError(f"Review integrity check failed for {decision_id}.")
        return json.loads(row["review_json"])

    def update_review(self, decision_id: str, review: dict[str, Any]) -> None:
        serialized = canonical_json(review)
        cursor = self._connection.execute(
            "UPDATE review_records SET review_json = ?, content_hash = ? "
            "WHERE decision_id = ?",
            (serialized, _digest(serialized), decision_id),
        )
        if cursor.rowcount != 1:
            raise ValueError(f"Review for {decision_id} does not exist.")

    def list_reviews(self) -> tuple[dict[str, Any], ...]:
        rows = self._connection.execute(
            "SELECT decision_id FROM review_records ORDER BY decision_id"
        ).fetchall()
        return tuple(
            review for row in rows
            if (review := self.get_review(row["decision_id"])) is not None
        )

    def append_review_event(self, event: dict[str, Any]) -> bool:
        sequence = self._connection.execute(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM review_events"
        ).fetchone()[0]
        event["sequence"] = sequence
        serialized = canonical_json(event)
        cursor = self._connection.execute(
            """INSERT OR IGNORE INTO review_events
                (event_id, decision_id, idempotency_key, actor_id,
                  event_json, content_hash, created_at, sequence)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event["event_id"], event["decision_id"],
                event["idempotency_key"], event["actor_id"], serialized,
                _digest(serialized), event["created_at"], sequence,
            ),
        )
        return cursor.rowcount == 1

    def find_review_event(self, idempotency_key: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT event_json, content_hash FROM review_events "
            "WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if row is None:
            return None
        if _digest(row["event_json"]) != row["content_hash"]:
            raise ValueError("Review event integrity verification failed.")
        return json.loads(row["event_json"])

    def list_review_events(self, decision_id: str) -> tuple[dict[str, Any], ...]:
        rows = self._connection.execute(
            "SELECT event_json, content_hash FROM review_events "
            "WHERE decision_id = ? ORDER BY sequence",
            (decision_id,),
        ).fetchall()
        events = []
        for row in rows:
            if _digest(row["event_json"]) != row["content_hash"]:
                raise ValueError("Review event integrity verification failed.")
            events.append(json.loads(row["event_json"]))
        return tuple(events)

    def add_notification(self, notification: dict[str, Any]) -> bool:
        cursor = self._connection.execute(
            """INSERT OR IGNORE INTO notifications
                (notification_id, dedupe_key, recipient_id, decision_id,
                 event, payload_json, created_at, delivery_status, delivery_error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                notification["notification_id"], notification["dedupe_key"],
                notification["recipient_id"], notification["decision_id"],
                notification["event"], canonical_json(notification["payload"]),
                notification["created_at"], notification["delivery_status"],
                notification.get("delivery_error"),
            ),
        )
        return cursor.rowcount == 1

    def list_notifications(self, recipient_id: str) -> tuple[dict[str, Any], ...]:
        rows = self._connection.execute(
            "SELECT * FROM notifications WHERE recipient_id = ? "
            "ORDER BY created_at DESC, notification_id DESC",
            (recipient_id,),
        ).fetchall()
        return tuple({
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

    def mark_notification_read(
        self, notification_id: str, recipient_id: str, read_at: str
    ) -> bool:
        cursor = self._connection.execute(
            "UPDATE notifications SET read_at = COALESCE(read_at, ?) "
            "WHERE notification_id = ? AND recipient_id = ?",
            (read_at, notification_id, recipient_id),
        )
        return cursor.rowcount == 1

    def close(self) -> None:
        self._connection.close()

    def record_decision(self, record: DecisionAuditRecord) -> bool:
        serialized = canonical_json(record.to_dict())
        content_hash = _digest(serialized)
        with self.transaction() as connection:
            existing = connection.execute(
                "SELECT record_json, content_hash FROM decision_audit "
                "WHERE decision_id = ?",
                (record.decision_id,),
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
                    (decision_id, record_json, content_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    record.decision_id,
                    serialized,
                    content_hash,
                    record.created_at.isoformat(),
                ),
            )
        return True

    def get_decision(self, decision_id: str) -> DecisionAuditRecord | None:
        row = self._connection.execute(
            "SELECT record_json, content_hash FROM decision_audit "
            "WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        if row is None:
            return None
        if _digest(row["record_json"]) != row["content_hash"]:
            raise ValueError(f"Decision audit integrity check failed for {decision_id}.")
        return DecisionAuditRecord.from_dict(json.loads(row["record_json"]))

    def list_decisions(
        self, *, limit: int = 100, offset: int = 0
    ) -> tuple[tuple[DecisionAuditRecord, ...], int]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        total = self._connection.execute(
            "SELECT COUNT(*) FROM decision_audit"
        ).fetchone()[0]
        rows = self._connection.execute(
            "SELECT decision_id FROM decision_audit "
            "ORDER BY created_at DESC, decision_id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        records = tuple(
            record
            for row in rows
            if (record := self.get_decision(row["decision_id"])) is not None
        )
        return records, total

    def find_decisions_by_investigation(
        self, investigation_id: str
    ) -> tuple[DecisionAuditRecord, ...]:
        if not isinstance(investigation_id, str) or not investigation_id.strip():
            raise ValueError("investigation_id must be a non-empty string.")
        decision_ids = self._connection.execute(
            "SELECT decision_id FROM decision_audit "
            "ORDER BY created_at DESC, decision_id"
        ).fetchall()
        matches = []
        for row in decision_ids:
            record = self.get_decision(row["decision_id"])
            if (
                record is not None
                and record.context.investigation_id == investigation_id
            ):
                matches.append(record)
        return tuple(matches)

    def find_feedback_by_idempotency(
        self, idempotency_key: str
    ) -> sqlite3.Row | None:
        row = self._connection.execute(
            "SELECT * FROM feedback_events WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if row is not None:
            self._verify_feedback_row(row)
        return row

    def find_feedback(self, feedback_id: str) -> sqlite3.Row | None:
        row = self._connection.execute(
            "SELECT * FROM feedback_events WHERE feedback_id = ?",
            (feedback_id,),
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

    def has_correction(self, feedback_id: str) -> bool:
        row = self._connection.execute(
            "SELECT 1 FROM feedback_events "
            "WHERE supersedes_feedback_id = ? LIMIT 1",
            (feedback_id,),
        ).fetchone()
        return row is not None

    def insert_feedback(
        self,
        event: AnalystFeedbackEvent,
        event_outcomes: dict[str, dict[str, Any]],
    ) -> None:
        serialized = canonical_json(event.to_dict())
        fingerprint = _digest(canonical_json(event.fingerprint_payload()))
        outcomes_json = canonical_json(event_outcomes)
        self._connection.execute(
            """
            INSERT INTO feedback_events (
                feedback_id, idempotency_key, decision_id, event_json,
                event_hash, semantic_fingerprint, event_outcomes_json,
                supersedes_feedback_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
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

    def feedback_rows(self, decision_id: str | None = None) -> tuple[sqlite3.Row, ...]:
        if decision_id is None:
            rows = self._connection.execute(
                "SELECT * FROM feedback_events ORDER BY created_at, feedback_id"
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM feedback_events WHERE decision_id = ? "
                "ORDER BY created_at, feedback_id",
                (decision_id,),
            ).fetchall()
        for row in rows:
            self._verify_feedback_row(row)
        return tuple(rows)

    def set_projection(self, state: ReliabilityState) -> None:
        self._connection.execute(
            """
            INSERT INTO reliability_projection (
                agent_id, eligible_event_count, outcome_sum,
                reliability_index, tier, basis, policy_version, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
                eligible_event_count = excluded.eligible_event_count,
                outcome_sum = excluded.outcome_sum,
                reliability_index = excluded.reliability_index,
                tier = excluded.tier,
                basis = excluded.basis,
                policy_version = excluded.policy_version,
                updated_at = excluded.updated_at
            """,
            (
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

    def get_projection(self, agent_id: str) -> ReliabilityState | None:
        row = self._connection.execute(
            "SELECT * FROM reliability_projection WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if row is None:
            return None
        from agents.decision_intelligence import ReliabilityTier
        from datetime import datetime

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
                feedback_id, agent_id, previous_state_json,
                new_state_json, explanation, created_at, content_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                feedback_id,
                agent_id,
                previous_json,
                new_json,
                explanation,
                created_at,
                _digest(integrity_payload),
            ),
        )

    def list_reliability_updates(self, agent_id: str) -> tuple[dict[str, Any], ...]:
        rows = self._connection.execute(
            """
            SELECT feedback_id, agent_id, previous_state_json,
                   new_state_json, explanation, created_at, content_hash
            FROM reliability_update_events
            WHERE agent_id = ?
            ORDER BY update_id
            """,
            (agent_id,),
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

    def list_feedback_events(
        self, decision_id: str
    ) -> tuple[dict[str, Any], ...]:
        rows = self._connection.execute(
            """
            SELECT child.feedback_id, child.event_json,
                   child.event_outcomes_json, child.event_hash,
                   child.idempotency_key, child.decision_id,
                   child.created_at,
                   child.supersedes_feedback_id,
                   parent.feedback_id AS superseded_by_feedback_id,
                   child.semantic_fingerprint
            FROM feedback_events AS child
            LEFT JOIN feedback_events AS parent
              ON parent.supersedes_feedback_id = child.feedback_id
            WHERE child.decision_id = ?
            ORDER BY child.created_at, child.feedback_id
            """,
            (decision_id,),
        ).fetchall()
        result = []
        for row in rows:
            event_json = row["event_json"]
            payload = canonical_json({
                "feedback_id": row["feedback_id"],
                "idempotency_key": row["idempotency_key"],
                "decision_id": row["decision_id"],
                "supersedes_feedback_id": row["supersedes_feedback_id"],
                "created_at": row["created_at"],
                "event": json.loads(event_json),
                "event_outcomes": json.loads(row["event_outcomes_json"]),
            })
            if _digest(payload) != row["event_hash"]:
                raise ValueError(
                    f"Feedback audit integrity check failed for {row['feedback_id']}."
                )
            result.append(
                {
                    **json.loads(event_json),
                    "event_outcomes": json.loads(row["event_outcomes_json"]),
                    "supersedes_feedback_id": row["supersedes_feedback_id"],
                    "superseded_by_feedback_id": row["superseded_by_feedback_id"],
                    "semantic_fingerprint": row["semantic_fingerprint"],
                }
            )
        return tuple(result)

    @property
    def agent_ids(self) -> tuple[str, ...]:
        return _AGENT_IDS
