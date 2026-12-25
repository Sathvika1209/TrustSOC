"""Durable SQLite-backed ingestion job helpers and bounded background worker."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import sqlite3
from threading import Event, Lock, Thread
from typing import Any
from uuid import uuid4

from decision.contracts import RetrievalServiceError
from feedback.reviews import ReviewService
from feedback.store import FeedbackStore, OrganizationScopedStore
from ingestion.adapters import AdapterError
from ingestion.models import CanonicalSOCAlert, NormalizedSeverity
from policy.conflicts import PolicyConflictError
from policy.loader import PolicyLoadError
from policy.models import format_utc_timestamp
from scripts.run_trustsoc import persist_workflow_decision


logger = logging.getLogger(__name__)

DEFAULT_WORKER_CONCURRENCY = 2
DEFAULT_POLL_INTERVAL_SECONDS = 0.5
DEFAULT_LEASE_SECONDS = 120.0
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_RETRY_BASE_SECONDS = 2.0
DEFAULT_RETRY_MAX_SECONDS = 300.0
MAX_DIAGNOSTIC_MESSAGE_LEN = 512

WorkflowCallable = Callable[..., Mapping[str, Any]]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_iso(dt: datetime) -> str:
    return format_utc_timestamp(dt.astimezone(timezone.utc))


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_payload_fingerprint(alert: CanonicalSOCAlert) -> str:
    """Deterministic SHA-256 fingerprint excluding volatile ingestion UUID/timestamps."""
    snapshot = alert.to_dict()
    snapshot.pop("ingestion_id", None)
    snapshot.pop("ingested_at", None)
    digest_input = _canonical_json(snapshot)
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()


def compute_ingestion_idempotency_key(source_type: str, alert: CanonicalSOCAlert) -> str:
    """Compute a stable per-(org, source_type) idempotency key for an alert.

    Strategy:
    1. When the source provides a stable `event_id` (e.g. Wazuh alert `id`), hash
       `(source_type, event_id)` so retries with identical event IDs deduplicate
       even across minor envelope formatting changes, without collapsing distinct
       events that share only a rule ID or agent ID.
    2. Otherwise fall back to hashing the deterministic canonical payload snapshot
       (excluding volatile `ingestion_id` and `ingested_at`).
    """
    clean_source = str(source_type or alert.source_type).strip().casefold()
    if alert.event_id and alert.event_id.strip():
        raw = f"{clean_source}\0{alert.event_id.strip()}"
        return f"event:{hashlib.sha256(raw.encode('utf-8')).hexdigest()}"
    fingerprint = compute_payload_fingerprint(alert)
    return f"payload:{fingerprint}"


def canonical_event_to_storage_json(alert: CanonicalSOCAlert) -> str:
    """Serialize a normalized CanonicalSOCAlert for durable SQLite job storage."""
    return _canonical_json(alert.to_dict())


def canonical_event_from_storage_json(raw_json: str) -> CanonicalSOCAlert:
    """Reconstruct a validated CanonicalSOCAlert from persisted job JSON."""
    data = json.loads(raw_json)
    if not isinstance(data, Mapping):
        raise ValueError("Persisted canonical_event_json must be a JSON object.")
    severity_block = data.get("severity") if isinstance(data.get("severity"), Mapping) else {}
    raw_norm_sev = severity_block.get("normalized")
    norm_sev = NormalizedSeverity(raw_norm_sev) if raw_norm_sev else None
    quality = data.get("data_quality") if isinstance(data.get("data_quality"), Mapping) else {}
    from ingestion.models import NormalizationIssue

    warnings = tuple(
        NormalizationIssue(
            code=str(item["code"]),
            field=str(item["field"]),
            message=str(item["message"]),
            severity=str(item.get("severity", "warning")),
        )
        for item in (quality.get("warnings") or ())
        if isinstance(item, Mapping)
        and item.get("code")
        and item.get("field")
        and item.get("message")
    )
    return CanonicalSOCAlert(
        ingestion_id=str(data.get("ingestion_id") or uuid4()),
        schema_version=str(data.get("schema_version") or "1.0"),
        event_id=data.get("event_id"),
        source_system=data.get("source_system"),
        source_type=str(data.get("source_type") or "wazuh"),
        event_timestamp=data.get("event_timestamp"),
        ingested_at=data.get("ingested_at") or _format_iso(_utc_now()),
        event_category=data.get("event_category"),
        event_type=data.get("event_type"),
        severity_original=severity_block.get("original"),
        severity_normalized=norm_sev,
        source_ip=data.get("source_ip"),
        destination_ip=data.get("destination_ip"),
        source_port=data.get("source_port"),
        destination_port=data.get("destination_port"),
        protocol=data.get("protocol"),
        host=data.get("host") or {},
        endpoint=data.get("endpoint") or {},
        user=data.get("user") or {},
        network_telemetry=data.get("network_telemetry") or {},
        endpoint_telemetry=data.get("endpoint_telemetry") or {},
        detection_name=data.get("detection_name"),
        signature=data.get("signature"),
        rule_id=data.get("rule_id"),
        description=data.get("description"),
        evidence_references=tuple(data.get("evidence_references") or ()),
        raw_event=data.get("raw_event") if data.get("raw_event") is not None else {},
        source_metadata=data.get("source_metadata") or {},
        field_provenance=data.get("field_provenance") or {},
        missing_fields=tuple(quality.get("missing_fields") or ()),
        unsupported_fields=tuple(quality.get("unsupported_fields") or ()),
        unknown_fields=tuple(quality.get("unknown_fields") or ()),
        invalid_fields=tuple(quality.get("invalid_fields") or ()),
        quality_warnings=warnings,
    )


def compute_retry_backoff_seconds(
    attempt_count: int,
    *,
    base_seconds: float = DEFAULT_RETRY_BASE_SECONDS,
    max_seconds: float = DEFAULT_RETRY_MAX_SECONDS,
) -> float:
    """Bounded exponential backoff delay after a failed attempt."""
    exponent = max(0, int(attempt_count) - 1)
    return float(min(max_seconds, base_seconds * (2 ** exponent)))


def sanitize_diagnostic_message(message: str, max_len: int = MAX_DIAGNOSTIC_MESSAGE_LEN) -> str:
    """Return a single-line bounded diagnostic string without stack traces."""
    clean = str(message or "Processing error.").replace("\r", " ").replace("\n", " ").strip()
    if len(clean) > max_len:
        return clean[: max_len - 3] + "..."
    return clean


def classify_processing_error(error: BaseException) -> tuple[bool, str, str]:
    """Classify an exception as `(is_transient, failure_category, safe_message)`."""
    if isinstance(error, RetrievalServiceError):
        return (
            True,
            "retrieval_unavailable",
            sanitize_diagnostic_message(getattr(error, "public_message", None) or "Threat intelligence retrieval temporarily unavailable."),
        )
    if isinstance(error, sqlite3.OperationalError):
        return (
            True,
            "database_transient",
            "Temporary database lock or availability error; job scheduled for retry.",
        )
    if isinstance(error, (TimeoutError, ConnectionError)):
        return (
            True,
            "transient_io",
            sanitize_diagnostic_message(f"Transient I/O error: {type(error).__name__}."),
        )
    if isinstance(error, AdapterError):
        return (
            False,
            "invalid_alert_payload",
            sanitize_diagnostic_message(str(error)),
        )
    if isinstance(error, (PolicyLoadError, PolicyConflictError)):
        return (
            False,
            "policy_conflict",
            sanitize_diagnostic_message(str(error)),
        )
    if isinstance(error, PermissionError):
        return (
            False,
            "organization_permission_error",
            sanitize_diagnostic_message(str(error)),
        )
    if isinstance(error, (ValueError, TypeError, json.JSONDecodeError)):
        return (
            False,
            "permanent_validation_error",
            sanitize_diagnostic_message(str(error)),
        )
    if isinstance(error, OSError):
        return (
            True,
            "transient_os_error",
            sanitize_diagnostic_message(f"Transient OS error: {type(error).__name__}."),
        )
    return (
        False,
        "unexpected_error",
        f"Unexpected processing error ({type(error).__name__}).",
    )


def _accepts_kwarg(callable_obj: Any, name: str) -> bool:
    try:
        params = inspect.signature(callable_obj).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(
        param.kind is inspect.Parameter.VAR_KEYWORD
        for param in params.values()
    )


@dataclass(frozen=True)
class IngestionWorkerConfig:
    enabled: bool = True
    concurrency: int = DEFAULT_WORKER_CONCURRENCY
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    lease_seconds: float = DEFAULT_LEASE_SECONDS
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    retry_base_seconds: float = DEFAULT_RETRY_BASE_SECONDS
    retry_max_seconds: float = DEFAULT_RETRY_MAX_SECONDS

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "IngestionWorkerConfig":
        source = env if env is not None else os.environ
        raw_enabled = str(source.get("TRUSTSOC_INGESTION_WORKER_ENABLED", "true")).strip().lower()
        if raw_enabled in {"1", "true", "yes", "on"}:
            enabled = True
        elif raw_enabled in {"", "0", "false", "no", "off"}:
            enabled = False
        else:
            raise ValueError(
                f"Invalid boolean value for TRUSTSOC_INGESTION_WORKER_ENABLED: {raw_enabled!r}."
            )
        concurrency = int(source.get("TRUSTSOC_INGESTION_WORKERS", str(DEFAULT_WORKER_CONCURRENCY)))
        poll_interval = float(source.get("TRUSTSOC_INGESTION_POLL_SECONDS", str(DEFAULT_POLL_INTERVAL_SECONDS)))
        lease_seconds = float(source.get("TRUSTSOC_INGESTION_LEASE_SECONDS", str(DEFAULT_LEASE_SECONDS)))
        max_attempts = int(source.get("TRUSTSOC_INGESTION_MAX_ATTEMPTS", str(DEFAULT_MAX_ATTEMPTS)))
        retry_base = float(source.get("TRUSTSOC_INGESTION_RETRY_BASE_SECONDS", str(DEFAULT_RETRY_BASE_SECONDS)))
        retry_max = float(source.get("TRUSTSOC_INGESTION_RETRY_MAX_SECONDS", str(DEFAULT_RETRY_MAX_SECONDS)))

        if not 1 <= concurrency <= 16:
            raise ValueError("TRUSTSOC_INGESTION_WORKERS must be between 1 and 16.")
        if poll_interval <= 0 or lease_seconds <= 0:
            raise ValueError("Ingestion poll interval and lease duration must be positive.")
        if not 1 <= max_attempts <= 20:
            raise ValueError("TRUSTSOC_INGESTION_MAX_ATTEMPTS must be between 1 and 20.")
        if retry_base <= 0 or retry_max < retry_base:
            raise ValueError("Ingestion retry backoff bounds are invalid.")

        return cls(
            enabled=enabled,
            concurrency=concurrency,
            poll_interval_seconds=poll_interval,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
            retry_base_seconds=retry_base,
            retry_max_seconds=retry_max,
        )


def enqueue_canonical_alert_job(
    scoped_store: OrganizationScopedStore,
    alert: CanonicalSOCAlert,
    *,
    integration_name: str = "wazuh",
    top_k: int = 5,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    received_at: str | None = None,
) -> tuple[dict[str, Any], bool]:
    """Durably enqueue a normalized alert with deterministic idempotency.

    Returns `(job_record, newly_created)`.
    """
    idempotency_key = compute_ingestion_idempotency_key(alert.source_type, alert)
    fingerprint = compute_payload_fingerprint(alert)
    canonical_json = canonical_event_to_storage_json(alert)
    return scoped_store.enqueue_ingestion_job(
        job_id=f"job-{uuid4()}",
        source_type=alert.source_type,
        integration_name=integration_name,
        idempotency_key=idempotency_key,
        event_id=alert.event_id,
        payload_fingerprint=fingerprint,
        canonical_event_json=canonical_json,
        top_k=top_k,
        max_attempts=max_attempts,
        received_at=received_at,
    )


def build_public_job_payload(job: Mapping[str, Any], *, duplicate: bool | None = None) -> dict[str, Any]:
    """Project only safe operational metadata (never raw payloads or credentials)."""
    payload: dict[str, Any] = {
        "job_id": job["job_id"],
        "organization_id": job["organization_id"],
        "source_type": job["source_type"],
        "integration_name": job["integration_name"],
        "status": job["status"],
        "event_id": job.get("event_id"),
        "attempt_count": int(job.get("attempt_count", 0)),
        "max_attempts": int(job.get("max_attempts", DEFAULT_MAX_ATTEMPTS)),
        "next_attempt_at": job.get("next_attempt_at"),
        "decision_id": job.get("decision_id"),
        "investigation_id": job.get("investigation_id"),
        "failure_category": job.get("failure_category"),
        "error_message": job.get("error_message"),
        "received_at": job["received_at"],
        "updated_at": job["updated_at"],
        "completed_at": job.get("completed_at"),
    }
    if duplicate is not None:
        payload["duplicate"] = bool(duplicate)
    return payload


class IngestionWorker:
    """Bounded thread-pool worker polling durable SQLite ingestion jobs.

    No unbounded in-memory queue is maintained and no SQLite transaction or
    connection is held open while the four-agent workflow executes.
    """

    def __init__(
        self,
        database_path: str | Path,
        workflow_runner: WorkflowCallable,
        *,
        config: IngestionWorkerConfig | None = None,
        review_settings: Mapping[str, Any] | None = None,
        high_impact_actions: frozenset[str] | None = None,
        store_opener: Callable[[], FeedbackStore] | None = None,
        worker_prefix: str | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._database_path = str(database_path)
        self._workflow_runner = workflow_runner
        self._config = config or IngestionWorkerConfig()
        self._review_settings = dict(review_settings or {})
        self._high_impact_actions = high_impact_actions
        self._store_opener = store_opener or (
            lambda: FeedbackStore(self._database_path, initialize=False, check_same_thread=True)
        )
        self._worker_prefix = worker_prefix or f"worker-{uuid4().hex[:8]}"
        self._clock = clock
        self._stop_event = Event()
        self._wake_event = Event()
        self._threads: list[Thread] = []
        self._lifecycle_lock = Lock()

    @property
    def config(self) -> IngestionWorkerConfig:
        return self._config

    @property
    def is_running(self) -> bool:
        with self._lifecycle_lock:
            return any(thread.is_alive() for thread in self._threads)

    def start(self) -> None:
        """Start bounded worker threads if not already running."""
        with self._lifecycle_lock:
            if any(thread.is_alive() for thread in self._threads):
                return
            self._stop_event.clear()
            self._threads = []
            for idx in range(self._config.concurrency):
                worker_id = f"{self._worker_prefix}-{idx + 1}"
                thread = Thread(
                    target=self._run_loop,
                    args=(worker_id,),
                    name=f"trustsoc-ingestion-{idx + 1}",
                    daemon=True,
                )
                self._threads.append(thread)
                thread.start()

    def wake(self) -> None:
        """Signal idle workers immediately after a new job is durably enqueued."""
        self._wake_event.set()

    def stop(self, *, timeout: float = 10.0) -> None:
        """Gracefully stop workers without discarding queued work."""
        self._stop_event.set()
        self._wake_event.set()
        with self._lifecycle_lock:
            threads = list(self._threads)
        deadline = self._clock().timestamp() + max(0.0, timeout)
        for thread in threads:
            remaining = max(0.0, deadline - self._clock().timestamp())
            thread.join(timeout=remaining)
        with self._lifecycle_lock:
            self._threads = [thread for thread in threads if thread.is_alive()]

    def _run_loop(self, worker_id: str) -> None:
        while not self._stop_event.is_set():
            try:
                processed = self.process_one(worker_id=worker_id)
            except Exception:
                logger.exception("Ingestion worker loop error (%s).", worker_id)
                processed = False
            if processed:
                continue
            self._wake_event.wait(timeout=self._config.poll_interval_seconds)
            self._wake_event.clear()

    def process_one(
        self,
        *,
        worker_id: str | None = None,
        source_type: str | None = None,
    ) -> bool:
        """Claim and process at most one due job. Returns True if a job was claimed."""
        active_worker_id = worker_id or f"{self._worker_prefix}-direct"
        now = self._clock()
        now_iso = _format_iso(now)
        lease_expires_iso = _format_iso(now + timedelta(seconds=self._config.lease_seconds))

        # Phase 1: short claim transaction — closed immediately before workflow execution.
        claim_store = self._store_opener()
        try:
            job = claim_store.claim_next_ingestion_job(
                active_worker_id,
                now_iso=now_iso,
                lease_expires_iso=lease_expires_iso,
                source_type=source_type,
            )
        finally:
            claim_store.close()

        if job is None:
            return False

        job_id = job["job_id"]
        org_id = job["organization_id"]
        attempt_count = int(job["attempt_count"])
        max_attempts = int(job["max_attempts"])

        if self._stop_event.is_set():
            release_store = self._store_opener()
            try:
                release_store.release_ingestion_job(
                    job_id,
                    worker_id=active_worker_id,
                    updated_at=_format_iso(self._clock()),
                )
            finally:
                release_store.close()
            return True

        # Phase 2: execute workflow WITHOUT holding any open SQLite transaction/lock.
        try:
            alert = canonical_event_from_storage_json(job["canonical_event_json"])
            pre_check_store = self._store_opener()
            try:
                org = pre_check_store.get_organization(org_id)
                if org is None or org["status"] != "active":
                    raise PermissionError(
                        f"Organization {org_id!r} is not active; cannot process ingestion job."
                    )
            finally:
                pre_check_store.close()

            runner_kwargs: dict[str, Any] = {
                "alert": alert,
                "top_k": int(job.get("top_k", 5)),
                "feedback_database_path": self._database_path,
            }
            if _accepts_kwarg(self._workflow_runner, "organization_id"):
                runner_kwargs["organization_id"] = org_id
            workflow_result = self._workflow_runner(**runner_kwargs)

            # Phase 3: persist decision + review + mark completed using a short-lived store.
            persist_store = self._store_opener()
            try:
                persisted = persist_workflow_decision(
                    workflow_result,
                    self._database_path,
                    str(uuid4()),
                    organization_id=org_id,
                    store=persist_store,
                )
                scoped = persist_store.for_organization(org_id)
                review_kwargs = dict(self._review_settings)
                if self._high_impact_actions is not None:
                    review_kwargs["high_impact_actions"] = self._high_impact_actions
                ReviewService(scoped, **review_kwargs).ensure_review(persisted.record)
                persist_store.complete_ingestion_job(
                    job_id,
                    worker_id=active_worker_id,
                    decision_id=persisted.decision_id,
                    investigation_id=persisted.record.context.investigation_id,
                    completed_at=_format_iso(self._clock()),
                )
            finally:
                persist_store.close()
        except Exception as error:
            is_transient, failure_category, safe_message = classify_processing_error(error)
            finish_time = self._clock()
            finish_iso = _format_iso(finish_time)
            if is_transient and attempt_count < max_attempts:
                delay_seconds = compute_retry_backoff_seconds(
                    attempt_count,
                    base_seconds=self._config.retry_base_seconds,
                    max_seconds=self._config.retry_max_seconds,
                )
                new_status = "retrying"
                next_attempt_iso: str | None = _format_iso(
                    finish_time + timedelta(seconds=delay_seconds)
                )
            elif is_transient:
                new_status = "dead_letter"
                next_attempt_iso = None
            else:
                new_status = "failed"
                next_attempt_iso = None

            logger.warning(
                "Ingestion job %s transitioned to %s (category=%s, attempt=%d/%d).",
                job_id,
                new_status,
                failure_category,
                attempt_count,
                max_attempts,
            )
            fail_store = self._store_opener()
            try:
                fail_store.fail_or_retry_ingestion_job(
                    job_id,
                    worker_id=active_worker_id,
                    new_status=new_status,
                    failure_category=failure_category,
                    error_message=safe_message,
                    next_attempt_at=next_attempt_iso,
                    updated_at=finish_iso,
                )
            finally:
                fail_store.close()

        return True
