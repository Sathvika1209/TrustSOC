"""FastAPI application for the local TrustSOC analyst workflow."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import inspect
import json
import logging
import os
from pathlib import Path
import sqlite3
from threading import Lock
from typing import Any
from uuid import uuid4

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from agents.context_analysis import ContextAnalysisAgent
from agents.decision_intelligence import DecisionIntelligenceAgent
from agents.risk_assessment import RiskAssessmentAgent
from api.security import (
    AuthConcurrencyLimiter,
    AuthFailureRateLimiter,
    IntegrationTokenAuthenticator,
    RequestGuardrailMiddleware,
    SecurityEventLogger,
    build_error_response_parts,
    extract_integration_token,
    parse_bool_env,
    parse_max_request_body_bytes,
    parse_trusted_proxies,
    resolve_client_ip,
    sanitize_request_id,
)
from decision.contracts import EvidenceItem, RetrievalServiceError
from feedback.admin import (
    AdminAuthorizationError,
    AdminConflictError,
    AdminNotFoundError,
    AdminService,
    AdminValidationError,
    authenticate_analyst_credentials,
    bootstrap_default_org_analysts,
)
from feedback.models import (
    Action,
    AnalystFeedbackEvent,
    ChallengeResolution,
    DecisionAuditRecord,
    FindingAssessment,
    report_fingerprint,
)
from feedback.service import FeedbackService, IdempotencyConflictError
from feedback.reviews import (
    DEFAULT_HIGH_IMPACT_ACTIONS,
    ReviewAuthorizationError,
    ReviewError,
    ReviewService,
    ReviewState,
)
from feedback.store import (
    FeedbackStore,
    OrganizationScopedStore,
    _UNSET,
    database_file_identity,
)
from ingestion.adapters import AdapterError, normalize_event
from ingestion.jobs import (
    IngestionWorker,
    IngestionWorkerConfig,
    build_public_job_payload,
    enqueue_canonical_alert_job,
)
from ingestion.models import CanonicalSOCAlert
from policy.conflicts import PolicyConflictError
from policy.loader import PolicyLoadError
from policy.models import DEFAULT_ORG_ID
from scripts.run_trustsoc import (
    ThreatIntelAgent,
    persist_workflow_decision,
    run_full_workflow,
)


PROJECT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = (
    PROJECT_DIR / "data" / "trustsoc_feedback.sqlite3"
)
ANALYST_ROLES = frozenset({"reviewer", "review_manager", "admin"})
MANAGER_ROLES = frozenset({"review_manager", "admin"})
ADMIN_ROLES = frozenset({"admin"})
logger = logging.getLogger(__name__)

WorkflowRunner = Callable[..., Mapping[str, Any]]


class AlertSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert: dict[str, Any] | None = None
    payload: dict[str, Any] | str | None = None
    source_type: str | None = Field(default=None, min_length=1)
    format: str | None = Field(default=None, min_length=1)
    top_k: int = Field(default=5, ge=1, le=50)


class FeedbackSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feedback_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1)
    idempotency_key: str = Field(min_length=1)
    analyst_id: str = Field(min_length=1)
    recorded_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    action: Action
    rationale: str = Field(min_length=1)
    selected_action: str | None = None
    requested_evidence: list[str] = Field(default_factory=list, max_length=200)
    finding_assessments: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    analyst_evidence: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    challenge_resolutions: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    supersedes_feedback_id: str | None = None
    revision: int = Field(default=0, ge=0)


class ReviewAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analyst_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)


class ReviewLifecycleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=1)


class OrganizationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    status: str = Field(default="active", min_length=1)


class AnalystProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analyst_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    password: str = Field(min_length=1)
    display_name: str | None = None
    enabled: bool = True


class AnalystUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str | None = None
    password: str | None = None
    enabled: bool | None = None
    role: str | None = None


class PolicyPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    effective_from: datetime | str | None = None


def _accepts_kwarg(callable_obj: Any, name: str) -> bool:
    try:
        params = inspect.signature(callable_obj).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(
        param.kind is inspect.Parameter.VAR_KEYWORD
        for param in params.values()
    )


def _raise_admin_http_error(error: Exception) -> None:
    if isinstance(error, AdminAuthorizationError):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(error)
        ) from error
    if isinstance(error, AdminNotFoundError):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(error)
        ) from error
    if isinstance(error, AdminConflictError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(error)
        ) from error
    if isinstance(error, AdminValidationError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=error.detail
        ) from error
    raise error


class _SerializedThreatIntelProxy:
    """Narrow lock around ThreatIntelAgent retrieval only (FAISS/model thread-safety)."""

    def __init__(self, agent: ThreatIntelAgent) -> None:
        self._agent = agent
        self._lock = Lock()

    def load_alert(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return self._agent.load_alert(*args, **kwargs)

    def analyze_alert(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return self._agent.analyze_alert(*args, **kwargs)


class LocalWorkflowRunner:
    """Reuse initialized agents while allowing independent investigations to run concurrently.

    - Lazy one-time initialization is serialized by `_init_lock`.
    - Only ThreatIntelAgent retrieval (FAISS/embedding model) uses a narrow lock.
    - Same `(organization_id, investigation_id)` calls are serialized via ref-counted
      per-investigation locks so independent alerts never block each other.
    """

    def __init__(self) -> None:
        self._init_lock = Lock()
        self._inv_locks_guard = Lock()
        self._inv_locks: dict[tuple[str, str], list[Any]] = {}
        self._agents: tuple[
            _SerializedThreatIntelProxy,
            ContextAnalysisAgent,
            RiskAssessmentAgent,
            DecisionIntelligenceAgent,
        ] | None = None

    def _get_agents(
        self,
    ) -> tuple[
        _SerializedThreatIntelProxy,
        ContextAnalysisAgent,
        RiskAssessmentAgent,
        DecisionIntelligenceAgent,
    ]:
        if self._agents is None:
            with self._init_lock:
                if self._agents is None:
                    self._agents = (
                        _SerializedThreatIntelProxy(ThreatIntelAgent()),
                        ContextAnalysisAgent(),
                        RiskAssessmentAgent(),
                        DecisionIntelligenceAgent(),
                    )
        return self._agents

    def _acquire_investigation_lock(self, key: tuple[str, str]) -> Lock:
        with self._inv_locks_guard:
            entry = self._inv_locks.get(key)
            if entry is None:
                entry = [Lock(), 0]
                self._inv_locks[key] = entry
            entry[1] += 1
            lock: Lock = entry[0]
        lock.acquire()
        return lock

    def _release_investigation_lock(self, key: tuple[str, str], lock: Lock) -> None:
        try:
            lock.release()
        finally:
            with self._inv_locks_guard:
                entry = self._inv_locks.get(key)
                if entry is not None:
                    entry[1] -= 1
                    if entry[1] <= 0:
                        self._inv_locks.pop(key, None)

    @staticmethod
    def _investigation_key(
        alert: CanonicalSOCAlert | Mapping[str, Any],
        organization_id: str | None,
    ) -> tuple[str, str]:
        org = organization_id or DEFAULT_ORG_ID
        if isinstance(alert, CanonicalSOCAlert):
            inv_id = alert.event_id or alert.ingestion_id
        elif isinstance(alert, Mapping):
            inv_id = str(
                alert.get("investigation_id")
                or alert.get("event_id")
                or alert.get("id")
                or alert.get("alert_id")
                or id(alert)
            )
        else:
            inv_id = str(id(alert))
        return (org, str(inv_id))

    def __call__(
        self,
        *,
        alert: CanonicalSOCAlert | Mapping[str, Any],
        top_k: int,
        feedback_database_path: str | Path,
        organization_id: str | None = None,
        store: FeedbackStore | OrganizationScopedStore | None = None,
    ) -> Mapping[str, Any]:
        threat_agent, context_agent, risk_agent, decision_agent = self._get_agents()
        key = self._investigation_key(alert, organization_id)
        inv_lock = self._acquire_investigation_lock(key)
        try:
            return run_full_workflow(
                top_k=top_k,
                alert=alert,
                feedback_database_path=feedback_database_path,
                organization_id=organization_id,
                store=store,
                threat_agent=threat_agent,
                context_agent=context_agent,
                risk_agent=risk_agent,
                decision_agent=decision_agent,
            )
        finally:
            self._release_investigation_lock(key, inv_lock)


def _challenge_projection_fields(
    decision_metadata: Mapping[str, Any],
    review_record: Mapping[str, Any] | None = None,
    challenge_projection: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    raw_challenges = decision_metadata.get("independent_challenges", [])
    independent_challenges = (
        list(raw_challenges)
        if isinstance(raw_challenges, (list, tuple))
        else []
    )
    source = (
        review_record
        if review_record is not None
        else (challenge_projection or {})
    )
    raw_resolutions = source.get(
        "challenge_resolutions", source.get("challenges", [])
    )
    challenge_resolutions = (
        list(raw_resolutions)
        if isinstance(raw_resolutions, (list, tuple))
        else []
    )
    return {
        "evidence_sufficiency": decision_metadata.get("evidence_sufficiency"),
        "independent_challenges": independent_challenges,
        "challenge_resolutions": challenge_resolutions,
        "blocking_challenge_ids": list(
            source.get("blocking_challenge_ids", [])
        ),
        "reopened_challenge_ids": list(
            source.get("reopened_challenge_ids", [])
        ),
        "unresolved_material_challenge_ids": list(
            source.get("unresolved_material_challenge_ids", [])
        ),
        "has_unresolved_material_challenges": bool(
            source.get("has_unresolved_material_challenges", False)
        ),
    }


def _decision_payload(
    record: DecisionAuditRecord,
    feedback_events: tuple[dict[str, Any], ...] = (),
    review_record: Mapping[str, Any] | None = None,
    review_history: tuple[dict[str, Any], ...] = (),
    challenge_projection: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    decision = record.decision_report
    decision_data = decision.to_dict()
    decision_metadata = decision.metadata.get("decision", {})
    projection_fields = _challenge_projection_fields(
        decision_metadata,
        review_record=review_record,
        challenge_projection=challenge_projection,
    )
    specialist_reports = {
        report.agent_id: report for report in record.source_reports
    }
    specialist_data = {
        agent_id: report.to_dict()
        for agent_id, report in specialist_reports.items()
    }
    review = decision_metadata.get("human_review", {})
    review_status, latest_feedback = _review_state(review, feedback_events)
    if review_record is not None:
        review_status = review_record["status"]
    canonical_event = record.context.provenance.get("canonical_event")
    normalized_event = None
    if isinstance(canonical_event, Mapping):
        normalized_event = {
            "ingestion_id": canonical_event.get("ingestion_id"),
            "event_id": canonical_event.get("event_id"),
            "source_type": canonical_event.get("source_type"),
            "source_system": canonical_event.get("source_system"),
            "event_timestamp": canonical_event.get("event_timestamp"),
            "data_quality": canonical_event.get("data_quality"),
        }

    return {
        "decision_id": record.decision_id,
        "investigation_id": record.context.investigation_id,
        "alert_id": record.context.alert_id,
        "normalized_event": normalized_event,
        "created_at": record.created_at.isoformat(),
        "context": record.context.to_dict(),
        "specialist_reports": specialist_data,
        "report_fingerprints": {
            **{
                agent_id: report_fingerprint(report)
                for agent_id, report in specialist_reports.items()
            },
            decision.agent_id: report_fingerprint(decision),
        },
        "specialist_findings": {
            agent_id: [finding.to_dict() for finding in report.findings]
            for agent_id, report in specialist_reports.items()
        },
        "decision_report": decision_data,
        "evidence": {
            "context": [item.to_dict() for item in record.context.evidence],
            "specialists": {
                agent_id: [item.to_dict() for item in report.evidence]
                for agent_id, report in specialist_reports.items()
            },
            "decision": [item.to_dict() for item in decision.evidence],
        },
        "provenance": {
            "context": dict(record.context.provenance),
            "specialists": {
                agent_id: [
                    dict(item.provenance) for item in report.evidence
                ]
                for agent_id, report in specialist_reports.items()
            },
        },
        "confidence": decision_metadata.get("confidence_assessment"),
        "recommended_action": decision_metadata.get("recommended_action"),
        "trust_weighted_consensus": decision_metadata.get(
            "trust_weighted_consensus"
        ),
        "agent_reliability": decision_metadata.get("agent_reliability"),
        **projection_fields,
        "feedback_events": list(feedback_events),
        "review_history": list(review_history),
        "conflicts": {
            "context": list(record.context.conflicts),
            "specialists": {
                agent_id: list(report.conflicts)
                for agent_id, report in specialist_reports.items()
            },
            "decision": list(decision.conflicts),
            "structured": decision_metadata.get("structured_conflicts", []),
            "claim_disagreements": decision_metadata.get(
                "claim_disagreements", []
            ),
        },
        "limitations": {
            "context": list(record.context.limitations),
            "specialists": {
                agent_id: list(report.limitations)
                for agent_id, report in specialist_reports.items()
            },
            "decision": list(decision.limitations),
        },
        "review_status": {
            "required": (
                bool(review_record["required"])
                if review_record is not None
                else bool(review.get("required", False))
            ),
            "status": review_status,
            "reasons": (
                list(review_record["reasons"])
                if review_record is not None
                else list(review.get("reasons", []))
            ),
            "assigned_analyst_id": (
                review_record.get("assigned_analyst_id")
                if review_record is not None else None
            ),
            "assigned_by": (
                review_record.get("assigned_by")
                if review_record is not None else None
            ),
            "reviewer_id": (
                review_record.get("reviewer_id")
                if review_record is not None else None
            ),
            "assigned_at": (
                review_record.get("assigned_at")
                if review_record is not None else None
            ),
            "review_started_at": (
                review_record.get("review_started_at")
                if review_record is not None else None
            ),
            "due_at": review_record.get("due_at") if review_record else None,
            "expires_at": review_record.get("expires_at") if review_record else None,
            "resolved_at": review_record.get("resolved_at") if review_record else None,
            "overdue": bool(
                review_record
                and review_record.get("due_at")
                and review_record["status"] not in {
                    ReviewState.NOT_REQUIRED.value,
                    ReviewState.RESOLVED.value,
                }
                and datetime.fromisoformat(
                    review_record["due_at"].replace("Z", "+00:00")
                ) < datetime.now(timezone.utc)
            ),
            "latest_feedback_id": (
                (review_record.get("feedback_id") if review_record is not None else None)
                or (latest_feedback["feedback_id"] if latest_feedback else None)
            ),
            "blocking_challenge_ids": projection_fields["blocking_challenge_ids"],
            "reopened_challenge_ids": projection_fields["reopened_challenge_ids"],
            "unresolved_material_challenge_ids": projection_fields[
                "unresolved_material_challenge_ids"
            ],
            "has_unresolved_material_challenges": projection_fields[
                "has_unresolved_material_challenges"
            ],
        },
    }


def _review_state(
    review: Mapping[str, Any],
    feedback_events: tuple[dict[str, Any], ...],
) -> tuple[str, dict[str, Any] | None]:
    effective_feedback = [
        event
        for event in feedback_events
        if event["superseded_by_feedback_id"] is None
    ]
    latest_feedback = effective_feedback[-1] if effective_feedback else None
    if latest_feedback is None:
        review_status = "pending" if review.get("required", False) else "not_required"
    elif latest_feedback["action"] == Action.REQUEST_MORE_EVIDENCE.value:
        review_status = "awaiting_evidence"
    else:
        review_status = "reviewed"
    return review_status, latest_feedback


def _decision_summary(
    record: DecisionAuditRecord,
    feedback_events: tuple[dict[str, Any], ...],
    review_record: Mapping[str, Any] | None = None,
    challenge_projection: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    decision_metadata = record.decision_report.metadata.get("decision", {})
    projection_fields = _challenge_projection_fields(
        decision_metadata,
        review_record=review_record,
        challenge_projection=challenge_projection,
    )
    review = decision_metadata.get("human_review", {})
    review_status, _ = _review_state(review, feedback_events)
    if review_record is not None:
        review_status = review_record["status"]
    recommendation = decision_metadata.get("recommended_action", {})
    return {
        "decision_id": record.decision_id,
        "investigation_id": record.context.investigation_id,
        "alert_id": record.context.alert_id,
        "created_at": record.created_at.isoformat(),
        "decision_status": decision_metadata.get(
            "decision_status", record.decision_report.status.value
        ),
        "report_status": record.decision_report.status.value,
        "review_status": review_status,
        "review_required": (
            bool(review_record["required"])
            if review_record is not None
            else bool(review.get("required", False))
        ),
        "assigned_analyst_id": (
            review_record.get("assigned_analyst_id")
            if review_record is not None else None
        ),
        "recommended_action": (
            recommendation.get("action")
            if isinstance(recommendation, Mapping)
            else None
        ),
        "agent_activity": {
            **{
                report.agent_id: report.status.value
                for report in record.source_reports
            },
            record.decision_report.agent_id: (
                record.decision_report.status.value
            ),
        },
        **projection_fields,
    }


def _make_feedback_event(
    decision_id: str,
    submission: FeedbackSubmission,
) -> AnalystFeedbackEvent:
    try:
        return AnalystFeedbackEvent(
            feedback_id=submission.feedback_id,
            idempotency_key=submission.idempotency_key,
            decision_id=decision_id,
            analyst_id=submission.analyst_id,
            recorded_at=submission.recorded_at,
            action=submission.action,
            rationale=submission.rationale,
            selected_action=submission.selected_action,
            requested_evidence=tuple(submission.requested_evidence),
            finding_assessments=tuple(
                FindingAssessment.from_dict(item)
                for item in submission.finding_assessments
            ),
            analyst_evidence=tuple(
                EvidenceItem.from_dict(item)
                for item in submission.analyst_evidence
            ),
            challenge_resolutions=tuple(
                ChallengeResolution.from_dict(item)
                for item in submission.challenge_resolutions
            ),
            supersedes_feedback_id=submission.supersedes_feedback_id,
            revision=submission.revision,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(error),
        ) from error


class _RequestStoreProvider:
    """Lazily opens at most one FeedbackStore per HTTP request and closes it on teardown."""

    def __init__(self, opener: Callable[[], FeedbackStore]) -> None:
        self._opener = opener
        self._store: FeedbackStore | None = None

    def get(self) -> FeedbackStore:
        if self._store is None:
            self._store = self._opener()
        return self._store

    def close(self) -> None:
        store = self._store
        self._store = None
        if store is not None:
            store.close()


def create_app(
    database_path: str | Path | None = None,
    *,
    workflow_runner: WorkflowRunner | None = None,
    analyst_config: Mapping[str, Mapping[str, str]] | None = None,
    auth_rate_limiter: AuthFailureRateLimiter | None = None,
    auth_concurrency_limiter: AuthConcurrencyLimiter | None = None,
    security_event_logger: SecurityEventLogger | None = None,
    wazuh_token_config: Mapping[str, Any] | None = None,
    ingestion_worker_config: IngestionWorkerConfig | None = None,
    integration_auth_rate_limiter: AuthFailureRateLimiter | None = None,
) -> FastAPI:
    configured_database = database_path or os.environ.get(
        "TRUSTSOC_FEEDBACK_DB",
        str(DEFAULT_DATABASE_PATH),
    )
    enable_docs = parse_bool_env(
        os.environ.get("TRUSTSOC_ENABLE_DOCS"), default=False
    )
    max_body_bytes = parse_max_request_body_bytes(
        os.environ.get("TRUSTSOC_MAX_REQUEST_BODY_BYTES")
    )
    trusted_proxies = parse_trusted_proxies(
        os.environ.get("TRUSTSOC_TRUSTED_PROXIES")
    )
    resolved_worker_config = (
        ingestion_worker_config
        if ingestion_worker_config is not None
        else IngestionWorkerConfig.from_env()
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        worker: IngestionWorker | None = getattr(application.state, "ingestion_worker", None)
        if worker is not None and worker.config.enabled:
            # Ensure schema is initialized before worker threads begin polling.
            init_store = _open_store()
            init_store.close()
            worker.start()
        try:
            yield
        finally:
            if worker is not None:
                worker.stop(timeout=10.0)

    app = FastAPI(
        title="TrustSOC API",
        description="Local analyst workflow for TrustSOC alert investigations.",
        version="1.0.0",
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
        lifespan=lifespan,
    )
    app.add_middleware(
        RequestGuardrailMiddleware,
        max_body_bytes=max_body_bytes,
        trusted_proxies=trusted_proxies,
    )
    app.state.database_path = str(configured_database)
    app.state._db_init_lock = Lock()
    app.state._initialized_db_identity = None

    def _open_store(*, check_same_thread: bool = True) -> FeedbackStore:
        current_identity = database_file_identity(app.state.database_path)
        if (
            app.state._initialized_db_identity is not None
            and current_identity == app.state._initialized_db_identity
        ):
            return FeedbackStore(
                app.state.database_path,
                initialize=False,
                check_same_thread=check_same_thread,
            )
        with app.state._db_init_lock:
            current_identity = database_file_identity(app.state.database_path)
            if (
                app.state._initialized_db_identity is not None
                and current_identity == app.state._initialized_db_identity
            ):
                return FeedbackStore(
                    app.state.database_path,
                    initialize=False,
                    check_same_thread=check_same_thread,
                )
            store = FeedbackStore(
                app.state.database_path,
                initialize=True,
                check_same_thread=check_same_thread,
            )
            app.state._initialized_db_identity = database_file_identity(
                app.state.database_path
            )
            return store

    def get_store_provider() -> Iterator[_RequestStoreProvider]:
        provider = _RequestStoreProvider(
            lambda: _open_store(check_same_thread=False)
        )
        try:
            yield provider
        finally:
            provider.close()

    store_access = Depends(get_store_provider)
    app.state.docs_enabled = enable_docs
    app.state.max_body_bytes = max_body_bytes
    app.state.trusted_proxies = trusted_proxies
    app.state.auth_rate_limiter = (
        auth_rate_limiter
        if auth_rate_limiter is not None
        else AuthFailureRateLimiter()
    )
    app.state.auth_concurrency_limiter = (
        auth_concurrency_limiter
        if auth_concurrency_limiter is not None
        else AuthConcurrencyLimiter()
    )
    app.state.security_logger = (
        security_event_logger
        if security_event_logger is not None
        else SecurityEventLogger()
    )

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        # Ensures unhandled 500 responses from Starlette's outer
        # ServerErrorMiddleware still include baseline security headers and a
        # sanitized X-Request-ID without leaking stack traces or internals.
        request_id = getattr(request.state, "request_id", None) or sanitize_request_id(
            request.headers.get("x-request-id")
        )
        status_code, body, headers = build_error_response_parts(
            exc,
            request_id=request_id,
            max_body_bytes=app.state.max_body_bytes,
        )
        if status_code >= 500:
            logger.exception("Unhandled server error (request_id=%s).", request_id)
        return JSONResponse(status_code=status_code, content=body, headers=headers)
    app.state.workflow_runner = (
        workflow_runner
        if workflow_runner is not None
        else LocalWorkflowRunner()
    )
    app.state.wazuh_authenticator = (
        IntegrationTokenAuthenticator(wazuh_token_config)
        if wazuh_token_config is not None
        else IntegrationTokenAuthenticator.from_env(
            os.environ.get("TRUSTSOC_WAZUH_TOKENS")
        )
    )
    app.state.integration_auth_rate_limiter = (
        integration_auth_rate_limiter
        if integration_auth_rate_limiter is not None
        else AuthFailureRateLimiter()
    )
    app.state.ingestion_worker_config = resolved_worker_config
    if analyst_config is None:
        raw_analysts = os.environ.get("TRUSTSOC_ANALYSTS")
        if raw_analysts is None or raw_analysts == "":
            raw_analysts = "{}"
        try:
            analyst_config = json.loads(raw_analysts)
        except json.JSONDecodeError as error:
            raise ValueError("TRUSTSOC_ANALYSTS must contain a JSON object.") from error
    if not isinstance(analyst_config, Mapping):
        raise ValueError("Analyst configuration must be a mapping.")
    app.state.review_settings = {
        "due_hours": int(os.environ.get("TRUSTSOC_REVIEW_DUE_HOURS", "24")),
        "expiry_hours": int(os.environ.get("TRUSTSOC_REVIEW_EXPIRY_HOURS", "72")),
        "expiring_notice_hours": int(
            os.environ.get("TRUSTSOC_REVIEW_EXPIRING_NOTICE_HOURS", "24")
        ),
    }
    if (
        app.state.review_settings["due_hours"] < 1
        or app.state.review_settings["expiry_hours"] <= app.state.review_settings["due_hours"]
        or app.state.review_settings["expiring_notice_hours"] < 1
        or app.state.review_settings["expiring_notice_hours"] >= app.state.review_settings["expiry_hours"]
    ):
        raise ValueError("Review due, expiry, and notice settings are inconsistent.")
    configured_actions = os.environ.get("TRUSTSOC_HIGH_IMPACT_ACTIONS")
    if configured_actions:
        try:
            configured_actions = json.loads(configured_actions)
        except json.JSONDecodeError as error:
            raise ValueError("TRUSTSOC_HIGH_IMPACT_ACTIONS must be a JSON string array.") from error
        if not isinstance(configured_actions, list) or any(
            not isinstance(item, str) or not item.strip()
            for item in configured_actions
        ):
            raise ValueError("TRUSTSOC_HIGH_IMPACT_ACTIONS must be a JSON string array.")
        app.state.high_impact_actions = frozenset(configured_actions)
    else:
        app.state.high_impact_actions = DEFAULT_HIGH_IMPACT_ACTIONS

    if analyst_config:
        bootstrap_store = _open_store()
        try:
            bootstrap_default_org_analysts(bootstrap_store, analyst_config)
        finally:
            bootstrap_store.close()

    app.state.ingestion_worker = IngestionWorker(
        app.state.database_path,
        app.state.workflow_runner,
        config=app.state.ingestion_worker_config,
        review_settings=app.state.review_settings,
        high_impact_actions=app.state.high_impact_actions,
        store_opener=lambda: _open_store(check_same_thread=True),
    )

    def authenticated_wazuh_integration(
        request: Request,
        x_trustsoc_organization: str | None = Header(
            default=None, alias="X-TrustSOC-Organization"
        ),
    ) -> tuple[str, str]:
        authenticator: IntegrationTokenAuthenticator = app.state.wazuh_authenticator
        limiter: AuthFailureRateLimiter = app.state.integration_auth_rate_limiter
        sec_log: SecurityEventLogger = app.state.security_logger
        request_id = getattr(request.state, "request_id", None) or sanitize_request_id(
            request.headers.get("x-request-id")
        )
        client_ip = getattr(request.state, "client_ip", None)
        if not client_ip:
            direct_ip = request.client.host if request.client is not None else None
            client_ip = resolve_client_ip(
                direct_ip, request.headers, app.state.trusted_proxies
            )

        if not authenticator.configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Wazuh ingestion integration is not configured on this server.",
            )

        blocked = limiter.check(client_ip, "wazuh-integration")
        if blocked is not None:
            retry_after, scope = blocked
            sec_log.log_event(
                "integration_auth_rate_limited",
                client_ip=client_ip,
                request_id=request_id,
                scope=scope,
                retry_after_seconds=retry_after,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please retry later.",
                headers={"Retry-After": str(retry_after)},
            )

        presented = extract_integration_token(
            {k.lower(): v for k, v in request.headers.items()}
        )
        matched = authenticator.authenticate(presented)
        if matched is None:
            newly_blocked = limiter.record_failure(client_ip, "wazuh-integration")
            sec_log.log_event(
                "integration_auth_failure",
                client_ip=client_ip,
                request_id=request_id,
                scope="wazuh",
            )
            if newly_blocked is not None:
                retry_after, _ = newly_blocked
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many authentication attempts. Please retry later.",
                    headers={"Retry-After": str(retry_after)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Valid Wazuh integration credentials are required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        org_id, integration_name = matched
        if x_trustsoc_organization and x_trustsoc_organization.strip() != org_id:
            sec_log.log_event(
                "integration_org_mismatch",
                client_ip=client_ip,
                request_id=request_id,
                scope="wazuh",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Integration credential is not authorized for the requested organization.",
            )
        limiter.record_success(client_ip, "wazuh-integration")
        return org_id, integration_name

    wazuh_access = Depends(authenticated_wazuh_integration)

    basic_auth = HTTPBasic(auto_error=False)

    def authenticated_analyst(
        request: Request,
        credentials: HTTPBasicCredentials | None = Depends(basic_auth),
        x_trustsoc_organization: str | None = Header(
            default=None, alias="X-TrustSOC-Organization"
        ),
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        unauthorized = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid analyst credentials are required.",
            headers={"WWW-Authenticate": "Basic"},
        )
        request_id = getattr(request.state, "request_id", None) or sanitize_request_id(
            request.headers.get("x-request-id")
        )
        client_ip = getattr(request.state, "client_ip", None)
        if not client_ip:
            direct_ip = request.client.host if request.client is not None else None
            client_ip = resolve_client_ip(
                direct_ip, request.headers, app.state.trusted_proxies
            )
        username = credentials.username if credentials is not None else None
        limiter: AuthFailureRateLimiter = app.state.auth_rate_limiter
        sec_log: SecurityEventLogger = app.state.security_logger

        blocked = limiter.check(client_ip, username)
        if blocked is not None:
            retry_after, scope = blocked
            sec_log.log_event(
                "auth_rate_limited",
                client_ip=client_ip,
                request_id=request_id,
                scope=scope,
                retry_after_seconds=retry_after,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please retry later.",
                headers={"Retry-After": str(retry_after)},
            )
        if credentials is None:
            sec_log.log_event(
                "auth_failure",
                client_ip=client_ip,
                request_id=request_id,
            )
            raise unauthorized
        auth_guard: AuthConcurrencyLimiter = app.state.auth_concurrency_limiter
        if not auth_guard.acquire():
            sec_log.log_event(
                "auth_capacity_limited",
                client_ip=client_ip,
                request_id=request_id,
                retry_after_seconds=1,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please retry later.",
                headers={"Retry-After": "1"},
            )
        try:
            store = store_provider.get()
            actor = authenticate_analyst_credentials(
                store,
                credentials.username,
                credentials.password,
                organization_id=x_trustsoc_organization,
            )
        finally:
            auth_guard.release()
        if actor is None:
            newly_blocked = limiter.record_failure(client_ip, credentials.username)
            if newly_blocked is not None:
                retry_after, scope = newly_blocked
                sec_log.log_event(
                    "auth_rate_limited",
                    client_ip=client_ip,
                    request_id=request_id,
                    scope=scope,
                    retry_after_seconds=retry_after,
                )
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many authentication attempts. Please retry later.",
                    headers={"Retry-After": str(retry_after)},
                )
            sec_log.log_event(
                "auth_failure",
                client_ip=client_ip,
                request_id=request_id,
            )
            raise unauthorized
        limiter.record_success(client_ip, credentials.username)
        return actor

    def require_roles(allowed_roles: frozenset[str]):
        def dependency(
            actor: dict[str, Any] = Depends(authenticated_analyst),
        ) -> dict[str, Any]:
            if actor.get("role") not in allowed_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Analyst role is not permitted to perform this operation.",
                )
            return actor
        return dependency

    analyst_access = Depends(require_roles(ANALYST_ROLES))
    manager_access = Depends(require_roles(MANAGER_ROLES))
    admin_access = Depends(require_roles(ADMIN_ROLES))

    def review_service(store: FeedbackStore | OrganizationScopedStore) -> ReviewService:
        return ReviewService(
            store,
            **app.state.review_settings,
            high_impact_actions=app.state.high_impact_actions,
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        try:
            with _open_store() as store:
                store.ping()
        except (OSError, sqlite3.Error, ValueError) as error:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="TrustSOC feedback database is unavailable.",
            ) from error
        return {"status": "ok", "database": "available"}

    @app.post("/alerts", status_code=status.HTTP_201_CREATED)
    def submit_alert(
        submission: AlertSubmission,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        if submission.alert is None and submission.payload is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide either alert or payload.",
            )
        if submission.alert is not None and submission.payload is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide alert or payload, not both.",
            )
        if (
            submission.format
            and submission.source_type
            and submission.format.casefold() != submission.source_type.casefold()
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="format and source_type must match when both are supplied.",
            )
        source_payload = submission.payload if submission.payload is not None else submission.alert
        selected_format = submission.format or submission.source_type
        if selected_format is None and submission.alert is not None:
            selected_format = "generic_siem_json"
        try:
            canonical_event = normalize_event(
                source_payload,
                source_type=selected_format,
            )
            alert = canonical_event
        except AdapterError as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=error.to_dict(),
            ) from error
        except (TypeError, ValueError) as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={
                    "code": "invalid_canonical_event",
                    "message": str(error),
                },
            ) from error

        actor_org_id = actor["organization_id"]
        pre_store = store_provider.get()
        org = pre_store.get_organization(actor_org_id)
        if org is None or org["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "organization_not_active",
                    "organization_id": actor_org_id,
                    "status": org["status"] if org is not None else "missing",
                    "message": (
                        "Suspended or inactive organizations cannot initiate "
                        "new workflows."
                    ),
                },
            )

        try:
            runner_kwargs: dict[str, Any] = {
                "alert": alert,
                "top_k": submission.top_k,
                "feedback_database_path": app.state.database_path,
            }
            if _accepts_kwarg(app.state.workflow_runner, "store"):
                runner_kwargs["store"] = pre_store
            if _accepts_kwarg(app.state.workflow_runner, "organization_id"):
                runner_kwargs["organization_id"] = actor_org_id
                workflow_result = app.state.workflow_runner(**runner_kwargs)
            elif actor_org_id == DEFAULT_ORG_ID:
                workflow_result = app.state.workflow_runner(**runner_kwargs)
            else:
                raise PolicyLoadError(
                    f"Configured workflow runner does not enforce tenant "
                    f"policies for organization {actor_org_id!r}."
                )
        except RetrievalServiceError as error:
            logger.exception(
                "Threat intelligence retrieval failure during alert submission by %s (%s).",
                actor["analyst_id"],
                error.code,
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=error.to_public_dict(),
            ) from error
        except (PolicyLoadError, PolicyConflictError) as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(error),
            ) from error
        except (TypeError, ValueError) as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(error),
            ) from error
        try:
            persisted = persist_workflow_decision(
                workflow_result,
                app.state.database_path,
                str(uuid4()),
                organization_id=actor_org_id,
                store=pre_store,
            )
        except (PermissionError, TypeError, ValueError) as error:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Completed workflow could not be persisted.",
            ) from error
        scoped = pre_store.for_organization(actor_org_id)
        review = review_service(scoped).ensure_review(persisted.record)
        history = scoped.list_review_events(persisted.record.decision_id)
        return _decision_payload(
            persisted.record, review_record=review, review_history=history,
        )

    @app.get("/decisions")
    def list_decisions(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            total, max_notice_hours = scoped.count_decisions_and_max_notice_hours()
            records = scoped.list_decisions_page(limit=limit, offset=offset)
            records_by_id = {record.decision_id: record for record in records}
            page_ids = tuple(records_by_id)
            lifecycle = review_service(scoped)

            raw_reviews = list(scoped.list_reviews())
            raw_reviews_by_id = {
                item["decision_id"]: item for item in raw_reviews
            }
            if page_ids:
                events_by_decision, rows_by_decision = (
                    scoped.feedback_bundle_by_decisions(page_ids)
                )
            else:
                events_by_decision, rows_by_decision = {}, {}

            created_missing = False
            for record in records:
                if record.decision_id not in raw_reviews_by_id:
                    created = lifecycle.ensure_review(
                        record,
                        feedback_rows=rows_by_decision.get(record.decision_id, ()),
                    )
                    raw_reviews_by_id[record.decision_id] = created
                    created_missing = True
            if created_missing:
                raw_reviews = list(raw_reviews_by_id.values())

            has_offpage_resolved = any(
                item["required"]
                and item["status"] == ReviewState.RESOLVED.value
                and item["decision_id"] not in records_by_id
                for item in raw_reviews
            )
            correction_ids = (
                scoped.list_correction_decision_ids()
                if has_offpage_resolved
                else None
            )
            updated_reviews = lifecycle.process_time_events(
                reviews=raw_reviews,
                records_by_id=records_by_id,
                feedback_rows_by_decision=rows_by_decision,
                correction_decision_ids=correction_ids,
                max_notice_hours=max_notice_hours,
            )
            reviews_by_id = {
                item["decision_id"]: item for item in updated_reviews
            }
            summaries = []
            for record in records:
                did = record.decision_id
                raw_review = reviews_by_id.get(did)
                enriched_review = (
                    lifecycle._with_challenge_projection(
                        raw_review,
                        decision=record,
                        feedback_rows=rows_by_decision.get(did, ()),
                    )
                    if raw_review is not None
                    else None
                )
                summaries.append(
                    _decision_summary(
                        record,
                        events_by_decision.get(did, ()),
                        enriched_review,
                    )
                )
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Decision audit integrity verification failed.",
            ) from error
        return {
            "decisions": summaries,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @app.get("/decisions/{identifier}")
    def get_decision(
        identifier: str,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            record = scoped.get_decision(identifier)
            if record is None:
                matches = scoped.find_decisions_by_investigation(identifier)
                if not matches:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="No decision matches that identifier.",
                    )
                if len(matches) > 1:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail={
                            "message": (
                                "Multiple decisions match this investigation; "
                                "retrieve one by decision_id."
                            ),
                            "decision_ids": [
                                item.decision_id for item in matches
                            ],
                        },
                    )
                record = matches[0]
            events_by_dec, rows_by_dec = scoped.feedback_bundle_by_decisions(
                (record.decision_id,)
            )
            feedback_events = events_by_dec.get(record.decision_id, ())
            fb_rows = rows_by_dec.get(record.decision_id, ())
            lifecycle = review_service(scoped)
            existing_review = scoped.get_review(record.decision_id)
            if existing_review is None:
                review = lifecycle.ensure_review(
                    record, feedback_rows=fb_rows
                )
            else:
                review = lifecycle.get_review(
                    record.decision_id,
                    decision=record,
                    feedback_rows=fb_rows,
                )
            if actor["role"] not in {"review_manager", "admin"} and review["assigned_analyst_id"] not in {None, actor["analyst_id"]}:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="This review is assigned to another analyst.",
                )
            review_history = scoped.list_review_events(record.decision_id)
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Decision audit integrity verification failed.",
            ) from error
        return _decision_payload(record, feedback_events, review, review_history)

    @app.post("/decisions/{decision_id}/feedback")
    def submit_feedback(
        decision_id: str,
        submission: FeedbackSubmission,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> JSONResponse:
        event = _make_feedback_event(decision_id, submission)
        if event.analyst_id != actor["analyst_id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Feedback identity must match the authenticated analyst.",
            )
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            record = scoped.get_decision(decision_id)
            if record is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Decision must exist before feedback is submitted.",
                )
            lifecycle = review_service(scoped)
            review = lifecycle.ensure_review(record)
            if review["required"]:
                review, receipt = lifecycle.submit_feedback(
                    decision_id, actor, event
                )
            else:
                review, receipt = lifecycle.submit_optional_feedback(
                    decision_id, actor, event
                )
        except ReviewAuthorizationError as error:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=str(error)
            ) from error
        except ReviewError as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(error)
            ) from error
        except IdempotencyConflictError as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(error),
            ) from error
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(error),
            ) from error
        return JSONResponse(
            status_code=(
                status.HTTP_200_OK
                if receipt is None or receipt.duplicate
                else status.HTTP_201_CREATED
            ),
            content={
                "feedback_id": (
                    receipt.feedback_id
                    if receipt is not None
                    else review.get("feedback_id")
                ),
                "duplicate": receipt.duplicate if receipt else True,
                "updated_agents": list(receipt.updated_agents) if receipt else [],
                "review_status": review["status"],
                "challenge_resolutions": list(
                    review.get("challenge_resolutions", [])
                ),
                "blocking_challenge_ids": list(
                    review.get("blocking_challenge_ids", [])
                ),
                "reopened_challenge_ids": list(
                    review.get("reopened_challenge_ids", [])
                ),
                "unresolved_material_challenge_ids": list(
                    review.get("unresolved_material_challenge_ids", [])
                ),
                "has_unresolved_material_challenges": bool(
                    review.get("has_unresolved_material_challenges", False)
                ),
            },
        )

    @app.get("/auth/me")
    def get_current_analyst(
        actor: dict[str, Any] = Depends(authenticated_analyst),
    ) -> dict[str, str]:
        payload = {"analyst_id": actor["analyst_id"], "role": actor["role"]}
        if actor.get("organization_id", DEFAULT_ORG_ID) != DEFAULT_ORG_ID:
            payload["organization_id"] = actor["organization_id"]
        return payload

    @app.get("/analysts")
    def list_analysts(
        actor: dict[str, Any] = manager_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        analysts = scoped.list_analysts()
        return {"analysts": list(analysts)}

    @app.get("/reviews")
    def list_reviews(
        include_resolved: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            lifecycle = review_service(scoped)
            records = scoped.list_all_decisions()
            records_by_id = {record.decision_id: record for record in records}
            raw_reviews = list(scoped.list_reviews())
            raw_reviews_by_id = {
                item["decision_id"]: item for item in raw_reviews
            }
            rows_by_decision: dict[str, list[sqlite3.Row]] = {}
            correction_ids: set[str] = set()
            if records:
                for row in scoped.feedback_rows():
                    dec_id = row["decision_id"]
                    rows_by_decision.setdefault(dec_id, []).append(row)
                    if row["supersedes_feedback_id"] is not None:
                        correction_ids.add(dec_id)
            fb_rows_map: dict[str, tuple[sqlite3.Row, ...]] = {
                record.decision_id: tuple(rows_by_decision.get(record.decision_id, ()))
                for record in records
            }

            created_missing = False
            for record in records:
                if record.decision_id not in raw_reviews_by_id:
                    created = lifecycle.ensure_review(
                        record,
                        feedback_rows=fb_rows_map.get(record.decision_id, ()),
                    )
                    raw_reviews_by_id[record.decision_id] = created
                    created_missing = True
            if created_missing:
                raw_reviews = list(raw_reviews_by_id.values())

            visible_reviews = []
            for review in lifecycle.list_reviews(
                reviews=raw_reviews,
                records_by_id=records_by_id,
                feedback_rows_by_decision=fb_rows_map,
                correction_decision_ids=correction_ids,
            ):
                if not review["required"]:
                    continue
                if (
                    not include_resolved
                    and review["status"] == ReviewState.RESOLVED.value
                    and not review.get("reopened_challenge_ids")
                ):
                    continue
                if actor["role"] not in {"review_manager", "admin"} and (
                    review["assigned_analyst_id"] not in {None, actor["analyst_id"]}
                ):
                    continue
                record = records_by_id.get(review["decision_id"])
                if record is None:
                    continue
                visible_reviews.append((review, record))

            total_visible = len(visible_reviews)
            page_slice = visible_reviews[offset : offset + limit]
            now_utc = datetime.now(timezone.utc)
            reviews = []
            for review, record in page_slice:
                metadata = record.decision_report.metadata.get("decision", {})
                priority = metadata.get("investigation_priority", {})
                confidence = metadata.get("confidence_assessment", {})
                evidence_count = len(record.context.evidence) + len(record.decision_report.evidence)
                evidence_count += sum(len(report.evidence) for report in record.source_reports)
                raw_challenges = metadata.get("independent_challenges", [])
                reviews.append({
                    **review,
                    "priority": priority.get("priority") if isinstance(priority, Mapping) else None,
                    "confidence": confidence.get("level") if isinstance(confidence, Mapping) else None,
                    "evidence_count": evidence_count,
                    "conflicts": list(record.decision_report.conflicts),
                    "recommended_action": metadata.get("recommended_action", {}).get("action"),
                    "evidence_sufficiency": metadata.get("evidence_sufficiency"),
                    "independent_challenges": (
                        list(raw_challenges)
                        if isinstance(raw_challenges, (list, tuple))
                        else []
                    ),
                    "decision_created_at": record.created_at.isoformat(),
                    "overdue": bool(
                        review.get("due_at")
                        and review["status"] not in {ReviewState.RESOLVED.value, ReviewState.NOT_REQUIRED.value}
                        and datetime.fromisoformat(review["due_at"].replace("Z", "+00:00")) < now_utc
                    ),
                })
        except ValueError as error:
            raise HTTPException(status_code=500, detail="Review records could not be verified.") from error
        return {
            "reviews": reviews,
            "total": total_visible,
            "limit": limit,
            "offset": offset,
        }

    @app.get("/reviews/{decision_id}")
    def get_review_detail(
        decision_id: str,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            record = scoped.get_decision(decision_id)
            if record is None:
                raise HTTPException(status_code=404, detail="Decision does not exist.")
            events_by_dec, rows_by_dec = scoped.feedback_bundle_by_decisions(
                (decision_id,)
            )
            feedback_events = events_by_dec.get(decision_id, ())
            fb_rows = rows_by_dec.get(decision_id, ())
            lifecycle = review_service(scoped)
            existing_review = scoped.get_review(decision_id)
            if existing_review is None:
                review = lifecycle.ensure_review(
                    record, feedback_rows=fb_rows
                )
            else:
                review = lifecycle.get_review(
                    decision_id,
                    decision=record,
                    feedback_rows=fb_rows,
                )
            if actor["role"] not in {"review_manager", "admin"} and review["assigned_analyst_id"] not in {None, actor["analyst_id"]}:
                raise HTTPException(status_code=403, detail="This review is assigned to another analyst.")
            history = scoped.list_review_events(decision_id)
            return {
                "review": review,
                "decision": _decision_payload(
                    record, feedback_events, review, history
                ),
                "history": list(history),
            }
        except ValueError as error:
            raise HTTPException(status_code=500, detail="Review details failed integrity verification.") from error

    @app.get("/reviews/{decision_id}/history")
    def get_review_history(
        decision_id: str,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            lifecycle = review_service(scoped)
            review = scoped.get_review(decision_id)
            if review is None:
                record = scoped.get_decision(decision_id)
                if record is None:
                    raise HTTPException(status_code=404, detail="Decision does not exist.")
                review = lifecycle.ensure_review(record)
            else:
                updated_reviews = lifecycle.process_time_events()
                review = next(
                    (
                        item
                        for item in updated_reviews
                        if item["decision_id"] == decision_id
                    ),
                    review,
                )
            if actor["role"] not in {"review_manager", "admin"} and review["assigned_analyst_id"] not in {None, actor["analyst_id"]}:
                raise HTTPException(status_code=403, detail="This review is assigned to another analyst.")
            history = scoped.list_review_events(decision_id)
            return {"decision_id": decision_id, "history": list(history)}
        except ValueError as error:
            raise HTTPException(status_code=500, detail="Review details failed integrity verification.") from error

    @app.post("/reviews/{decision_id}/assign")
    def assign_review(
        decision_id: str,
        submission: ReviewAssignment,
        actor: dict[str, Any] = manager_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            review = review_service(scoped).assign(
                decision_id, actor, submission.analyst_id,
                submission.idempotency_key,
            )
            return {"review": review}
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.post("/reviews/{decision_id}/claim")
    def claim_review(
        decision_id: str,
        submission: ReviewLifecycleRequest,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            review = review_service(scoped).claim(
                decision_id, actor, submission.idempotency_key,
            )
            return {"review": review}
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.post("/reviews/{decision_id}/start")
    def start_review(
        decision_id: str,
        submission: ReviewLifecycleRequest,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            review = review_service(scoped).start(
                decision_id, actor, submission.idempotency_key,
            )
            return {"review": review}
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.post("/reviews/{decision_id}/decision")
    def submit_review_decision(
        decision_id: str,
        submission: FeedbackSubmission,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> JSONResponse:
        event = _make_feedback_event(decision_id, submission)
        if event.analyst_id != actor["analyst_id"]:
            raise HTTPException(status_code=403, detail="Feedback identity must match the authenticated analyst.")
        store = store_provider.get()
        try:
            scoped = store.for_organization(actor["organization_id"])
            record = scoped.get_decision(decision_id)
            if record is None:
                raise HTTPException(status_code=404, detail="Decision does not exist.")
            lifecycle = review_service(scoped)
            lifecycle.ensure_review(record)
            review, receipt = lifecycle.submit_feedback(
                decision_id, actor, event
            )
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except IdempotencyConflictError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        return JSONResponse(
            status_code=200 if receipt is None or receipt.duplicate else 201,
            content={
                "feedback_id": review.get("feedback_id"),
                "duplicate": receipt is None or receipt.duplicate,
                "updated_agents": list(receipt.updated_agents) if receipt else [],
                "review": review,
            },
        )

    @app.get("/notifications")
    def get_notifications(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        lifecycle = review_service(scoped)
        lifecycle.process_time_events()
        notifications, total, unread_count = lifecycle.notifications_page(
            actor["analyst_id"], limit=limit, offset=offset
        )
        return {
            "notifications": list(notifications),
            "total": total,
            "unread_count": unread_count,
            "limit": limit,
            "offset": offset,
        }

    @app.post("/notifications/{notification_id}/read")
    def mark_notification_read(
        notification_id: str,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, bool]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        updated = review_service(scoped).mark_notification_read(
            notification_id, actor["analyst_id"]
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Notification does not exist for this analyst.")
        return {"read": True}

    @app.get("/reliability")
    def get_reliability_profiles(
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        profiles = FeedbackService(scoped).get_reliability_profiles()
        return {
            "agents": {
                agent_id: profile.to_dict()
                for agent_id, profile in profiles.items()
            }
        }

    # ------------------------------------------------------------------
    # Administrative APIs (Phase 5D)
    # ------------------------------------------------------------------

    @app.post("/admin/organizations", status_code=status.HTTP_201_CREATED)
    def admin_create_organization(
        submission: OrganizationCreateRequest,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            org = AdminService(store).create_organization(
                actor,
                organization_id=submission.organization_id,
                name=submission.name,
                status=submission.status,
            )
            return {"organization": org}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations")
    def admin_list_organizations(
        status_filter: str | None = Query(default=None, alias="status"),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            orgs = AdminService(store).list_organizations(
                actor, status=status_filter
            )
            return {"organizations": list(orgs), "total": len(orgs)}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}")
    def admin_get_organization(
        organization_id: str,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            org = AdminService(store).get_organization(actor, organization_id)
            return {"organization": org}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post("/admin/organizations/{organization_id}/activate")
    def admin_activate_organization(
        organization_id: str,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            org = AdminService(store).set_organization_status(
                actor, organization_id, "active"
            )
            return {"organization": org}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post("/admin/organizations/{organization_id}/suspend")
    def admin_suspend_organization(
        organization_id: str,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            org = AdminService(store).set_organization_status(
                actor, organization_id, "suspended"
            )
            return {"organization": org}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}/analysts")
    def admin_list_analysts(
        organization_id: str,
        include_disabled: bool = Query(default=True),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            analysts = AdminService(store).list_analysts(
                actor, organization_id, include_disabled=include_disabled
            )
            return {"analysts": list(analysts), "total": len(analysts)}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}/analysts/{analyst_id}")
    def admin_get_analyst(
        organization_id: str,
        analyst_id: str,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            analyst = AdminService(store).get_analyst(
                actor, organization_id, analyst_id
            )
            return {"analyst": analyst}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post(
        "/admin/organizations/{organization_id}/analysts",
        status_code=status.HTTP_201_CREATED,
    )
    def admin_provision_analyst(
        organization_id: str,
        submission: AnalystProvisionRequest,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            analyst = AdminService(store).provision_analyst(
                actor,
                organization_id,
                analyst_id=submission.analyst_id,
                role=submission.role,
                password=submission.password,
                display_name=submission.display_name,
                enabled=submission.enabled,
            )
            return {"analyst": analyst}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.patch("/admin/organizations/{organization_id}/analysts/{analyst_id}")
    def admin_update_analyst(
        organization_id: str,
        analyst_id: str,
        submission: AnalystUpdateRequest,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            display_arg = (
                submission.display_name
                if "display_name" in submission.model_fields_set
                else _UNSET
            )
            analyst = AdminService(store).update_analyst(
                actor,
                organization_id,
                analyst_id,
                display_name=display_arg,
                password=submission.password,
                enabled=submission.enabled,
                role=submission.role,
            )
            return {"analyst": analyst}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post(
        "/admin/organizations/{organization_id}/analysts/{analyst_id}/activate"
    )
    def admin_activate_analyst(
        organization_id: str,
        analyst_id: str,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            analyst = AdminService(store).update_analyst(
                actor, organization_id, analyst_id, enabled=True
            )
            return {"analyst": analyst}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post(
        "/admin/organizations/{organization_id}/analysts/{analyst_id}/deactivate"
    )
    def admin_deactivate_analyst(
        organization_id: str,
        analyst_id: str,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            analyst = AdminService(store).update_analyst(
                actor, organization_id, analyst_id, enabled=False
            )
            return {"analyst": analyst}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}/policies")
    def admin_list_policies(
        organization_id: str,
        status_filter: str | None = Query(default=None, alias="status"),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            policies = AdminService(store).list_policies(
                actor, organization_id, status=status_filter
            )
            return {"policies": list(policies), "total": len(policies)}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}/policies/effective")
    def admin_get_effective_policy(
        organization_id: str,
        effective_at: str | None = Query(default=None),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            policy = AdminService(store).get_effective_policy(
                actor, organization_id, effective_at=effective_at
            )
            return {"policy": policy}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(error),
            ) from error

    @app.post("/admin/organizations/{organization_id}/policies/validate")
    def admin_validate_policy(
        organization_id: str,
        payload: dict[str, Any] = Body(...),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            return AdminService(store).validate_policy_submission(
                actor, organization_id, payload
            )
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}/policies/{version}")
    def admin_get_policy_version(
        organization_id: str,
        version: int,
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            policy = AdminService(store).get_policy_version(
                actor, organization_id, version
            )
            return {"policy": policy}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post(
        "/admin/organizations/{organization_id}/policies",
        status_code=status.HTTP_201_CREATED,
    )
    def admin_create_policy_version(
        organization_id: str,
        payload: dict[str, Any] = Body(...),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            policy = AdminService(store).create_policy_version(
                actor, organization_id, payload
            )
            return {"policy": policy}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post(
        "/admin/organizations/{organization_id}/policies/{version}/publish",
        status_code=status.HTTP_201_CREATED,
    )
    def admin_publish_policy_version(
        organization_id: str,
        version: int,
        submission: PolicyPublishRequest | None = Body(default=None),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            effective_from = (
                submission.effective_from if submission is not None else None
            )
            policy = AdminService(store).publish_policy_version(
                actor, organization_id, version, effective_from=effective_from
            )
            return {"policy": policy}
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.get("/admin/organizations/{organization_id}/audit-events")
    def admin_list_audit_events(
        organization_id: str,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        actor: dict[str, Any] = admin_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        try:
            events, total = AdminService(store).list_admin_audit_events(
                actor, organization_id, limit=limit, offset=offset
            )
            return {
                "events": list(events),
                "total": total,
                "limit": limit,
                "offset": offset,
            }
        except (
            AdminAuthorizationError,
            AdminNotFoundError,
            AdminConflictError,
            AdminValidationError,
        ) as error:
            _raise_admin_http_error(error)

    @app.post("/integrations/wazuh/alerts", status_code=status.HTTP_202_ACCEPTED)
    async def ingest_wazuh_alert(
        request: Request,
        integration_ctx: tuple[str, str] = wazuh_access,
        store_provider: _RequestStoreProvider = store_access,
        top_k: int = Query(default=5, ge=1, le=50),
    ) -> JSONResponse:
        content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Content-Type must be application/json.",
            )
        try:
            raw_payload = await request.json()
        except Exception as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Request body must be valid JSON.",
            ) from error
        if not isinstance(raw_payload, Mapping):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Wazuh alert payload must be a JSON object.",
            )

        org_id, integration_name = integration_ctx
        if "organization_id" in raw_payload and str(raw_payload.get("organization_id") or "").strip() not in {"", org_id}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Payload organization_id does not match the authenticated integration credential.",
            )

        try:
            canonical_event = normalize_event(raw_payload, source_type="wazuh")
        except AdapterError as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=error.to_dict(),
            ) from error
        except (TypeError, ValueError) as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={"code": "invalid_canonical_event", "message": str(error)},
            ) from error

        store = store_provider.get()
        org = store.get_organization(org_id)
        if org is None or org["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "organization_not_active",
                    "organization_id": org_id,
                    "status": org["status"] if org is not None else "missing",
                    "message": "Suspended or inactive organizations cannot accept new ingestion jobs.",
                },
            )

        scoped = store.for_organization(org_id)
        try:
            job, newly_created = enqueue_canonical_alert_job(
                scoped,
                canonical_event,
                integration_name=integration_name,
                top_k=top_k,
                max_attempts=app.state.ingestion_worker_config.max_attempts,
            )
        except sqlite3.Error as error:
            logger.exception("Failed to durably enqueue Wazuh ingestion job.")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to durably record ingestion job; please retry.",
            ) from error

        if newly_created:
            worker: IngestionWorker | None = getattr(app.state, "ingestion_worker", None)
            if worker is not None and worker.is_running:
                worker.wake()
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content=build_public_job_payload(job, duplicate=False),
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=build_public_job_payload(job, duplicate=True),
        )

    @app.get("/integrations/wazuh/jobs")
    def list_wazuh_jobs(
        status_filter: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        try:
            jobs, total = scoped.list_ingestion_jobs(
                status=status_filter,
                source_type="wazuh",
                limit=limit,
                offset=offset,
            )
            counts = scoped.ingestion_job_counts(source_type="wazuh")
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(error),
            ) from error
        return {
            "jobs": [build_public_job_payload(job) for job in jobs],
            "total": total,
            "limit": limit,
            "offset": offset,
            "counts": counts,
        }

    @app.get("/integrations/wazuh/jobs/{job_id}")
    def get_wazuh_job(
        job_id: str,
        actor: dict[str, Any] = analyst_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        job = scoped.get_ingestion_job(job_id, include_payload=False)
        if job is None or job.get("source_type") != "wazuh":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Ingestion job not found.",
            )
        return build_public_job_payload(job)

    @app.post("/integrations/wazuh/jobs/{job_id}/requeue")
    def requeue_wazuh_job(
        job_id: str,
        actor: dict[str, Any] = manager_access,
        store_provider: _RequestStoreProvider = store_access,
    ) -> dict[str, Any]:
        store = store_provider.get()
        scoped = store.for_organization(actor["organization_id"])
        existing = scoped.get_ingestion_job(job_id, include_payload=False)
        if existing is None or existing.get("source_type") != "wazuh":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Ingestion job not found.",
            )
        updated = scoped.requeue_ingestion_job(job_id)
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Only failed or dead_letter jobs can be requeued "
                    f"(current status: {existing['status']})."
                ),
            )
        worker: IngestionWorker | None = getattr(app.state, "ingestion_worker", None)
        if worker is not None and worker.is_running:
            worker.wake()
        return build_public_job_payload(updated)

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api.main:app", host="127.0.0.1", port=8000)
