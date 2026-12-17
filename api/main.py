"""FastAPI application for the local TrustSOC analyst workflow."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
from threading import Lock
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from agents.context_analysis import ContextAnalysisAgent
from agents.decision_intelligence import DecisionIntelligenceAgent
from agents.risk_assessment import RiskAssessmentAgent
from decision.contracts import EvidenceItem, RetrievalServiceError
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
from feedback.store import FeedbackStore
from ingestion.adapters import AdapterError, normalize_event
from ingestion.models import CanonicalSOCAlert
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
    requested_evidence: list[str] = Field(default_factory=list)
    finding_assessments: list[dict[str, Any]] = Field(default_factory=list)
    analyst_evidence: list[dict[str, Any]] = Field(default_factory=list)
    challenge_resolutions: list[dict[str, Any]] = Field(default_factory=list)
    supersedes_feedback_id: str | None = None
    revision: int = Field(default=0, ge=0)


class ReviewAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analyst_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)


class ReviewLifecycleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=1)


class LocalWorkflowRunner:
    """Reuse one set of agents across sequential local API requests."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._agents: tuple[
            ThreatIntelAgent,
            ContextAnalysisAgent,
            RiskAssessmentAgent,
            DecisionIntelligenceAgent,
        ] | None = None

    def __call__(
        self,
        *,
        alert: CanonicalSOCAlert | Mapping[str, Any],
        top_k: int,
        feedback_database_path: str | Path,
    ) -> Mapping[str, Any]:
        with self._lock:
            if self._agents is None:
                self._agents = (
                    ThreatIntelAgent(),
                    ContextAnalysisAgent(),
                    RiskAssessmentAgent(),
                    DecisionIntelligenceAgent(),
                )
            threat_agent, context_agent, risk_agent, decision_agent = self._agents
            return run_full_workflow(
                top_k=top_k,
                alert=alert,
                feedback_database_path=feedback_database_path,
                threat_agent=threat_agent,
                context_agent=context_agent,
                risk_agent=risk_agent,
                decision_agent=decision_agent,
            )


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


def create_app(
    database_path: str | Path | None = None,
    *,
    workflow_runner: WorkflowRunner | None = None,
    analyst_config: Mapping[str, Mapping[str, str]] | None = None,
) -> FastAPI:
    configured_database = database_path or os.environ.get(
        "TRUSTSOC_FEEDBACK_DB",
        str(DEFAULT_DATABASE_PATH),
    )
    app = FastAPI(
        title="TrustSOC API",
        description="Local analyst workflow for TrustSOC alert investigations.",
        version="1.0.0",
    )
    app.state.database_path = str(configured_database)
    app.state.workflow_runner = (
        workflow_runner
        if workflow_runner is not None
        else LocalWorkflowRunner()
    )
    if analyst_config is None:
        raw_analysts = os.environ.get("TRUSTSOC_ANALYSTS", "{}")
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

    for analyst_id, entry in analyst_config.items():
        if (
            not isinstance(analyst_id, str)
            or not analyst_id.strip()
            or not isinstance(entry, Mapping)
            or not isinstance(entry.get("password"), str)
            or not entry["password"]
            or entry.get("role") not in {"reviewer", "review_manager", "admin"}
        ):
            raise ValueError(
                "Each analyst needs an ID, password, and reviewer/review_manager/admin role."
            )
        salt = secrets.token_bytes(16)
        password_hash = hashlib.scrypt(
            entry["password"].encode("utf-8"), salt=salt,
            n=2**14, r=8, p=1,
        ).hex()
        store = FeedbackStore(app.state.database_path)
        try:
            store.put_analyst(
                analyst_id, entry["role"], salt.hex(), password_hash,
                datetime.now(timezone.utc).isoformat(),
            )
        finally:
            store.close()

    basic_auth = HTTPBasic(auto_error=False)

    def authenticated_analyst(
        credentials: HTTPBasicCredentials | None = Depends(basic_auth),
    ) -> dict[str, Any]:
        unauthorized = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid analyst credentials are required.",
            headers={"WWW-Authenticate": "Basic"},
        )
        if credentials is None:
            raise unauthorized
        store = FeedbackStore(app.state.database_path)
        try:
            analyst = store.get_analyst(credentials.username)
        finally:
            store.close()
        if analyst is None or not analyst["enabled"]:
            raise unauthorized
        try:
            supplied = hashlib.scrypt(
                credentials.password.encode("utf-8"),
                salt=bytes.fromhex(analyst["password_salt"]),
                n=2**14, r=8, p=1,
            ).hex()
        except (ValueError, UnicodeError):
            raise unauthorized
        if not hmac.compare_digest(supplied, analyst["password_hash"]):
            raise unauthorized
        return {"analyst_id": analyst["analyst_id"], "role": analyst["role"]}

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

    def review_service(store: FeedbackStore) -> ReviewService:
        return ReviewService(
            store,
            **app.state.review_settings,
            high_impact_actions=app.state.high_impact_actions,
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        try:
            store = FeedbackStore(app.state.database_path)
            store.close()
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

        try:
            workflow_result = app.state.workflow_runner(
                alert=alert,
                top_k=submission.top_k,
                feedback_database_path=app.state.database_path,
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
            )
        except (TypeError, ValueError) as error:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Completed workflow could not be persisted.",
            ) from error
        store = FeedbackStore(app.state.database_path)
        try:
            review = review_service(store).ensure_review(persisted.record)
            history = review_service(store).history(persisted.record.decision_id)
        finally:
            store.close()
        return _decision_payload(
            persisted.record, review_record=review, review_history=history,
        )

    @app.get("/decisions")
    def list_decisions(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            records, total = store.list_decisions(limit=limit, offset=offset)
            lifecycle = review_service(store)
            for record in records:
                lifecycle.ensure_review(record)
            reviews_by_id = {
                item["decision_id"]: item
                for item in lifecycle.list_reviews()
            }
            summaries = []
            for record in records:
                review = reviews_by_id.get(record.decision_id)
                summaries.append(_decision_summary(
                    record,
                    store.list_feedback_events(record.decision_id),
                    review,
                ))
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Decision audit integrity verification failed.",
            ) from error
        finally:
            store.close()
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
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            record = store.get_decision(identifier)
            if record is None:
                matches = store.find_decisions_by_investigation(identifier)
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
            feedback_events = store.list_feedback_events(record.decision_id)
            lifecycle = review_service(store)
            review = lifecycle.ensure_review(record)
            review = lifecycle.get_review(record.decision_id)
            review_history = lifecycle.history(record.decision_id)
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Decision audit integrity verification failed.",
            ) from error
        finally:
            store.close()
        return _decision_payload(record, feedback_events, review, review_history)

    @app.post("/decisions/{decision_id}/feedback")
    def submit_feedback(
        decision_id: str,
        submission: FeedbackSubmission,
        actor: dict[str, Any] = analyst_access,
    ) -> JSONResponse:
        event = _make_feedback_event(decision_id, submission)
        if event.analyst_id != actor["analyst_id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Feedback identity must match the authenticated analyst.",
            )
        store = FeedbackStore(app.state.database_path)
        try:
            record = store.get_decision(decision_id)
            if record is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Decision must exist before feedback is submitted.",
                )
            lifecycle = review_service(store)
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
        finally:
            store.close()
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
        return actor

    @app.get("/analysts")
    def list_analysts(
        actor: dict[str, Any] = manager_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            analysts = store.list_analysts()
        finally:
            store.close()
        return {"analysts": list(analysts)}

    @app.get("/reviews")
    def list_reviews(
        include_resolved: bool = Query(default=False),
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            lifecycle = review_service(store)
            records = []
            offset = 0
            while True:
                page, total = store.list_decisions(limit=500, offset=offset)
                records.extend(page)
                offset += len(page)
                if offset >= total or not page:
                    break
            for record in records:
                lifecycle.ensure_review(record)
            reviews = []
            for review in lifecycle.list_reviews():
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
                record = store.get_decision(review["decision_id"])
                if record is None:
                    continue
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
                        and datetime.fromisoformat(review["due_at"].replace("Z", "+00:00")) < datetime.now(timezone.utc)
                    ),
                })
        except ValueError as error:
            raise HTTPException(status_code=500, detail="Review records could not be verified.") from error
        finally:
            store.close()
        return {"reviews": reviews, "total": len(reviews)}

    @app.get("/reviews/{decision_id}")
    def get_review_detail(
        decision_id: str,
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            record = store.get_decision(decision_id)
            if record is None:
                raise HTTPException(status_code=404, detail="Decision does not exist.")
            lifecycle = review_service(store)
            lifecycle.ensure_review(record)
            review = lifecycle.get_review(decision_id)
            if actor["role"] not in {"review_manager", "admin"} and review["assigned_analyst_id"] not in {None, actor["analyst_id"]}:
                raise HTTPException(status_code=403, detail="This review is assigned to another analyst.")
            feedback_events = store.list_feedback_events(decision_id)
            history = lifecycle.history(decision_id)
            return {
                "review": review,
                "decision": _decision_payload(
                    record, feedback_events, review, history
                ),
                "history": list(history),
            }
        except ValueError as error:
            raise HTTPException(status_code=500, detail="Review details failed integrity verification.") from error
        finally:
            store.close()

    @app.get("/reviews/{decision_id}/history")
    def get_review_history(
        decision_id: str,
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        result = get_review_detail(decision_id, actor)
        return {"decision_id": decision_id, "history": result["history"]}

    @app.post("/reviews/{decision_id}/assign")
    def assign_review(
        decision_id: str,
        submission: ReviewAssignment,
        actor: dict[str, Any] = manager_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            review = review_service(store).assign(
                decision_id, actor, submission.analyst_id,
                submission.idempotency_key,
            )
            return {"review": review}
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        finally:
            store.close()

    @app.post("/reviews/{decision_id}/claim")
    def claim_review(
        decision_id: str,
        submission: ReviewLifecycleRequest,
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            review = review_service(store).claim(
                decision_id, actor, submission.idempotency_key,
            )
            return {"review": review}
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        finally:
            store.close()

    @app.post("/reviews/{decision_id}/start")
    def start_review(
        decision_id: str,
        submission: ReviewLifecycleRequest,
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            review = review_service(store).start(
                decision_id, actor, submission.idempotency_key,
            )
            return {"review": review}
        except ReviewAuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ReviewError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        finally:
            store.close()

    @app.post("/reviews/{decision_id}/decision")
    def submit_review_decision(
        decision_id: str,
        submission: FeedbackSubmission,
        actor: dict[str, Any] = analyst_access,
    ) -> JSONResponse:
        event = _make_feedback_event(decision_id, submission)
        if event.analyst_id != actor["analyst_id"]:
            raise HTTPException(status_code=403, detail="Feedback identity must match the authenticated analyst.")
        store = FeedbackStore(app.state.database_path)
        try:
            record = store.get_decision(decision_id)
            if record is None:
                raise HTTPException(status_code=404, detail="Decision does not exist.")
            lifecycle = review_service(store)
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
        finally:
            store.close()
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
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            lifecycle = review_service(store)
            lifecycle.process_time_events()
            notifications = lifecycle.notifications(actor["analyst_id"])
        finally:
            store.close()
        return {"notifications": list(notifications)}

    @app.post("/notifications/{notification_id}/read")
    def mark_notification_read(
        notification_id: str,
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, bool]:
        store = FeedbackStore(app.state.database_path)
        try:
            updated = review_service(store).mark_notification_read(
                notification_id, actor["analyst_id"]
            )
        finally:
            store.close()
        if not updated:
            raise HTTPException(status_code=404, detail="Notification does not exist for this analyst.")
        return {"read": True}

    @app.get("/reliability")
    def get_reliability_profiles(
        actor: dict[str, Any] = analyst_access,
    ) -> dict[str, Any]:
        store = FeedbackStore(app.state.database_path)
        try:
            profiles = FeedbackService(store).get_reliability_profiles()
        finally:
            store.close()
        return {
            "agents": {
                agent_id: profile.to_dict()
                for agent_id, profile in profiles.items()
            }
        }

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api.main:app", host="127.0.0.1", port=8000)
