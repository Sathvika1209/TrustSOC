"""Persistent human-review lifecycle and in-application notifications."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
from typing import Any, Mapping
from uuid import uuid4

from feedback.models import (
    Action,
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    FeedbackReceipt,
    canonical_json,
)
from feedback.service import FeedbackService
from feedback.store import FeedbackStore, OrganizationScopedStore
from policy.loader import extract_policy_snapshot_from_decision_report
from policy.models import build_default_policy


_DEFAULT_POLICY_HASH = build_default_policy().content_hash


class ReviewState(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING = "PENDING"
    ASSIGNED = "ASSIGNED"
    IN_REVIEW = "IN_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    MODIFIED = "MODIFIED"
    MORE_EVIDENCE_REQUESTED = "MORE_EVIDENCE_REQUESTED"
    RESOLVED = "RESOLVED"
    EXPIRED = "EXPIRED"


class ReviewError(ValueError):
    """Base error for invalid lifecycle operations."""


class ReviewAuthorizationError(PermissionError):
    """The actor is not permitted to perform the requested review action."""


_TRANSITIONS = {
    ReviewState.NOT_REQUIRED: set(),
    ReviewState.PENDING: {ReviewState.ASSIGNED, ReviewState.EXPIRED},
    ReviewState.ASSIGNED: {
        ReviewState.PENDING, ReviewState.ASSIGNED, ReviewState.IN_REVIEW,
        ReviewState.EXPIRED,
    },
    ReviewState.IN_REVIEW: {
        ReviewState.ASSIGNED, ReviewState.APPROVED, ReviewState.REJECTED,
        ReviewState.MODIFIED, ReviewState.MORE_EVIDENCE_REQUESTED,
        ReviewState.EXPIRED,
    },
    ReviewState.APPROVED: {ReviewState.RESOLVED},
    ReviewState.REJECTED: {ReviewState.RESOLVED},
    ReviewState.MODIFIED: {ReviewState.RESOLVED},
    ReviewState.MORE_EVIDENCE_REQUESTED: {
        ReviewState.ASSIGNED, ReviewState.EXPIRED,
    },
    ReviewState.RESOLVED: {ReviewState.PENDING, ReviewState.ASSIGNED},
    ReviewState.EXPIRED: {ReviewState.ASSIGNED},
}

_FINAL_ACTION_STATES = {
    Action.APPROVE: ReviewState.APPROVED,
    Action.REJECT: ReviewState.REJECTED,
    Action.MODIFY: ReviewState.MODIFIED,
    Action.REQUEST_MORE_EVIDENCE: ReviewState.MORE_EVIDENCE_REQUESTED,
}
DEFAULT_HIGH_IMPACT_ACTIONS = frozenset({
    "isolate_host", "disable_account", "block_network", "contain_host",
    "human_review_high_priority",
})


def _resolve_effective_high_impact_actions(
    decision_policy: Any,
    has_policy: bool,
    configured_actions: frozenset[str],
) -> frozenset[str]:
    """Honor explicit ReviewService overrides on stock default-org v1 decisions only."""
    if not has_policy or decision_policy is None:
        return configured_actions
    if (
        decision_policy.content_hash == _DEFAULT_POLICY_HASH
        and configured_actions != DEFAULT_HIGH_IMPACT_ACTIONS
    ):
        return configured_actions
    return frozenset(decision_policy.review.high_impact_actions)


def determine_review_requirement(
    record: DecisionAuditRecord,
    high_impact_actions: frozenset[str],
) -> tuple[bool, tuple[str, ...]]:
    """Use the persisted decision report, immutable policy snapshot, and conservative rules."""
    decision_policy, has_policy = extract_policy_snapshot_from_decision_report(
        record.decision_report
    )
    active_actions = _resolve_effective_high_impact_actions(
        decision_policy, has_policy, high_impact_actions
    )
    escalation_priorities = (
        set(decision_policy.risk.escalation_priorities)
        if has_policy and decision_policy is not None
        else {"high", "critical"}
    )
    mandatory_conditions = (
        set(decision_policy.review.mandatory_review_conditions)
        if has_policy and decision_policy is not None
        else None
    )
    metadata = record.decision_report.metadata.get("decision", {})
    human_review = metadata.get("human_review")
    reasons = list(human_review.get("reasons", ())) if isinstance(
        human_review, Mapping
    ) else []
    required = (
        bool(human_review.get("required", True))
        if isinstance(human_review, Mapping)
        else True
    )
    if not isinstance(human_review, Mapping):
        reasons.append("review_policy_unavailable")

    confidence = metadata.get("confidence_assessment", {})
    confidence_level = (
        confidence.get("level") if isinstance(confidence, Mapping) else None
    )
    if confidence_level in {"low", "insufficient_evidence", "unassessed"}:
        if mandatory_conditions is None or (
            (confidence_level == "low" and "low_confidence" in mandatory_conditions)
            or (
                confidence_level == "insufficient_evidence"
                and "insufficient_evidence" in mandatory_conditions
            )
            or (
                confidence_level == "unassessed"
                and "unassessed_confidence" in mandatory_conditions
            )
        ):
            reasons.append(f"confidence_{confidence_level}_requires_review")
    if (
        (record.decision_report.conflicts or metadata.get("structured_conflicts"))
        and (mandatory_conditions is None or "unresolved_conflicts" in mandatory_conditions)
    ):
        reasons.append("unresolved_material_conflicts")
    if (
        record.decision_report.missing_information
        and (mandatory_conditions is None or "context_gaps" in mandatory_conditions)
    ):
        reasons.append("evidence_or_context_gaps_reported")
    priority = metadata.get("investigation_priority", {})
    priority_label = priority.get("priority") if isinstance(priority, Mapping) else None
    if priority_label in escalation_priorities and (
        mandatory_conditions is None
        or "high_or_critical_priority" in mandatory_conditions
    ):
        reasons.append("high_or_critical_investigation_priority")

    recommendation = metadata.get("recommended_action", {})
    recommended_action = (
        recommendation.get("action")
        if isinstance(recommendation, Mapping) else None
    )
    if recommended_action in active_actions and (
        mandatory_conditions is None or "high_impact_action" in mandatory_conditions
    ):
        reasons.append("configured_high_impact_recommendation")
    restrictions = metadata.get("policy_restrictions", ())
    if isinstance(recommendation, Mapping):
        recommendation_restrictions = recommendation.get("policy_restrictions", ())
        if isinstance(recommendation_restrictions, str):
            recommendation_restrictions = (recommendation_restrictions,)
        restrictions = tuple(restrictions or ()) + tuple(recommendation_restrictions or ())
    if isinstance(restrictions, str):
        restrictions = (restrictions,)
    if restrictions:
        reasons.append("existing_policy_restriction_requires_review")
    independent_challenges = metadata.get("independent_challenges", ())
    if isinstance(independent_challenges, (list, tuple)) and any(
        isinstance(item, Mapping) and item.get("materiality") == "material"
        for item in independent_challenges
    ):
        reasons.append("unresolved_material_challenges")

    unique_reasons = tuple(dict.fromkeys(str(item) for item in reasons if item))
    if has_policy and decision_policy is not None and not decision_policy.review.require_human_approval:
        required = bool(unique_reasons) or any(
            isinstance(item, Mapping) and item.get("materiality") == "material"
            for item in (
                independent_challenges
                if isinstance(independent_challenges, (list, tuple))
                else ()
            )
        )
    else:
        required = required or bool(unique_reasons)
    return required, unique_reasons


class ReviewService:
    def __init__(
        self,
        store: FeedbackStore | OrganizationScopedStore,
        *,
        due_hours: int = 24,
        expiry_hours: int = 72,
        expiring_notice_hours: int = 24,
        high_impact_actions: frozenset[str] = DEFAULT_HIGH_IMPACT_ACTIONS,
    ) -> None:
        if not isinstance(store, (FeedbackStore, OrganizationScopedStore)):
            raise TypeError(
                "store must be a FeedbackStore or OrganizationScopedStore."
            )
        if due_hours < 1 or expiry_hours <= due_hours or expiring_notice_hours < 1:
            raise ValueError("Review due and expiry settings are inconsistent.")
        self.store = store
        self.due_hours = due_hours
        self.expiry_hours = expiry_hours
        self.expiring_notice_hours = expiring_notice_hours
        self.high_impact_actions = high_impact_actions

    def _sla_for_record(
        self, record: DecisionAuditRecord | None
    ) -> tuple[int, int, int]:
        if record is None:
            return (
                self.due_hours,
                self.expiry_hours,
                self.expiring_notice_hours,
            )
        policy, has_policy = extract_policy_snapshot_from_decision_report(
            record.decision_report
        )
        if has_policy and policy is not None:
            # Honor explicit ReviewService SLA overrides when a default-org v1 record
            # uses the stock default policy (e.g. env overrides or focused SLA tests).
            has_service_override = (
                self.due_hours != 24
                or self.expiry_hours != 72
                or self.expiring_notice_hours != 24
            )
            if (
                policy.content_hash == _DEFAULT_POLICY_HASH
                and has_service_override
            ):
                return (
                    self.due_hours,
                    self.expiry_hours,
                    self.expiring_notice_hours,
                )
            return (
                policy.review.due_hours,
                policy.review.expiry_hours,
                policy.review.expiring_notice_hours,
            )
        return (
            self.due_hours,
            self.expiry_hours,
            self.expiring_notice_hours,
        )

    def _sla_for_decision(self, decision_id: str) -> tuple[int, int, int]:
        record = self.store.get_decision(decision_id)
        return self._sla_for_record(record)

    def ensure_review(
        self,
        record: DecisionAuditRecord,
        *,
        now: datetime | None = None,
        existing_review: dict[str, Any] | None = None,
        feedback_rows: tuple[Any, ...] | None = None,
    ) -> dict[str, Any]:
        now = _utc(now)
        policy, has_policy = extract_policy_snapshot_from_decision_report(
            record.decision_report
        )
        if (
            has_policy
            and policy is not None
            and isinstance(self.store, OrganizationScopedStore)
        ):
            policy.assert_belongs_to_organization(self.store.organization_id)
        if existing_review is not None:
            return self._with_challenge_projection(
                existing_review,
                decision=record,
                feedback_rows=feedback_rows,
            )
        due_hours, expiry_hours, _ = self._sla_for_record(record)
        required, reasons = determine_review_requirement(
            record, self.high_impact_actions
        )
        status = ReviewState.PENDING if required else ReviewState.NOT_REQUIRED
        review = {
            "decision_id": record.decision_id,
            "investigation_id": record.context.investigation_id,
            "required": required,
            "status": status.value,
            "reasons": list(reasons),
            "assigned_analyst_id": None,
            "assigned_by": None,
            "assigned_at": None,
            "reviewer_id": None,
            "review_started_at": None,
            "created_at": _stamp(now),
            "updated_at": _stamp(now),
            "due_at": _stamp(now + timedelta(hours=due_hours)) if required else None,
            "expires_at": _stamp(now + timedelta(hours=expiry_hours)) if required else None,
            "resolved_at": None,
            "feedback_id": None,
            "version": 1,
        }
        with self.store.transaction():
            self.store.create_review(record.decision_id, review)
            saved = self.store.get_review(record.decision_id)
            if saved is None:
                raise ReviewError("Review record could not be persisted.")
            if not self.store.list_review_events(record.decision_id):
                self._append_event(
                    saved,
                    actor_id=None,
                    event_type="review_created",
                    from_state=None,
                    to_state=saved["status"],
                    idempotency_key=f"review-created:{record.decision_id}",
                    payload={"required": saved["required"], "reasons": saved["reasons"]},
                    now=now,
                )
            return self._with_challenge_projection(
                saved,
                decision=record,
                feedback_rows=feedback_rows,
            )

    def get_review(
        self,
        decision_id: str,
        *,
        now: datetime | None = None,
        decision: DecisionAuditRecord | None = None,
        feedback_rows: tuple[Any, ...] | None = None,
    ):
        updated_reviews = self.process_time_events(
            now=now,
            records_by_id={decision_id: decision} if decision is not None else None,
            feedback_rows_by_decision=(
                {decision_id: feedback_rows} if feedback_rows is not None else None
            ),
        )
        review = next(
            (item for item in updated_reviews if item["decision_id"] == decision_id),
            None,
        )
        if review is None:
            raise ReviewError("Review does not exist.")
        return self._with_challenge_projection(
            review,
            decision=decision,
            feedback_rows=feedback_rows,
        )

    def list_reviews(
        self,
        *,
        now: datetime | None = None,
        reviews: tuple[dict[str, Any], ...] | list[dict[str, Any]] | None = None,
        records_by_id: Mapping[str, DecisionAuditRecord] | None = None,
        feedback_rows_by_decision: Mapping[str, tuple[Any, ...]] | None = None,
        correction_decision_ids: set[str] | None = None,
        max_notice_hours: int | None = None,
    ) -> tuple[dict[str, Any], ...]:
        prior_state_by_id = (
            {
                item["decision_id"]: (item.get("status"), item.get("feedback_id"))
                for item in reviews
            }
            if reviews is not None
            else {}
        )
        updated_reviews = self.process_time_events(
            now=now,
            reviews=reviews,
            records_by_id=records_by_id,
            feedback_rows_by_decision=feedback_rows_by_decision,
            correction_decision_ids=correction_decision_ids,
            max_notice_hours=max_notice_hours,
        )
        if not updated_reviews:
            return ()
        resolved_records: dict[str, DecisionAuditRecord]
        if records_by_id is not None:
            resolved_records = dict(records_by_id)
            missing_ids = [
                review["decision_id"]
                for review in updated_reviews
                if review["decision_id"] not in resolved_records
            ]
            if missing_ids:
                resolved_records.update(
                    self.store.get_decisions_by_ids(missing_ids)
                )
        else:
            resolved_records = self.store.get_decisions_by_ids(
                [review["decision_id"] for review in updated_reviews]
            )
        resolved_rows: dict[str, tuple[Any, ...]]
        if feedback_rows_by_decision is not None:
            resolved_rows = dict(feedback_rows_by_decision)
            missing_fb_ids = [
                review["decision_id"]
                for review in updated_reviews
                if review["decision_id"] not in resolved_rows
            ]
            if missing_fb_ids:
                _, extra_rows = self.store.feedback_bundle_by_decisions(
                    missing_fb_ids
                )
                resolved_rows.update(extra_rows)
        else:
            _, resolved_rows = self.store.feedback_bundle_by_decisions(
                [review["decision_id"] for review in updated_reviews]
            )

        def _rows_for(review: dict[str, Any]) -> tuple[Any, ...] | None:
            did = review["decision_id"]
            if (
                prior_state_by_id
                and did in prior_state_by_id
                and prior_state_by_id[did]
                != (review.get("status"), review.get("feedback_id"))
            ):
                # Review transitioned during write sweep; re-read authoritative feedback.
                return None
            return resolved_rows.get(did, ())

        return tuple(
            self._with_challenge_projection(
                review,
                decision=resolved_records.get(review["decision_id"]),
                feedback_rows=_rows_for(review),
            )
            for review in updated_reviews
        )

    def assign(
        self,
        decision_id: str,
        actor: Mapping[str, Any],
        analyst_id: str,
        idempotency_key: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        _require_role(actor, {"review_manager", "admin"})
        now = _utc(now)
        with self.store.transaction():
            duplicate = self._replay(
                idempotency_key, actor["analyst_id"],
                expected_payload={"operation": "assign", "assigned_analyst_id": analyst_id},
            )
            if duplicate is not None:
                return self.get_review(decision_id, now=now)
            self._required_review(decision_id)
            target = self.store.get_analyst(analyst_id)
            if target is None or not target["enabled"] or target["role"] not in {
                "reviewer", "review_manager", "admin",
            }:
                raise ReviewError("Assigned identity must be an enabled reviewer.")
        self.process_time_events(now=now)
        with self.store.transaction():
            duplicate = self._replay(
                idempotency_key, actor["analyst_id"],
                expected_payload={"operation": "assign", "assigned_analyst_id": analyst_id},
            )
            if duplicate is not None:
                return self._required_review(decision_id)
            review = self._required_review(decision_id)
            target = self.store.get_analyst(analyst_id)
            if target is None or not target["enabled"] or target["role"] not in {
                "reviewer", "review_manager", "admin",
            }:
                raise ReviewError("Assigned identity must be an enabled reviewer.")
            current = ReviewState(review["status"])
            if current not in {
                ReviewState.PENDING, ReviewState.ASSIGNED,
                ReviewState.MORE_EVIDENCE_REQUESTED, ReviewState.EXPIRED,
                ReviewState.RESOLVED,
            }:
                raise ReviewError(f"Review cannot be assigned from {current.value}.")
            from_state = current
            previously_assigned = review.get("assigned_analyst_id")
            if current in {
                ReviewState.MORE_EVIDENCE_REQUESTED,
                ReviewState.EXPIRED,
                ReviewState.RESOLVED,
            }:
                due_hours, expiry_hours, _ = self._sla_for_decision(decision_id)
                review["due_at"] = _stamp(now + timedelta(hours=due_hours))
                review["expires_at"] = _stamp(now + timedelta(hours=expiry_hours))
            review["assigned_analyst_id"] = analyst_id
            review["assigned_by"] = actor["analyst_id"]
            review["assigned_at"] = _stamp(now)
            review["reviewer_id"] = None
            review["review_started_at"] = None
            review["resolved_at"] = None
            self._transition(
                review, ReviewState.ASSIGNED, actor_id=actor["analyst_id"],
                event_type=("review_reassigned" if from_state is ReviewState.ASSIGNED else "review_assigned"),
                idempotency_key=idempotency_key,
                payload={"operation": "assign", "assigned_analyst_id": analyst_id}, now=now,
            )
            self._notify(
                recipient_id=analyst_id,
                decision_id=decision_id,
                event="review_reassigned" if from_state is ReviewState.ASSIGNED else "review_assigned",
                dedupe_key=f"{idempotency_key}:notification",
                payload={"investigation_id": review["investigation_id"], "assigned_by": actor["analyst_id"]},
                now=now,
            )
            if previously_assigned and previously_assigned != analyst_id:
                self._notify(
                    recipient_id=previously_assigned,
                    decision_id=decision_id,
                    event="review_unassigned",
                    dedupe_key=f"{idempotency_key}:previous-assignee",
                    payload={"investigation_id": review["investigation_id"],
                             "reassigned_to": analyst_id}, now=now,
                )
            return self._with_challenge_projection(review)

    def claim(
        self,
        decision_id: str,
        actor: Mapping[str, Any],
        idempotency_key: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        _require_role(actor, {"reviewer", "review_manager", "admin"})
        now = _utc(now)
        with self.store.transaction():
            duplicate = self._replay(
                idempotency_key, actor["analyst_id"],
                expected_payload={"operation": "claim", "assigned_analyst_id": actor["analyst_id"]},
            )
            if duplicate is not None:
                return self.get_review(decision_id, now=now)
            self._required_review(decision_id)
        self.process_time_events(now=now)
        with self.store.transaction():
            duplicate = self._replay(
                idempotency_key, actor["analyst_id"],
                expected_payload={"operation": "claim", "assigned_analyst_id": actor["analyst_id"]},
            )
            if duplicate is not None:
                return self._required_review(decision_id)
            review = self._required_review(decision_id)
            if review["status"] not in {ReviewState.PENDING.value, ReviewState.EXPIRED.value}:
                raise ReviewError("Only an unassigned pending or expired review can be claimed.")
            if review["status"] == ReviewState.EXPIRED.value:
                due_hours, expiry_hours, _ = self._sla_for_decision(decision_id)
                review["due_at"] = _stamp(now + timedelta(hours=due_hours))
                review["expires_at"] = _stamp(now + timedelta(hours=expiry_hours))
            review["assigned_analyst_id"] = actor["analyst_id"]
            review["assigned_by"] = actor["analyst_id"]
            review["assigned_at"] = _stamp(now)
            review["reviewer_id"] = None
            review["review_started_at"] = None
            review["resolved_at"] = None
            self._transition(
                review, ReviewState.ASSIGNED, actor_id=actor["analyst_id"],
                event_type="review_claimed", idempotency_key=idempotency_key,
                payload={"operation": "claim", "assigned_analyst_id": actor["analyst_id"]}, now=now,
            )
            self._notify(
                recipient_id=actor["analyst_id"],
                decision_id=decision_id,
                event="review_assigned",
                dedupe_key=f"{idempotency_key}:notification",
                payload={"investigation_id": review["investigation_id"],
                         "assigned_by": actor["analyst_id"]}, now=now,
            )
            return self._with_challenge_projection(review)

    def start(
        self,
        decision_id: str,
        actor: Mapping[str, Any],
        idempotency_key: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        _require_role(actor, {"reviewer", "review_manager", "admin"})
        now = _utc(now)
        with self.store.transaction():
            duplicate = self._replay(
                idempotency_key, actor["analyst_id"],
                expected_payload={"operation": "start"},
            )
            if duplicate is not None:
                return self.get_review(decision_id, now=now)
            review = self._required_review(decision_id)
            if review["assigned_analyst_id"] != actor["analyst_id"]:
                raise ReviewAuthorizationError("Only the assigned analyst can start this review.")
        self.process_time_events(now=now)
        with self.store.transaction():
            duplicate = self._replay(
                idempotency_key, actor["analyst_id"],
                expected_payload={"operation": "start"},
            )
            if duplicate is not None:
                return self._required_review(decision_id)
            review = self._required_review(decision_id)
            if review["assigned_analyst_id"] != actor["analyst_id"]:
                raise ReviewAuthorizationError("Only the assigned analyst can start this review.")
            if review["status"] != ReviewState.ASSIGNED.value:
                raise ReviewError("Review is not in a startable state.")
            self._transition(
                review, ReviewState.IN_REVIEW, actor_id=actor["analyst_id"],
                event_type="review_started", idempotency_key=idempotency_key,
                payload={"operation": "start"}, now=now,
            )
            review["reviewer_id"] = actor["analyst_id"]
            review["review_started_at"] = _stamp(now)
            self.store.update_review(decision_id, review)
            return self._with_challenge_projection(review)

    def submit_feedback(
        self,
        decision_id: str,
        actor: Mapping[str, Any],
        event: AnalystFeedbackEvent,
        *,
        now: datetime | None = None,
    ) -> tuple[dict[str, Any], FeedbackReceipt | None]:
        _require_role(actor, {"reviewer", "review_manager", "admin"})
        if event.analyst_id != actor["analyst_id"]:
            raise ReviewAuthorizationError("Feedback identity must match the authenticated analyst.")
        if event.decision_id != decision_id:
            raise ReviewError("Feedback decision does not match the review.")
        now = _utc(now)
        feedback_fingerprint = hashlib.sha256(
            canonical_json(event.fingerprint_payload()).encode("utf-8")
        ).hexdigest()
        with self.store.transaction():
            duplicate = self._replay(
                event.idempotency_key, actor["analyst_id"],
                expected_payload={
                    "operation": "feedback",
                    "feedback_fingerprint": feedback_fingerprint,
                },
            )
            if duplicate is not None:
                return self.get_review(decision_id, now=now), None
            review = self._required_review(decision_id)
            if review["assigned_analyst_id"] != actor["analyst_id"]:
                raise ReviewAuthorizationError("Only the assigned analyst can submit a review decision.")
        self.process_time_events(now=now)
        with self.store.transaction():
            duplicate = self._replay(
                event.idempotency_key, actor["analyst_id"],
                expected_payload={
                    "operation": "feedback",
                    "feedback_fingerprint": feedback_fingerprint,
                },
            )
            if duplicate is not None:
                return self._required_review(decision_id), None
            review = self._required_review(decision_id)
            if review["status"] != ReviewState.IN_REVIEW.value:
                raise ReviewError("Review must be in progress before a decision can be submitted.")
            if review["assigned_analyst_id"] != actor["analyst_id"]:
                raise ReviewAuthorizationError("Only the assigned analyst can submit a review decision.")

            receipt = FeedbackService(self.store).record_feedback(event)
            projection = FeedbackService(self.store).project_challenge_resolutions(
                decision_id
            )
            if (
                event.action in {Action.APPROVE, Action.MODIFY}
                and projection["has_unresolved_material_challenges"]
            ):
                blocking = ", ".join(projection["blocking_challenge_ids"])
                raise ReviewError(
                    "Cannot approve or modify review while material "
                    f"challenges remain unresolved: {blocking}."
                )
            self._apply_projection_summary(review, projection)
            state = _FINAL_ACTION_STATES[event.action]
            self._transition(
                review, state, actor_id=actor["analyst_id"],
                event_type="analyst_decision_submitted",
                idempotency_key=event.idempotency_key,
                payload={"action": event.action.value, "feedback_id": receipt.feedback_id,
                         "duplicate_feedback": receipt.duplicate,
                         "operation": "feedback",
                         "feedback_fingerprint": feedback_fingerprint,
                         "blocking_challenge_ids": projection["blocking_challenge_ids"],
                         "reopened_challenge_ids": projection["reopened_challenge_ids"]}, now=now,
            )
            if state is not ReviewState.MORE_EVIDENCE_REQUESTED:
                self._transition(
                    review, ReviewState.RESOLVED,
                    actor_id=actor["analyst_id"], event_type="review_resolved",
                    idempotency_key=f"{event.idempotency_key}:resolved",
                    payload={"feedback_id": receipt.feedback_id}, now=now,
                )
                review["resolved_at"] = _stamp(now)
                review["feedback_id"] = receipt.feedback_id
                recipients = {actor["analyst_id"]}
                recipients.update(
                    item["analyst_id"] for item in self.store.list_analysts()
                    if item["role"] in {"review_manager", "admin"}
                )
                for recipient_id in recipients:
                    self._notify(
                        recipient_id=recipient_id, decision_id=decision_id,
                        event="review_resolved",
                        dedupe_key=f"{event.idempotency_key}:resolved:{recipient_id}",
                        payload={"investigation_id": review["investigation_id"],
                                 "reviewer_id": actor["analyst_id"],
                                 "status": state.value,
                                 "feedback_id": receipt.feedback_id}, now=now,
                    )
            else:
                review["feedback_id"] = receipt.feedback_id
            self.store.update_review(decision_id, review)
            return self._with_challenge_projection(review), receipt

    def submit_optional_feedback(
        self,
        decision_id: str,
        actor: Mapping[str, Any],
        event: AnalystFeedbackEvent,
    ) -> tuple[dict[str, Any], FeedbackReceipt]:
        """Record validated feedback when no mandatory review is required."""
        _require_role(actor, {"reviewer", "review_manager", "admin"})
        if event.analyst_id != actor["analyst_id"]:
            raise ReviewAuthorizationError(
                "Feedback identity must match the authenticated analyst."
            )
        if event.decision_id != decision_id:
            raise ReviewError("Feedback decision does not match the review.")
        with self.store.transaction():
            review = self.store.get_review(decision_id)
            if review is None:
                raise ReviewError("Review does not exist.")
            if (
                review["required"]
                or review["status"] != ReviewState.NOT_REQUIRED.value
            ):
                raise ReviewError(
                    "Review feedback must follow the assigned review lifecycle."
                )
            receipt = FeedbackService(self.store).record_feedback(event)
            return self._with_challenge_projection(review), receipt

    def history(self, decision_id: str) -> tuple[dict[str, Any], ...]:
        if self.store.get_review(decision_id) is None:
            raise ReviewError("Review does not exist.")
        return self.store.list_review_events(decision_id)

    def notifications(
        self,
        analyst_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> tuple[dict[str, Any], ...]:
        return self.store.list_notifications(
            analyst_id, limit=limit, offset=offset
        )

    def notifications_page(
        self,
        analyst_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int, int]:
        return self.store.list_notifications_page(
            analyst_id, limit=limit, offset=offset
        )

    def mark_notification_read(
        self, notification_id: str, analyst_id: str, *, now: datetime | None = None
    ) -> bool:
        return self.store.mark_notification_read(
            notification_id, analyst_id, _stamp(_utc(now))
        )

    def process_time_events(
        self,
        *,
        now: datetime | None = None,
        reviews: tuple[dict[str, Any], ...] | list[dict[str, Any]] | None = None,
        records_by_id: Mapping[str, DecisionAuditRecord] | None = None,
        feedback_rows_by_decision: Mapping[str, tuple[Any, ...]] | None = None,
        correction_decision_ids: set[str] | None = None,
        max_notice_hours: int | None = None,
    ) -> tuple[dict[str, Any], ...]:
        now = _utc(now)
        current_reviews = (
            list(self.store.list_reviews()) if reviews is None else list(reviews)
        )
        if not current_reviews:
            return ()

        needs_write = False
        manager_ids_cache: set[str] | None = None
        candidate_dedupe_keys: list[str] = []

        def _get_manager_ids() -> set[str]:
            nonlocal manager_ids_cache
            if manager_ids_cache is None:
                manager_ids_cache = {
                    item["analyst_id"]
                    for item in self.store.list_analysts()
                    if item["role"] in {"review_manager", "admin"}
                }
            return manager_ids_cache

        def _review_contact_keys(review: dict[str, Any], dedupe_key: str) -> list[str]:
            recipients = set(_get_manager_ids())
            if review.get("assigned_analyst_id"):
                recipients.add(review["assigned_analyst_id"])
            return [f"{dedupe_key}:{recipient_id}" for recipient_id in recipients]

        resolved_candidates = [
            review
            for review in current_reviews
            if review["required"] and review["status"] == ReviewState.RESOLVED.value
        ]
        if resolved_candidates:
            if correction_decision_ids is None:
                if feedback_rows_by_decision is not None:
                    correction_decision_ids = {
                        dec_id
                        for dec_id, fb_rows in feedback_rows_by_decision.items()
                        if any(
                            row["supersedes_feedback_id"] is not None
                            for row in fb_rows
                        )
                    }
                else:
                    correction_decision_ids = self.store.list_correction_decision_ids()
            for review in resolved_candidates:
                did = review["decision_id"]
                if did not in correction_decision_ids:
                    continue
                pre_decision = (
                    records_by_id.get(did) if records_by_id is not None else None
                )
                pre_rows = (
                    feedback_rows_by_decision.get(did)
                    if feedback_rows_by_decision is not None
                    else None
                )
                if self._reopen_plan(
                    review, decision=pre_decision, feedback_rows=pre_rows
                ) is not None:
                    needs_write = True
                    break

        resolved_max_notice: int | None = max_notice_hours
        if not needs_write:
            for review in current_reviews:
                if not review["required"] or review["status"] in {
                    ReviewState.NOT_REQUIRED.value,
                    ReviewState.RESOLVED.value,
                }:
                    continue
                due_at = _parse(review.get("due_at"))
                expires_at = _parse(review.get("expires_at"))
                if due_at and now >= due_at:
                    candidate_dedupe_keys.extend(
                        _review_contact_keys(
                            review,
                            f"review-overdue:{review['decision_id']}:{review.get('due_at')}",
                        )
                    )
                if expires_at and now >= expires_at:
                    if review["status"] != ReviewState.EXPIRED.value:
                        needs_write = True
                        break
                    candidate_dedupe_keys.extend(
                        _review_contact_keys(
                            review,
                            f"review-expired:{review['decision_id']}:{review.get('expires_at')}:notification",
                        )
                    )
                elif expires_at:
                    did = review["decision_id"]
                    remaining = expires_at - now
                    if records_by_id is not None and did in records_by_id:
                        notice_hours = self._sla_for_record(records_by_id[did])[2]
                        if remaining <= timedelta(hours=notice_hours):
                            candidate_dedupe_keys.extend(
                                _review_contact_keys(
                                    review,
                                    f"review-expiring:{did}:{review.get('expires_at')}",
                                )
                            )
                    else:
                        upper_bound = self.expiring_notice_hours
                        if remaining > timedelta(hours=upper_bound):
                            if resolved_max_notice is None:
                                db_max = self.store.max_policy_expiring_notice_hours()
                                resolved_max_notice = db_max if db_max is not None else 0
                            upper_bound = max(upper_bound, resolved_max_notice)
                        if remaining <= timedelta(hours=upper_bound):
                            notice_hours = self._sla_for_decision(did)[2]
                            if remaining <= timedelta(hours=notice_hours):
                                candidate_dedupe_keys.extend(
                                    _review_contact_keys(
                                        review,
                                        f"review-expiring:{did}:{review.get('expires_at')}",
                                    )
                                )

        if not needs_write and candidate_dedupe_keys:
            existing_keys = self.store.existing_notification_dedupe_keys(
                candidate_dedupe_keys
            )
            if any(key not in existing_keys for key in candidate_dedupe_keys):
                needs_write = True

        if not needs_write:
            return tuple(current_reviews)

        with self.store.transaction():
            fresh_reviews = list(self.store.list_reviews())
            # Reload manager/admin IDs once inside the write lock (F-13, F-8D4-01).
            sweep_manager_ids: set[str] | None = None
            def _sweep_managers() -> set[str]:
                nonlocal sweep_manager_ids
                if sweep_manager_ids is None:
                    sweep_manager_ids = {
                        item["analyst_id"]
                        for item in self.store.list_analysts()
                        if item["role"] in {"review_manager", "admin"}
                    }
                return sweep_manager_ids

            for review in fresh_reviews:
                did = review["decision_id"]
                pre_decision = (
                    records_by_id.get(did) if records_by_id is not None else None
                )
                if review["required"] and review["status"] == ReviewState.RESOLVED.value:
                    # Never reuse pre-lock feedback rows inside BEGIN IMMEDIATE (F-8D4-01).
                    self._reconcile_reopened_review(
                        review,
                        now=now,
                        decision=pre_decision,
                        feedback_rows=None,
                        manager_ids=_sweep_managers(),
                    )
                if not review["required"] or review["status"] in {
                    ReviewState.NOT_REQUIRED.value,
                    ReviewState.RESOLVED.value,
                }:
                    continue
                due_at = _parse(review.get("due_at"))
                expires_at = _parse(review.get("expires_at"))
                if due_at and now >= due_at:
                    self._notify_review_contacts(
                        review,
                        event="review_overdue",
                        dedupe_key=f"review-overdue:{did}:{review.get('due_at')}",
                        payload={
                            "investigation_id": review["investigation_id"],
                            "due_at": review["due_at"],
                        },
                        now=now,
                        manager_ids=_sweep_managers(),
                    )
                if expires_at and now >= expires_at:
                    if review["status"] != ReviewState.EXPIRED.value:
                        self._transition(
                            review,
                            ReviewState.EXPIRED,
                            actor_id=None,
                            event_type="review_expired",
                            idempotency_key=f"review-expired:{did}:{review.get('expires_at')}",
                            payload={"expires_at": review["expires_at"]},
                            now=now,
                        )
                    self._notify_review_contacts(
                        review,
                        event="review_expired",
                        dedupe_key=f"review-expired:{did}:{review.get('expires_at')}:notification",
                        payload={
                            "investigation_id": review["investigation_id"],
                            "expires_at": review["expires_at"],
                        },
                        now=now,
                        manager_ids=_sweep_managers(),
                    )
                else:
                    expiring_notice_hours = (
                        self._sla_for_record(pre_decision)[2]
                        if pre_decision is not None
                        else self._sla_for_decision(did)[2]
                    )
                    if (
                        expires_at
                        and expires_at - now <= timedelta(hours=expiring_notice_hours)
                    ):
                        self._notify_review_contacts(
                            review,
                            event="review_expiring",
                            dedupe_key=f"review-expiring:{did}:{review.get('expires_at')}",
                            payload={
                                "investigation_id": review["investigation_id"],
                                "expires_at": review["expires_at"],
                            },
                            now=now,
                            manager_ids=_sweep_managers(),
                        )
            return tuple(fresh_reviews)

    def _reopen_plan(
        self,
        review: dict[str, Any],
        *,
        decision: DecisionAuditRecord | None = None,
        feedback_rows: tuple[Any, ...] | None = None,
    ) -> tuple[DecisionAuditRecord, dict[str, Any], Any, str] | None:
        decision_id = review["decision_id"]
        if decision is None:
            decision = self.store.get_decision(decision_id)
        if decision is None:
            return None
        if feedback_rows is None:
            feedback_rows = self.store.feedback_rows(decision_id)
        if not feedback_rows:
            return None
        projection = FeedbackService(self.store).project_challenge_resolutions(
            decision_id,
            decision=decision,
            rows=feedback_rows,
        )
        if not (
            projection["reopened_challenge_ids"]
            and projection["blocking_challenge_ids"]
        ):
            return None

        index_by_id = {row["feedback_id"]: idx for idx, row in enumerate(feedback_rows)}
        superseded_ids = {
            row["supersedes_feedback_id"]
            for row in feedback_rows
            if row["supersedes_feedback_id"] is not None
        }
        reopening_rows = [
            row
            for row in feedback_rows
            if row["feedback_id"] not in superseded_ids
            and row["supersedes_feedback_id"] is not None
        ]
        if not reopening_rows:
            return None
        trigger_row = reopening_rows[-1]
        latest_feedback_id = trigger_row["feedback_id"]
        trigger_idx = index_by_id[latest_feedback_id]

        review_fb_id = review.get("feedback_id")
        if (
            review_fb_id is not None
            and review_fb_id in index_by_id
            and trigger_idx <= index_by_id[review_fb_id]
        ):
            return None
        return decision, projection, trigger_row, latest_feedback_id

    def _reconcile_reopened_review(
        self,
        review: dict[str, Any],
        *,
        now: datetime,
        decision: DecisionAuditRecord | None = None,
        feedback_rows: tuple[Any, ...] | None = None,
        manager_ids: set[str] | None = None,
    ) -> bool:
        decision_id = review["decision_id"]
        plan = self._reopen_plan(
            review, decision=decision, feedback_rows=feedback_rows
        )
        if plan is None:
            return False
        resolved_decision, projection, trigger_row, latest_feedback_id = plan
        review_fb_id = review.get("feedback_id")

        latest_event = AnalystFeedbackEvent.from_dict(
            json.loads(trigger_row["event_json"])
        )

        assigned_id = review.get("assigned_analyst_id")
        assignee = (
            self.store.get_analyst(assigned_id)
            if isinstance(assigned_id, str) and assigned_id
            else None
        )
        if (
            assignee is not None
            and assignee["enabled"]
            and assignee["role"] in {"reviewer", "review_manager", "admin"}
        ):
            target_state = ReviewState.ASSIGNED
            review["assigned_at"] = _stamp(now)
        else:
            target_state = ReviewState.PENDING
            review["assigned_analyst_id"] = None
            review["assigned_by"] = None
            review["assigned_at"] = None

        review["reviewer_id"] = None
        review["review_started_at"] = None
        review["resolved_at"] = None
        review["feedback_id"] = latest_feedback_id
        due_hours, expiry_hours, _ = self._sla_for_record(resolved_decision)
        review["due_at"] = _stamp(now + timedelta(hours=due_hours))
        review["expires_at"] = _stamp(now + timedelta(hours=expiry_hours))
        reasons = list(review.get("reasons", []))
        reasons.append("reopened_material_challenges")
        review["reasons"] = list(dict.fromkeys(str(item) for item in reasons if item))
        self._apply_projection_summary(review, projection)

        self._transition(
            review,
            target_state,
            actor_id=latest_event.analyst_id,
            event_type="review_reopened",
            idempotency_key=f"review-reopened:{decision_id}:{latest_feedback_id}",
            payload={
                "superseded_feedback_id": review_fb_id,
                "reopened_by_feedback_id": latest_feedback_id,
                "reopened_challenge_ids": projection["reopened_challenge_ids"],
                "blocking_challenge_ids": projection["blocking_challenge_ids"],
            },
            now=now,
        )
        self._notify_review_contacts(
            review,
            event="review_reopened",
            dedupe_key=(
                f"review-reopened:{decision_id}:{latest_feedback_id}:notification"
            ),
            payload={
                "investigation_id": review["investigation_id"],
                "reopened_by_feedback_id": latest_feedback_id,
                "reopened_challenge_ids": projection["reopened_challenge_ids"],
            },
            now=now,
            manager_ids=manager_ids,
        )
        return True

    def _required_review(self, decision_id: str) -> dict[str, Any]:
        review = self.store.get_review(decision_id)
        if review is None:
            raise ReviewError("Review does not exist.")
        if not review["required"]:
            raise ReviewError("This investigation does not require human review.")
        return review

    @staticmethod
    def _apply_projection_summary(
        review: dict[str, Any], projection: dict[str, Any]
    ) -> None:
        review["challenge_resolutions"] = projection["challenges"]
        review["unresolved_material_challenge_ids"] = projection[
            "unresolved_material_challenge_ids"
        ]
        review["blocking_challenge_ids"] = projection["blocking_challenge_ids"]
        review["reopened_challenge_ids"] = projection["reopened_challenge_ids"]
        review["has_unresolved_material_challenges"] = projection[
            "has_unresolved_material_challenges"
        ]

    def _with_challenge_projection(
        self,
        review: dict[str, Any],
        *,
        decision: DecisionAuditRecord | None = None,
        feedback_rows: tuple[Any, ...] | None = None,
    ) -> dict[str, Any]:
        enriched = dict(review)
        resolved_decision = (
            self.store.get_decision(review["decision_id"])
            if decision is None
            else decision
        )
        if resolved_decision is None:
            return enriched
        projection = FeedbackService(self.store).project_challenge_resolutions(
            review["decision_id"],
            decision=resolved_decision,
            rows=feedback_rows,
        )
        self._apply_projection_summary(enriched, projection)
        return enriched

    def _replay(
        self,
        key: str,
        actor_id: str,
        *,
        expected_payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        event = self.store.find_review_event(key)
        if event is None:
            return None
        if event["actor_id"] != actor_id:
            raise ReviewAuthorizationError("Idempotency key belongs to another analyst.")
        if any(event["payload"].get(key) != value for key, value in expected_payload.items()):
            raise ReviewError("Idempotency key was reused for different review content.")
        return event

    def _transition(
        self,
        review: dict[str, Any],
        target: ReviewState,
        *,
        actor_id: str | None,
        event_type: str,
        idempotency_key: str,
        payload: dict[str, Any],
        now: datetime,
    ) -> None:
        source = ReviewState(review["status"])
        if target not in _TRANSITIONS[source]:
            raise ReviewError(f"Invalid review transition {source.value} -> {target.value}.")
        review["status"] = target.value
        review["updated_at"] = _stamp(now)
        review["version"] += 1
        self._append_event(
            review, actor_id=actor_id, event_type=event_type,
            from_state=source.value, to_state=target.value,
            idempotency_key=idempotency_key, payload=payload, now=now,
        )
        self.store.update_review(review["decision_id"], review)

    def _append_event(
        self,
        review: dict[str, Any],
        *,
        actor_id: str | None,
        event_type: str,
        from_state: str | None,
        to_state: str,
        idempotency_key: str,
        payload: dict[str, Any],
        now: datetime,
    ) -> None:
        event = {
            "event_id": str(uuid4()),
            "decision_id": review["decision_id"],
            "idempotency_key": idempotency_key,
            "actor_id": actor_id,
            "event": event_type,
            "from_state": from_state,
            "to_state": to_state,
            "payload": payload,
            "created_at": _stamp(now),
        }
        if not self.store.append_review_event(event):
            existing = self.store.find_review_event(idempotency_key)
            if (
                existing is None
                or existing["actor_id"] != actor_id
                or existing["event"] != event_type
                or existing["payload"] != payload
            ):
                raise ReviewError("Review event could not be persisted idempotently.")

    def _notify(
        self,
        *,
        recipient_id: str,
        decision_id: str,
        event: str,
        dedupe_key: str,
        payload: dict[str, Any],
        now: datetime,
    ) -> None:
        notification = {
            "notification_id": str(uuid4()),
            "dedupe_key": dedupe_key,
            "recipient_id": recipient_id,
            "decision_id": decision_id,
            "event": event,
            "payload": payload,
            "created_at": _stamp(now),
            "delivery_status": "delivered",
            "delivery_error": None,
        }
        self.store.add_notification(notification)

    def _notify_review_contacts(
        self,
        review: dict[str, Any],
        *,
        event: str,
        dedupe_key: str,
        payload: dict[str, Any],
        now: datetime,
        manager_ids: set[str] | None = None,
    ) -> None:
        recipients = set()
        if review["assigned_analyst_id"]:
            recipients.add(review["assigned_analyst_id"])
        if manager_ids is not None:
            recipients.update(manager_ids)
        else:
            recipients.update(
                item["analyst_id"] for item in self.store.list_analysts()
                if item["role"] in {"review_manager", "admin"}
            )
        for recipient_id in recipients:
            self._notify(
                recipient_id=recipient_id,
                decision_id=review["decision_id"],
                event=event,
                dedupe_key=f"{dedupe_key}:{recipient_id}",
                payload=payload,
                now=now,
            )


def _require_role(actor: Mapping[str, Any], allowed: set[str]) -> None:
    if actor.get("role") not in allowed:
        raise ReviewAuthorizationError("This role is not permitted to perform the review action.")


def _utc(value: datetime | None) -> datetime:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Review timestamps must include a timezone.")
    return value.astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse(value: str | None) -> datetime | None:
    return None if value is None else datetime.fromisoformat(value.replace("Z", "+00:00"))
