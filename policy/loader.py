"""Centralized policy loading and decision-snapshot reconstruction boundary."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from policy.conflicts import PolicyConflictError, detect_policy_conflicts
from policy.models import (
    DEFAULT_ORG_ID,
    OrganizationPolicy,
    PolicyStatus,
    build_default_policy,
    is_valid_identifier,
    parse_aware_datetime,
)
from policy.validation import PolicyValidationError, require_valid_policy


class PolicyLoadError(ValueError):
    """Base error raised when an effective organization policy cannot be safely loaded."""


class PolicyNotFoundError(PolicyLoadError):
    """Raised when no effective active policy exists for an explicit organization."""


class PolicyAmbiguityError(PolicyLoadError):
    """Raised when multiple active policy versions compete without clear precedence."""


class PolicyIntegrityError(PolicyLoadError):
    """Raised when stored or embedded policy snapshots fail validation or hash checks."""


def _validate_policy_for_runtime(
    policy: OrganizationPolicy,
    organization_id: str,
) -> OrganizationPolicy:
    try:
        policy.assert_belongs_to_organization(organization_id)
        validated = require_valid_policy(policy)
        conflicts = detect_policy_conflicts(validated)
        if conflicts.has_conflicts:
            raise PolicyConflictError(conflicts.conflicts)
    except (
        PermissionError,
        PolicyValidationError,
        PolicyConflictError,
        TypeError,
        ValueError,
    ) as error:
        raise PolicyIntegrityError(
            f"Effective policy for organization {organization_id!r} failed validation: {error}"
        ) from error
    return validated


def resolve_effective_policy_from_versions(
    organization_id: str,
    policies: list[OrganizationPolicy] | tuple[OrganizationPolicy, ...],
    *,
    effective_at: datetime | None = None,
) -> OrganizationPolicy:
    """Resolve one unambiguous ACTIVE policy effective at `effective_at`."""
    effective_dt = (
        datetime.now(timezone.utc)
        if effective_at is None
        else parse_aware_datetime(effective_at, "effective_at")
    )
    active_candidates: list[OrganizationPolicy] = []
    for candidate in policies:
        validated = _validate_policy_for_runtime(candidate, organization_id)
        if (
            validated.status is PolicyStatus.ACTIVE
            and validated.effective_from <= effective_dt
        ):
            active_candidates.append(validated)

    if not active_candidates:
        raise PolicyNotFoundError(
            f"No active policy is effective for organization {organization_id!r} "
            f"at {effective_dt.isoformat()}."
        )

    latest_effective = max(item.effective_from for item in active_candidates)
    top_candidates = [
        item for item in active_candidates if item.effective_from == latest_effective
    ]
    if len(top_candidates) == 1:
        return top_candidates[0]

    ordered = sorted(top_candidates, key=lambda item: item.version)
    highest = ordered[-1]
    prior_versions = {item.version for item in ordered[:-1]}
    if (
        highest.supersedes_policy_version is None
        or highest.supersedes_policy_version not in prior_versions
    ):
        raise PolicyAmbiguityError(
            f"Multiple active policies for organization {organization_id!r} share "
            f"effective_from={latest_effective.isoformat()} without explicit "
            "supersedes_policy_version precedence."
        )
    return highest


def load_effective_policy(
    *,
    organization_id: str,
    database_path: str | Path | None = None,
    store: Any = None,
    effective_at: datetime | None = None,
) -> OrganizationPolicy:
    """Load, verify, and return the immutable effective OrganizationPolicy snapshot."""
    if (
        not isinstance(organization_id, str)
        or not organization_id
        or organization_id.strip() != organization_id
        or not is_valid_identifier(organization_id)
    ):
        raise PolicyLoadError(
            "Explicit valid organization_id is required to load an effective policy."
        )

    effective_dt = (
        datetime.now(timezone.utc)
        if effective_at is None
        else parse_aware_datetime(effective_at, "effective_at")
    )

    if store is None and database_path is None:
        if organization_id != DEFAULT_ORG_ID:
            raise PolicyNotFoundError(
                f"Cannot load policy for organization {organization_id!r} without a policy store."
            )
        return _validate_policy_for_runtime(
            build_default_policy(), DEFAULT_ORG_ID
        )

    if store is not None and database_path is not None:
        raise ValueError("Provide either store or database_path, not both.")

    opened_store = None
    try:
        active_store = store
        if active_store is None:
            from feedback.store import FeedbackStore

            opened_store = FeedbackStore(database_path)
            active_store = opened_store

        scoped_org_id = getattr(active_store, "organization_id", None)
        if isinstance(scoped_org_id, str) and not hasattr(
            active_store, "get_effective_policy_for_org"
        ):
            if scoped_org_id != organization_id:
                raise PolicyIntegrityError(
                    f"Scoped store belongs to organization {scoped_org_id!r}, "
                    f"not {organization_id!r}."
                )
            org_info = (
                active_store.get_organization()
                if hasattr(active_store, "get_organization")
                else None
            )
        else:
            org_info = (
                active_store.get_organization(organization_id)
                if hasattr(active_store, "get_organization")
                else None
            )
        if isinstance(org_info, Mapping) and org_info.get("status") != "active":
            raise PolicyLoadError(
                f"Organization {organization_id!r} has status "
                f"{org_info.get('status')!r} and cannot enforce new investigations."
            )

        if hasattr(active_store, "get_effective_policy_for_org"):
            policy = active_store.get_effective_policy_for_org(
                organization_id, effective_at=effective_dt
            )
        elif hasattr(active_store, "get_effective_policy"):
            policy = active_store.get_effective_policy(effective_dt)
        else:
            raise TypeError(
                "store must provide get_effective_policy_for_org or get_effective_policy."
            )
        return _validate_policy_for_runtime(policy, organization_id)
    finally:
        if opened_store is not None:
            opened_store.close()


def extract_policy_snapshot_from_decision_report(
    decision_report: Any,
) -> tuple[OrganizationPolicy | None, bool]:
    """Extract and validate an embedded decision policy snapshot if present.

    Returns (policy_or_none, has_explicit_policy). Legacy pre-5C decisions return
    (None, False). Tampered or invalid embedded policies raise PolicyIntegrityError.
    """
    metadata = getattr(decision_report, "metadata", None)
    if not isinstance(metadata, Mapping):
        return None, False
    decision_meta = metadata.get("decision")
    if not isinstance(decision_meta, Mapping):
        return None, False
    policy_meta = decision_meta.get("policy")
    if policy_meta is None:
        return None, False
    if not isinstance(policy_meta, Mapping):
        raise PolicyIntegrityError("Decision policy metadata must be a mapping.")
    snapshot = policy_meta.get("policy_snapshot")
    if not isinstance(snapshot, Mapping):
        raise PolicyIntegrityError(
            "Decision policy metadata is missing immutable policy_snapshot."
        )
    try:
        parsed = require_valid_policy(snapshot, require_content_hash=True)
    except PolicyValidationError as error:
        raise PolicyIntegrityError(
            f"Decision policy snapshot failed invariant validation: {error}"
        ) from error

    expected_org = policy_meta.get("organization_id")
    expected_id = policy_meta.get("policy_id")
    expected_version = policy_meta.get("policy_version")
    expected_hash = policy_meta.get("policy_content_hash")
    if (
        expected_org != parsed.organization_id
        or expected_id != parsed.policy_id
        or expected_version != parsed.version
        or expected_hash != parsed.content_hash
    ):
        raise PolicyIntegrityError(
            "Decision policy provenance does not match the embedded policy snapshot."
        )
    return _validate_policy_for_runtime(parsed, parsed.organization_id), True
