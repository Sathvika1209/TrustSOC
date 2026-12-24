"""Administrative services, password helpers, and tenant-scoped governance for TrustSOC."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import hmac
import secrets
from typing import Any
from uuid import uuid4

from feedback.store import FeedbackStore, _UNSET
from policy.conflicts import ConflictReport, detect_policy_conflicts
from policy.loader import (
    PolicyAmbiguityError,
    PolicyIntegrityError,
    PolicyNotFoundError,
)
from policy.models import (
    DEFAULT_ORG_ID,
    SCHEMA_VERSION,
    OrganizationPolicy,
    PolicyStatus,
    format_utc_timestamp,
    is_valid_identifier,
    parse_aware_datetime,
)
from policy.validation import (
    ValidationReport,
    require_valid_policy,
    validate_policy_payload,
)


PERMITTED_PROVISION_ROLES = frozenset({"reviewer", "review_manager", "admin"})
_ALLOWED_ORG_CREATION_STATUSES = frozenset({"active", "suspended"})
_ALLOWED_ORG_LIFECYCLE_STATUSES = frozenset({"active", "suspended"})
_ALL_ORG_STATUSES = frozenset({"active", "suspended", "archived"})
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_MIN_PASSWORD_LENGTH = 8
_DUMMY_SCRYPT_SALT = b"trustsoc-auth-timing-pad"
_ALLOWED_BOOTSTRAP_ROLES = frozenset({"reviewer", "review_manager", "admin"})


class AdminAuthorizationError(PermissionError):
    """Raised when an actor lacks administrative or cross-tenant permission."""


class AdminNotFoundError(LookupError):
    """Raised when a target organization, analyst, or policy version does not exist."""


class AdminConflictError(ValueError):
    """Raised when an operation conflicts with immutable history or resource state."""


class AdminValidationError(ValueError):
    """Raised when an administrative input or policy payload fails validation."""

    def __init__(self, message: str, *, detail: Any = None):
        super().__init__(message)
        self.detail = detail if detail is not None else message


def hash_password(password: str) -> tuple[str, str]:
    """Generate a random 16-byte salt and scrypt hash hex tuple."""
    if not isinstance(password, str) or len(password) < _MIN_PASSWORD_LENGTH:
        raise AdminValidationError(
            f"Password must be at least {_MIN_PASSWORD_LENGTH} characters."
        )
    salt = secrets.token_bytes(16)
    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
    ).hex()
    return salt.hex(), password_hash


def _consume_scrypt_work(password: Any) -> None:
    raw = password.encode("utf-8", errors="ignore") if isinstance(password, str) else b""
    hashlib.scrypt(
        raw,
        salt=_DUMMY_SCRYPT_SALT,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
    )


def verify_password(
    password: str,
    password_salt_hex: str,
    password_hash_hex: str,
) -> bool:
    """Verify a password against stored scrypt credentials using constant-time compare."""
    if not isinstance(password, str) or not password:
        _consume_scrypt_work("")
        return False
    try:
        salt = bytes.fromhex(password_salt_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
        ).hex()
    except (TypeError, ValueError, UnicodeError):
        _consume_scrypt_work(password)
        return False
    return hmac.compare_digest(derived, password_hash_hex)


def authenticate_analyst_credentials(
    store: FeedbackStore,
    username: str,
    password: str,
    *,
    organization_id: str | None = None,
) -> dict[str, Any] | None:
    """Authenticate credentials against an explicit organization directory."""
    if not isinstance(username, str) or not username:
        _consume_scrypt_work(password)
        return None
    org_id = DEFAULT_ORG_ID if organization_id is None else organization_id
    if (
        not isinstance(org_id, str)
        or org_id.strip() != org_id
        or not is_valid_identifier(org_id)
    ):
        _consume_scrypt_work(password)
        return None
    analyst = store.get_analyst_for_org(org_id, username)
    if analyst is None or not analyst["enabled"]:
        _consume_scrypt_work(password)
        return None
    if not verify_password(
        password, analyst["password_salt"], analyst["password_hash"]
    ):
        return None
    return {
        "analyst_id": analyst["analyst_id"],
        "role": analyst["role"],
        "organization_id": analyst["organization_id"],
    }


def bootstrap_default_org_analysts(
    store: FeedbackStore,
    analyst_config: Mapping[str, Mapping[str, Any]],
) -> None:
    """Provision missing environment-configured default-org analysts without overwriting existing accounts."""
    if not isinstance(analyst_config, Mapping):
        raise ValueError("Analyst configuration must be a mapping.")
    validated: list[tuple[str, Mapping[str, Any]]] = []
    for analyst_id, entry in analyst_config.items():
        if (
            not isinstance(analyst_id, str)
            or not analyst_id.strip()
            or not isinstance(entry, Mapping)
            or not isinstance(entry.get("password"), str)
            or len(entry["password"]) < _MIN_PASSWORD_LENGTH
            or entry.get("role") not in _ALLOWED_BOOTSTRAP_ROLES
        ):
            raise ValueError(
                f"Each analyst needs an ID, password (>= {_MIN_PASSWORD_LENGTH} characters), "
                "and reviewer/review_manager/admin role."
            )
        validated.append((analyst_id, entry))

    if not validated:
        return

    # Skip memory-hard scrypt hashing for analysts that already exist in SQLite
    # so restarts do not perform wasted password derivation or overwrite accounts.
    missing = [
        (analyst_id, entry)
        for analyst_id, entry in validated
        if store.get_analyst_for_org(DEFAULT_ORG_ID, analyst_id) is None
    ]
    if not missing:
        return

    # Compute scrypt hashes outside the write transaction to avoid holding a
    # SQLite write lock during CPU/memory-intensive derivation.
    entries: list[tuple[str, str, str, str]] = []
    for analyst_id, entry in missing:
        salt = secrets.token_bytes(16)
        password_hash = hashlib.scrypt(
            entry["password"].encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
        ).hex()
        entries.append((analyst_id, str(entry["role"]), salt.hex(), password_hash))

    now_stamp = _utc_now_iso()
    with store.transaction():
        for analyst_id, role, salt_hex, password_hash in entries:
            if store.get_analyst_for_org(DEFAULT_ORG_ID, analyst_id) is None:
                store.create_analyst_for_org(
                    DEFAULT_ORG_ID,
                    analyst_id,
                    role,
                    salt_hex,
                    password_hash,
                    now_stamp,
                    enabled=True,
                )


def sanitize_analyst_record(row: Mapping[str, Any]) -> dict[str, Any]:
    """Return a safe public representation of an analyst without credential material."""
    return {
        "organization_id": row["organization_id"],
        "analyst_id": row["analyst_id"],
        "role": row["role"],
        "enabled": bool(row["enabled"]),
        "display_name": row.get("display_name"),
        "created_at": row["created_at"],
        "updated_at": row.get("updated_at") or row["created_at"],
    }


def _require_identifier(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or value.strip() != value
        or not is_valid_identifier(value)
    ):
        raise AdminValidationError(
            f"{field_name} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$."
        )
    return value


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AdminService:
    """Organization, analyst, policy, and administrative audit service."""

    def __init__(self, store: FeedbackStore):
        if not isinstance(store, FeedbackStore):
            raise TypeError("store must be a FeedbackStore instance.")
        self.store = store

    def _authorize(
        self,
        actor: Mapping[str, Any],
        *,
        target_organization_id: str | None = None,
        platform_only: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(actor, Mapping):
            raise AdminAuthorizationError("Authenticated administrator identity required.")
        actor_id = actor.get("analyst_id")
        actor_org_id = actor.get("organization_id", DEFAULT_ORG_ID)
        if not isinstance(actor_id, str) or not actor_id:
            raise AdminAuthorizationError("Authenticated administrator identity required.")
        if (
            not isinstance(actor_org_id, str)
            or actor_org_id.strip() != actor_org_id
            or not is_valid_identifier(actor_org_id)
        ):
            raise AdminAuthorizationError("Invalid administrator organization scope.")

        db_actor = self.store.get_analyst_for_org(actor_org_id, actor_id)
        if db_actor is None or not db_actor["enabled"]:
            raise AdminAuthorizationError("Administrator account is missing or disabled.")
        if db_actor["role"] != "admin":
            raise AdminAuthorizationError(
                "Administrative privileges ('admin' role) are required."
            )

        if platform_only and actor_org_id != DEFAULT_ORG_ID:
            raise AdminAuthorizationError(
                "Platform administrator privileges are required for this operation."
            )

        if target_organization_id is not None:
            target_org = _require_identifier(target_organization_id, "organization_id")
            if actor_org_id != DEFAULT_ORG_ID and actor_org_id != target_org:
                raise AdminAuthorizationError(
                    f"Administrator in organization {actor_org_id!r} is not "
                    f"authorized to access organization {target_org!r}."
                )
        return db_actor

    def _require_organization(self, organization_id: str) -> dict[str, Any]:
        org_id = _require_identifier(organization_id, "organization_id")
        org = self.store.get_organization(org_id)
        if org is None:
            raise AdminNotFoundError(f"Organization {org_id!r} does not exist.")
        return org

    def _require_modifiable_organization(self, organization_id: str) -> dict[str, Any]:
        org = self._require_organization(organization_id)
        if org["status"] == "archived":
            raise AdminConflictError(
                f"Archived organization {org['organization_id']!r} cannot be modified."
            )
        return org

    # ------------------------------------------------------------------
    # Organization administration
    # ------------------------------------------------------------------

    def create_organization(
        self,
        actor: Mapping[str, Any],
        *,
        organization_id: str,
        name: str,
        status: str = "active",
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, platform_only=True)
        org_id = _require_identifier(organization_id, "organization_id")
        if not isinstance(name, str) or not name.strip():
            raise AdminValidationError("organization name must be a non-empty string.")
        if status not in _ALLOWED_ORG_CREATION_STATUSES:
            raise AdminValidationError(
                f"Organization creation status must be one of {sorted(_ALLOWED_ORG_CREATION_STATUSES)}."
            )
        now_stamp = _utc_now_iso()
        with self.store.transaction():
            if self.store.get_organization(org_id) is not None:
                raise AdminConflictError(f"Organization {org_id!r} already exists.")
            created = self.store.create_organization(
                org_id,
                name=name.strip(),
                status=status,
                created_at=now_stamp,
                updated_at=now_stamp,
            )
            self.store.append_admin_audit_event(
                organization_id=org_id,
                event_id=str(uuid4()),
                actor_organization_id=auth_actor["organization_id"],
                actor_id=auth_actor["analyst_id"],
                actor_role=auth_actor["role"],
                action="organization.created",
                resource_type="organization",
                resource_id=org_id,
                details={"name": created["name"], "status": created["status"]},
                created_at=now_stamp,
            )
        return created

    def list_organizations(
        self,
        actor: Mapping[str, Any],
        *,
        status: str | None = None,
    ) -> tuple[dict[str, Any], ...]:
        self._authorize(actor, platform_only=True)
        if status is not None and status not in _ALL_ORG_STATUSES:
            raise AdminValidationError(
                f"status must be one of {sorted(_ALL_ORG_STATUSES)}."
            )
        return self.store.list_organizations(status=status)

    def get_organization(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
    ) -> dict[str, Any]:
        self._authorize(actor, target_organization_id=organization_id)
        return self._require_organization(organization_id)

    def set_organization_status(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        target_status: str,
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, platform_only=True)
        org = self._require_organization(organization_id)
        org_id = org["organization_id"]
        if target_status not in _ALLOWED_ORG_LIFECYCLE_STATUSES:
            raise AdminValidationError(
                f"target_status must be one of {sorted(_ALLOWED_ORG_LIFECYCLE_STATUSES)}."
            )
        if org_id == DEFAULT_ORG_ID and target_status != "active":
            raise AdminConflictError(
                "The default platform organization cannot be suspended."
            )
        if org["status"] == "archived":
            raise AdminConflictError(
                f"Archived organization {org_id!r} cannot change lifecycle status."
            )
        if org["status"] == target_status:
            return org

        now_stamp = _utc_now_iso()
        action = (
            "organization.activated"
            if target_status == "active"
            else "organization.suspended"
        )
        with self.store.transaction():
            updated = self.store.update_organization(
                org_id, status=target_status, updated_at=now_stamp
            )
            self.store.append_admin_audit_event(
                organization_id=org_id,
                event_id=str(uuid4()),
                actor_organization_id=auth_actor["organization_id"],
                actor_id=auth_actor["analyst_id"],
                actor_role=auth_actor["role"],
                action=action,
                resource_type="organization",
                resource_id=org_id,
                details={
                    "previous_status": org["status"],
                    "new_status": target_status,
                },
                created_at=now_stamp,
            )
        return updated

    # ------------------------------------------------------------------
    # Organization-scoped analyst administration
    # ------------------------------------------------------------------

    def list_analysts(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        *,
        include_disabled: bool = True,
    ) -> tuple[dict[str, Any], ...]:
        self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        rows = self.store.list_analysts_for_org(
            org["organization_id"], include_disabled=include_disabled
        )
        return tuple(sanitize_analyst_record(row) for row in rows)

    def get_analyst(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        analyst_id: str,
    ) -> dict[str, Any]:
        self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        clean_analyst_id = _require_identifier(analyst_id, "analyst_id")
        row = self.store.get_analyst_for_org(org["organization_id"], clean_analyst_id)
        if row is None:
            raise AdminNotFoundError(
                f"Analyst {clean_analyst_id!r} does not exist in organization "
                f"{org['organization_id']!r}."
            )
        return sanitize_analyst_record(row)

    def provision_analyst(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        *,
        analyst_id: str,
        role: str,
        password: str,
        display_name: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, target_organization_id=organization_id)
        org = self._require_modifiable_organization(organization_id)
        org_id = org["organization_id"]
        clean_analyst_id = _require_identifier(analyst_id, "analyst_id")
        if role not in PERMITTED_PROVISION_ROLES:
            raise AdminValidationError(
                f"role must be one of {sorted(PERMITTED_PROVISION_ROLES)}."
            )
        if not isinstance(enabled, bool):
            raise AdminValidationError("enabled must be a boolean.")
        if display_name is not None and not isinstance(display_name, str):
            raise AdminValidationError("display_name must be a string when provided.")
        salt_hex, hash_hex = hash_password(password)
        now_stamp = _utc_now_iso()
        with self.store.transaction():
            if self.store.get_analyst_for_org(org_id, clean_analyst_id) is not None:
                raise AdminConflictError(
                    f"Analyst {clean_analyst_id!r} already exists in organization {org_id!r}."
                )
            created = self.store.create_analyst_for_org(
                org_id,
                clean_analyst_id,
                role,
                salt_hex,
                hash_hex,
                now_stamp,
                display_name=display_name,
                enabled=enabled,
            )
            self.store.append_admin_audit_event(
                organization_id=org_id,
                event_id=str(uuid4()),
                actor_organization_id=auth_actor["organization_id"],
                actor_id=auth_actor["analyst_id"],
                actor_role=auth_actor["role"],
                action="analyst.provisioned",
                resource_type="analyst",
                resource_id=clean_analyst_id,
                details={
                    "role": created["role"],
                    "enabled": bool(created["enabled"]),
                    "display_name": created.get("display_name"),
                },
                created_at=now_stamp,
            )
        return sanitize_analyst_record(created)

    def update_analyst(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        analyst_id: str,
        *,
        display_name: Any = _UNSET,
        password: str | None = None,
        enabled: bool | None = None,
        role: str | None = None,
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, target_organization_id=organization_id)
        org = self._require_modifiable_organization(organization_id)
        org_id = org["organization_id"]
        clean_analyst_id = _require_identifier(analyst_id, "analyst_id")
        existing = self.store.get_analyst_for_org(org_id, clean_analyst_id)
        if existing is None:
            raise AdminNotFoundError(
                f"Analyst {clean_analyst_id!r} does not exist in organization {org_id!r}."
            )

        if role is not None and role != existing["role"]:
            raise AdminAuthorizationError(
                "Analyst roles cannot be modified or elevated through analyst update requests."
            )
        if (
            enabled is False
            and clean_analyst_id == auth_actor["analyst_id"]
            and org_id == auth_actor["organization_id"]
        ):
            raise AdminConflictError(
                "Administrators cannot deactivate their own active account."
            )
        if display_name is not _UNSET and display_name is not None and not isinstance(display_name, str):
            raise AdminValidationError("display_name must be a string or null.")
        if enabled is not None and not isinstance(enabled, bool):
            raise AdminValidationError("enabled must be a boolean.")
        if (
            display_name is _UNSET
            and password is None
            and enabled is None
        ):
            raise AdminValidationError(
                "Provide at least one permitted analyst attribute to update."
            )

        salt_hex: str | None = None
        hash_hex: str | None = None
        changed_fields: list[str] = []
        if display_name is not _UNSET:
            changed_fields.append("display_name")
        if password is not None:
            salt_hex, hash_hex = hash_password(password)
            changed_fields.append("password_rotated")
        if enabled is not None:
            changed_fields.append("enabled")

        now_stamp = _utc_now_iso()
        action = "analyst.updated"
        if changed_fields == ["enabled"]:
            action = "analyst.activated" if enabled else "analyst.deactivated"

        with self.store.transaction():
            updated = self.store.update_analyst_for_org(
                org_id,
                clean_analyst_id,
                display_name=display_name,
                password_salt=salt_hex,
                password_hash=hash_hex,
                enabled=enabled,
                updated_at=now_stamp,
            )
            assert updated is not None
            self.store.append_admin_audit_event(
                organization_id=org_id,
                event_id=str(uuid4()),
                actor_organization_id=auth_actor["organization_id"],
                actor_id=auth_actor["analyst_id"],
                actor_role=auth_actor["role"],
                action=action,
                resource_type="analyst",
                resource_id=clean_analyst_id,
                details={
                    "changed_fields": changed_fields,
                    "enabled": bool(updated["enabled"]),
                },
                created_at=now_stamp,
            )
        return sanitize_analyst_record(updated)

    # ------------------------------------------------------------------
    # Organization policy administration
    # ------------------------------------------------------------------

    def list_policies(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        *,
        status: str | None = None,
    ) -> tuple[dict[str, Any], ...]:
        self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        if status is not None:
            try:
                status_filter: PolicyStatus | None = PolicyStatus(status)
            except ValueError as error:
                raise AdminValidationError(
                    f"Unsupported policy status {status!r}."
                ) from error
        else:
            status_filter = None
        policies = self.store.list_policies_for_org(
            org["organization_id"], status=status_filter
        )
        return tuple(item.to_dict() for item in policies)

    def get_policy_version(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        version: int,
    ) -> dict[str, Any]:
        self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise AdminValidationError("version must be a positive integer.")
        policy = self.store.get_policy_version_for_org(org["organization_id"], version)
        if policy is None:
            raise AdminNotFoundError(
                f"Policy version {version} does not exist for organization "
                f"{org['organization_id']!r}."
            )
        return policy.to_dict()

    def get_effective_policy(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        *,
        effective_at: datetime | str | None = None,
    ) -> dict[str, Any]:
        self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        effective_dt = (
            None
            if effective_at is None
            else parse_aware_datetime(effective_at, "effective_at")
        )
        try:
            policy = self.store.get_effective_policy_for_org(
                org["organization_id"], effective_at=effective_dt
            )
        except PolicyNotFoundError as error:
            raise AdminNotFoundError(str(error)) from error
        except PolicyAmbiguityError as error:
            raise AdminConflictError(str(error)) from error
        except PolicyIntegrityError as error:
            raise AdminValidationError(str(error)) from error
        return policy.to_dict()

    def _prepare_policy_payload(
        self,
        auth_actor: Mapping[str, Any],
        organization_id: str,
        raw_payload: Mapping[str, Any],
        *,
        default_status: str = PolicyStatus.DRAFT.value,
        require_matching_hash: bool = False,
    ) -> tuple[OrganizationPolicy | None, ValidationReport, ConflictReport | None]:
        if not isinstance(raw_payload, Mapping):
            raise AdminValidationError("Policy payload must be a JSON object.")
        payload = dict(raw_payload)
        body_org = payload.get("organization_id")
        if body_org is not None and body_org != organization_id:
            if not isinstance(body_org, str):
                raise AdminValidationError("Policy payload organization_id must be a string.")
            if (
                auth_actor["organization_id"] != DEFAULT_ORG_ID
                and body_org != auth_actor["organization_id"]
            ):
                raise AdminAuthorizationError(
                    f"Policy payload organization_id {body_org!r} violates "
                    "tenant boundary."
                )
            raise AdminValidationError(
                f"Policy payload organization_id {body_org!r} does not match "
                f"target organization {organization_id!r}."
            )
        body_creator = payload.get("created_by")
        if body_creator is not None and body_creator != auth_actor["analyst_id"]:
            raise AdminValidationError(
                "Policy created_by cannot spoof another actor identity."
            )

        existing = self.store.list_policies_for_org(organization_id)
        next_version = max((item.version for item in existing), default=0) + 1
        now_stamp = _utc_now_iso()

        payload.setdefault("organization_id", organization_id)
        payload.setdefault("version", next_version)
        payload.setdefault("status", default_status)
        payload.setdefault("effective_from", now_stamp)
        # Creation timestamp is always server-assigned; client-supplied created_at cannot be trusted.
        payload["created_at"] = now_stamp
        payload["created_by"] = auth_actor["analyst_id"]
        payload.setdefault("schema_version", SCHEMA_VERSION)

        if "content_hash" in payload and payload["content_hash"]:
            require_matching_hash = True

        parsed, validation = validate_policy_payload(
            payload, require_content_hash=require_matching_hash
        )
        conflicts = detect_policy_conflicts(parsed) if parsed is not None else None
        return parsed, validation, conflicts

    def validate_policy_submission(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        raw_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        parsed, validation, conflicts = self._prepare_policy_payload(
            auth_actor, org["organization_id"], raw_payload
        )
        validation_dict = validation.to_dict()
        archived_forbidden = (
            parsed is not None and parsed.status is PolicyStatus.ARCHIVED
        )
        if archived_forbidden:
            validation_dict["errors"] = [
                *validation_dict["errors"],
                {
                    "code": "DIRECT_ARCHIVED_POLICY_FORBIDDEN",
                    "message": "New policy versions cannot be created directly in archived status.",
                    "field_path": "status",
                    "severity": "error",
                },
            ]
            validation_dict["valid"] = False
        conflict_dict = (
            conflicts.to_dict()
            if conflicts is not None
            else {"has_conflicts": False, "conflicts": [], "warnings": []}
        )
        is_valid = bool(
            validation_dict["valid"] and not conflict_dict["has_conflicts"]
        )
        return {
            "valid": is_valid,
            "validation": validation_dict,
            "conflicts": conflict_dict,
            "content_hash": parsed.content_hash if parsed is not None else None,
            "policy": parsed.to_dict() if is_valid and parsed is not None else None,
        }

    def create_policy_version(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        raw_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, target_organization_id=organization_id)
        org = self._require_modifiable_organization(organization_id)
        org_id = org["organization_id"]

        parsed, validation, conflicts = self._prepare_policy_payload(
            auth_actor,
            org_id,
            raw_payload,
            default_status=PolicyStatus.DRAFT.value,
        )
        if not validation.valid or parsed is None:
            raise AdminValidationError(
                "Policy failed invariant validation.",
                detail={
                    "code": "policy_validation_failed",
                    "validation": validation.to_dict(),
                    "conflicts": (
                        conflicts.to_dict()
                        if conflicts is not None
                        else {"has_conflicts": False, "conflicts": [], "warnings": []}
                    ),
                },
            )
        if conflicts is not None and conflicts.has_conflicts:
            raise AdminValidationError(
                "Policy configuration contains semantic conflicts.",
                detail={
                    "code": "policy_conflict",
                    "validation": validation.to_dict(),
                    "conflicts": conflicts.to_dict(),
                },
            )
        if parsed.status is PolicyStatus.ARCHIVED:
            raise AdminValidationError(
                "New policy versions cannot be created directly in archived status."
            )

        with self.store.transaction():
            if self.store.get_policy_version_for_org(org_id, parsed.version) is not None:
                raise AdminConflictError(
                    f"Policy version {parsed.version} already exists for "
                    f"organization {org_id!r}; updates must create a new version."
                )
            if parsed.status is PolicyStatus.ACTIVE:
                self._assert_activation_precedence(org_id, parsed)
            try:
                saved = self.store.save_policy_for_org(org_id, parsed)
            except ValueError as error:
                msg = str(error)
                if "already exists" in msg:
                    raise AdminConflictError(msg) from error
                raise AdminValidationError(msg) from error
            action = (
                "policy.published"
                if saved.status is PolicyStatus.ACTIVE
                else "policy.created"
            )
            self.store.append_admin_audit_event(
                organization_id=org_id,
                event_id=str(uuid4()),
                actor_organization_id=auth_actor["organization_id"],
                actor_id=auth_actor["analyst_id"],
                actor_role=auth_actor["role"],
                action=action,
                resource_type="policy",
                resource_id=saved.policy_id,
                resource_version=saved.version,
                details={
                    "status": saved.status.value,
                    "content_hash": saved.content_hash,
                    "effective_from": format_utc_timestamp(saved.effective_from),
                    "supersedes_policy_version": saved.supersedes_policy_version,
                },
                created_at=_utc_now_iso(),
            )
        return saved.to_dict()

    def _assert_activation_precedence(
        self, organization_id: str, candidate: OrganizationPolicy
    ) -> None:
        active_policies = self.store.list_policies_for_org(
            organization_id, status=PolicyStatus.ACTIVE
        )
        if not active_policies:
            return
        latest_effective = max(item.effective_from for item in active_policies)
        if candidate.effective_from < latest_effective:
            raise AdminConflictError(
                f"Active policy effective_from ({format_utc_timestamp(candidate.effective_from)}) "
                f"cannot predate existing active policy effective_from "
                f"({format_utc_timestamp(latest_effective)})."
            )
        if candidate.effective_from == latest_effective:
            prior_versions = {
                item.version
                for item in active_policies
                if item.effective_from == latest_effective
            }
            if (
                candidate.supersedes_policy_version is None
                or candidate.supersedes_policy_version not in prior_versions
            ):
                raise AdminConflictError(
                    "Publishing an active policy with the same effective_from "
                    "as an existing active policy requires supersedes_policy_version "
                    "referencing the active version being replaced."
                )

    def publish_policy_version(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        draft_version: int,
        *,
        effective_from: datetime | str | None = None,
    ) -> dict[str, Any]:
        auth_actor = self._authorize(actor, target_organization_id=organization_id)
        org = self._require_modifiable_organization(organization_id)
        org_id = org["organization_id"]
        if isinstance(draft_version, bool) or not isinstance(draft_version, int) or draft_version < 1:
            raise AdminValidationError("version must be a positive integer.")

        draft = self.store.get_policy_version_for_org(org_id, draft_version)
        if draft is None:
            raise AdminNotFoundError(
                f"Policy version {draft_version} does not exist for organization {org_id!r}."
            )
        if draft.status is not PolicyStatus.DRAFT:
            raise AdminConflictError(
                f"Only draft policy versions can be published (version {draft_version} is {draft.status.value!r})."
            )

        now_dt = datetime.now(timezone.utc)
        if effective_from is not None:
            try:
                effective_dt = parse_aware_datetime(effective_from, "effective_from")
            except (TypeError, ValueError) as error:
                raise AdminValidationError(str(error)) from error
        else:
            effective_dt = now_dt

        with self.store.transaction():
            existing_all = self.store.list_policies_for_org(org_id)
            next_version = max(item.version for item in existing_all) + 1
            active_policies = [
                item for item in existing_all if item.status is PolicyStatus.ACTIVE
            ]
            if active_policies:
                latest_active = max(
                    active_policies, key=lambda item: (item.effective_from, item.version)
                )
                supersedes_ver = latest_active.version
                if effective_dt < latest_active.effective_from:
                    raise AdminConflictError(
                        f"Published effective_from ({format_utc_timestamp(effective_dt)}) "
                        f"cannot predate currently active policy effective_from "
                        f"({format_utc_timestamp(latest_active.effective_from)})."
                    )
            else:
                supersedes_ver = draft.version

            published_candidate = replace(
                draft,
                version=next_version,
                status=PolicyStatus.ACTIVE,
                effective_from=effective_dt,
                created_at=now_dt,
                created_by=auth_actor["analyst_id"],
                supersedes_policy_version=supersedes_ver,
                content_hash="",
            ).with_computed_hash()
            validated = require_valid_policy(published_candidate)
            conflicts = detect_policy_conflicts(validated)
            if conflicts.has_conflicts:
                raise AdminValidationError(
                    "Policy configuration contains semantic conflicts.",
                    detail={
                        "code": "policy_conflict",
                        "conflicts": conflicts.to_dict(),
                    },
                )
            saved = self.store.save_policy_for_org(org_id, validated)
            self.store.append_admin_audit_event(
                organization_id=org_id,
                event_id=str(uuid4()),
                actor_organization_id=auth_actor["organization_id"],
                actor_id=auth_actor["analyst_id"],
                actor_role=auth_actor["role"],
                action="policy.published",
                resource_type="policy",
                resource_id=saved.policy_id,
                resource_version=saved.version,
                details={
                    "published_from_draft_version": draft.version,
                    "status": saved.status.value,
                    "content_hash": saved.content_hash,
                    "effective_from": format_utc_timestamp(saved.effective_from),
                    "supersedes_policy_version": saved.supersedes_policy_version,
                },
                created_at=format_utc_timestamp(saved.created_at),
            )
        return saved.to_dict()

    # ------------------------------------------------------------------
    # Administrative audit log
    # ------------------------------------------------------------------

    def list_admin_audit_events(
        self,
        actor: Mapping[str, Any],
        organization_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[tuple[dict[str, Any], ...], int]:
        self._authorize(actor, target_organization_id=organization_id)
        org = self._require_organization(organization_id)
        return self.store.list_admin_audit_events_for_org(
            org["organization_id"], limit=limit, offset=offset
        )
