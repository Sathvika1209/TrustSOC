import { DEFAULT_ORGANIZATION_ID, isValidIdentifier } from "./api.js";

export const POLICY_SCHEMA_VERSION = 1;

export const PERMITTED_ANALYST_ROLES = Object.freeze([
  "reviewer",
  "review_manager",
  "admin",
]);

export const SUPPORTED_CONTEXT_CATEGORIES = Object.freeze([
  "network_flow",
  "endpoint_telemetry",
  "identity_telemetry",
  "asset_and_vulnerability_context",
  "security_event_context",
]);

export const ELIGIBLE_FACTUAL_EVIDENCE_KINDS = Object.freeze([
  "observed",
  "analyst_supplied",
]);

export const DEFAULT_HIGH_IMPACT_ACTIONS = Object.freeze([
  "block_network",
  "contain_host",
  "disable_account",
  "human_review_high_priority",
  "isolate_host",
]);

export const DEFAULT_MANDATORY_REVIEW_CONDITIONS = Object.freeze([
  "low_confidence",
  "insufficient_evidence",
  "unassessed_confidence",
  "unresolved_conflicts",
  "context_gaps",
  "high_or_critical_priority",
  "high_impact_action",
  "unresolved_material_challenges",
]);

export const KNOWN_THREAT_INTEL_SOURCES = Object.freeze([
  "mitre_attack",
  "nvd_cve",
]);

export const DEFAULT_PRIORITY_BANDS = Object.freeze([
  { upper_bound: 19, priority: "low" },
  { upper_bound: 49, priority: "moderate" },
  { upper_bound: 79, priority: "high" },
  { upper_bound: 125, priority: "critical" },
]);

export function resolveActorOrganizationId(actor) {
  const orgId = String(actor?.organization_id || "").trim();
  return orgId || DEFAULT_ORGANIZATION_ID;
}

export function isAdminActor(actor) {
  return Boolean(actor && actor.role === "admin");
}

export function isPlatformAdminActor(actor) {
  return (
    isAdminActor(actor) &&
    resolveActorOrganizationId(actor) === DEFAULT_ORGANIZATION_ID
  );
}

export function canManageOrganization(actor, targetOrganizationId) {
  if (!isAdminActor(actor)) {
    return false;
  }
  if (isPlatformAdminActor(actor)) {
    return true;
  }
  return resolveActorOrganizationId(actor) === String(targetOrganizationId || "").trim();
}

export function canManageOrganizationLifecycle(actor) {
  return isPlatformAdminActor(actor);
}

export function getOrganizationActionGuards(actor, organization) {
  const platformAdmin = isPlatformAdminActor(actor);
  const orgId = organization?.organization_id || "";
  const status = String(organization?.status || "").toLowerCase();
  const isArchived = status === "archived";
  const isDefaultOrg = orgId === DEFAULT_ORGANIZATION_ID;

  return {
    canListOrCreate: platformAdmin,
    canActivate: platformAdmin && !isArchived && status !== "active",
    canSuspend: platformAdmin && !isArchived && !isDefaultOrg && status !== "suspended",
    isArchived,
    isDefaultOrg,
    suspendDisabledReason: !platformAdmin
      ? "Only platform administrators in default-org can suspend organizations."
      : isDefaultOrg
        ? "The default platform organization cannot be suspended."
        : isArchived
          ? "Archived organizations cannot change lifecycle status."
          : status === "suspended"
            ? "Organization is already suspended."
            : "",
  };
}

export function getAnalystActionGuards(actor, organization, targetAnalyst) {
  const allowedOrg = canManageOrganization(actor, organization?.organization_id);
  const orgArchived = String(organization?.status || "").toLowerCase() === "archived";
  const isSelf =
    Boolean(actor?.analyst_id) &&
    targetAnalyst?.analyst_id === actor.analyst_id &&
    resolveActorOrganizationId(actor) ===
      String(targetAnalyst?.organization_id || organization?.organization_id || "");

  return {
    canProvision: allowedOrg && !orgArchived,
    canEdit: allowedOrg && !orgArchived,
    canActivate: allowedOrg && !orgArchived && !targetAnalyst?.enabled,
    canDeactivate: allowedOrg && !orgArchived && Boolean(targetAnalyst?.enabled) && !isSelf,
    isSelf,
    orgArchived,
    deactivateDisabledReason: orgArchived
      ? "Archived organizations cannot be modified."
      : isSelf
        ? "Administrators cannot deactivate their own active account."
        : !targetAnalyst?.enabled
          ? "Analyst account is already disabled."
          : "",
  };
}

export function getPolicyActionGuards(actor, organization, policy) {
  const allowedOrg = canManageOrganization(actor, organization?.organization_id);
  const orgArchived = String(organization?.status || "").toLowerCase() === "archived";
  const status = String(policy?.status || "").toLowerCase();

  return {
    canCreateDraft: allowedOrg && !orgArchived,
    canValidate: allowedOrg,
    canPublish: allowedOrg && !orgArchived && status === "draft",
    isImmutable: true,
    orgArchived,
    publishDisabledReason: orgArchived
      ? "Archived organizations cannot publish new policy versions."
      : status !== "draft"
        ? `Only draft versions can be published (current status: ${status || "unknown"}).`
        : "",
  };
}

export function buildStarterPolicyDraft({
  organizationId = DEFAULT_ORGANIZATION_ID,
  policyId = "",
  nextVersion = 1,
} = {}) {
  const cleanOrg = String(organizationId || "").trim() || DEFAULT_ORGANIZATION_ID;
  const cleanPolicyId =
    String(policyId || "").trim() ||
    (cleanOrg === DEFAULT_ORGANIZATION_ID ? "policy-default-custom" : `${cleanOrg}-policy`);

  return {
    schema_version: POLICY_SCHEMA_VERSION,
    policy_id: cleanPolicyId,
    organization_id: cleanOrg,
    version: Number.isInteger(nextVersion) && nextVersion >= 1 ? nextVersion : 1,
    status: "draft",
    effective_from: new Date().toISOString(),
    supersedes_policy_version: null,
    evidence: {
      min_independent_sources: 1,
      required_context_categories: [],
      require_sufficiency_evaluation: true,
      allowed_evidence_kinds: ["observed", "analyst_supplied"],
      promote_candidate_findings: false,
    },
    risk: {
      priority_bands: DEFAULT_PRIORITY_BANDS.map((band) => ({ ...band })),
      escalation_priorities: ["high", "critical"],
    },
    review: {
      high_impact_actions: [...DEFAULT_HIGH_IMPACT_ACTIONS],
      mandatory_review_conditions: [...DEFAULT_MANDATORY_REVIEW_CONDITIONS],
      require_human_approval: true,
      due_hours: 24,
      expiry_hours: 72,
      expiring_notice_hours: 24,
    },
    challenges: {
      enable_material_challenges: true,
      allow_approval_with_unresolved_material_challenges: false,
      min_resolution_evidence_items: 1,
      min_independent_resolution_sources: 1,
      allowed_resolution_evidence_kinds: ["observed", "analyst_supplied"],
    },
    threat_intel: {
      sources: [
        {
          source_id: "mitre_attack",
          enabled: true,
          treat_as_factual_evidence: false,
        },
        {
          source_id: "nvd_cve",
          enabled: false,
          treat_as_factual_evidence: false,
        },
      ],
    },
    retention: {
      decision_retention_days: 365,
      audit_retention_days: 730,
      audit_hold: false,
    },
  };
}

export function clonePolicyAsDraftPayload(policy, { nextVersion } = {}) {
  if (!policy || typeof policy !== "object") {
    return buildStarterPolicyDraft({ nextVersion: nextVersion || 1 });
  }
  const cloned = JSON.parse(JSON.stringify(policy));
  delete cloned.content_hash;
  delete cloned.created_at;
  delete cloned.created_by;
  cloned.status = "draft";
  cloned.effective_from = new Date().toISOString();
  cloned.supersedes_policy_version = null;
  if (Number.isInteger(nextVersion) && nextVersion >= 1) {
    cloned.version = nextVersion;
  }
  return cloned;
}

export function extractPolicyEvaluationOutcome(responseOrError) {
  if (!responseOrError || typeof responseOrError !== "object") {
    return {
      valid: false,
      validationErrors: [{ code: "UNKNOWN_ERROR", message: "Validation failed.", field_path: "$" }],
      validationWarnings: [],
      conflicts: [],
      conflictWarnings: [],
      contentHash: null,
      policy: null,
    };
  }

  // Case 1: Error thrown by api.js (e.g. HTTP 422 from create_policy_version)
  if (responseOrError instanceof Error) {
    const detail = responseOrError.detail;
    if (detail && typeof detail === "object" && !Array.isArray(detail)) {
      const valErrors = Array.isArray(detail.validation?.errors) ? detail.validation.errors : [];
      const valWarnings = Array.isArray(detail.validation?.warnings) ? detail.validation.warnings : [];
      const conflicts = Array.isArray(detail.conflicts?.conflicts) ? detail.conflicts.conflicts : [];
      const conflictWarnings = Array.isArray(detail.conflicts?.warnings) ? detail.conflicts.warnings : [];
      if (valErrors.length > 0 || conflicts.length > 0) {
        return {
          valid: false,
          validationErrors: valErrors,
          validationWarnings: valWarnings,
          conflicts,
          conflictWarnings,
          contentHash: null,
          policy: null,
        };
      }
    }
    return {
      valid: false,
      validationErrors: [
        {
          code: responseOrError.code || "API_ERROR",
          message: responseOrError.message || "Policy submission failed.",
          field_path: "$",
        },
      ],
      validationWarnings: [],
      conflicts: [],
      conflictWarnings: [],
      contentHash: null,
      policy: null,
    };
  }

  // Case 2: HTTP 200 payload from POST /admin/organizations/{org}/policies/validate
  const validationErrors = Array.isArray(responseOrError.validation?.errors)
    ? responseOrError.validation.errors
    : [];
  const validationWarnings = Array.isArray(responseOrError.validation?.warnings)
    ? responseOrError.validation.warnings
    : [];
  const conflicts = Array.isArray(responseOrError.conflicts?.conflicts)
    ? responseOrError.conflicts.conflicts
    : [];
  const conflictWarnings = Array.isArray(responseOrError.conflicts?.warnings)
    ? responseOrError.conflicts.warnings
    : [];

  return {
    valid: Boolean(responseOrError.valid),
    validationErrors,
    validationWarnings,
    conflicts,
    conflictWarnings,
    contentHash: responseOrError.content_hash || null,
    policy: responseOrError.policy || null,
  };
}

export function validateIdentifierInput(value, label = "Identifier") {
  const clean = String(value || "").trim();
  if (!clean) {
    return `${label} is required.`;
  }
  if (!isValidIdentifier(clean)) {
    return `${label} must start with a letter or digit and contain only letters, digits, '.', '_', or '-' (max 128 chars).`;
  }
  return "";
}

export function requiresSelfSessionResetAfterUpdate(actor, targetOrgId, targetAnalystId, { passwordChanged = false } = {}) {
  return (
    Boolean(passwordChanged) &&
    Boolean(actor?.analyst_id) &&
    targetAnalystId === actor.analyst_id &&
    resolveActorOrganizationId(actor) === String(targetOrgId || "").trim()
  );
}

/**
 * Monotonic request counter + mount lifecycle guard so superseded, cross-org,
 * or post-unmount async responses cannot overwrite newer UI state.
 */
export function createRequestGuard() {
  let latestId = 0;
  let mounted = true;
  return {
    mount() {
      mounted = true;
    },
    next() {
      latestId += 1;
      return latestId;
    },
    invalidate() {
      latestId += 1;
    },
    unmount() {
      mounted = false;
      latestId += 1;
    },
    isCurrent(requestId) {
      return mounted && requestId === latestId;
    },
  };
}

/**
 * Compute effective audit offset when target organization changes so the
 * panel resets to page 1 (offset 0) synchronously without issuing an
 * extra request using the previous organization's offset.
 */
export function resolveEffectiveAuditOffset(offsetState, targetOrgId) {
  if (!offsetState || offsetState.orgId !== targetOrgId) {
    return 0;
  }
  const numeric = Number(offsetState.offset);
  return Number.isInteger(numeric) && numeric >= 0 ? numeric : 0;
}

export function buildBaselinePolicyDraft(organizationId, { effectivePolicy = null, nextVersion = 1 } = {}) {
  return effectivePolicy
    ? clonePolicyAsDraftPayload(effectivePolicy, { nextVersion })
    : buildStarterPolicyDraft({ organizationId, nextVersion });
}

export function createInitialPolicyDraftState(organizationId, { effectivePolicy = null, nextVersion = 1 } = {}) {
  const base = buildBaselinePolicyDraft(organizationId, { effectivePolicy, nextVersion });
  return {
    organizationId: String(organizationId || ""),
    draftObj: base,
    rawJson: JSON.stringify(base, null, 2),
    rawJsonError: "",
    dirty: false,
  };
}

export function applyStructuredDraftEdit(state, nextDraftObj) {
  return {
    ...state,
    draftObj: nextDraftObj,
    rawJson: JSON.stringify(nextDraftObj, null, 2),
    rawJsonError: "",
    dirty: true,
  };
}

export function applyRawJsonDraftEdit(state, text) {
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ...state,
        rawJson: text,
        rawJsonError: "Policy JSON must be an object.",
        dirty: true,
      };
    }
    return {
      ...state,
      draftObj: parsed,
      rawJson: text,
      rawJsonError: "",
      dirty: true,
    };
  } catch (parseErr) {
    return {
      ...state,
      rawJson: text,
      rawJsonError: parseErr instanceof Error ? parseErr.message : "Invalid JSON syntax.",
      dirty: true,
    };
  }
}

export function reconcilePolicyDraftAfterRefresh(
  state,
  { organizationId, effectivePolicy = null, nextVersion = 1, forceReset = false } = {},
) {
  const nextOrgId = String(organizationId || "");
  if (!state || state.organizationId !== nextOrgId || forceReset) {
    return createInitialPolicyDraftState(nextOrgId, { effectivePolicy, nextVersion });
  }
  if (state.dirty || Boolean(state.rawJsonError)) {
    return state;
  }
  return createInitialPolicyDraftState(nextOrgId, { effectivePolicy, nextVersion });
}

export function needsDraftReplacementConfirmation(state) {
  return Boolean(state && (state.dirty || state.rawJsonError));
}

export function parseDraftNumberInput(rawValue) {
  if (rawValue === "" || rawValue === null || rawValue === undefined) {
    return "";
  }
  const trimmed = String(rawValue).trim();
  if (trimmed === "") {
    return "";
  }
  if (/^-?\d+$/.test(trimmed)) {
    return Number(trimmed);
  }
  return trimmed;
}

function parseStrictBoundedInt(rawValue, { min = 1, max = null } = {}) {
  if (
    rawValue === "" ||
    rawValue === null ||
    rawValue === undefined ||
    typeof rawValue === "boolean"
  ) {
    return { ok: false, reason: "is required" };
  }
  let num;
  if (typeof rawValue === "number") {
    if (!Number.isInteger(rawValue)) {
      return { ok: false, reason: "must be a whole integer" };
    }
    num = rawValue;
  } else if (typeof rawValue === "string") {
    const trimmed = rawValue.trim();
    if (!/^-?\d+$/.test(trimmed)) {
      return { ok: false, reason: "must be a whole integer" };
    }
    num = Number(trimmed);
    if (!Number.isSafeInteger(num)) {
      return { ok: false, reason: "is out of range" };
    }
  } else {
    return { ok: false, reason: "must be a whole integer" };
  }
  if (num < min) {
    return { ok: false, reason: `must be >= ${min}` };
  }
  if (max !== null && num > max) {
    return { ok: false, reason: `must be <= ${max}` };
  }
  return { ok: true, value: num };
}

export function validateAndNormalizePolicyPayload(rawPayload) {
  if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
    return {
      ok: false,
      payload: null,
      outcome: {
        valid: false,
        validationErrors: [
          { code: "INVALID_POLICY_PAYLOAD", message: "Policy payload must be a JSON object.", field_path: "$" },
        ],
        validationWarnings: [],
        conflicts: [],
        conflictWarnings: [],
        contentHash: null,
        policy: null,
      },
    };
  }

  const normalized = JSON.parse(JSON.stringify(rawPayload));
  const errors = [];

  const requiredFields = [
    { get: (p) => p.version, set: (p, v) => { p.version = v; }, path: "version", label: "Target version", min: 1 },
    { get: (p) => p.evidence?.min_independent_sources, set: (p, v) => { if (p.evidence && typeof p.evidence === "object") p.evidence.min_independent_sources = v; }, path: "evidence.min_independent_sources", label: "Minimum independent sources", min: 1 },
    { get: (p) => p.review?.due_hours, set: (p, v) => { if (p.review && typeof p.review === "object") p.review.due_hours = v; }, path: "review.due_hours", label: "Due hours", min: 1 },
    { get: (p) => p.review?.expiry_hours, set: (p, v) => { if (p.review && typeof p.review === "object") p.review.expiry_hours = v; }, path: "review.expiry_hours", label: "Expiry hours", min: 1 },
    { get: (p) => p.review?.expiring_notice_hours, set: (p, v) => { if (p.review && typeof p.review === "object") p.review.expiring_notice_hours = v; }, path: "review.expiring_notice_hours", label: "Expiring notice hours", min: 1 },
    { get: (p) => p.challenges?.min_resolution_evidence_items, set: (p, v) => { if (p.challenges && typeof p.challenges === "object") p.challenges.min_resolution_evidence_items = v; }, path: "challenges.min_resolution_evidence_items", label: "Min resolution evidence items", min: 1 },
    { get: (p) => p.challenges?.min_independent_resolution_sources, set: (p, v) => { if (p.challenges && typeof p.challenges === "object") p.challenges.min_independent_resolution_sources = v; }, path: "challenges.min_independent_resolution_sources", label: "Min independent resolution sources", min: 1 },
    { get: (p) => p.retention?.decision_retention_days, set: (p, v) => { if (p.retention && typeof p.retention === "object") p.retention.decision_retention_days = v; }, path: "retention.decision_retention_days", label: "Decision retention days", min: 1 },
    { get: (p) => p.retention?.audit_retention_days, set: (p, v) => { if (p.retention && typeof p.retention === "object") p.retention.audit_retention_days = v; }, path: "retention.audit_retention_days", label: "Audit retention days", min: 1 },
  ];

  for (const field of requiredFields) {
    const parsed = parseStrictBoundedInt(field.get(normalized), { min: field.min });
    if (!parsed.ok) {
      errors.push({
        code: "INVALID_NUMERIC_POLICY_FIELD",
        message: `${field.label} ${parsed.reason}.`,
        field_path: field.path,
      });
    } else {
      field.set(normalized, parsed.value);
    }
  }

  const bands = normalized.risk?.priority_bands;
  if (Array.isArray(bands)) {
    bands.forEach((band, idx) => {
      const parsed = parseStrictBoundedInt(band?.upper_bound, { min: 1, max: 125 });
      if (!parsed.ok) {
        errors.push({
          code: "INVALID_PRIORITY_BAND_BOUND",
          message: `Priority band ${idx + 1} upper bound ${parsed.reason} (1–125).`,
          field_path: `risk.priority_bands[${idx}].upper_bound`,
        });
      } else {
        band.upper_bound = parsed.value;
      }
    });
  }

  const rawSupersedes = normalized.supersedes_policy_version;
  if (rawSupersedes === "" || rawSupersedes === null || rawSupersedes === undefined) {
    normalized.supersedes_policy_version = null;
  } else {
    const parsedSup = parseStrictBoundedInt(rawSupersedes, { min: 1 });
    if (!parsedSup.ok) {
      errors.push({
        code: "INVALID_SUPERCEDED_VERSION",
        message: `Supersedes policy version ${parsedSup.reason}.`,
        field_path: "supersedes_policy_version",
      });
    } else if (Number.isInteger(normalized.version) && parsedSup.value >= normalized.version) {
      errors.push({
        code: "INVALID_SUPERCEDED_VERSION",
        message: "Supersedes policy version must be strictly less than target version.",
        field_path: "supersedes_policy_version",
      });
    } else {
      normalized.supersedes_policy_version = parsedSup.value;
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      payload: null,
      outcome: {
        valid: false,
        validationErrors: errors,
        validationWarnings: [],
        conflicts: [],
        conflictWarnings: [],
        contentHash: null,
        policy: null,
      },
    };
  }

  return { ok: true, payload: normalized, outcome: null };
}

export function requiresDirectActivationConfirmation(payload) {
  return String(payload?.status || "").trim().toLowerCase() === "active";
}

/**
 * Resolve metadata for the currently targeted organization without ever falling
 * back to a previously selected organization's cached targetOrganization record
 * when the filtered organization list does not contain effectiveTargetOrgId.
 */
export function resolveSelectedOrganization(
  organizations,
  targetOrganization,
  effectiveTargetOrgId,
) {
  const targetId = String(effectiveTargetOrgId || "").trim();
  if (!targetId) {
    return null;
  }
  const list = Array.isArray(organizations) ? organizations : [];
  const fromList = list.find((org) => org?.organization_id === targetId);
  if (fromList) {
    return fromList;
  }
  return targetOrganization?.organization_id === targetId
    ? targetOrganization
    : null;
}
