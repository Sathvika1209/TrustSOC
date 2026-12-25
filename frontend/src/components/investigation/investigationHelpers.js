/* Pure helpers for TrustSOC investigation workflow (Node-testable, no JSX) */

import {
  ANALYST_EVIDENCE_CATEGORIES,
  CHALLENGE_RESOLUTION_STATUSES,
  formatApiErrorMessage,
  formatChallengeDisplayState,
} from "../../challenges.js";

export const INVESTIGATION_TABS = Object.freeze([
  ["reports", "Agent reports"],
  ["challenges", "Sufficiency & challenges"],
  ["trust", "Trust & consensus"],
  ["evidence", "Evidence & context"],
  ["review", "Analyst review"],
]);

export const DETAIL_TAB_IDS = Object.freeze(INVESTIGATION_TABS.map(([id]) => id));

export const AGENT_LABELS = Object.freeze({
  threat_intelligence: "Threat Intelligence",
  context_analysis: "Context Analysis",
  risk_assessment: "Risk Assessment",
  decision_intelligence: "Decision Intelligence",
});

export const DISPOSITIONS = Object.freeze([
  "not_assessed",
  "upheld",
  "overturned",
  "partially_upheld",
]);

export const EVALUATION_BASES = Object.freeze([
  "factual_accuracy",
  "context_accuracy",
  "risk_rating_accuracy",
  "recommendation_quality",
  "retrieval_relevance",
]);

export const EVIDENCE_KIND_META = Object.freeze({
  observed: {
    label: "Observed",
    shortLabel: "Observed",
    description: "Direct factual telemetry recorded by sensors or normalized event sources.",
    eligible: true,
    symbol: "●",
    tone: "ok",
  },
  analyst_supplied: {
    label: "Analyst-supplied",
    shortLabel: "Analyst-supplied",
    description: "Verified evidence submitted by an analyst with explicit provenance.",
    eligible: true,
    symbol: "◆",
    tone: "info",
  },
  inferred: {
    label: "Inferred (not observed proof)",
    shortLabel: "Inferred",
    description: "Derived hypothesis — excluded from factual corroboration and challenge resolution.",
    eligible: false,
    symbol: "◇",
    tone: "warn",
  },
  retrieved_reference: {
    label: "Retrieved reference (not proof)",
    shortLabel: "Retrieved ref",
    description: "Background ATT&CK/CVE knowledge — never proves observed activity on its own.",
    eligible: false,
    symbol: "▤",
    tone: "muted",
  },
  ineligible: {
    label: "Ineligible (failed report)",
    shortLabel: "Ineligible",
    description: "Came only from a failed specialist report and cannot corroborate or resolve challenges.",
    eligible: false,
    symbol: "×",
    tone: "danger",
  },
});

export function pretty(value) {
  return String(value ?? "unknown").toLowerCase().replaceAll("_", " ");
}

export function formatInvestigationTime(value) {
  if (!value) return "Time not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

export function makeIdempotencyKey() {
  return (
    globalThis.crypto?.randomUUID?.() ||
    `${Date.now()}-${Math.random().toString(16).slice(2)}`
  );
}

export function assessmentKey(agentId, findingId) {
  return `${agentId}:${findingId}`;
}

export function barPercent(support, refute) {
  const total = Number(support || 0) + Number(refute || 0);
  return total ? Number(support || 0) / total : 0;
}

export function resolveInvestigationTab(searchParamTab, openReviewFlag = false, fallback = "reports") {
  if (typeof searchParamTab === "string" && DETAIL_TAB_IDS.includes(searchParamTab)) {
    return searchParamTab;
  }
  if (openReviewFlag) {
    return "review";
  }
  return DETAIL_TAB_IDS.includes(fallback) ? fallback : "reports";
}

export function getNextTabId(currentId, key) {
  const index = DETAIL_TAB_IDS.indexOf(currentId);
  if (index === -1) return DETAIL_TAB_IDS[0];
  if (key === "ArrowRight") {
    return DETAIL_TAB_IDS[(index + 1) % DETAIL_TAB_IDS.length];
  }
  if (key === "ArrowLeft") {
    return DETAIL_TAB_IDS[(index - 1 + DETAIL_TAB_IDS.length) % DETAIL_TAB_IDS.length];
  }
  if (key === "Home") {
    return DETAIL_TAB_IDS[0];
  }
  if (key === "End") {
    return DETAIL_TAB_IDS[DETAIL_TAB_IDS.length - 1];
  }
  return null;
}

export function getChallengeStateBadgeMeta(challenge) {
  const display = formatChallengeDisplayState(challenge);
  let symbol = "!";
  if (display.isReopened) symbol = "↻";
  else if (display.statusKey === CHALLENGE_RESOLUTION_STATUSES.RESOLVED) symbol = "✓";
  else if (display.statusKey === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED) symbol = "◌";
  return {
    ...display,
    symbol,
  };
}

export function getEvidenceKindMeta(kind, isFailedOnly = false) {
  if (isFailedOnly) return EVIDENCE_KIND_META.ineligible;
  const key = String(kind || "").toLowerCase();
  return (
    EVIDENCE_KIND_META[key] || {
      label: pretty(key || "unknown"),
      shortLabel: pretty(key || "unknown"),
      description: "Evidence kind is unrecognized and treated as ineligible.",
      eligible: false,
      symbol: "?",
      tone: "muted",
    }
  );
}

export function validateInlineEvidenceJson(rawValue) {
  if (typeof rawValue !== "string") {
    return { valid: true, error: "" };
  }
  const text = rawValue.trim();
  if (!text) {
    return { valid: false, error: "Verified observation value cannot be empty." };
  }
  if (text.startsWith("{") || text.startsWith("[")) {
    try {
      const parsed = JSON.parse(text);
      if (parsed === null || (typeof parsed === "object" && Object.keys(parsed).length === 0)) {
        return { valid: false, error: "JSON observation cannot be empty or null." };
      }
      return { valid: true, error: "" };
    } catch (err) {
      return {
        valid: false,
        error: `Malformed JSON observation: ${err instanceof Error ? err.message : "check braces and quotes."}`,
      };
    }
  }
  return { valid: true, error: "" };
}

export function validateEvidenceDraftFields(inline = {}, existingContextIds = new Set()) {
  const errors = {};
  const id = String(inline.evidenceId || "").trim();
  const category = String(inline.category || "").trim();
  const fieldPath = String(inline.fieldPath || "").trim();
  const sourceId = String(inline.sourceId || "").trim();

  if (!id) {
    errors.evidenceId = "Evidence ID is required.";
  } else if (existingContextIds?.has?.(id)) {
    errors.evidenceId = `ID "${id}" already exists in investigation context evidence.`;
  }

  if (!ANALYST_EVIDENCE_CATEGORIES.includes(category)) {
    errors.category = "Select a valid telemetry category.";
  }

  if (!fieldPath) {
    errors.fieldPath = "Normalized field path is required (e.g. user.username).";
  }

  if (!sourceId) {
    errors.sourceId = "Source reference ID is required.";
  }

  const valueCheck = validateInlineEvidenceJson(inline.value ?? "");
  if (!valueCheck.valid) {
    errors.value = valueCheck.error;
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function isReviewFormDirty({
  rationale = "",
  selectedAction = "",
  requestedEvidence = "",
  correctionTarget = "",
  challengeDrafts = {},
  inlineEvidenceDrafts = {},
  assessments = {},
} = {}) {
  if (String(rationale).trim()) return true;
  if (String(selectedAction).trim()) return true;
  if (String(requestedEvidence).trim()) return true;
  if (String(correctionTarget).trim()) return true;

  for (const draft of Object.values(challengeDrafts || {})) {
    if (!draft) continue;
    if (draft.mode && draft.mode !== "skip") return true;
    if (String(draft.rationale || "").trim()) return true;
    if (String(draft.provenanceNotes || "").trim()) return true;
    if (Array.isArray(draft.supportingEvidenceIds) && draft.supportingEvidenceIds.length > 0) {
      return true;
    }
    if (draft.includeInlineEvidence) return true;
  }

  for (const inline of Object.values(inlineEvidenceDrafts || {})) {
    if (!inline) continue;
    if (String(inline.fieldPath || "").trim() || String(inline.value || "").trim()) {
      return true;
    }
  }

  for (const state of Object.values(assessments || {})) {
    if (!state) continue;
    if (state.disposition && state.disposition !== "not_assessed") return true;
    if (String(state.rationale || "").trim()) return true;
    if (Array.isArray(state.evidence_ids) && state.evidence_ids.length > 0) return true;
  }

  return false;
}

export function requiresDecisionConfirmation(action, correctionParent = null) {
  if (correctionParent) return true;
  return action === "reject" || action === "modify";
}

export function countActiveChallengeDrafts(challengeDrafts = {}) {
  let count = 0;
  for (const draft of Object.values(challengeDrafts || {})) {
    if (draft?.mode && draft.mode !== "skip") count += 1;
  }
  return count;
}

export function countActiveAssessments(assessments = {}) {
  let count = 0;
  for (const state of Object.values(assessments || {})) {
    if (state?.disposition && state.disposition !== "not_assessed") count += 1;
  }
  return count;
}

export function formatContextualReviewError(error) {
  const baseMessage = formatApiErrorMessage(error);
  const status = error?.status || 0;
  if (status === 403) {
    return `${baseMessage} Verify your analyst role or review assignment before retrying.`;
  }
  if (status === 409) {
    return `${baseMessage} This review may have changed in another session — refresh the investigation before submitting again.`;
  }
  if (status === 422) {
    return `${baseMessage} Check the highlighted fields, rationale, and eligible evidence requirements.`;
  }
  if (status === 0) {
    return `${baseMessage} Your form edits remain preserved so you can retry once connectivity returns.`;
  }
  return baseMessage;
}

export function getActionAvailability({
  review = {},
  actor = null,
  approvalBlockers = { blocked: false, blockingChallengeIds: [] },
  selectedAction = "",
  challengeDrafts = {},
} = {}) {
  const reviewState = String(review?.status || "PENDING").toUpperCase();
  const role = actor?.role || "";
  const isManager = role === "review_manager" || role === "admin";
  const isReviewerRole = ["reviewer", "review_manager", "admin"].includes(role);
  const isAssignedAnalyst = Boolean(
    review?.assigned_analyst_id && review.assigned_analyst_id === actor?.analyst_id,
  );
  const required = Boolean(review?.required);

  const resolvingNow = new Set(
    Object.entries(challengeDrafts || {})
      .filter(([, draft]) => draft?.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED)
      .map(([id]) => id),
  );
  const remainingBlockingIds = (approvalBlockers?.blockingChallengeIds || []).filter(
    (id) => !resolvingNow.has(id),
  );

  const claimUnavailableReason = !required
    ? "Mandatory review is not required for this decision."
    : !isReviewerRole
      ? "Your role does not permit claiming reviews."
      : review?.assigned_analyst_id
        ? `Already assigned to ${review.assigned_analyst_id}.`
        : !["PENDING", "EXPIRED"].includes(reviewState)
          ? `Cannot claim while review is in ${pretty(reviewState)} state.`
          : "";

  const startUnavailableReason = !required
    ? "Mandatory review is not required for this decision."
    : !isAssignedAnalyst
      ? "Only the currently assigned analyst can start this review."
      : reviewState !== "ASSIGNED"
        ? `Review must be in assigned state before starting (current: ${pretty(reviewState)}).`
        : "";

  const actionBlockedReason =
    (selectedAction === "approve" || selectedAction === "modify") &&
    remainingBlockingIds.length > 0
      ? `Blocked by ${remainingBlockingIds.length} unresolved material challenge${
          remainingBlockingIds.length === 1 ? "" : "s"
        } (${remainingBlockingIds.join(", ")}). Resolve with eligible evidence or choose Request More Evidence / Reject.`
      : "";

  return {
    isManager,
    isReviewerRole,
    isAssignedAnalyst,
    reviewState,
    canClaim: !claimUnavailableReason,
    claimUnavailableReason,
    canStart: !startUnavailableReason,
    startUnavailableReason,
    remainingBlockingIds,
    actionBlockedReason,
  };
}

export function filterEvidenceGroups(groups = [], { kindFilter = "all", query = "" } = {}) {
  const normalizedKind = String(kindFilter || "all").toLowerCase();
  const normalizedQuery = String(query || "").trim().toLowerCase();

  return (Array.isArray(groups) ? groups : [])
    .map((group) => {
      const filteredItems = (group.items || []).filter(({ item, owner, isFailedOnly }) => {
        const effectiveKind = isFailedOnly
          ? "ineligible"
          : String(item?.kind || "unknown").toLowerCase();
        if (normalizedKind !== "all" && effectiveKind !== normalizedKind) {
          return false;
        }
        if (!normalizedQuery) return true;
        const haystack = [
          item?.evidence_id,
          item?.source_name,
          item?.source_id,
          item?.provenance?.field_path,
          item?.provenance?.category,
          owner,
          typeof item?.value === "string" ? item.value : JSON.stringify(item?.value ?? ""),
        ]
          .map((v) => String(v || "").toLowerCase())
          .join(" ");
        return haystack.includes(normalizedQuery);
      });

      if (filteredItems.length === 0) return null;
      return {
        ...group,
        items: filteredItems,
      };
    })
    .filter(Boolean);
}

export function filterAlertsJsonValidation(sourceType, payloadText) {
  const text = String(payloadText || "");
  if (!text.trim()) {
    return { valid: false, error: "Payload cannot be empty." };
  }
  if (["syslog", "network_flow_csv"].includes(sourceType)) {
    return { valid: true, error: "" };
  }
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { valid: false, error: "Payload JSON must be an object." };
    }
    return { valid: true, error: "" };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? `Invalid JSON: ${err.message}` : "Invalid JSON.",
    };
  }
}

export function isSlaOverdue(review = {}, nowMs = Date.now()) {
  if (typeof review?.overdue === "boolean") return review.overdue;
  if (!review?.due_at) return false;
  const state = String(review?.status || "").toUpperCase();
  if (state === "RESOLVED" || state === "NOT_REQUIRED") return false;
  const dueMs = new Date(review.due_at).getTime();
  return !Number.isNaN(dueMs) && dueMs < nowMs;
}
