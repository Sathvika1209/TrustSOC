export const WORKSPACE_AGENTS = Object.freeze([
  ["threat_intelligence", "Threat Intelligence"],
  ["context_analysis", "Context Analysis"],
  ["risk_assessment", "Risk Assessment"],
  ["decision_intelligence", "Decision Intelligence"],
]);

export const NAV_SECTIONS = Object.freeze([
  { id: "investigations", label: "Investigations", icon: "⌕", targetId: "investigations-section" },
  { id: "review-queue", label: "Review queue", icon: "▤", targetId: "review-queue" },
  { id: "reliability", label: "Agent reliability", icon: "◉", targetId: "agent-activity-section" },
]);

export const ADMIN_NAV_SECTION = Object.freeze({
  id: "administration",
  label: "Administration",
  icon: "⚙",
  targetId: "admin-workspace",
});

export function getVisibleNavSections(analyst = null) {
  if (analyst?.role === "admin") {
    return [...NAV_SECTIONS, ADMIN_NAV_SECTION];
  }
  return [...NAV_SECTIONS];
}

const SIDEBAR_STORAGE_KEY = "trustsoc-sidebar-collapsed";
const SIDEBAR_PINNED_STORAGE_KEY = "trustsoc-sidebar-pinned";
const SECTION_STORAGE_KEY = "trustsoc-active-section";
const SELECTED_DECISION_KEY = "trustsoc-selected-decision";
const ACTIVE_TAB_KEY = "trustsoc-active-tab";
const ADMIN_TAB_KEY = "trustsoc-admin-tab";

export function readUiPreference(key, fallback = "", storage = globalThis?.localStorage) {
  try {
    const val = storage?.getItem?.(key);
    return val ?? fallback;
  } catch {
    return fallback;
  }
}

export function writeUiPreference(key, value, storage = globalThis?.localStorage) {
  try {
    if (value === null || value === undefined || value === "") {
      storage?.removeItem?.(key);
    } else {
      storage?.setItem?.(key, String(value));
    }
  } catch {
    // Ignore storage write errors cleanly.
  }
}

export function resolveSidebarCollapsed(storage = globalThis?.localStorage) {
  return readUiPreference(SIDEBAR_STORAGE_KEY, "false", storage) === "true";
}

export function persistSidebarCollapsed(collapsed, storage = globalThis?.localStorage) {
  writeUiPreference(SIDEBAR_STORAGE_KEY, collapsed ? "true" : "false", storage);
}

export function resolveSidebarPinned(storage = globalThis?.localStorage) {
  return readUiPreference(SIDEBAR_PINNED_STORAGE_KEY, "true", storage) === "true";
}

export function persistSidebarPinned(pinned, storage = globalThis?.localStorage) {
  writeUiPreference(SIDEBAR_PINNED_STORAGE_KEY, pinned ? "true" : "false", storage);
}

export function resolveActiveSection(
  storage = globalThis?.sessionStorage,
  analyst = null,
) {
  const saved = readUiPreference(SECTION_STORAGE_KEY, "investigations", storage);
  const visible = analyst ? getVisibleNavSections(analyst) : NAV_SECTIONS;
  return visible.some((item) => item.id === saved) ? saved : "investigations";
}

export function persistActiveSection(sectionId, storage = globalThis?.sessionStorage) {
  const allSections = [...NAV_SECTIONS, ADMIN_NAV_SECTION];
  if (allSections.some((item) => item.id === sectionId)) {
    writeUiPreference(SECTION_STORAGE_KEY, sectionId, storage);
  }
}

export function resolveAdminTab(fallback = "organizations", storage = globalThis?.sessionStorage) {
  const allowed = new Set(["organizations", "analysts", "policies", "audit"]);
  const saved = readUiPreference(ADMIN_TAB_KEY, fallback, storage);
  return allowed.has(saved) ? saved : fallback;
}

export function persistAdminTab(tabId, storage = globalThis?.sessionStorage) {
  const allowed = new Set(["organizations", "analysts", "policies", "audit"]);
  if (allowed.has(tabId)) {
    writeUiPreference(ADMIN_TAB_KEY, tabId, storage);
  }
}

export function resolveSelectedDecisionId(storage = globalThis?.sessionStorage) {
  return readUiPreference(SELECTED_DECISION_KEY, "", storage);
}

export function persistSelectedDecisionId(decisionId, storage = globalThis?.sessionStorage) {
  writeUiPreference(SELECTED_DECISION_KEY, decisionId || "", storage);
}

export function resolveDetailTab(fallback = "reports", storage = globalThis?.sessionStorage) {
  const allowed = new Set(["reports", "challenges", "trust", "evidence", "review"]);
  const saved = readUiPreference(ACTIVE_TAB_KEY, fallback, storage);
  return allowed.has(saved) ? saved : fallback;
}

export function persistDetailTab(tabId, storage = globalThis?.sessionStorage) {
  writeUiPreference(ACTIVE_TAB_KEY, tabId || "reports", storage);
}

export function resolveAgentReportStatus(decision, agentId) {
  const summaryStatus = decision?.agent_activity?.[agentId];
  if (summaryStatus) {
    return String(summaryStatus).toLowerCase();
  }
  if (agentId === "decision_intelligence") {
    const reportStatus = decision?.decision_report?.status;
    return reportStatus ? String(reportStatus).toLowerCase() : "not_started";
  }
  const specialistStatus = decision?.specialist_reports?.[agentId]?.status;
  return specialistStatus ? String(specialistStatus).toLowerCase() : "not_started";
}

export function deduplicateDecisions(decisions = []) {
  const seen = new Set();
  const result = [];
  for (const item of Array.isArray(decisions) ? decisions : []) {
    if (!item || typeof item !== "object" || !item.decision_id) {
      continue;
    }
    if (!seen.has(item.decision_id)) {
      seen.add(item.decision_id);
      result.push(item);
    }
  }
  return result;
}

export function mergeReviewQueuePage(
  existingReviews = [],
  freshPage = [],
  { pageLimit = 100, replaceFirstPageOnly = false } = {},
) {
  const cleanFresh = deduplicateDecisions(freshPage);
  if (replaceFirstPageOnly) {
    return cleanFresh;
  }
  const cleanExisting = deduplicateDecisions(existingReviews);
  if (cleanExisting.length <= pageLimit) {
    return cleanFresh;
  }
  const freshIds = new Set(cleanFresh.map((item) => item.decision_id));
  const retainedTail = cleanExisting
    .slice(pageLimit)
    .filter((item) => !freshIds.has(item.decision_id));
  return deduplicateDecisions([...cleanFresh, ...retainedTail]);
}

export function computeAgentActivityMetrics(decisions = [], selectedDecision = null) {
  const merged = deduplicateDecisions(decisions).map((item) => {
    if (
      selectedDecision &&
      selectedDecision.decision_id === item.decision_id &&
      (selectedDecision.specialist_reports || selectedDecision.decision_report)
    ) {
      const enrichedActivity = { ...(item.agent_activity || {}) };
      for (const [id, report] of Object.entries(selectedDecision.specialist_reports || {})) {
        if (report?.status) enrichedActivity[id] = report.status;
      }
      if (selectedDecision.decision_report?.status) {
        enrichedActivity.decision_intelligence = selectedDecision.decision_report.status;
      }
      return { ...item, agent_activity: enrichedActivity };
    }
    return item;
  });

  const denominator = merged.length;

  return WORKSPACE_AGENTS.map(([agentId, label]) => {
    let completed = 0;
    let partial = 0;
    let failed = 0;
    let running = 0;
    let notStarted = 0;

    for (const item of merged) {
      const status = resolveAgentReportStatus(item, agentId);
      if (status === "completed") {
        completed += 1;
      } else if (status === "partial" || status === "insufficient_information") {
        partial += 1;
      } else if (status === "failed" || status === "error") {
        failed += 1;
      } else if (status === "running" || status === "in_progress" || status === "pending") {
        running += 1;
      } else {
        notStarted += 1;
      }
    }

    let indicatorTone = "muted";
    let indicatorGlyph = "—";
    let statusSummary = "Reports not yet generated";

    if (denominator === 0) {
      indicatorTone = "muted";
      indicatorGlyph = "—";
      statusSummary = "No investigations loaded";
    } else if (completed === denominator && failed === 0 && partial === 0) {
      indicatorTone = "ok";
      indicatorGlyph = "✓";
      statusSummary = `${completed} completed of ${denominator}`;
    } else if (failed > 0 && completed === 0 && partial === 0) {
      indicatorTone = "danger";
      indicatorGlyph = "!";
      statusSummary = `${failed} failed · 0 completed of ${denominator}`;
    } else if (completed > 0 || partial > 0 || failed > 0 || running > 0) {
      indicatorTone = completed > 0 && failed === 0 ? "warn" : failed > 0 ? "danger" : "warn";
      indicatorGlyph = completed > 0 ? "◐" : "!";
      const extras = [];
      if (partial > 0) extras.push(`${partial} incomplete`);
      if (failed > 0) extras.push(`${failed} failed`);
      if (running > 0) extras.push(`${running} running`);
      if (notStarted > 0) extras.push(`${notStarted} not started`);
      statusSummary = `${completed} completed of ${denominator}${extras.length ? ` · ${extras.join(", ")}` : ""}`;
    } else {
      indicatorTone = "muted";
      indicatorGlyph = "—";
      statusSummary = `Reports not yet generated (0 of ${denominator})`;
    }

    return {
      agentId,
      label,
      denominator,
      completed,
      partial,
      failed,
      running,
      notStarted,
      indicatorTone,
      indicatorGlyph,
      statusSummary,
      completionPercent: denominator > 0 ? Math.round((completed / denominator) * 100) : 0,
    };
  });
}

export function partitionReviewQueue(reviews = []) {
  const actionable = [];
  const awaitingEvidence = [];
  const resolved = [];

  for (const item of deduplicateDecisions(reviews)) {
    const status = String(item.status || "PENDING").toUpperCase();
    const reopenedCount = item.reopened_challenge_ids?.length || 0;

    if (status === "MORE_EVIDENCE_REQUESTED") {
      awaitingEvidence.push(item);
    } else if (status === "RESOLVED" && reopenedCount === 0) {
      resolved.push(item);
    } else if (status !== "NOT_REQUIRED") {
      actionable.push(item);
    }
  }

  return {
    actionable,
    awaitingEvidence,
    resolved,
  };
}

export function computeOverviewMetrics(decisions = [], reviews = []) {
  const uniqueDecisions = deduplicateDecisions(decisions);
  const { actionable, awaitingEvidence } = partitionReviewQueue(reviews);
  const needsActionCount =
    reviews.length > 0
      ? actionable.length
      : uniqueDecisions.filter(
          (item) =>
            item.review_required &&
            !["RESOLVED", "NOT_REQUIRED", "MORE_EVIDENCE_REQUESTED"].includes(
              String(item.review_status || "").toUpperCase(),
            ),
        ).length;

  const awaitingEvidenceCount =
    reviews.length > 0
      ? awaitingEvidence.length
      : uniqueDecisions.filter(
          (item) =>
            String(item.review_status || "").toUpperCase() ===
            "MORE_EVIDENCE_REQUESTED",
        ).length;

  const reviewedCount = uniqueDecisions.filter(
    (item) => String(item.review_status || "").toUpperCase() === "RESOLVED",
  ).length;

  return {
    needsAction: needsActionCount,
    awaitingEvidence: awaitingEvidenceCount,
    reviewed: reviewedCount,
  };
}

const LIFECYCLE_EVENT_LABELS = Object.freeze({
  review_created: "Review created",
  review_assigned: "Review assigned to analyst",
  review_reassigned: "Review reassigned",
  review_claimed: "Review claimed by analyst",
  review_started: "Analyst started review",
  analyst_decision_submitted: "Analyst submitted review feedback",
  review_resolved: "Review resolved",
  review_expired: "Review SLA expired",
  review_reopened: "Review reopened after challenge state change",
  review_more_evidence_requested: "More evidence requested",
});

export function describeLifecycleEvent(eventItem) {
  const rawType = String(eventItem?.event || "").toLowerCase();
  const action = String(eventItem?.payload?.action || "").toLowerCase();
  if (rawType === "analyst_decision_submitted" && action) {
    if (action === "request_more_evidence") {
      return "Submitted decision: Request more evidence";
    }
    if (action === "approve") return "Submitted decision: Approve";
    if (action === "modify") return "Submitted decision: Modify action";
    if (action === "reject") return "Submitted decision: Reject";
  }
  return (
    LIFECYCLE_EVENT_LABELS[rawType] ||
    String(eventItem?.event || "Lifecycle update").replaceAll("_", " ")
  );
}

const REVIEW_STATUS_LABELS = Object.freeze({
  PENDING: "Pending analyst assignment",
  ASSIGNED: "Assigned to analyst (ready to start)",
  IN_REVIEW: "In review by assigned analyst",
  MORE_EVIDENCE_REQUESTED: "More evidence requested — awaiting additional evidence",
  RESOLVED: "Review resolved",
  EXPIRED: "Expired — needs reassignment or claim",
  NOT_REQUIRED: "No mandatory review required",
});

export function describeReviewStatus(status) {
  const key = String(status || "PENDING").toUpperCase();
  return REVIEW_STATUS_LABELS[key] || key.replaceAll("_", " ").toLowerCase();
}

export function formatInspectableContent(value) {
  if (value === undefined || value === null || value === "") {
    return "Not provided";
  }
  if (typeof value === "string") {
    return value;
  }
  return JSON.stringify(value, null, 2);
}

export function summarizeInspectableContent(value, maxLen = 110) {
  const formatted = formatInspectableContent(value).replace(/\s+/g, " ").trim();
  if (formatted.length <= maxLen) {
    return formatted;
  }
  return `${formatted.slice(0, maxLen - 3)}...`;
}

export function isExpandedModalCloseKey(eventOrKey) {
  const key = typeof eventOrKey === "string" ? eventOrKey : eventOrKey?.key;
  return key === "Escape" || key === "Esc";
}
