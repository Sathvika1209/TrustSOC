/* Pure helpers for TrustSOC Phase 8E.5B Wazuh Integration Management (Node-testable) */

export const WAZUH_JOB_PAGE_SIZE = 25;

export const WAZUH_JOB_STATUSES = Object.freeze([
  "queued",
  "processing",
  "retrying",
  "completed",
  "failed",
  "dead_letter",
]);

export const WAZUH_STATUS_META = Object.freeze({
  queued: {
    label: "Queued",
    symbol: "○",
    tone: "muted",
    description: "Durably persisted and waiting for an available worker.",
  },
  processing: {
    label: "Processing",
    symbol: "◐",
    tone: "info",
    description: "Currently claimed by a worker executing the four-agent pipeline.",
  },
  retrying: {
    label: "Retrying",
    symbol: "↻",
    tone: "warn",
    description: "Transient failure encountered; scheduled for exponential-backoff retry.",
  },
  completed: {
    label: "Completed",
    symbol: "✓",
    tone: "ok",
    description: "Decision persisted and ready for analyst review.",
  },
  failed: {
    label: "Failed",
    symbol: "!",
    tone: "danger",
    description: "Permanent failure; will not retry automatically.",
  },
  dead_letter: {
    label: "Dead letter",
    symbol: "×",
    tone: "danger",
    description: "Exhausted all retry attempts; requires operator investigation or requeue.",
  },
});

const MANAGER_ROLES = new Set(["review_manager", "admin"]);
const REQUEUE_ELIGIBLE_STATUSES = new Set(["failed", "dead_letter"]);

export function getWazuhStatusMeta(status) {
  const key = String(status || "").toLowerCase();
  return (
    WAZUH_STATUS_META[key] || {
      label: key ? key.replaceAll("_", " ") : "Unknown",
      symbol: "?",
      tone: "muted",
      description: "Unrecognized job status.",
    }
  );
}

export function canRequeueWazuhJob(actor) {
  return Boolean(actor && MANAGER_ROLES.has(String(actor.role || "")));
}

export function isJobRequeueEligible(job) {
  if (!job || typeof job !== "object") return false;
  return REQUEUE_ELIGIBLE_STATUSES.has(String(job.status || "").toLowerCase());
}

export function getRequeueUnavailableReason(actor, job) {
  if (!canRequeueWazuhJob(actor)) {
    return "Only review managers and administrators can requeue ingestion jobs.";
  }
  if (!job) {
    return "Select a job to inspect retry eligibility.";
  }
  const status = String(job.status || "").toLowerCase();
  if (!REQUEUE_ELIGIBLE_STATUSES.has(status)) {
    return `Only failed or dead_letter jobs can be requeued (current status: ${status || "unknown"}).`;
  }
  return "";
}

export function computeTotalJobs(counts) {
  if (!counts || typeof counts !== "object") return 0;
  let total = 0;
  for (const status of WAZUH_JOB_STATUSES) {
    const val = Number(counts[status] ?? 0);
    if (Number.isFinite(val) && val > 0) total += val;
  }
  return total;
}

export function deriveLastCompletedTimestamp(jobs = []) {
  let latest = null;
  let latestMs = -Infinity;
  for (const job of Array.isArray(jobs) ? jobs : []) {
    if (!job || String(job.status || "").toLowerCase() !== "completed" || !job.completed_at) {
      continue;
    }
    const ms = new Date(job.completed_at).getTime();
    if (!Number.isNaN(ms) && ms > latestMs) {
      latestMs = ms;
      latest = job.completed_at;
    }
  }
  return latest;
}

export function deriveIngestionStatusSummary({ counts = null, health = "checking", apiError = "" } = {}) {
  if (apiError || health === "offline") {
    return {
      tone: "danger",
      label: "API unavailable",
      detail: "Cannot query Wazuh ingestion job status while the TrustSOC backend is unreachable.",
    };
  }
  if (health === "checking" && !counts) {
    return {
      tone: "muted",
      label: "Checking API",
      detail: "Loading durable ingestion job status from the backend.",
    };
  }
  const total = computeTotalJobs(counts);
  const failed = Number(counts?.failed ?? 0);
  const deadLetter = Number(counts?.dead_letter ?? 0);
  const retrying = Number(counts?.retrying ?? 0);
  if (total === 0) {
    return {
      tone: "muted",
      label: "Connection unverified · No jobs recorded",
      detail:
        "No Wazuh ingestion jobs exist yet for this organization. Live Wazuh manager connectivity and credential configuration cannot be verified from the frontend.",
    };
  }
  if (deadLetter > 0 || failed > 0) {
    return {
      tone: "warn",
      label: "Attention required · Remote connection unverified",
      detail: `${failed + deadLetter} job${failed + deadLetter === 1 ? "" : "s"} in failed or dead-letter state${retrying > 0 ? ` (${retrying} retrying)` : ""}.`,
    };
  }
  if (retrying > 0) {
    return {
      tone: "warn",
      label: "Retrying jobs · Remote connection unverified",
      detail: `${retrying} job${retrying === 1 ? "" : "s"} waiting for exponential-backoff retry.`,
    };
  }
  return {
    tone: "ok",
    label: "Jobs recorded · Remote connection unverified",
    detail: "Durable ingestion jobs exist in SQLite. Remote Wazuh manager push connectivity is not probed by the API.",
  };
}

export function truncateId(value, head = 12, tail = 6) {
  const str = String(value || "");
  if (!str) return "—";
  if (str.length <= head + tail + 3) return str;
  return `${str.slice(0, head)}…${str.slice(-tail)}`;
}

export function formatWazuhTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

export function formatWazuhJobError(error, action = "load") {
  const status = error?.status || 0;
  const raw = error instanceof Error ? error.message : String(error || "Request failed.");
  if (status === 403) {
    return action === "requeue"
      ? `Permission denied (HTTP 403): ${raw} Only review managers and administrators can requeue jobs.`
      : `Permission denied (HTTP 403): ${raw}`;
  }
  if (status === 404) {
    return action === "requeue"
      ? `Job not found (HTTP 404): This job no longer exists in your organization. Refresh the list.`
      : `Job not found (HTTP 404): ${raw}`;
  }
  if (status === 409) {
    return action === "requeue"
      ? `Conflict (HTTP 409): ${raw} Refresh the job state — it may have already been requeued or transitioned.`
      : `Conflict (HTTP 409): ${raw}`;
  }
  if (status === 422) {
    return `Validation error (HTTP 422): ${raw}`;
  }
  if (status >= 500) {
    return `Backend error (HTTP ${status}): ${raw} Retry once the API recovers.`;
  }
  if (status === 0) {
    return `TrustSOC API unreachable: ${raw}`;
  }
  return raw;
}
