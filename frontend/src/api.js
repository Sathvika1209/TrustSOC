const API_ROOT = "/api";
const PAGE_SIZE = 100;
export const DEFAULT_ORGANIZATION_ID = "default-org";
const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

let analystAuthorization = "";
let analystOrganization = "";

export class ApiError extends Error {
  constructor(message, { status = 0, detail = null, code = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.code = code;
  }
}

export function isValidIdentifier(value) {
  return (
    typeof value === "string" &&
    value.trim() === value &&
    IDENTIFIER_PATTERN.test(value)
  );
}

export function normalizeOrganizationId(organizationId) {
  const trimmed = String(organizationId ?? "").trim();
  return trimmed || DEFAULT_ORGANIZATION_ID;
}

export function getActiveOrganizationId() {
  return analystOrganization || DEFAULT_ORGANIZATION_ID;
}

function formatDetailError(detail, status) {
  if (typeof detail === "string" && detail.trim()) {
    return { message: detail, code: null };
  }
  if (Array.isArray(detail)) {
    const message = detail
      .map((entry) => {
        if (typeof entry === "string") return entry;
        const loc = Array.isArray(entry?.loc)
          ? entry.loc.filter((part) => part !== "body").join(".")
          : "";
        const msg = entry?.msg || JSON.stringify(entry);
        return loc ? `${loc}: ${msg}` : msg;
      })
      .join("; ");
    return {
      message: message || `TrustSOC API returned HTTP ${status}.`,
      code: null,
    };
  }
  if (detail && typeof detail === "object") {
    const code = typeof detail.code === "string" ? detail.code : null;
    if (typeof detail.message === "string" && detail.message.trim()) {
      return { message: detail.message, code };
    }
    const parts = [];
    const valErrors = Array.isArray(detail.validation?.errors)
      ? detail.validation.errors
      : [];
    for (const issue of valErrors) {
      if (issue?.message) {
        parts.push(issue.field_path ? `${issue.field_path}: ${issue.message}` : issue.message);
      }
    }
    const conflicts = Array.isArray(detail.conflicts?.conflicts)
      ? detail.conflicts.conflicts
      : [];
    for (const conflict of conflicts) {
      if (conflict?.message) {
        parts.push(conflict.message);
      }
    }
    if (parts.length > 0) {
      return { message: parts.join(" · "), code };
    }
    return { message: JSON.stringify(detail), code };
  }
  return { message: `TrustSOC API returned HTTP ${status}.`, code: null };
}

async function request(path, options = {}) {
  let response;
  const authHeaders = analystAuthorization
    ? {
        Authorization: analystAuthorization,
        ...(analystOrganization ? { "X-TrustSOC-Organization": analystOrganization } : {}),
      }
    : {};
  try {
    response = await fetch(`${API_ROOT}${path}`, {
      cache: "no-store",
      ...options,
      headers: {
        ...authHeaders,
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...options.headers,
      },
    });
  } catch (error) {
    throw new ApiError(
      `TrustSOC API is unreachable. Confirm the FastAPI service is running. ${
        error instanceof Error ? error.message : ""
      }`.trim(),
      { status: 0, code: "network_unreachable" },
    );
  }

  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = body?.detail ?? null;
    const formatted = formatDetailError(detail, response.status);
    throw new ApiError(formatted.message, {
      status: response.status,
      detail,
      code: formatted.code,
    });
  }
  return body;
}

export const checkHealth = () => request("/health");

export const getReliability = () => request("/reliability");

export const getDecision = (decisionId) =>
  request(`/decisions/${encodeURIComponent(decisionId)}`);

export const createInvestigation = (submission) =>
  request("/alerts", {
    method: "POST",
    body: JSON.stringify(submission),
  });

export const submitFeedback = (decisionId, feedback) =>
  request(`/decisions/${encodeURIComponent(decisionId)}/feedback`, {
    method: "POST",
    body: JSON.stringify(feedback),
  });

export async function authenticateAnalyst(
  analystId,
  password,
  organizationId = DEFAULT_ORGANIZATION_ID,
) {
  const targetOrg = normalizeOrganizationId(organizationId);
  if (!isValidIdentifier(targetOrg)) {
    clearAnalystCredentials();
    throw new ApiError(
      "Organization ID must start with a letter or digit and use only letters, digits, '.', '_', or '-'.",
      { status: 422, code: "invalid_organization_id" },
    );
  }
  const credentials = new TextEncoder().encode(`${analystId}:${password}`);
  const binaryCredentials = Array.from(credentials, (value) => String.fromCharCode(value)).join("");
  analystAuthorization = `Basic ${btoa(binaryCredentials)}`;
  analystOrganization = targetOrg;
  try {
    const profile = await request("/auth/me");
    const resolvedOrg = profile?.organization_id || DEFAULT_ORGANIZATION_ID;
    if (resolvedOrg !== targetOrg) {
      clearAnalystCredentials();
      throw new ApiError(
        `Authenticated organization (${resolvedOrg}) does not match requested organization (${targetOrg}).`,
        { status: 403, code: "organization_mismatch" },
      );
    }
    return {
      ...profile,
      organization_id: resolvedOrg,
    };
  } catch (error) {
    clearAnalystCredentials();
    throw error;
  }
}

export function clearAnalystCredentials() {
  analystAuthorization = "";
  analystOrganization = "";
}

export const listReviews = (includeResolved = false, { limit, offset } = {}) => {
  const params = new URLSearchParams({ include_resolved: String(Boolean(includeResolved)) });
  if (limit !== undefined) params.set("limit", String(limit));
  if (offset !== undefined) params.set("offset", String(offset));
  return request(`/reviews?${params.toString()}`);
};

export const listNotifications = ({ limit, offset } = {}) => {
  const params = new URLSearchParams();
  if (limit !== undefined) params.set("limit", String(limit));
  if (offset !== undefined) params.set("offset", String(offset));
  const query = params.toString();
  return request(query ? `/notifications?${query}` : "/notifications");
};

export const listAnalysts = () => request("/analysts");

export const assignReview = (decisionId, analystId, idempotencyKey) =>
  request(`/reviews/${encodeURIComponent(decisionId)}/assign`, {
    method: "POST",
    body: JSON.stringify({ analyst_id: analystId, idempotency_key: idempotencyKey }),
  });

export const claimReview = (decisionId, idempotencyKey) =>
  request(`/reviews/${encodeURIComponent(decisionId)}/claim`, {
    method: "POST",
    body: JSON.stringify({ idempotency_key: idempotencyKey }),
  });

export const startReview = (decisionId, idempotencyKey) =>
  request(`/reviews/${encodeURIComponent(decisionId)}/start`, {
    method: "POST",
    body: JSON.stringify({ idempotency_key: idempotencyKey }),
  });

export const submitReviewDecision = (decisionId, feedback) =>
  request(`/reviews/${encodeURIComponent(decisionId)}/decision`, {
    method: "POST",
    body: JSON.stringify(feedback),
  });

export const markNotificationRead = (notificationId) =>
  request(`/notifications/${encodeURIComponent(notificationId)}/read`, {
    method: "POST",
  });

export async function listInvestigationsPage({ limit = PAGE_SIZE, offset = 0 } = {}) {
  const page = await request(`/decisions?limit=${limit}&offset=${offset}`);
  const decisions = Array.isArray(page.decisions) ? page.decisions : [];
  const total = page.total ?? decisions.length;
  const pageLimit = page.limit ?? limit;
  const pageOffset = page.offset ?? offset;
  return {
    decisions,
    total,
    limit: pageLimit,
    offset: pageOffset,
    hasMore: pageOffset + decisions.length < total,
  };
}

export async function listInvestigations({ limit = PAGE_SIZE, offset = 0, maxPages = 10 } = {}) {
  const decisions = [];
  let nextOffset = offset;
  let total = 0;
  let pagesFetched = 0;

  do {
    const page = await request(
      `/decisions?limit=${limit}&offset=${nextOffset}`,
    );
    const items = Array.isArray(page.decisions) ? page.decisions : [];
    decisions.push(...items);
    total = page.total ?? decisions.length;
    const step = page.limit || limit;
    nextOffset += step;
    pagesFetched += 1;
    if (items.length === 0) break;
  } while (nextOffset < total && pagesFetched < maxPages);

  return { decisions, total, hasMore: nextOffset < total };
}

// ------------------------------------------------------------------
// Phase 5D Administrative APIs
// ------------------------------------------------------------------

export const listOrganizations = (status = "") => {
  const query = status ? `?status=${encodeURIComponent(status)}` : "";
  return request(`/admin/organizations${query}`);
};

export const createOrganization = ({
  organization_id,
  name,
  status = "active",
}) =>
  request("/admin/organizations", {
    method: "POST",
    body: JSON.stringify({ organization_id, name, status }),
  });

export const getOrganization = (organizationId) =>
  request(`/admin/organizations/${encodeURIComponent(organizationId)}`);

export const activateOrganization = (organizationId) =>
  request(`/admin/organizations/${encodeURIComponent(organizationId)}/activate`, {
    method: "POST",
  });

export const suspendOrganization = (organizationId) =>
  request(`/admin/organizations/${encodeURIComponent(organizationId)}/suspend`, {
    method: "POST",
  });

export const listOrgAnalysts = (organizationId, { includeDisabled = true } = {}) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/analysts?include_disabled=${Boolean(includeDisabled)}`,
  );

export const getOrgAnalyst = (organizationId, analystId) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/analysts/${encodeURIComponent(analystId)}`,
  );

export const provisionOrgAnalyst = (organizationId, payload) =>
  request(`/admin/organizations/${encodeURIComponent(organizationId)}/analysts`, {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const updateOrgAnalyst = (organizationId, analystId, payload) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/analysts/${encodeURIComponent(analystId)}`,
    {
      method: "PATCH",
      body: JSON.stringify(payload),
    },
  );

export const activateOrgAnalyst = (organizationId, analystId) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/analysts/${encodeURIComponent(analystId)}/activate`,
    { method: "POST" },
  );

export const deactivateOrgAnalyst = (organizationId, analystId) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/analysts/${encodeURIComponent(analystId)}/deactivate`,
    { method: "POST" },
  );

export const listOrgPolicies = (organizationId, status = "") => {
  const query = status ? `?status=${encodeURIComponent(status)}` : "";
  return request(`/admin/organizations/${encodeURIComponent(organizationId)}/policies${query}`);
};

export const getEffectiveOrgPolicy = (organizationId, effectiveAt = "") => {
  const query = effectiveAt
    ? `?effective_at=${encodeURIComponent(effectiveAt)}`
    : "";
  return request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/policies/effective${query}`,
  );
};

export const getOrgPolicyVersion = (organizationId, version) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/policies/${encodeURIComponent(version)}`,
  );

export const validateOrgPolicy = (organizationId, payload) =>
  request(`/admin/organizations/${encodeURIComponent(organizationId)}/policies/validate`, {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const createOrgPolicyVersion = (organizationId, payload) =>
  request(`/admin/organizations/${encodeURIComponent(organizationId)}/policies`, {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const publishOrgPolicyVersion = (
  organizationId,
  version,
  effectiveFrom = null,
) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/policies/${encodeURIComponent(version)}/publish`,
    effectiveFrom
      ? {
          method: "POST",
          body: JSON.stringify({ effective_from: effectiveFrom }),
        }
      : { method: "POST" },
  );

export const listOrgAuditEvents = (
  organizationId,
  { limit = 50, offset = 0 } = {},
) =>
  request(
    `/admin/organizations/${encodeURIComponent(organizationId)}/audit-events?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`,
  );

// ------------------------------------------------------------------
// Phase 8E.5B Wazuh Integration Job APIs (read + manager requeue)
// ------------------------------------------------------------------

export const listWazuhJobs = ({ status = "", limit = 25, offset = 0 } = {}) => {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (status && status !== "all") {
    params.set("status", status);
  }
  return request(`/integrations/wazuh/jobs?${params.toString()}`);
};

export const getWazuhJob = (jobId) =>
  request(`/integrations/wazuh/jobs/${encodeURIComponent(jobId)}`);

export const requeueWazuhJob = (jobId) =>
  request(`/integrations/wazuh/jobs/${encodeURIComponent(jobId)}/requeue`, {
    method: "POST",
  });
