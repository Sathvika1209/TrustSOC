const API_ROOT = "/api";
const PAGE_SIZE = 100;
let analystAuthorization = "";

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(`${API_ROOT}${path}`, {
      cache: "no-store",
      ...options,
      headers: {
        ...(analystAuthorization ? { Authorization: analystAuthorization } : {}),
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...options.headers,
      },
    });
  } catch (error) {
    throw new Error(
      `TrustSOC API is unreachable. Confirm the FastAPI service is running. ${
        error instanceof Error ? error.message : ""
      }`.trim(),
    );
  }

  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = body?.detail;
    throw new Error(
      typeof detail === "string"
        ? detail
        : detail
          ? JSON.stringify(detail)
          : `TrustSOC API returned HTTP ${response.status}.`,
    );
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

export async function authenticateAnalyst(analystId, password) {
  const credentials = new TextEncoder().encode(`${analystId}:${password}`);
  const binaryCredentials = Array.from(credentials, (value) => String.fromCharCode(value)).join("");
  analystAuthorization = `Basic ${btoa(binaryCredentials)}`;
  try {
    return await request("/auth/me");
  } catch (error) {
    analystAuthorization = "";
    throw error;
  }
}

export function clearAnalystCredentials() {
  analystAuthorization = "";
}

export const listReviews = (includeResolved = false) =>
  request(`/reviews?include_resolved=${includeResolved}`);

export const listNotifications = () => request("/notifications");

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

export async function listInvestigations() {
  const decisions = [];
  let offset = 0;
  let total = 0;

  do {
    const page = await request(
      `/decisions?limit=${PAGE_SIZE}&offset=${offset}`,
    );
    decisions.push(...page.decisions);
    total = page.total;
    offset += page.limit;
  } while (offset < total);

  return { decisions, total };
}
