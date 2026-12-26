import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ApiError,
  getWazuhJob,
  listWazuhJobs,
  requeueWazuhJob,
} from "../src/api.js";
import {
  WAZUH_JOB_PAGE_SIZE,
  WAZUH_JOB_STATUSES,
  canRequeueWazuhJob,
  computeTotalJobs,
  deriveIngestionStatusSummary,
  deriveLastCompletedTimestamp,
  formatWazuhJobError,
  getRequeueUnavailableReason,
  getWazuhStatusMeta,
  isJobRequeueEligible,
  truncateId,
} from "../src/components/integrations/wazuhHelpers.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(__dirname, "..");

function readRel(relPath) {
  return fs.readFileSync(path.join(FRONTEND_ROOT, relPath), "utf8");
}

test("Wazuh API helpers call exact backend endpoints, methods, and query params", async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || "GET", cache: options.cache });
    return {
      ok: true,
      json: async () => ({ jobs: [], total: 0, counts: {} }),
    };
  };
  try {
    await listWazuhJobs();
    await listWazuhJobs({ status: "dead_letter", limit: 10, offset: 25 });
    await listWazuhJobs({ status: "all", limit: 25, offset: 50 });
    await getWazuhJob("job/abc 123");
    await requeueWazuhJob("job-99");

    assert.deepEqual(calls, [
      { url: "/api/integrations/wazuh/jobs?limit=25&offset=0", method: "GET", cache: "no-store" },
      { url: "/api/integrations/wazuh/jobs?limit=10&offset=25&status=dead_letter", method: "GET", cache: "no-store" },
      { url: "/api/integrations/wazuh/jobs?limit=25&offset=50", method: "GET", cache: "no-store" },
      { url: "/api/integrations/wazuh/jobs/job%2Fabc%20123", method: "GET", cache: "no-store" },
      { url: "/api/integrations/wazuh/jobs/job-99/requeue", method: "POST", cache: "no-store" },
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wazuh API helpers preserve structured ApiError for 403, 404, 409, and 500 responses", async () => {
  const originalFetch = globalThis.fetch;
  for (const [statusCode, detail] of [
    [403, "Analyst role is not permitted to perform this operation."],
    [404, "Ingestion job not found."],
    [409, "Only failed or dead_letter jobs can be requeued."],
    [500, "Internal server error."],
  ]) {
    globalThis.fetch = async () => ({
      ok: false,
      status: statusCode,
      json: async () => ({ detail }),
    });
    try {
      await assert.rejects(
        () => requeueWazuhJob("job-1"),
        (err) => err instanceof ApiError && err.status === statusCode && err.message === detail,
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  }
});

test("role permissions and retry eligibility enforce reviewer vs manager/admin rules", () => {
  assert.equal(canRequeueWazuhJob({ role: "reviewer" }), false);
  assert.equal(canRequeueWazuhJob({ role: "review_manager" }), true);
  assert.equal(canRequeueWazuhJob({ role: "admin" }), true);
  assert.equal(canRequeueWazuhJob(null), false);

  assert.equal(isJobRequeueEligible({ status: "failed" }), true);
  assert.equal(isJobRequeueEligible({ status: "dead_letter" }), true);
  assert.equal(isJobRequeueEligible({ status: "queued" }), false);
  assert.equal(isJobRequeueEligible({ status: "processing" }), false);
  assert.equal(isJobRequeueEligible({ status: "retrying" }), false);
  assert.equal(isJobRequeueEligible({ status: "completed" }), false);

  assert.ok(getRequeueUnavailableReason({ role: "reviewer" }, { status: "failed" }).includes("review managers"));
  assert.ok(getRequeueUnavailableReason({ role: "admin" }, { status: "completed" }).includes("failed or dead_letter"));
  assert.equal(getRequeueUnavailableReason({ role: "review_manager" }, { status: "dead_letter" }), "");
  assert.equal(getRequeueUnavailableReason({ role: "admin" }, { status: "failed" }), "");
});

test("status metadata provides unique non-color-only symbols and honest connection summaries", () => {
  assert.deepEqual([...WAZUH_JOB_STATUSES], [
    "queued",
    "processing",
    "retrying",
    "completed",
    "failed",
    "dead_letter",
  ]);
  const symbols = new Set(WAZUH_JOB_STATUSES.map((s) => getWazuhStatusMeta(s).symbol));
  assert.equal(symbols.size, WAZUH_JOB_STATUSES.length);
  assert.equal(WAZUH_JOB_PAGE_SIZE, 25);

  const emptyCounts = { queued: 0, processing: 0, retrying: 0, completed: 0, failed: 0, dead_letter: 0 };
  assert.equal(computeTotalJobs(emptyCounts), 0);
  const noJobs = deriveIngestionStatusSummary({ counts: emptyCounts, health: "online" });
  assert.ok(noJobs.label.toLowerCase().includes("unverified"));

  const failing = deriveIngestionStatusSummary({
    counts: { ...emptyCounts, completed: 3, dead_letter: 2 },
    health: "online",
  });
  assert.equal(failing.tone, "warn");
  assert.ok(failing.detail.includes("2 jobs"));
  assert.ok(failing.label.toLowerCase().includes("unverified"));

  const offline = deriveIngestionStatusSummary({ counts: emptyCounts, health: "offline" });
  assert.equal(offline.tone, "danger");
  assert.equal(offline.label, "API unavailable");

  assert.equal(deriveLastCompletedTimestamp([]), null);
  assert.equal(
    deriveLastCompletedTimestamp([
      { status: "completed", completed_at: "2026-12-25T10:00:00Z" },
      { status: "failed", completed_at: "2026-12-26T10:00:00Z" },
      { status: "completed", completed_at: "2026-12-25T14:30:00Z" },
    ]),
    "2026-12-25T14:30:00Z",
  );

  assert.equal(truncateId("job-short"), "job-short");
  assert.ok(truncateId("job-1234567890abcdef-9876543210").includes("…"));
});

test("contextual Wazuh job error formatter guides operators for 403/404/409/422/5xx/network", () => {
  assert.ok(formatWazuhJobError({ status: 403, message: "Denied" }, "requeue").includes("HTTP 403"));
  assert.ok(formatWazuhJobError({ status: 404, message: "Missing" }, "requeue").includes("HTTP 404"));
  assert.ok(formatWazuhJobError({ status: 409, message: "Conflict" }, "requeue").includes("already been requeued"));
  assert.ok(formatWazuhJobError({ status: 422, message: "Invalid" }, "load").includes("HTTP 422"));
  assert.ok(formatWazuhJobError({ status: 503, message: "Down" }, "load").includes("HTTP 503"));
  assert.ok(formatWazuhJobError({ status: 0, message: "Offline" }, "load").includes("unreachable"));
});

test("Integrations UI wires real endpoints, security invariants, confirmation, and duplicate prevention", () => {
  const pageSource = readRel("src/pages/IntegrationsPage.jsx");
  const sectionSource = readRel("src/components/integrations/WazuhIntegrationSection.jsx");
  const detailSource = readRel("src/components/integrations/WazuhJobDetailPanel.jsx");
  const appSource = readRel("src/App.jsx");

  // Page integrates live Wazuh section while preserving active POST /alerts adapters.
  assert.ok(pageSource.includes("<WazuhIntegrationSection"));
  assert.ok(pageSource.includes("generic_siem_json"));
  assert.ok(pageSource.includes("Submit sample payload"));
  assert.ok(appSource.includes("actor={analyst}"));

  // Server-side pagination and filtering (no full-table client pagination).
  assert.ok(sectionSource.includes("listWazuhJobs("));
  assert.ok(sectionSource.includes("offset: jobs.length"));
  assert.ok(sectionSource.includes("<PaginationBar"));
  assert.ok(sectionSource.includes("<LoadingState"));
  assert.ok(sectionSource.includes("<EmptyState"));
  assert.ok(sectionSource.includes("<ErrorState"));

  // Security invariants: no fake connection test, no token inputs, no browser secret storage.
  assert.ok(!sectionSource.toLowerCase().includes("localstorage"));
  assert.ok(!sectionSource.toLowerCase().includes("sessionstorage"));
  assert.ok(!sectionSource.toLowerCase().includes("test connection"));
  assert.ok(!sectionSource.includes('type="password"'));
  assert.ok(sectionSource.includes("TRUSTSOC_WAZUH_TOKENS"));
  assert.ok(sectionSource.includes("not exposed because dedicated backend endpoints do not exist yet"));

  // Detail panel: confirmation, duplicate prevention, role gating, Escape close, honest post-requeue copy.
  assert.ok(detailSource.includes("getWazuhJob(jobId)"));
  assert.ok(detailSource.includes("requeueWazuhJob(job.job_id)"));
  assert.ok(detailSource.includes("confirmRequeue"));
  assert.ok(detailSource.includes('role="alertdialog"'));
  assert.ok(detailSource.includes("if (requeueing ||"));
  assert.ok(detailSource.includes("canRequeueWazuhJob(actor)"));
  assert.ok(detailSource.includes("has not completed yet"));
  assert.ok(detailSource.includes('event.key === "Escape"'));
  assert.ok(detailSource.includes("err?.status === 409 || err?.status === 404"));
});
