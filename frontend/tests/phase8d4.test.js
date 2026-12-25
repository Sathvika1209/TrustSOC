import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { listReviews } from "../src/api.js";
import { mergeReviewQueuePage, partitionReviewQueue } from "../src/dashboardState.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_JSX_PATH = path.resolve(__dirname, "../src/App.jsx");
const REVIEW_QUEUE_PAGE_PATH = path.resolve(__dirname, "../src/pages/ReviewQueuePage.jsx");
const PAGINATION_BAR_PATH = path.resolve(__dirname, "../src/components/ui/PaginationBar.jsx");

function makeReview(id, status = "PENDING") {
  return {
    decision_id: id,
    investigation_id: `inv-${id}`,
    status,
    reopened_challenge_ids: [],
  };
}

test("F-8D4-03: review pagination supports >100 items, merges without duplicates, and replaces single-page refresh", () => {
  const page1 = Array.from({ length: 100 }, (_, i) => makeReview(`rev-${i}`));
  const page2 = Array.from({ length: 25 }, (_, i) => makeReview(`rev-${100 + i}`));

  // Single-page refresh removes a resolved item instead of leaving a stale entry.
  const singlePageAfterResolve = mergeReviewQueuePage(
    page1,
    page1.slice(1),
    { pageLimit: 100 },
  );
  assert.equal(singlePageAfterResolve.length, 99);
  assert.ok(!singlePageAfterResolve.some((item) => item.decision_id === "rev-0"));

  // Multi-page queue preserves page 2 and deduplicates overlap when an item shifts into page 1.
  const loadedTwoPages = [...page1, ...page2];
  const refreshedPage1WithShift = [
    makeReview("rev-new"),
    ...page1.slice(0, 99),
  ];
  const merged = mergeReviewQueuePage(
    loadedTwoPages,
    refreshedPage1WithShift,
    { pageLimit: 100 },
  );
  assert.equal(merged.length, 125);
  const ids = new Set(merged.map((item) => item.decision_id));
  assert.equal(ids.size, 125);
  assert.ok(ids.has("rev-new"));
  assert.ok(ids.has("rev-124"));

  // Partitioning remains intact across paginated items.
  const mixed = [
    ...page1,
    makeReview("rev-await-1", "MORE_EVIDENCE_REQUESTED"),
    makeReview("rev-res-1", "RESOLVED"),
  ];
  const partitioned = partitionReviewQueue(mixed);
  assert.equal(partitioned.actionable.length, 100);
  assert.equal(partitioned.awaitingEvidence.length, 1);
  assert.equal(partitioned.resolved.length, 1);
});

test("F-8D4-03: listReviews fetches bounded subsequent pages accurately", async () => {
  const seenUrls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    seenUrls.push(url);
    const offset = url.includes("offset=100") ? 100 : 0;
    const count = offset === 0 ? 100 : 25;
    return {
      ok: true,
      json: async () => ({
        reviews: Array.from({ length: count }, (_, i) => makeReview(`r-${offset + i}`)),
        total: 125,
        limit: 100,
        offset,
      }),
    };
  };
  try {
    const first = await listReviews(false, { limit: 100, offset: 0 });
    const second = await listReviews(false, { limit: 100, offset: 100 });
    assert.equal(first.reviews.length, 100);
    assert.equal(first.total, 125);
    assert.equal(second.reviews.length, 25);
    assert.equal(second.total, 125);
    assert.deepEqual(seenUrls, [
      "/api/reviews?include_resolved=false&limit=100&offset=0",
      "/api/reviews?include_resolved=false&limit=100&offset=100",
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("F-8D4-03: App.jsx wires bounded review polling, total count, Load more, and resets", () => {
  const source = fs.readFileSync(APP_JSX_PATH, "utf8");
  const reviewQueuePage = fs.readFileSync(REVIEW_QUEUE_PAGE_PATH, "utf8");
  const paginationBar = fs.readFileSync(PAGINATION_BAR_PATH, "utf8");
  assert.ok(source.includes("const REVIEW_PAGE_SIZE = 100;"));
  assert.ok(source.includes("listReviews(false, { limit: REVIEW_PAGE_SIZE, offset: 0 })"));
  assert.ok(source.includes("mergeReviewQueuePage("));
  assert.ok(source.includes("reviewQueueTotal"));
  assert.ok(source.includes("handleLoadMoreReviews"));
  assert.ok(reviewQueuePage.includes("activeSource.length < activeTotal"));
  assert.ok(reviewQueuePage.includes("<PaginationBar"));
  assert.ok(reviewQueuePage.includes("onLoadMore={activeOnLoadMore}"));
  assert.ok(paginationBar.includes("Load more"));
  // Reset occurs on both sign-in and sign-out.
  assert.equal((source.match(/reviewQueueRef\.current = \[\];/g) || []).length, 2);
  assert.equal((source.match(/setReviewQueueTotal\(0\);/g) || []).length, 2);
});
