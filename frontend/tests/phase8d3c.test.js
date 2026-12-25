import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  listInvestigations,
  listInvestigationsPage,
  listNotifications,
  listReviews,
} from "../src/api.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_JSX_PATH = path.resolve(__dirname, "../src/App.jsx");
const INVESTIGATIONS_PAGE_PATH = path.resolve(__dirname, "../src/pages/InvestigationsPage.jsx");
const PAGINATION_BAR_PATH = path.resolve(__dirname, "../src/components/ui/PaginationBar.jsx");

test("listInvestigationsPage fetches exactly one bounded page", async () => {
  const seenUrls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    seenUrls.push({ url, cache: options?.cache });
    return {
      ok: true,
      json: async () => ({
        decisions: [{ decision_id: "dec-1" }, { decision_id: "dec-2" }],
        total: 250,
        limit: 100,
        offset: 0,
      }),
    };
  };
  try {
    const res = await listInvestigationsPage({ limit: 100, offset: 0 });
    assert.equal(seenUrls.length, 1);
    assert.equal(seenUrls[0].url, "/api/decisions?limit=100&offset=0");
    assert.equal(seenUrls[0].cache, "no-store");
    assert.equal(res.decisions.length, 2);
    assert.equal(res.total, 250);
    assert.equal(res.hasMore, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("listInvestigations enforces maxPages cap", async () => {
  const seenUrls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    seenUrls.push(url);
    const match = /offset=(\d+)/.exec(url);
    const offset = match ? Number(match[1]) : 0;
    return {
      ok: true,
      json: async () => ({
        decisions: [{ decision_id: `dec-${offset}` }],
        total: 5000,
        limit: 100,
        offset,
      }),
    };
  };
  try {
    const res = await listInvestigations({ maxPages: 2 });
    assert.equal(seenUrls.length, 2);
    assert.equal(res.hasMore, true);
    assert.equal(res.total, 5000);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("listReviews and listNotifications encode optional pagination params", async () => {
  const seenUrls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    seenUrls.push(url);
    return {
      ok: true,
      json: async () => ({ reviews: [], notifications: [], total: 0, unread_count: 0 }),
    };
  };
  try {
    await listReviews(false);
    await listReviews(true, { limit: 25, offset: 50 });
    await listNotifications();
    await listNotifications({ limit: 25, offset: 100 });
    assert.deepEqual(seenUrls, [
      "/api/reviews?include_resolved=false",
      "/api/reviews?include_resolved=true&limit=25&offset=50",
      "/api/notifications",
      "/api/notifications?limit=25&offset=100",
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("App.jsx uses bounded polling, SQL unread_count, and explicit Load more", () => {
  const source = fs.readFileSync(APP_JSX_PATH, "utf8");
  const investigationsPage = fs.readFileSync(INVESTIGATIONS_PAGE_PATH, "utf8");
  const paginationBar = fs.readFileSync(PAGINATION_BAR_PATH, "utf8");
  assert.ok(source.includes("listInvestigationsPage({ offset: 0 })"));
  assert.ok(!source.includes("listInvestigations()"));
  assert.ok(source.includes("unreadNotificationCount"));
  assert.ok(source.includes("notificationResult.value.unread_count"));
  assert.ok(source.includes("handleLoadMoreInvestigations"));
  assert.ok(investigationsPage.includes("<PaginationBar"));
  assert.ok(investigationsPage.includes("onLoadMore={onLoadMoreDecisions}"));
  assert.ok(paginationBar.includes("Load more"));
});
