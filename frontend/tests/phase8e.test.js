import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ADMIN_TAB_IDS,
  ROUTES,
  buildAdminPath,
  buildInvestigationPath,
  getBreadcrumbs,
  getVisibleNavGroups,
  isAdminRoutePath,
  resolveNavActiveId,
  safeReturnPath,
} from "../src/router.js";
import {
  persistSidebarPinned,
  resolveSidebarPinned,
} from "../src/dashboardState.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(__dirname, "..");

function readRel(relPath) {
  return fs.readFileSync(path.join(FRONTEND_ROOT, relPath), "utf8");
}

function makeMemoryStorage() {
  const store = new Map();
  return {
    getItem: (key) => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => store.set(key, String(value)),
    removeItem: (key) => store.delete(key),
  };
}

test("router helpers build encoded paths, breadcrumbs, and safe login return URLs", () => {
  assert.equal(buildInvestigationPath("dec/123 45"), "/investigations/dec%2F123%2045");
  assert.equal(buildAdminPath("policies"), "/admin/policies");
  assert.equal(buildAdminPath("invalid-tab"), "/admin/organizations");
  assert.deepEqual([...ADMIN_TAB_IDS], ["organizations", "analysts", "policies", "audit"]);

  // Prevent open redirects and login-loops on post-login destination.
  assert.equal(safeReturnPath("https://evil.example"), ROUTES.OVERVIEW);
  assert.equal(safeReturnPath("//evil.example"), ROUTES.OVERVIEW);
  assert.equal(safeReturnPath(ROUTES.LOGIN), ROUTES.OVERVIEW);
  assert.equal(safeReturnPath(ROUTES.ROOT), ROUTES.OVERVIEW);
  assert.equal(safeReturnPath("/investigations/dec-7?tab=review"), "/investigations/dec-7?tab=review");

  assert.equal(isAdminRoutePath("/admin"), true);
  assert.equal(isAdminRoutePath("/admin/audit"), true);
  assert.equal(isAdminRoutePath("/administration"), false);

  assert.equal(resolveNavActiveId("/"), "overview");
  assert.equal(resolveNavActiveId("/overview"), "overview");
  assert.equal(resolveNavActiveId("/investigations/dec-42"), "investigations");
  assert.equal(resolveNavActiveId("/reviews"), "reviews");
  assert.equal(resolveNavActiveId("/evidence"), "evidence");
  assert.equal(resolveNavActiveId("/reliability"), "reliability");
  assert.equal(resolveNavActiveId("/notifications"), "notifications");
  assert.equal(resolveNavActiveId("/integrations"), "integrations");
  assert.equal(resolveNavActiveId("/admin/policies"), "admin");
  assert.equal(resolveNavActiveId("/does-not-exist"), null);

  const detailCrumbs = getBreadcrumbs("/investigations/dec%2D99");
  assert.deepEqual(detailCrumbs, [
    { label: "Investigations", to: "/investigations" },
    { label: "dec-99" },
  ]);
  assert.deepEqual(getBreadcrumbs("/admin/audit"), [
    { label: "Administration", to: "/admin/organizations" },
    { label: "Audit log" },
  ]);
});

test("role-aware navigation hides Administration from non-admin analysts", () => {
  const reviewerGroups = getVisibleNavGroups({ role: "reviewer" });
  const managerGroups = getVisibleNavGroups({ role: "review_manager" });
  const adminGroups = getVisibleNavGroups({ role: "admin" });

  const collectIds = (groups) => groups.flatMap((g) => g.items.map((i) => i.id));
  assert.ok(!collectIds(reviewerGroups).includes("admin"));
  assert.ok(!collectIds(managerGroups).includes("admin"));
  assert.ok(collectIds(adminGroups).includes("admin"));
  assert.ok(collectIds(reviewerGroups).includes("overview"));
  assert.ok(collectIds(reviewerGroups).includes("integrations"));
});

test("sidebar pin preference defaults to pinned and persists cleanly", () => {
  const storage = makeMemoryStorage();
  assert.equal(resolveSidebarPinned(storage), true);
  persistSidebarPinned(false, storage);
  assert.equal(resolveSidebarPinned(storage), false);
  persistSidebarPinned(true, storage);
  assert.equal(resolveSidebarPinned(storage), true);
});

test("self-hosted variable fonts and typography tokens avoid external Google Fonts CDNs", () => {
  const pkg = JSON.parse(readRel("package.json"));
  assert.ok(pkg.dependencies["@fontsource-variable/manrope"]);
  assert.ok(pkg.dependencies["@fontsource-variable/inter"]);
  assert.ok(pkg.dependencies["@fontsource-variable/jetbrains-mono"]);
  assert.ok(pkg.dependencies["react-router-dom"]);

  const mainSource = readRel("src/main.jsx");
  assert.ok(mainSource.includes('import "@fontsource-variable/manrope"'));
  assert.ok(mainSource.includes('import "@fontsource-variable/inter"'));
  assert.ok(mainSource.includes('import "@fontsource-variable/jetbrains-mono"'));
  assert.ok(mainSource.includes("<BrowserRouter>"));

  const tokensCss = readRel("src/styles/tokens.css");
  const typographyCss = readRel("src/styles/typography.css");
  const indexHtml = readRel("index.html");

  assert.ok(tokensCss.includes('"Manrope Variable"'));
  assert.ok(tokensCss.includes('"Inter Variable"'));
  assert.ok(tokensCss.includes('"JetBrains Mono Variable"'));
  assert.ok(typographyCss.includes("tabular-nums"));
  assert.ok(!indexHtml.includes("fonts.googleapis.com"));
  assert.ok(!indexHtml.includes("fonts.gstatic.com"));
});

test("App.jsx wires dedicated routes, ErrorBoundary, auth redirect, and AdminWorkspace tab sync", () => {
  const appSource = readRel("src/App.jsx");
  assert.ok(appSource.includes("<ErrorBoundary"));
  assert.ok(appSource.includes("ROUTES.LOGIN"));
  assert.ok(appSource.includes("ROUTES.OVERVIEW"));
  assert.ok(appSource.includes("ROUTES.INVESTIGATIONS"));
  assert.ok(appSource.includes("`${ROUTES.INVESTIGATIONS}/:decisionId`"));
  assert.ok(appSource.includes("ROUTES.REVIEWS"));
  assert.ok(appSource.includes("ROUTES.EVIDENCE"));
  assert.ok(appSource.includes("ROUTES.RELIABILITY"));
  assert.ok(appSource.includes("ROUTES.NOTIFICATIONS"));
  assert.ok(appSource.includes("ROUTES.INTEGRATIONS"));
  assert.ok(appSource.includes("`${ROUTES.ADMIN}/:tab`"));
  assert.ok(appSource.includes("safeReturnPath(location.state?.from)"));
  assert.ok(appSource.includes("AccessDeniedPage"));
  assert.ok(appSource.includes("NotFoundPage"));
  assert.ok(appSource.includes("activeTab={tab}"));
  assert.ok(appSource.includes("onTabChange={(nextTab) => navigate(buildAdminPath(nextTab))}"));
});

test("dedicated pages maintain honest data contracts without mock data or truncated notification inbox", () => {
  const notificationsPage = readRel("src/pages/NotificationsPage.jsx");
  assert.ok(!notificationsPage.includes("slice(0, 8)"));
  assert.ok(notificationsPage.includes("<PaginationBar"));
  assert.ok(notificationsPage.includes("listNotifications({ limit: PAGE_SIZE"));

  const integrationsPage = readRel("src/pages/IntegrationsPage.jsx");
  const wazuhSection = readRel("src/components/integrations/WazuhIntegrationSection.jsx");
  assert.ok(integrationsPage.includes("Wazuh"));
  assert.ok(wazuhSection.includes("8E.5"));

  const detailPage = readRel("src/pages/InvestigationDetailPage.jsx");
  assert.ok(detailPage.includes("DecisionDetails"));
  assert.ok(detailPage.includes("getDecision(decisionId)"));

  const evidencePage = readRel("src/pages/EvidencePage.jsx");
  assert.ok(evidencePage.includes("getDecision(selectedId)"));
  assert.ok(evidencePage.includes("observed"));
  assert.ok(evidencePage.includes("retrieved_reference"));
});

test("styles.css uses --z-modal token and does not redeclare conflicting legacy app-shell rules", () => {
  const legacyCss = readRel("src/styles.css");
  assert.ok(legacyCss.includes("z-index: var(--z-modal);"));
  assert.ok(!legacyCss.includes(".app-shell {"));
  assert.ok(!legacyCss.includes(".sidebar {"));
  assert.ok(!legacyCss.includes(".topbar {"));
});
