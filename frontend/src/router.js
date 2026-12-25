/* Pure route definitions, matchers, navigation metadata & access helpers (Node-testable) */

export const ROUTES = Object.freeze({
  LOGIN: "/login",
  ROOT: "/",
  OVERVIEW: "/overview",
  INVESTIGATIONS: "/investigations",
  REVIEWS: "/reviews",
  EVIDENCE: "/evidence",
  RELIABILITY: "/reliability",
  NOTIFICATIONS: "/notifications",
  INTEGRATIONS: "/integrations",
  ADMIN: "/admin",
});

export const ADMIN_TAB_IDS = Object.freeze([
  "organizations",
  "analysts",
  "policies",
  "audit",
]);

export const NAV_GROUPS = Object.freeze([
  {
    id: "workspace",
    label: "Workspace",
    items: [
      { id: "overview", label: "Overview", path: ROUTES.OVERVIEW, roles: ["reviewer", "review_manager", "admin"] },
      { id: "investigations", label: "Investigations", path: ROUTES.INVESTIGATIONS, roles: ["reviewer", "review_manager", "admin"] },
      { id: "reviews", label: "Review Queue", path: ROUTES.REVIEWS, roles: ["reviewer", "review_manager", "admin"] },
      { id: "evidence", label: "Evidence & Context", path: ROUTES.EVIDENCE, roles: ["reviewer", "review_manager", "admin"] },
      { id: "reliability", label: "Agent Reliability", path: ROUTES.RELIABILITY, roles: ["reviewer", "review_manager", "admin"] },
    ],
  },
  {
    id: "operations",
    label: "Operations",
    items: [
      { id: "integrations", label: "Integrations", path: ROUTES.INTEGRATIONS, roles: ["reviewer", "review_manager", "admin"] },
    ],
  },
  {
    id: "governance",
    label: "Governance",
    items: [
      { id: "admin", label: "Administration", path: "/admin/organizations", roles: ["admin"] },
    ],
  },
]);

export function getVisibleNavGroups(analyst) {
  const role = analyst?.role || "";
  return NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => item.roles.includes(role)),
  })).filter((group) => group.items.length > 0);
}

export function buildInvestigationPath(decisionId) {
  return `${ROUTES.INVESTIGATIONS}/${encodeURIComponent(String(decisionId || ""))}`;
}

export function buildAdminPath(tab = "organizations") {
  const safeTab = ADMIN_TAB_IDS.includes(tab) ? tab : "organizations";
  return `${ROUTES.ADMIN}/${safeTab}`;
}

export function safeReturnPath(candidate) {
  if (typeof candidate !== "string" || !candidate.startsWith("/") || candidate.startsWith("//")) {
    return ROUTES.OVERVIEW;
  }
  if (candidate === ROUTES.LOGIN || candidate === ROUTES.ROOT) {
    return ROUTES.OVERVIEW;
  }
  return candidate;
}

export function isAdminRoutePath(pathname = "") {
  const clean = String(pathname || "").split("?")[0];
  return clean === ROUTES.ADMIN || clean.startsWith(`${ROUTES.ADMIN}/`);
}

export function resolveNavActiveId(pathname = "") {
  const clean = String(pathname || "").split("?")[0];
  if (clean === ROUTES.ROOT || clean === ROUTES.OVERVIEW) return "overview";
  if (clean === ROUTES.INVESTIGATIONS || clean.startsWith(`${ROUTES.INVESTIGATIONS}/`)) {
    return "investigations";
  }
  if (clean === ROUTES.REVIEWS || clean.startsWith(`${ROUTES.REVIEWS}/`)) return "reviews";
  if (clean === ROUTES.EVIDENCE) return "evidence";
  if (clean === ROUTES.RELIABILITY) return "reliability";
  if (clean === ROUTES.NOTIFICATIONS) return "notifications";
  if (clean === ROUTES.INTEGRATIONS) return "integrations";
  if (clean === ROUTES.ADMIN || clean.startsWith(`${ROUTES.ADMIN}/`)) return "admin";
  return null;
}

const ADMIN_TAB_LABELS = Object.freeze({
  organizations: "Organizations",
  analysts: "Analysts",
  policies: "Policies",
  audit: "Audit log",
});

export function getBreadcrumbs(pathname = "") {
  const clean = String(pathname || "").split("?")[0];
  if (clean === ROUTES.ROOT || clean === ROUTES.OVERVIEW) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Overview" }];
  }
  if (clean === ROUTES.INVESTIGATIONS) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Investigations" }];
  }
  if (clean.startsWith(`${ROUTES.INVESTIGATIONS}/`)) {
    const rawId = clean.slice(`${ROUTES.INVESTIGATIONS}/`.length);
    let id = rawId;
    try {
      id = decodeURIComponent(rawId);
    } catch {
      id = rawId;
    }
    return [
      { label: "Investigations", to: ROUTES.INVESTIGATIONS },
      { label: id || "Detail" },
    ];
  }
  if (clean === ROUTES.REVIEWS) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Review Queue" }];
  }
  if (clean === ROUTES.EVIDENCE) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Evidence & Context" }];
  }
  if (clean === ROUTES.RELIABILITY) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Agent Reliability" }];
  }
  if (clean === ROUTES.NOTIFICATIONS) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Notifications" }];
  }
  if (clean === ROUTES.INTEGRATIONS) {
    return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Integrations" }];
  }
  if (clean === ROUTES.ADMIN || clean.startsWith(`${ROUTES.ADMIN}/`)) {
    const tab = clean.slice(`${ROUTES.ADMIN}/`.length);
    const label = ADMIN_TAB_LABELS[tab] || "Organizations";
    return [
      { label: "Administration", to: buildAdminPath("organizations") },
      { label },
    ];
  }
  return [{ label: "TrustSOC", to: ROUTES.OVERVIEW }, { label: "Not Found" }];
}
