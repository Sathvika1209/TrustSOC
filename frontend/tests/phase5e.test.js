import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ApiError,
  DEFAULT_ORGANIZATION_ID,
  activateOrgAnalyst,
  activateOrganization,
  authenticateAnalyst,
  clearAnalystCredentials,
  createOrgPolicyVersion,
  createOrganization,
  deactivateOrgAnalyst,
  getActiveOrganizationId,
  getEffectiveOrgPolicy,
  getOrgAnalyst,
  getOrgPolicyVersion,
  getOrganization,
  listOrgAnalysts,
  listOrgAuditEvents,
  listOrgPolicies,
  listOrganizations,
  provisionOrgAnalyst,
  publishOrgPolicyVersion,
  suspendOrganization,
  updateOrgAnalyst,
  validateOrgPolicy,
} from "../src/api.js";
import {
  applyRawJsonDraftEdit,
  applyStructuredDraftEdit,
  buildStarterPolicyDraft,
  canManageOrganization,
  canManageOrganizationLifecycle,
  clonePolicyAsDraftPayload,
  createInitialPolicyDraftState,
  createRequestGuard,
  extractPolicyEvaluationOutcome,
  getAnalystActionGuards,
  getOrganizationActionGuards,
  getPolicyActionGuards,
  isAdminActor,
  isPlatformAdminActor,
  needsDraftReplacementConfirmation,
  parseDraftNumberInput,
  reconcilePolicyDraftAfterRefresh,
  requiresDirectActivationConfirmation,
  requiresSelfSessionResetAfterUpdate,
  resolveEffectiveAuditOffset,
  resolveSelectedOrganization,
  validateAndNormalizePolicyPayload,
  validateIdentifierInput,
} from "../src/adminHelpers.js";
import {
  ADMIN_NAV_SECTION,
  NAV_SECTIONS,
  getVisibleNavSections,
  persistActiveSection,
  persistAdminTab,
  resolveActiveSection,
  resolveAdminTab,
} from "../src/dashboardState.js";

function withMockFetch(handler, fn) {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, init });
    return handler(url, init, calls);
  };
  return Promise.resolve()
    .then(() => fn(calls))
    .finally(() => {
      globalThis.fetch = originalFetch;
      clearAnalystCredentials();
    });
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

test("1. Auth sets X-TrustSOC-Organization before /auth/me, defaults to default-org, and clears cleanly on sign-out/switch", async () => {
  await withMockFetch(
    async (url, init) => {
      const headers = init.headers || {};
      if (url === "/api/auth/me") {
        const org = headers["X-TrustSOC-Organization"];
        if (org === "org-acme") {
          return jsonResponse(200, {
            analyst_id: "acme-admin",
            role: "admin",
            organization_id: "org-acme",
          });
        }
        return jsonResponse(200, {
          analyst_id: "platform-admin",
          role: "admin",
        });
      }
      return jsonResponse(200, { organizations: [], total: 0 });
    },
    async (calls) => {
      // Default org when omitted/blank
      const defaultProfile = await authenticateAnalyst("platform-admin", "secret-pw", "");
      assert.equal(defaultProfile.organization_id, DEFAULT_ORGANIZATION_ID);
      assert.equal(getActiveOrganizationId(), DEFAULT_ORGANIZATION_ID);
      assert.equal(
        calls[0].init.headers["X-TrustSOC-Organization"],
        DEFAULT_ORGANIZATION_ID,
      );
      assert.match(calls[0].init.headers.Authorization, /^Basic /);

      // Sign out clears both auth token and organization context
      clearAnalystCredentials();
      assert.equal(getActiveOrganizationId(), DEFAULT_ORGANIZATION_ID);
      await listOrganizations();
      assert.equal(calls[1].init.headers.Authorization, undefined);
      assert.equal(calls[1].init.headers["X-TrustSOC-Organization"], undefined);

      // Switch to non-default tenant org-acme
      const acmeProfile = await authenticateAnalyst("acme-admin", "acme-pw", "  org-acme  ");
      assert.equal(acmeProfile.organization_id, "org-acme");
      assert.equal(getActiveOrganizationId(), "org-acme");
      assert.equal(calls[2].init.headers["X-TrustSOC-Organization"], "org-acme");

      // Invalid identifier fails before fetch and clears credentials
      await assert.rejects(
        () => authenticateAnalyst("acme-admin", "acme-pw", "../evil"),
        (err) => err instanceof ApiError && err.status === 422,
      );
      assert.equal(calls.length, 3);
      assert.equal(getActiveOrganizationId(), DEFAULT_ORGANIZATION_ID);

      // Organization mismatch clears credentials
      await assert.rejects(
        () =>
          withMockFetch(
            async () =>
              jsonResponse(200, {
                analyst_id: "spoof",
                role: "admin",
                organization_id: "org-other",
              }),
            () => authenticateAnalyst("spoof", "pw", "org-acme"),
          ),
        (err) => err instanceof ApiError && err.status === 403,
      );
    },
  );
});

test("2. Phase 5D API helpers hit exact backend paths, methods, query params, and preserve structured ApiError", async () => {
  await withMockFetch(
    async (url, init) => {
      if (url === "/api/auth/me") {
        return jsonResponse(200, { analyst_id: "platform-admin", role: "admin" });
      }
      if (url.endsWith("/policies/validate")) {
        return jsonResponse(200, {
          valid: false,
          validation: {
            valid: false,
            errors: [
              {
                code: "DISALLOWED_FACTUAL_EVIDENCE_KIND",
                message: "inferred disallowed",
                field_path: "evidence.allowed_evidence_kinds",
              },
            ],
            warnings: [],
          },
          conflicts: { has_conflicts: false, conflicts: [], warnings: [] },
          content_hash: null,
          policy: null,
        });
      }
      if (url.endsWith("/policies") && init.method === "POST") {
        return jsonResponse(422, {
          detail: {
            code: "policy_conflict",
            validation: { valid: true, errors: [], warnings: [] },
            conflicts: {
              has_conflicts: true,
              conflicts: [
                {
                  code: "REVIEW_EXPIRY_NOT_AFTER_DUE",
                  message: "expiry_hours must exceed due_hours.",
                  fields: ["review.due_hours", "review.expiry_hours"],
                },
              ],
              warnings: [],
            },
          },
        });
      }
      return jsonResponse(200, { ok: true });
    },
    async (calls) => {
      await authenticateAnalyst("platform-admin", "secret-pw", DEFAULT_ORGANIZATION_ID);
      await listOrganizations("suspended");
      await createOrganization({ organization_id: "org-1", name: "Org 1", status: "active" });
      await getOrganization("org-1");
      await activateOrganization("org-1");
      await suspendOrganization("org-1");

      await listOrgAnalysts("org-1", { includeDisabled: false });
      await getOrgAnalyst("org-1", "a1");
      await provisionOrgAnalyst("org-1", {
        analyst_id: "a1",
        role: "reviewer",
        password: "password123",
        enabled: true,
      });
      await updateOrgAnalyst("org-1", "a1", { display_name: "A One" });
      await activateOrgAnalyst("org-1", "a1");
      await deactivateOrgAnalyst("org-1", "a1");

      await listOrgPolicies("org-1", "draft");
      await getEffectiveOrgPolicy("org-1", "2026-07-01T10:00:00Z");
      await getOrgPolicyVersion("org-1", 2);
      const valResult = await validateOrgPolicy("org-1", { policy_id: "p1" });
      assert.equal(valResult.valid, false);

      await assert.rejects(
        () => createOrgPolicyVersion("org-1", { policy_id: "p1" }),
        (err) => {
          assert.ok(err instanceof ApiError);
          assert.equal(err.status, 422);
          assert.equal(err.code, "policy_conflict");
          const outcome = extractPolicyEvaluationOutcome(err);
          assert.equal(outcome.valid, false);
          assert.equal(outcome.conflicts.length, 1);
          return true;
        },
      );

      await publishOrgPolicyVersion("org-1", 1, "2026-07-01T12:00:00Z");
      await publishOrgPolicyVersion("org-1", 1);
      await listOrgAuditEvents("org-1", { limit: 25, offset: 50 });

      const urls = calls.map((c) => `${c.init.method || "GET"} ${c.url}`);
      assert.ok(urls.includes("GET /api/admin/organizations?status=suspended"));
      assert.ok(urls.includes("POST /api/admin/organizations"));
      assert.ok(urls.includes("GET /api/admin/organizations/org-1"));
      assert.ok(urls.includes("POST /api/admin/organizations/org-1/activate"));
      assert.ok(urls.includes("POST /api/admin/organizations/org-1/suspend"));
      assert.ok(urls.includes("GET /api/admin/organizations/org-1/analysts?include_disabled=false"));
      assert.ok(urls.includes("PATCH /api/admin/organizations/org-1/analysts/a1"));
      assert.ok(urls.includes("POST /api/admin/organizations/org-1/analysts/a1/deactivate"));
      assert.ok(urls.includes("GET /api/admin/organizations/org-1/policies?status=draft"));
      assert.ok(
        urls.includes(
          "GET /api/admin/organizations/org-1/policies/effective?effective_at=2026-07-01T10%3A00%3A00Z",
        ),
      );
      assert.ok(urls.includes("GET /api/admin/organizations/org-1/policies/2"));
      assert.ok(urls.includes("POST /api/admin/organizations/org-1/policies/1/publish"));
      assert.ok(
        urls.includes("GET /api/admin/organizations/org-1/audit-events?limit=25&offset=50"),
      );
    },
  );
});

test("3. Role-aware permissions & navigation isolate platform admin, org admin, and non-admins", () => {
  const platformAdmin = { analyst_id: "plat", role: "admin", organization_id: "default-org" };
  const orgAdmin = { analyst_id: "acme-a", role: "admin", organization_id: "org-acme" };
  const manager = { analyst_id: "mgr", role: "review_manager", organization_id: "default-org" };
  const reviewer = { analyst_id: "rev", role: "reviewer", organization_id: "org-acme" };

  assert.equal(isAdminActor(platformAdmin), true);
  assert.equal(isPlatformAdminActor(platformAdmin), true);
  assert.equal(canManageOrganizationLifecycle(platformAdmin), true);
  assert.equal(canManageOrganization(platformAdmin, "org-acme"), true);

  assert.equal(isAdminActor(orgAdmin), true);
  assert.equal(isPlatformAdminActor(orgAdmin), false);
  assert.equal(canManageOrganizationLifecycle(orgAdmin), false);
  assert.equal(canManageOrganization(orgAdmin, "org-acme"), true);
  assert.equal(canManageOrganization(orgAdmin, "org-beta"), false);
  assert.equal(canManageOrganization(orgAdmin, "default-org"), false);

  for (const nonAdmin of [manager, reviewer, null]) {
    assert.equal(isAdminActor(nonAdmin), false);
    assert.equal(canManageOrganization(nonAdmin, "default-org"), false);
    assert.deepEqual(getVisibleNavSections(nonAdmin), [...NAV_SECTIONS]);
  }
  assert.deepEqual(
    getVisibleNavSections(platformAdmin).map((s) => s.id),
    [...NAV_SECTIONS.map((s) => s.id), ADMIN_NAV_SECTION.id],
  );

  // Saved 'administration' section is rejected for non-admins
  const map = new Map();
  const store = {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => map.set(k, v),
    removeItem: (k) => map.delete(k),
  };
  persistActiveSection("administration", store);
  assert.equal(resolveActiveSection(store, reviewer), "investigations");
  assert.equal(resolveActiveSection(store, orgAdmin), "administration");

  persistAdminTab("policies", store);
  assert.equal(resolveAdminTab("organizations", store), "policies");
  persistAdminTab("bogus", store);
  assert.equal(resolveAdminTab("organizations", store), "policies");
});

test("4. Organization, analyst, self-deactivation, self-password-rotation, and archived guards enforce lifecycle rules", () => {
  const platformAdmin = { analyst_id: "plat", role: "admin", organization_id: "default-org" };
  const orgAdmin = { analyst_id: "acme-a", role: "admin", organization_id: "org-acme" };

  const defaultOrgGuards = getOrganizationActionGuards(platformAdmin, {
    organization_id: "default-org",
    status: "active",
  });
  assert.equal(defaultOrgGuards.canSuspend, false);
  assert.match(defaultOrgGuards.suspendDisabledReason, /cannot be suspended/i);

  const archivedOrg = { organization_id: "org-acme", status: "archived" };
  const archivedGuards = getOrganizationActionGuards(platformAdmin, archivedOrg);
  assert.equal(archivedGuards.canActivate, false);
  assert.equal(archivedGuards.canSuspend, false);

  const activeAcme = { organization_id: "org-acme", status: "active" };
  assert.equal(getOrganizationActionGuards(orgAdmin, activeAcme).canSuspend, false);
  assert.equal(getOrganizationActionGuards(platformAdmin, activeAcme).canSuspend, true);

  // Analyst guards: self-deactivation & archived lock
  const selfRow = { analyst_id: "acme-a", organization_id: "org-acme", enabled: true };
  const peerRow = { analyst_id: "acme-rev", organization_id: "org-acme", enabled: true };
  assert.equal(getAnalystActionGuards(orgAdmin, activeAcme, selfRow).canDeactivate, false);
  assert.equal(getAnalystActionGuards(orgAdmin, activeAcme, peerRow).canDeactivate, true);
  assert.equal(getAnalystActionGuards(orgAdmin, archivedOrg, peerRow).canEdit, false);
  assert.equal(getAnalystActionGuards(orgAdmin, archivedOrg, peerRow).canProvision, false);

  assert.equal(
    requiresSelfSessionResetAfterUpdate(orgAdmin, "org-acme", "acme-a", {
      passwordChanged: true,
    }),
    true,
  );
  assert.equal(
    requiresSelfSessionResetAfterUpdate(orgAdmin, "org-acme", "acme-rev", {
      passwordChanged: true,
    }),
    false,
  );
  assert.equal(validateIdentifierInput("../bad", "Organization ID").length > 0, true);
  assert.equal(validateIdentifierInput("org-acme", "Organization ID"), "");
});

test("5. Policy starter draft, cloning, validation outcome parsing, and immutable publishing guards match backend schema", () => {
  const starter = buildStarterPolicyDraft({
    organizationId: "org-acme",
    nextVersion: 1,
  });
  assert.equal(starter.schema_version, 1);
  assert.equal(starter.organization_id, "org-acme");
  assert.equal(starter.status, "draft");
  assert.equal(starter.evidence.promote_candidate_findings, false);
  assert.equal(starter.evidence.require_sufficiency_evaluation, true);
  assert.deepEqual(starter.evidence.allowed_evidence_kinds, ["observed", "analyst_supplied"]);
  assert.equal(starter.challenges.enable_material_challenges, true);
  assert.equal(starter.challenges.allow_approval_with_unresolved_material_challenges, false);
  assert.equal(starter.risk.priority_bands.at(-1).upper_bound, 125);
  assert.equal(starter.review.expiry_hours > starter.review.due_hours, true);
  assert.equal(starter.review.expiring_notice_hours < starter.review.expiry_hours, true);
  assert.equal(
    starter.threat_intel.sources.every((s) => s.treat_as_factual_evidence === false),
    true,
  );

  // Cloning strips server-owned fields and preserves unknown/custom keys
  const persisted = {
    ...starter,
    version: 2,
    status: "active",
    created_at: "2026-07-01T10:00:00Z",
    created_by: "acme-admin",
    content_hash: "abc123",
    custom_extension: { note: "preserve-me" },
  };
  const cloned = clonePolicyAsDraftPayload(persisted, { nextVersion: 3 });
  assert.equal(cloned.version, 3);
  assert.equal(cloned.status, "draft");
  assert.equal(cloned.content_hash, undefined);
  assert.equal(cloned.created_by, undefined);
  assert.deepEqual(cloned.custom_extension, { note: "preserve-me" });

  // Publishing allowed only for draft on modifiable org
  const orgAdmin = { analyst_id: "acme-a", role: "admin", organization_id: "org-acme" };
  const activeOrg = { organization_id: "org-acme", status: "active" };
  const archivedOrg = { organization_id: "org-acme", status: "archived" };
  assert.equal(getPolicyActionGuards(orgAdmin, activeOrg, { status: "draft" }).canPublish, true);
  assert.equal(getPolicyActionGuards(orgAdmin, activeOrg, { status: "active" }).canPublish, false);
  assert.equal(getPolicyActionGuards(orgAdmin, archivedOrg, { status: "draft" }).canPublish, false);

  // HTTP 200 with valid=false must remain invalid when parsed
  const outcome200False = extractPolicyEvaluationOutcome({
    valid: false,
    validation: {
      valid: false,
      errors: [{ code: "CANDIDATE_PROMOTION_FORBIDDEN", message: "forbidden", field_path: "evidence.promote_candidate_findings" }],
      warnings: [{ code: "W1", message: "warning", field_path: "x" }],
    },
    conflicts: {
      has_conflicts: true,
      conflicts: [{ code: "C1", message: "conflict", fields: ["review.due_hours"] }],
      warnings: [],
    },
  });
  assert.equal(outcome200False.valid, false);
  assert.equal(outcome200False.validationErrors.length, 1);
  assert.equal(outcome200False.conflicts.length, 1);
  assert.equal(outcome200False.validationWarnings.length, 1);
});

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

function readComponentSource(relPath) {
  return fs.readFileSync(path.join(SRC_DIR, relPath), "utf8");
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("6. AuditLogPanel org-switch offset reset & out-of-order audit response protection", async () => {
  // Switching targetOrgId while on page 2+ synchronously yields offset 0 without stale-offset fetch
  const page2OrgA = { orgId: "org-a", offset: 50 };
  assert.equal(resolveEffectiveAuditOffset(page2OrgA, "org-a"), 50);
  assert.equal(resolveEffectiveAuditOffset(page2OrgA, "org-b"), 0);

  // Simulate out-of-order audit fetch resolution: org-a page 2 slow, org-b page 1 fast
  const guard = createRequestGuard();
  guard.mount();
  const state = { events: [{ event_id: "initial" }], total: 1, loading: false, error: "", limit: 50 };

  const slowOrgA = createDeferred();
  const reqOrgA = guard.next();
  assert.equal(resolveEffectiveAuditOffset(page2OrgA, "org-a"), 50);
  const pA = slowOrgA.promise.then((res) => {
    if (!guard.isCurrent(reqOrgA)) return;
    state.events = res.events;
    state.total = res.total;
  });

  // Switch org to org-b -> invalidates org-a request, resets offset to 0, preserves limit 50
  guard.invalidate();
  const fastOrgB = createDeferred();
  const nextOffsetForB = resolveEffectiveAuditOffset(page2OrgA, "org-b");
  assert.equal(nextOffsetForB, 0);
  assert.equal(state.limit, 50);
  const reqOrgB = guard.next();
  const pB = fastOrgB.promise.then((res) => {
    if (!guard.isCurrent(reqOrgB)) return;
    state.events = res.events;
    state.total = res.total;
  });

  fastOrgB.resolve({ events: [{ event_id: "org-b-evt-1" }], total: 1 });
  await pB;
  assert.deepEqual(state.events, [{ event_id: "org-b-evt-1" }]);

  // Slower org-a response resolves afterward and MUST NOT overwrite org-b events
  slowOrgA.resolve({ events: [{ event_id: "org-a-stale" }], total: 99 });
  await pA;
  assert.deepEqual(state.events, [{ event_id: "org-b-evt-1" }]);
  assert.equal(state.total, 1);

  // Component source check: single fetch effect using resolveEffectiveAuditOffset without offsetState.orgId in deps
  const auditSrc = readComponentSource("components/admin/AuditLogPanel.jsx");
  assert.match(auditSrc, /resolveEffectiveAuditOffset\(offsetState,\s*targetOrgId\)/);
  assert.match(auditSrc, /reqGuardRef\.current\.invalidate\(\)/);
  assert.doesNotMatch(auditSrc, /offsetState\.orgId.*loadAuditEvents\]/);
});

test("7. Monotonic request guards block stale analyst, policy, and unmounted responses", async () => {
  // Analysts out-of-order + unmount guard
  const analystGuard = createRequestGuard();
  analystGuard.mount();
  let analystState = { rows: [], loading: true, error: "" };

  const slowList = createDeferred();
  const fastList = createDeferred();

  const req1 = analystGuard.next();
  const f1 = slowList.promise.then((rows) => {
    if (!analystGuard.isCurrent(req1)) return;
    analystState = { rows, loading: false, error: "" };
  });

  const req2 = analystGuard.next();
  const f2 = fastList.promise.then((rows) => {
    if (!analystGuard.isCurrent(req2)) return;
    analystState = { rows, loading: false, error: "" };
  });

  fastList.resolve([{ analyst_id: "new-filtered" }]);
  await f2;
  assert.deepEqual(analystState.rows, [{ analyst_id: "new-filtered" }]);

  slowList.resolve([{ analyst_id: "stale-unfiltered" }]);
  await f1;
  assert.deepEqual(analystState.rows, [{ analyst_id: "new-filtered" }]);

  // Policies out-of-order + unmount guard
  const policyGuard = createRequestGuard();
  policyGuard.mount();
  let policyRows = [];
  const slowPol = createDeferred();
  const reqP1 = policyGuard.next();
  const pSlow = slowPol.promise.then((rows) => {
    if (!policyGuard.isCurrent(reqP1)) return;
    policyRows = rows;
  });
  policyGuard.unmount();
  slowPol.resolve([{ version: 99 }]);
  await pSlow;
  assert.deepEqual(policyRows, []);

  // Re-mounting (e.g. React StrictMode) re-enables guard cleanly
  policyGuard.mount();
  const reqP2 = policyGuard.next();
  assert.equal(policyGuard.isCurrent(reqP2), true);
});

test("8. AdminWorkspace and panels eliminate redundant org and post-mutation fetches", () => {
  const workspaceSrc = readComponentSource("components/AdminWorkspace.jsx");
  const analystsSrc = readComponentSource("components/admin/AnalystsPanel.jsx");
  const policiesSrc = readComponentSource("components/admin/PoliciesPanel.jsx");

  // AdminWorkspace must read selectedOrgId via ref rather than refetching listOrganizations on selection change
  assert.match(workspaceSrc, /selectedOrgIdRef\.current\s*=\s*selectedOrgId/);
  assert.match(workspaceSrc, /\[isAdmin,\s*platformAdmin,\s*statusFilter,\s*actorOrgId\]/);

  // AdminWorkspace must NOT feed auditTick back as refreshSignal into AnalystsPanel or PoliciesPanel
  const analystsTag = workspaceSrc.match(/<AnalystsPanel[\s\S]*?\/>/)?.[0] || "";
  const policiesTag = workspaceSrc.match(/<PoliciesPanel[\s\S]*?\/>/)?.[0] || "";
  const auditTag = workspaceSrc.match(/<AuditLogPanel[\s\S]*?\/>/)?.[0] || "";
  assert.ok(analystsTag.length > 0 && policiesTag.length > 0 && auditTag.length > 0);
  assert.doesNotMatch(analystsTag, /refreshSignal=/);
  assert.doesNotMatch(policiesTag, /refreshSignal=/);
  assert.match(auditTag, /refreshSignal=\{auditTick\}/);

  // AnalystsPanel & PoliciesPanel check activeOrgRef & mountedRef around mutations
  assert.match(analystsSrc, /activeOrgRef\.current\s*!==\s*mutationOrgId/);
  assert.match(policiesSrc, /activeOrgRef\.current\s*!==\s*mutationOrgId/);
});

test("9. Dirty policy drafts survive Refresh across structured, raw JSON, invalid JSON, and reset safely on org switch or confirmation", () => {
  const effA = {
    ...buildStarterPolicyDraft({ organizationId: "org-a", nextVersion: 1 }),
    status: "active",
    content_hash: "h1",
    created_at: "2026-07-01T00:00:00Z",
    created_by: "admin",
  };
  let state = createInitialPolicyDraftState("org-a", { effectivePolicy: effA, nextVersion: 2 });
  assert.equal(state.dirty, false);
  assert.equal(state.draftObj.version, 2);

  // 1) Refresh while structured draft is dirty -> preserves edited field
  state = applyStructuredDraftEdit(state, { ...state.draftObj, policy_id: "custom-policy-id" });
  assert.equal(state.dirty, true);
  assert.equal(needsDraftReplacementConfirmation(state), true);
  const afterStructRefresh = reconcilePolicyDraftAfterRefresh(state, {
    organizationId: "org-a",
    effectivePolicy: effA,
    nextVersion: 3,
    forceReset: false,
  });
  assert.equal(afterStructRefresh.draftObj.policy_id, "custom-policy-id");
  assert.equal(afterStructRefresh.dirty, true);

  // 2) Refresh while raw JSON is dirty -> preserves rawJson
  const customRaw = JSON.stringify({ ...afterStructRefresh.draftObj, policy_id: "raw-edited-id" }, null, 2);
  const rawState = applyRawJsonDraftEdit(afterStructRefresh, customRaw);
  assert.equal(rawState.dirty, true);
  assert.equal(rawState.rawJsonError, "");
  const afterRawRefresh = reconcilePolicyDraftAfterRefresh(rawState, {
    organizationId: "org-a",
    effectivePolicy: effA,
    nextVersion: 3,
    forceReset: false,
  });
  assert.equal(afterRawRefresh.draftObj.policy_id, "raw-edited-id");
  assert.equal(afterRawRefresh.rawJson, customRaw);

  // 3) Invalid raw JSON preservation across Refresh
  const invalidState = applyRawJsonDraftEdit(afterRawRefresh, "{ not valid json");
  assert.ok(invalidState.rawJsonError.length > 0);
  assert.equal(invalidState.dirty, true);
  assert.equal(needsDraftReplacementConfirmation(invalidState), true);
  const afterInvalidRefresh = reconcilePolicyDraftAfterRefresh(invalidState, {
    organizationId: "org-a",
    effectivePolicy: effA,
    nextVersion: 3,
    forceReset: false,
  });
  assert.equal(afterInvalidRefresh.rawJson, "{ not valid json");
  assert.equal(afterInvalidRefresh.rawJsonError, invalidState.rawJsonError);

  // 4) Organization switch with unsaved edits -> never carries org-a draft into org-b
  const afterOrgSwitch = reconcilePolicyDraftAfterRefresh(afterInvalidRefresh, {
    organizationId: "org-b",
    effectivePolicy: null,
    nextVersion: 1,
    forceReset: false,
  });
  assert.equal(afterOrgSwitch.organizationId, "org-b");
  assert.equal(afterOrgSwitch.draftObj.organization_id, "org-b");
  assert.equal(afterOrgSwitch.dirty, false);
  assert.equal(afterOrgSwitch.rawJsonError, "");

  // 5) Successful creation/publication forceReset resets dirty draft cleanly
  const dirtyBeforeCreate = applyStructuredDraftEdit(afterOrgSwitch, {
    ...afterOrgSwitch.draftObj,
    policy_id: "org-b-v1",
  });
  const afterCreateReset = reconcilePolicyDraftAfterRefresh(dirtyBeforeCreate, {
    organizationId: "org-b",
    effectivePolicy: null,
    nextVersion: 2,
    forceReset: true,
  });
  assert.equal(afterCreateReset.dirty, false);
  assert.equal(afterCreateReset.draftObj.version, 2);
});

test("10. Direct active-policy creation requires explicit confirmation and exposes supersedes_policy_version", () => {
  const draftStarter = buildStarterPolicyDraft({ organizationId: "org-acme", nextVersion: 2 });
  assert.equal(requiresDirectActivationConfirmation(draftStarter), false);
  assert.equal(requiresDirectActivationConfirmation({ ...draftStarter, status: "active" }), true);
  assert.equal(requiresDirectActivationConfirmation({ ...draftStarter, status: "ACTIVE" }), true);

  const policiesSrc = readComponentSource("components/admin/PoliciesPanel.jsx");
  assert.match(policiesSrc, /requiresDirectActivationConfirmation\(numericCheck\.payload\)/);
  assert.match(policiesSrc, /DIRECT ACTIVE POLICY CREATION/);
  assert.match(policiesSrc, /id="pol-supersedes"/);
  assert.match(policiesSrc, /requestDraftReplacement\(/);
  assert.match(policiesSrc, /UNSAVED DRAFT CHANGES/);
});

test("11. Structured policy numeric inputs allow temporary empty editing and validate cleanly at boundary", () => {
  // Temporary empty & zero edits do NOT snap to 1 or 2
  assert.equal(parseDraftNumberInput(""), "");
  assert.equal(parseDraftNumberInput("   "), "");
  assert.equal(parseDraftNumberInput("0"), 0);
  assert.equal(parseDraftNumberInput("48"), 48);
  assert.equal(parseDraftNumberInput("12.5"), "12.5");

  const validBase = buildStarterPolicyDraft({ organizationId: "org-acme", nextVersion: 2 });
  const okResult = validateAndNormalizePolicyPayload({
    ...validBase,
    version: "2",
    supersedes_policy_version: "",
  });
  assert.equal(okResult.ok, true);
  assert.equal(okResult.payload.version, 2);
  assert.equal(okResult.payload.supersedes_policy_version, null);

  // Empty, zero, out-of-range, non-integer, and invalid supersedes fail cleanly without coercion
  const invalidPayload = {
    ...validBase,
    version: 2,
    supersedes_policy_version: 2,
    evidence: { ...validBase.evidence, min_independent_sources: "" },
    risk: {
      ...validBase.risk,
      priority_bands: [{ upper_bound: 130, priority: "critical" }],
    },
    review: { ...validBase.review, due_hours: 0, expiry_hours: "abc" },
    retention: { ...validBase.retention, audit_retention_days: 1.5 },
  };
  const badResult = validateAndNormalizePolicyPayload(invalidPayload);
  assert.equal(badResult.ok, false);
  const paths = badResult.outcome.validationErrors.map((e) => e.field_path);
  assert.ok(paths.includes("evidence.min_independent_sources"));
  assert.ok(paths.includes("risk.priority_bands[0].upper_bound"));
  assert.ok(paths.includes("review.due_hours"));
  assert.ok(paths.includes("review.expiry_hours"));
  assert.ok(paths.includes("retention.audit_retention_days"));
  assert.ok(paths.includes("supersedes_policy_version"));

  const policiesSrc = readComponentSource("components/admin/PoliciesPanel.jsx");
  assert.doesNotMatch(policiesSrc, /Number\(e\.target\.value\)\s*\|\|\s*[12]/);
});

test("12. Archived organizations disable Load starter draft and guard all policy mutation/replacement handlers", () => {
  const policiesSrc = readComponentSource("components/admin/PoliciesPanel.jsx");
  // Load starter draft disabled prop + handler guard
  assert.match(policiesSrc, /disabled=\{orgArchived \|\| Boolean\(busyKey\)\}[\s\S]*Load starter draft/);
  assert.match(policiesSrc, /function requestDraftReplacement\([\s\S]*if \(orgArchived \|\| busyKey\) return;/);
  assert.match(policiesSrc, /function updateSection\([\s\S]*if \(orgArchived\) return;/);
  assert.match(policiesSrc, /function updateRootField\([\s\S]*if \(orgArchived\) return;/);
  assert.match(policiesSrc, /function handleRawJsonChange\([\s\S]*if \(orgArchived\) return;/);
  assert.match(policiesSrc, /function handleConfirmDirectActivate\([\s\S]*if \(!directActivatePayload \|\| !allowed \|\| orgArchived \|\| busyKey\) return;/);
});

test("13. Switching from archived org to active org under filtered list clears stale targetOrganization and guards out-of-order/failed lookups", async () => {
  const archivedOrg = { organization_id: "org-archived", status: "archived" };
  const activeOrg = { organization_id: "org-active", status: "active" };
  const secondActiveOrg = { organization_id: "org-active-2", status: "active" };
  const filteredArchivedList = [archivedOrg];

  // Currently inspecting archived org
  assert.deepEqual(
    resolveSelectedOrganization(filteredArchivedList, archivedOrg, "org-archived"),
    archivedOrg,
  );

  // Switch to org-active while list is still filtered to archived orgs:
  // targetOrganization still holds archivedOrg, so fallback MUST return null (never archivedOrg)
  assert.equal(
    resolveSelectedOrganization(filteredArchivedList, archivedOrg, "org-active"),
    null,
  );

  // When targetOrganization matches effectiveTargetOrgId, fallback returns it cleanly
  assert.deepEqual(
    resolveSelectedOrganization(filteredArchivedList, activeOrg, "org-active"),
    activeOrg,
  );

  // Simulate out-of-order getOrganization lookups & lookup failure
  const lookupGuard = createRequestGuard();
  lookupGuard.mount();
  let effectiveId = "org-active";
  let targetOrganization = null;

  const slowLookup1 = createDeferred();
  const req1 = lookupGuard.next();
  const org1 = effectiveId;
  const p1 = slowLookup1.promise
    .then((res) => {
      if (!lookupGuard.isCurrent(req1) || effectiveId !== org1) return;
      targetOrganization = res.organization?.organization_id === org1 ? res.organization : null;
    })
    .catch(() => {
      if (!lookupGuard.isCurrent(req1) || effectiveId !== org1) return;
      targetOrganization = null;
    });

  // Switch again to org-active-2 before org-active resolves -> invalidates req1
  lookupGuard.invalidate();
  effectiveId = "org-active-2";
  const fastLookup2 = createDeferred();
  const req2 = lookupGuard.next();
  const org2 = effectiveId;
  const p2 = fastLookup2.promise
    .then((res) => {
      if (!lookupGuard.isCurrent(req2) || effectiveId !== org2) return;
      targetOrganization = res.organization?.organization_id === org2 ? res.organization : null;
    })
    .catch(() => {
      if (!lookupGuard.isCurrent(req2) || effectiveId !== org2) return;
      targetOrganization = null;
    });

  fastLookup2.resolve({ organization: secondActiveOrg });
  await p2;
  assert.deepEqual(
    resolveSelectedOrganization(filteredArchivedList, targetOrganization, effectiveId),
    secondActiveOrg,
  );

  // Older lookup resolves afterward -> ignored, cannot overwrite org-active-2
  slowLookup1.resolve({ organization: activeOrg });
  await p1;
  assert.deepEqual(
    resolveSelectedOrganization(filteredArchivedList, targetOrganization, effectiveId),
    secondActiveOrg,
  );

  // Lookup failure does NOT restore stale archived metadata
  targetOrganization = archivedOrg;
  effectiveId = "org-missing";
  assert.equal(
    resolveSelectedOrganization(filteredArchivedList, targetOrganization, effectiveId),
    null,
  );
  const failedLookup = createDeferred();
  const reqFail = lookupGuard.next();
  const orgFail = effectiveId;
  const pFail = failedLookup.promise
    .then((res) => {
      if (!lookupGuard.isCurrent(reqFail) || effectiveId !== orgFail) return;
      targetOrganization = res.organization || null;
    })
    .catch(() => {
      if (!lookupGuard.isCurrent(reqFail) || effectiveId !== orgFail) return;
      targetOrganization = null;
    });
  failedLookup.reject(new Error("404 not found"));
  await pFail;
  assert.equal(targetOrganization, null);
  assert.equal(
    resolveSelectedOrganization(filteredArchivedList, targetOrganization, effectiveId),
    null,
  );

  // Verify AdminWorkspace uses resolveSelectedOrganization and targetOrgLookupGuardRef
  const workspaceSrc = readComponentSource("components/AdminWorkspace.jsx");
  assert.match(workspaceSrc, /resolveSelectedOrganization\(/);
  assert.match(workspaceSrc, /targetOrgLookupGuardRef/);
  assert.match(workspaceSrc, /current\?\.organization_id\s*===\s*effectiveTargetOrgId\s*\?\s*current\s*:\s*null/);
});
