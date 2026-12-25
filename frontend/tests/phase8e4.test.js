import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DETAIL_TAB_IDS,
  INVESTIGATION_TABS,
  countActiveAssessments,
  countActiveChallengeDrafts,
  filterAlertsJsonValidation,
  filterEvidenceGroups,
  formatContextualReviewError,
  getActionAvailability,
  getChallengeStateBadgeMeta,
  getEvidenceKindMeta,
  getNextTabId,
  isReviewFormDirty,
  isSlaOverdue,
  requiresDecisionConfirmation,
  resolveInvestigationTab,
  validateEvidenceDraftFields,
  validateInlineEvidenceJson,
} from "../src/components/investigation/investigationHelpers.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(__dirname, "..");

function readRel(relPath) {
  return fs.readFileSync(path.join(FRONTEND_ROOT, relPath), "utf8");
}

test("tab resolution honors ?tab= deep links and keyboard navigation wraps cleanly", () => {
  assert.deepEqual([...DETAIL_TAB_IDS], ["reports", "challenges", "trust", "evidence", "review"]);
  assert.equal(INVESTIGATION_TABS.length, 5);

  assert.equal(resolveInvestigationTab("evidence", true, "reports"), "evidence");
  assert.equal(resolveInvestigationTab("challenges", false, "reports"), "challenges");
  assert.equal(resolveInvestigationTab("invalid-tab", true, "reports"), "review");
  assert.equal(resolveInvestigationTab("", false, "trust"), "trust");
  assert.equal(resolveInvestigationTab("", false, "bogus"), "reports");

  assert.equal(getNextTabId("reports", "ArrowRight"), "challenges");
  assert.equal(getNextTabId("review", "ArrowRight"), "reports");
  assert.equal(getNextTabId("reports", "ArrowLeft"), "review");
  assert.equal(getNextTabId("evidence", "Home"), "reports");
  assert.equal(getNextTabId("reports", "End"), "review");
  assert.equal(getNextTabId("reports", "Enter"), null);
});

test("evidence provenance metadata strictly separates factual vs non-factual kinds", () => {
  assert.equal(getEvidenceKindMeta("observed").eligible, true);
  assert.equal(getEvidenceKindMeta("analyst_supplied").eligible, true);
  assert.equal(getEvidenceKindMeta("inferred").eligible, false);
  assert.equal(getEvidenceKindMeta("retrieved_reference").eligible, false);
  assert.equal(getEvidenceKindMeta("observed", true).eligible, false);
  assert.equal(getEvidenceKindMeta("unknown_kind").eligible, false);

  // Non-color-only symbols are unique and non-empty.
  const symbols = new Set([
    getEvidenceKindMeta("observed").symbol,
    getEvidenceKindMeta("analyst_supplied").symbol,
    getEvidenceKindMeta("inferred").symbol,
    getEvidenceKindMeta("retrieved_reference").symbol,
    getEvidenceKindMeta("observed", true).symbol,
  ]);
  assert.equal(symbols.size, 5);

  const sampleGroups = [
    {
      categoryKey: "identity_telemetry",
      categoryLabel: "Identity",
      items: [
        {
          item: {
            evidence_id: "ev-1",
            kind: "observed",
            source_name: "Okta",
            source_id: "okta-prod",
            provenance: { field_path: "user.username", category: "identity_telemetry" },
            value: { username: "j.smith" },
          },
          owner: "context_analysis",
          isFailedOnly: false,
        },
        {
          item: {
            evidence_id: "ev-2",
            kind: "retrieved_reference",
            source_name: "MITRE ATT&CK",
            source_id: "mitre-t1078",
            provenance: { field_path: "technique.id", category: "identity_telemetry" },
            value: "T1078",
          },
          owner: "threat_intelligence",
          isFailedOnly: false,
        },
        {
          item: {
            evidence_id: "ev-3",
            kind: "observed",
            source_name: "Broken Sensor",
            source_id: "broken-1",
            provenance: { field_path: "user.email", category: "identity_telemetry" },
            value: "a@b.test",
          },
          owner: "threat_intelligence",
          isFailedOnly: true,
        },
      ],
    },
  ];

  const onlyObserved = filterEvidenceGroups(sampleGroups, { kindFilter: "observed" });
  assert.equal(onlyObserved.length, 1);
  assert.deepEqual(
    onlyObserved[0].items.map((x) => x.item.evidence_id),
    ["ev-1"],
  );

  const onlyRefs = filterEvidenceGroups(sampleGroups, { kindFilter: "retrieved_reference" });
  assert.deepEqual(
    onlyRefs[0].items.map((x) => x.item.evidence_id),
    ["ev-2"],
  );

  const byQuery = filterEvidenceGroups(sampleGroups, { query: "okta-prod" });
  assert.deepEqual(
    byQuery[0].items.map((x) => x.item.evidence_id),
    ["ev-1"],
  );

  const noMatch = filterEvidenceGroups(sampleGroups, { query: "does-not-exist" });
  assert.equal(noMatch.length, 0);
});

test("inline evidence validation rejects malformed JSON, empty objects, and colliding IDs", () => {
  assert.equal(validateInlineEvidenceJson("").valid, false);
  assert.equal(validateInlineEvidenceJson("{bad json").valid, false);
  assert.equal(validateInlineEvidenceJson("{}").valid, false);
  assert.equal(validateInlineEvidenceJson('{"username": "alice"}').valid, true);
  assert.equal(validateInlineEvidenceJson("Verified via Okta ticket INC-42").valid, true);

  const colliding = validateEvidenceDraftFields(
    {
      evidenceId: "ev-existing-1",
      category: "identity_telemetry",
      fieldPath: "user.username",
      sourceId: "analyst:alice",
      value: '{"username": "bob"}',
    },
    new Set(["ev-existing-1"]),
  );
  assert.equal(colliding.valid, false);
  assert.ok(colliding.errors.evidenceId.includes("already exists"));

  const malformed = validateEvidenceDraftFields(
    {
      evidenceId: "ev-new-1",
      category: "identity_telemetry",
      fieldPath: "",
      sourceId: "analyst:alice",
      value: "{not-json",
    },
    new Set(),
  );
  assert.equal(malformed.valid, false);
  assert.ok(malformed.errors.fieldPath);
  assert.ok(malformed.errors.value.includes("Malformed JSON"));

  const valid = validateEvidenceDraftFields(
    {
      evidenceId: "ev-new-2",
      category: "identity_telemetry",
      fieldPath: "user.username",
      sourceId: "analyst:alice",
      value: '{"username": "alice"}',
    },
    new Set(["ev-existing-1"]),
  );
  assert.equal(valid.valid, true);
  assert.deepEqual(valid.errors, {});
});

test("challenge badge metadata communicates state without color alone", () => {
  const unresolved = getChallengeStateBadgeMeta({
    status: "unresolved",
    blocking: true,
    reopened: false,
  });
  assert.equal(unresolved.symbol, "!");
  assert.equal(unresolved.isBlocking, true);

  const acknowledged = getChallengeStateBadgeMeta({
    status: "acknowledged_by_analyst",
    blocking: true,
    reopened: false,
  });
  assert.equal(acknowledged.symbol, "◌");
  assert.equal(acknowledged.isBlocking, true);

  const reopened = getChallengeStateBadgeMeta({
    status: "unresolved",
    blocking: true,
    reopened: true,
  });
  assert.equal(reopened.symbol, "↻");
  assert.equal(reopened.isReopened, true);
  assert.ok(reopened.label.includes("Reopened"));

  const resolved = getChallengeStateBadgeMeta({
    status: "resolved_with_evidence",
    blocking: false,
    reopened: false,
  });
  assert.equal(resolved.symbol, "✓");
  assert.equal(resolved.isBlocking, false);
});

test("review action availability explains role, assignment, state, and material blockers", () => {
  const claimable = getActionAvailability({
    review: { required: true, status: "PENDING", assigned_analyst_id: null },
    actor: { analyst_id: "a1", role: "reviewer" },
    approvalBlockers: { blocked: false, blockingChallengeIds: [] },
    selectedAction: "approve",
  });
  assert.equal(claimable.canClaim, true);
  assert.equal(claimable.canStart, false);
  assert.ok(claimable.startUnavailableReason.length > 0);

  const assignedToOther = getActionAvailability({
    review: { required: true, status: "ASSIGNED", assigned_analyst_id: "a2" },
    actor: { analyst_id: "a1", role: "reviewer" },
    approvalBlockers: { blocked: false, blockingChallengeIds: [] },
    selectedAction: "approve",
  });
  assert.equal(assignedToOther.canClaim, false);
  assert.ok(assignedToOther.claimUnavailableReason.includes("a2"));
  assert.equal(assignedToOther.canStart, false);
  assert.ok(assignedToOther.startUnavailableReason.includes("assigned analyst"));

  const blocked = getActionAvailability({
    review: { required: true, status: "IN_REVIEW", assigned_analyst_id: "a1" },
    actor: { analyst_id: "a1", role: "reviewer" },
    approvalBlockers: { blocked: true, blockingChallengeIds: ["ch-1"] },
    selectedAction: "approve",
    challengeDrafts: { "ch-1": { mode: "acknowledged_by_analyst" } },
  });
  assert.deepEqual(blocked.remainingBlockingIds, ["ch-1"]);
  assert.ok(blocked.actionBlockedReason.includes("ch-1"));

  const resolving = getActionAvailability({
    review: { required: true, status: "IN_REVIEW", assigned_analyst_id: "a1" },
    actor: { analyst_id: "a1", role: "reviewer" },
    approvalBlockers: { blocked: true, blockingChallengeIds: ["ch-1"] },
    selectedAction: "approve",
    challengeDrafts: { "ch-1": { mode: "resolved_with_evidence" } },
  });
  assert.deepEqual(resolving.remainingBlockingIds, []);
  assert.equal(resolving.actionBlockedReason, "");
});

test("dirty state, confirmation rules, SLA overdue, and contextual error messages", () => {
  assert.equal(isReviewFormDirty({}), false);
  assert.equal(isReviewFormDirty({ rationale: "Checked EDR logs" }), true);
  assert.equal(
    isReviewFormDirty({ challengeDrafts: { c1: { mode: "skip" } } }),
    false,
  );
  assert.equal(
    isReviewFormDirty({ challengeDrafts: { c1: { mode: "resolved_with_evidence" } } }),
    true,
  );
  assert.equal(
    isReviewFormDirty({ inlineEvidenceDrafts: { c1: { fieldPath: "user.username" } } }),
    true,
  );
  assert.equal(
    isReviewFormDirty({ assessments: { "risk_assessment:f1": { disposition: "upheld" } } }),
    true,
  );

  assert.equal(countActiveChallengeDrafts({ c1: { mode: "skip" }, c2: { mode: "resolved_with_evidence" } }), 1);
  assert.equal(countActiveAssessments({ a: { disposition: "not_assessed" }, b: { disposition: "overturned" } }), 1);

  assert.equal(requiresDecisionConfirmation("approve", null), false);
  assert.equal(requiresDecisionConfirmation("request_more_evidence", null), false);
  assert.equal(requiresDecisionConfirmation("reject", null), true);
  assert.equal(requiresDecisionConfirmation("modify", null), true);
  assert.equal(requiresDecisionConfirmation("approve", { feedback_id: "fb-1" }), true);

  assert.equal(
    isSlaOverdue({ status: "IN_REVIEW", due_at: "2020-01-01T00:00:00Z" }, Date.parse("2026-01-01T00:00:00Z")),
    true,
  );
  assert.equal(
    isSlaOverdue({ status: "RESOLVED", due_at: "2020-01-01T00:00:00Z" }, Date.parse("2026-01-01T00:00:00Z")),
    false,
  );
  assert.equal(
    isSlaOverdue({ status: "PENDING", due_at: "2030-01-01T00:00:00Z" }, Date.parse("2026-01-01T00:00:00Z")),
    false,
  );

  assert.ok(formatContextualReviewError({ status: 403, detail: "Forbidden" }).includes("role or review assignment"));
  assert.ok(formatContextualReviewError({ status: 409, detail: "Conflict" }).includes("changed in another session"));
  assert.ok(formatContextualReviewError({ status: 422, detail: "Bad" }).includes("highlighted fields"));
  assert.ok(formatContextualReviewError({ status: 0, detail: "Offline" }).includes("preserved"));

  assert.equal(filterAlertsJsonValidation("generic_siem_json", "").valid, false);
  assert.equal(filterAlertsJsonValidation("generic_siem_json", "[1,2]").valid, false);
  assert.equal(filterAlertsJsonValidation("generic_siem_json", "{bad").valid, false);
  assert.equal(filterAlertsJsonValidation("generic_siem_json", '{"event":"test"}').valid, true);
  assert.equal(filterAlertsJsonValidation("syslog", "<13>Dec 25 host app: msg").valid, true);
});

test("DecisionDetails is cleanly decomposed and wires accessibility, focus traps, and safe error handling", () => {
  const shim = readRel("src/components/DecisionDetails.jsx");
  assert.ok(shim.includes('./investigation/DecisionDetails.jsx'));

  const expectedFiles = [
    "src/components/investigation/investigationHelpers.js",
    "src/components/investigation/SharedParts.jsx",
    "src/components/investigation/InvestigationHeader.jsx",
    "src/components/investigation/InvestigationTabs.jsx",
    "src/components/investigation/ReportsTab.jsx",
    "src/components/investigation/TrustTab.jsx",
    "src/components/investigation/EvidenceTab.jsx",
    "src/components/investigation/ChallengesTab.jsx",
    "src/components/investigation/AssessmentEditor.jsx",
    "src/components/investigation/ChallengeResolutionEditor.jsx",
    "src/components/investigation/ReviewTab.jsx",
    "src/components/investigation/DecisionDetails.jsx",
  ];
  for (const rel of expectedFiles) {
    assert.ok(fs.existsSync(path.join(FRONTEND_ROOT, rel)), `Missing extracted file: ${rel}`);
  }

  const tabsSource = readRel("src/components/investigation/InvestigationTabs.jsx");
  assert.ok(tabsSource.includes('role="tablist"'));
  assert.ok(tabsSource.includes('role="tab"'));
  assert.ok(tabsSource.includes("aria-controls="));
  assert.ok(tabsSource.includes("handleKeyDown"));

  const orchestrator = readRel("src/components/investigation/DecisionDetails.jsx");
  assert.ok(orchestrator.includes('role="tabpanel"'));
  assert.ok(orchestrator.includes("focusedChallengeId"));
  assert.ok(orchestrator.includes("onTabChange"));

  const reviewSource = readRel("src/components/investigation/ReviewTab.jsx");
  assert.ok(reviewSource.includes("lifecycleError"));
  assert.ok(reviewSource.includes("formError"));
  assert.ok(reviewSource.includes("beforeunload"));
  assert.ok(reviewSource.includes("confirmDiscard"));
  assert.ok(reviewSource.includes("pendingConfirm"));
  assert.ok(reviewSource.includes("const busy = submitting || lifecycleBusy;"));

  const detailPage = readRel("src/pages/InvestigationDetailPage.jsx");
  assert.ok(detailPage.includes("requestedTab={requestedTab}"));
  assert.ok(detailPage.includes("onTabChange={handleTabChange}"));
  assert.ok(detailPage.includes("Action saved, but refreshing the displayed decision failed"));

  const viewerSource = readRel("src/components/InspectableContent.jsx");
  assert.ok(viewerSource.includes("previousFocusRef"));
  assert.ok(viewerSource.includes('event.key === "Tab"'));

  const newAlertSource = readRel("src/components/NewAlertDialog.jsx");
  assert.ok(newAlertSource.includes("confirmDiscard"));
  assert.ok(newAlertSource.includes("previousFocusRef"));
  assert.ok(newAlertSource.includes("filterAlertsJsonValidation"));

  const appSource = readRel("src/App.jsx");
  assert.ok(appSource.includes("Do not block opening the linked investigation"));
});
