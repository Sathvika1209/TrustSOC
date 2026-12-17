import test from "node:test";
import assert from "node:assert/strict";

import {
  ANALYST_EVIDENCE_CATEGORIES,
  CHALLENGE_RESOLUTION_STATUSES,
  buildAnalystEvidenceItem,
  buildPhase3FeedbackPayload,
  formatApiErrorMessage,
  formatChallengeDisplayState,
  getApprovalBlockers,
  getEligibleResolutionEvidence,
  normalizeDecisionPhase3,
  validateAndBuildChallengeResolutions,
} from "../src/challenges.js";
import {
  THEME_STORAGE_KEY,
  THEMES,
  applyTheme,
  persistTheme,
  resolveInitialTheme,
  toggleThemeValue,
} from "../src/theme.js";

function samplePhase3Decision(overrides = {}) {
  return {
    decision_id: "dec-101",
    investigation_id: "inv-101",
    decision_report: {
      status: "completed",
      metadata: {
        decision: {
          decision_status: "escalate",
        },
      },
    },
    review_status: {
      required: true,
      status: "IN_REVIEW",
      assigned_analyst_id: "analyst-alice",
    },
    evidence: {
      context: [
        {
          evidence_id: "ev-obs-1",
          kind: "observed",
          source_id: "edr-host-1",
          source_name: "EDR Telemetry",
          value: { process: "powershell.exe", pid: 4412 },
          provenance: { category: "endpoint_telemetry", field_path: "process.name" },
        },
        {
          evidence_id: "ev-inf-1",
          kind: "inferred",
          source_id: "risk-agent",
          source_name: "Risk Inference",
          value: { level: "high" },
          provenance: { category: "security_event_context" },
        },
        {
          evidence_id: "ev-ref-1",
          kind: "retrieved_reference",
          source_id: "attack-corpus",
          source_name: "MITRE T1059",
          value: { technique: "T1059" },
          provenance: { corpus: "mitre_attack" },
        },
      ],
      specialists: {},
      decision: [],
    },
    evidence_sufficiency: {
      overall: {
        target_scope: "investigation",
        target_id: "inv-101",
        status: "insufficient",
        rationale: "Impact dimension lacks verified asset criticality.",
        supporting_evidence_ids: ["ev-obs-1"],
        contradicting_evidence_ids: [],
        ineligible_evidence_ids: ["ev-inf-1"],
        missing_requirements: ["asset_and_vulnerability_context"],
        independent_source_count: 1,
        blocking_challenge_ids: ["ch-mat-1"],
      },
      risk_dimensions: {
        severity: {
          target_scope: "risk_dimension",
          target_id: "severity",
          status: "sufficient",
          rationale: "Direct host telemetry supports severity rating.",
          supporting_evidence_ids: ["ev-obs-1"],
          missing_requirements: [],
          independent_source_count: 1,
          blocking_challenge_ids: [],
        },
        likelihood: {
          target_scope: "risk_dimension",
          target_id: "likelihood",
          status: "conflicting",
          rationale: "Contradictory port observation.",
          supporting_evidence_ids: ["ev-obs-1"],
          missing_requirements: [],
          independent_source_count: 1,
          blocking_challenge_ids: ["ch-mat-1"],
        },
        impact: {
          target_scope: "risk_dimension",
          target_id: "impact",
          status: "insufficient",
          rationale: "Missing asset criticality.",
          supporting_evidence_ids: [],
          missing_requirements: ["asset.criticality"],
          independent_source_count: 0,
          blocking_challenge_ids: [],
        },
      },
      claims: [
        {
          target_scope: "claim",
          target_id: "claim-powershell",
          status: "sufficient",
          rationale: "Observed process telemetry supports claim.",
          supporting_evidence_ids: ["ev-obs-1"],
          missing_requirements: [],
          independent_source_count: 1,
          blocking_challenge_ids: [],
        },
        {
          target_scope: "claim",
          target_id: "claim-t1059-candidate",
          status: "unverifiable",
          rationale: "Retrieved reference only.",
          supporting_evidence_ids: ["ev-ref-1"],
          missing_requirements: ["observed_script_block"],
          independent_source_count: 0,
          blocking_challenge_ids: [],
        },
      ],
    },
    independent_challenges: [
      {
        challenge_id: "ch-mat-1",
        category: "contradictory_evidence",
        materiality: "material",
        target_scope: "risk_dimension",
        target_id: "likelihood",
        affected_conclusion: "Likelihood elevated despite conflicting flow port.",
        challenged_assumption: "Assumed destination port 4444 is anomalous.",
        materiality_rationale: "Directly alters risk escalation threshold.",
        challenged_finding_refs: ["risk_assessment:f-1"],
        supporting_evidence_ids: ["ev-obs-1"],
        missing_context_categories: ["network_flow"],
      },
      {
        challenge_id: "ch-adv-1",
        category: "plausible_benign_alternative",
        materiality: "advisory",
        target_scope: "claim",
        target_id: "claim-powershell",
        affected_conclusion: "PowerShell execution may be administrative.",
        challenged_assumption: "Execution from scheduled task context not verified.",
        materiality_rationale: "Advisory context check only.",
        challenged_finding_refs: [],
        supporting_evidence_ids: ["ev-obs-1"],
        missing_context_categories: [],
      },
    ],
    challenge_resolutions: [
      {
        challenge_id: "ch-mat-1",
        category: "contradictory_evidence",
        materiality: "material",
        target_scope: "risk_dimension",
        target_id: "likelihood",
        affected_conclusion: "Likelihood elevated despite conflicting flow port.",
        status: "unresolved",
        blocking: true,
        reopened: false,
        supporting_evidence_ids: [],
        rationale: "",
        history: [],
      },
      {
        challenge_id: "ch-adv-1",
        category: "plausible_benign_alternative",
        materiality: "advisory",
        target_scope: "claim",
        target_id: "claim-powershell",
        affected_conclusion: "PowerShell execution may be administrative.",
        status: "unresolved",
        blocking: false,
        reopened: false,
        supporting_evidence_ids: [],
        rationale: "",
        history: [],
      },
    ],
    blocking_challenge_ids: ["ch-mat-1"],
    reopened_challenge_ids: [],
    unresolved_material_challenge_ids: ["ch-mat-1"],
    has_unresolved_material_challenges: true,
    ...overrides,
  };
}

test("1 & 2. Normalizes evidence sufficiency hierarchy and material vs advisory challenges", () => {
  const normalized = normalizeDecisionPhase3(samplePhase3Decision());

  assert.equal(normalized.hasPhase3Data, true);
  assert.equal(normalized.evidenceSufficiency.overall.status, "insufficient");
  assert.equal(normalized.evidenceSufficiency.riskDimensions.severity.status, "sufficient");
  assert.equal(normalized.evidenceSufficiency.riskDimensions.likelihood.status, "conflicting");
  assert.equal(normalized.evidenceSufficiency.riskDimensions.impact.status, "insufficient");
  assert.equal(normalized.evidenceSufficiency.claims.length, 2);
  assert.equal(normalized.evidenceSufficiency.claims[1].status, "unverifiable");

  assert.equal(normalized.counts.total, 2);
  assert.equal(normalized.counts.material, 1);
  assert.equal(normalized.counts.advisory, 1);
  assert.equal(normalized.counts.blocking, 1);

  const [materialChallenge, advisoryChallenge] = normalized.challenges;
  assert.equal(materialChallenge.materiality, "material");
  assert.equal(materialChallenge.blocking, true);
  assert.equal(
    materialChallenge.challengedAssumption,
    "Assumed destination port 4444 is anomalous.",
  );
  assert.equal(advisoryChallenge.materiality, "advisory");
  assert.equal(advisoryChallenge.blocking, false);
});

test("3. Distinguishes unresolved, acknowledged, resolved, and reopened challenge display states", () => {
  assert.deepEqual(
    formatChallengeDisplayState({ status: "unresolved", blocking: true, reopened: false }),
    {
      statusKey: "unresolved",
      label: "Unresolved",
      tone: "danger",
      isBlocking: true,
      isReopened: false,
    },
  );
  assert.deepEqual(
    formatChallengeDisplayState({
      status: "acknowledged_by_analyst",
      blocking: true,
      reopened: false,
    }),
    {
      statusKey: "acknowledged_by_analyst",
      label: "Acknowledged",
      tone: "warn",
      isBlocking: true,
      isReopened: false,
    },
  );
  assert.deepEqual(
    formatChallengeDisplayState({
      status: "resolved_with_evidence",
      blocking: false,
      reopened: false,
    }),
    {
      statusKey: "resolved_with_evidence",
      label: "Resolved with evidence",
      tone: "ok",
      isBlocking: false,
      isReopened: false,
    },
  );
  assert.deepEqual(
    formatChallengeDisplayState({ status: "unresolved", blocking: true, reopened: true }),
    {
      statusKey: "reopened",
      label: "Reopened · Unresolved",
      tone: "danger",
      isBlocking: true,
      isReopened: true,
    },
  );
});

test("4. Validates and builds challenge acknowledgement submissions", () => {
  const { challenges } = normalizeDecisionPhase3(samplePhase3Decision());

  const missingRationale = validateAndBuildChallengeResolutions({
    challenges,
    drafts: {
      "ch-adv-1": {
        mode: CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED,
        rationale: "   ",
      },
    },
  });
  assert.equal(missingRationale.errors.length, 1);
  assert.match(missingRationale.errors[0], /requires a rationale/);

  const validAck = validateAndBuildChallengeResolutions({
    challenges,
    drafts: {
      "ch-adv-1": {
        mode: CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED,
        rationale: "Checked task scheduler; advisory note recorded.",
        provenanceNotes: "Ticket SOC-412",
      },
    },
  });
  assert.equal(validAck.errors.length, 0);
  assert.deepEqual(validAck.resolutions, [
    {
      challenge_id: "ch-adv-1",
      status: "acknowledged_by_analyst",
      rationale: "Checked task scheduler; advisory note recorded.",
      supporting_evidence_ids: [],
      target_scope: "claim",
      target_id: "claim-powershell",
      provenance_notes: "Ticket SOC-412",
    },
  ]);
});

test("5. Builds valid analyst_evidence items and excludes ineligible inferred/reference evidence", () => {
  const decision = samplePhase3Decision();
  const eligible = getEligibleResolutionEvidence(decision);
  assert.deepEqual(
    eligible.map((item) => item.evidence_id),
    ["ev-obs-1"],
  );

  const built = buildAnalystEvidenceItem({
    evidenceId: "ev-analyst-net-1",
    category: "network_flow",
    fieldPath: "flow.destination_port",
    sourceId: "netflow:analyst-alice",
    sourceName: "Analyst NetFlow Query",
    value: '{"destination_port": 4444, "confirmed": true}',
    challengeId: "ch-mat-1",
  });
  assert.equal(built.errors.length, 0);
  assert.equal(built.item.kind, "analyst_supplied");
  assert.deepEqual(built.item.value, { destination_port: 4444, confirmed: true });
  assert.deepEqual(built.item.provenance, {
    category: "network_flow",
    field_path: "flow.destination_port",
    challenge_id: "ch-mat-1",
    source: {
      status: "analyst_supplied",
      value: "netflow:analyst-alice",
    },
  });
  assert.ok(ANALYST_EVIDENCE_CATEGORIES.includes("network_flow"));

  const { challenges } = normalizeDecisionPhase3(decision);
  const missingSupporting = validateAndBuildChallengeResolutions({
    challenges,
    drafts: {
      "ch-mat-1": {
        mode: CHALLENGE_RESOLUTION_STATUSES.RESOLVED,
        rationale: "Verified port in PCAP.",
        supportingEvidenceIds: [],
      },
    },
  });
  assert.equal(missingSupporting.errors.length, 1);
  assert.match(missingSupporting.errors[0], /eligible supporting evidence/);

  const validResolution = validateAndBuildChallengeResolutions({
    challenges,
    drafts: {
      "ch-mat-1": {
        mode: CHALLENGE_RESOLUTION_STATUSES.RESOLVED,
        rationale: "Verified destination port 4444 against raw PCAP.",
        supportingEvidenceIds: [built.item.evidence_id],
      },
    },
    analystEvidence: [built.item],
  });
  assert.equal(validResolution.errors.length, 0);

  const payload = buildPhase3FeedbackPayload({
    analystId: "analyst-alice",
    action: "approve",
    rationale: "Material challenge resolved with analyst packet capture evidence.",
    selectedAction: "isolate_host",
    challengeResolutions: validResolution.resolutions,
    analystEvidence: [built.item],
    idempotencyKey: "idem-1",
  });
  assert.equal(payload.challenge_resolutions.length, 1);
  assert.equal(payload.analyst_evidence.length, 1);
  assert.equal(payload.selected_action, "isolate_host");
});

test("6. Formats backend HTTP 422/409 error payloads cleanly", () => {
  const err422 = new Error(
    JSON.stringify([
      {
        loc: ["body", "analyst_evidence", 0, "provenance"],
        msg: "Field required",
      },
    ]),
  );
  assert.equal(
    formatApiErrorMessage(err422),
    "analyst_evidence.0.provenance: Field required",
  );
  assert.equal(
    formatApiErrorMessage(new Error("Cannot approve review while material challenges remain.")),
    "Cannot approve review while material challenges remain.",
  );
});

test("7 & 8. Computes approval blockers and reopened review state with correction history", () => {
  const acknowledgedMaterial = samplePhase3Decision({
    review_status: {
      required: true,
      status: "ASSIGNED",
      assigned_analyst_id: "analyst-alice",
    },
    challenge_resolutions: [
      {
        challenge_id: "ch-mat-1",
        category: "contradictory_evidence",
        materiality: "material",
        target_scope: "risk_dimension",
        target_id: "likelihood",
        status: "acknowledged_by_analyst",
        blocking: true,
        reopened: true,
        supporting_evidence_ids: [],
        rationale: "Acknowledged prior resolution was superseded.",
        history: [
          {
            feedback_id: "fb-res",
            revision: 0,
            action: "request_more_evidence",
            analyst_id: "analyst-alice",
            status: "resolved_with_evidence",
            rationale: "Initial evidence",
            effective: false,
          },
          {
            feedback_id: "fb-corr",
            revision: 1,
            action: "request_more_evidence",
            analyst_id: "analyst-alice",
            status: "acknowledged_by_analyst",
            rationale: "Superseding correction reopened challenge",
            effective: true,
          },
        ],
      },
    ],
    blocking_challenge_ids: ["ch-mat-1"],
    reopened_challenge_ids: ["ch-mat-1"],
    unresolved_material_challenge_ids: ["ch-mat-1"],
    has_unresolved_material_challenges: true,
  });

  const blockers = getApprovalBlockers(acknowledgedMaterial);
  assert.equal(blockers.blocked, true);
  assert.deepEqual(blockers.blockingChallengeIds, ["ch-mat-1"]);
  assert.deepEqual(blockers.reopenedChallengeIds, ["ch-mat-1"]);
  assert.match(blockers.summary, /1 reopened/);

  const normalized = normalizeDecisionPhase3(acknowledgedMaterial);
  assert.equal(normalized.challenges[0].history.length, 2);
  assert.equal(normalized.challenges[0].history[0].effective, false);
  assert.equal(normalized.challenges[0].reopened, true);
});

test("9. Handles legacy decision and review payloads without Phase 3 metadata safely", () => {
  const legacy = {
    decision_id: "dec-legacy-1",
    investigation_id: "inv-legacy-1",
    decision_report: {
      status: "completed",
      metadata: {
        decision: {
          decision_status: "monitor",
        },
      },
    },
    review_status: {
      required: false,
      status: "NOT_REQUIRED",
    },
    feedback_events: [],
  };

  const normalized = normalizeDecisionPhase3(legacy);
  assert.equal(normalized.hasPhase3Data, false);
  assert.equal(normalized.evidenceSufficiency, null);
  assert.deepEqual(normalized.challenges, []);
  assert.deepEqual(normalized.blockingChallengeIds, []);
  assert.deepEqual(normalized.reopenedChallengeIds, []);
  assert.equal(normalized.hasUnresolvedMaterialChallenges, false);

  const blockers = getApprovalBlockers(legacy);
  assert.equal(blockers.blocked, false);
  assert.equal(blockers.summary, "");
});

test("10. Resolves, persists, toggles, and applies light and dark themes", () => {
  const storeMap = new Map();
  const mockStorage = {
    getItem: (key) => storeMap.get(key) ?? null,
    setItem: (key, val) => storeMap.set(key, val),
  };

  // Defaults to dark when neither storage nor light preference matches.
  assert.equal(
    resolveInitialTheme({
      storage: mockStorage,
      matchMedia: () => ({ matches: false }),
    }),
    THEMES.DARK,
  );

  // Respects OS light preference when nothing is persisted.
  assert.equal(
    resolveInitialTheme({
      storage: mockStorage,
      matchMedia: (q) => ({ matches: q === "(prefers-color-scheme: light)" }),
    }),
    THEMES.LIGHT,
  );

  // Explicit persisted theme overrides OS preference.
  persistTheme(THEMES.DARK, mockStorage);
  assert.equal(storeMap.get(THEME_STORAGE_KEY), THEMES.DARK);
  assert.equal(
    resolveInitialTheme({
      storage: mockStorage,
      matchMedia: () => ({ matches: true }),
    }),
    THEMES.DARK,
  );

  assert.equal(toggleThemeValue(THEMES.DARK), THEMES.LIGHT);
  assert.equal(toggleThemeValue(THEMES.LIGHT), THEMES.DARK);

  const attrs = new Map();
  const metaAttrs = new Map();
  const mockDocument = {
    documentElement: {
      style: {},
      setAttribute: (k, v) => attrs.set(k, v),
    },
    querySelector: () => ({
      setAttribute: (k, v) => metaAttrs.set(k, v),
    }),
  };
  applyTheme(THEMES.LIGHT, mockDocument);
  assert.equal(attrs.get("data-theme"), "light");
  assert.equal(mockDocument.documentElement.style.colorScheme, "light");
  assert.equal(metaAttrs.get("content"), "#f3f5f8");
});

test("11. Excludes failed-specialist-only evidence and handles queue items with unmerged challenges", () => {
  const withFailedAgent = samplePhase3Decision({
    specialist_reports: {
      risk_assessment: { status: "failed" },
      context_analysis: { status: "completed" },
    },
    evidence: {
      context: [
        {
          evidence_id: "ev-ctx-1",
          kind: "observed",
          source_id: "siem",
          source_name: "SIEM",
          value: { ok: true },
          provenance: { category: "security_event_context", field_path: "event_type" },
        },
      ],
      specialists: {
        risk_assessment: [
          {
            evidence_id: "ev-failed-only",
            kind: "observed",
            source_id: "risk-src",
            source_name: "Failed Risk",
            value: { level: "high" },
            provenance: { category: "security_event_context", field_path: "event_type" },
          },
          {
            evidence_id: "ev-ctx-1",
            kind: "observed",
            source_id: "siem",
            source_name: "SIEM",
            value: { ok: true },
            provenance: { category: "security_event_context", field_path: "event_type" },
          },
        ],
        context_analysis: [
          {
            evidence_id: "ev-ctx-agent-1",
            kind: "observed",
            source_id: "cmdb",
            source_name: "CMDB",
            value: { tier: "high" },
            provenance: { category: "asset_and_vulnerability_context", field_path: "asset.criticality" },
          },
        ],
      },
      decision: [],
    },
  });

  const eligible = getEligibleResolutionEvidence(withFailedAgent).map((item) => item.evidence_id);
  assert.deepEqual(eligible, ["ev-ctx-1", "ev-ctx-agent-1"]);

  const queueItem = {
    decision_id: "dec-q-1",
    challenge_resolutions: [],
    independent_challenges: [
      {
        challenge_id: "missing_specialist_report:threat_intelligence",
        category: "missing_critical_context",
        materiality: "material",
        target_scope: "investigation",
        target_id: "inv-q-1",
      },
    ],
  };
  const queuePhase3 = normalizeDecisionPhase3(queueItem);
  assert.equal(queuePhase3.counts.total, 1);
  assert.deepEqual(queuePhase3.blockingChallengeIds, ["missing_specialist_report:threat_intelligence"]);
});
