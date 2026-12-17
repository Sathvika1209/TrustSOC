export const ANALYST_EVIDENCE_CATEGORIES = Object.freeze([
  "endpoint_telemetry",
  "identity_telemetry",
  "network_flow",
  "security_event_context",
  "asset_and_vulnerability_context",
]);

export const CHALLENGE_RESOLUTION_STATUSES = Object.freeze({
  UNRESOLVED: "unresolved",
  ACKNOWLEDGED: "acknowledged_by_analyst",
  RESOLVED: "resolved_with_evidence",
});

export const SUFFICIENCY_STATUSES = Object.freeze({
  SUFFICIENT: "sufficient",
  INSUFFICIENT: "insufficient",
  CONFLICTING: "conflicting",
  UNVERIFIABLE: "unverifiable",
});

const ELIGIBLE_EVIDENCE_KINDS = new Set(["observed", "analyst_supplied"]);

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function asStringList(value) {
  return asArray(value)
    .map((item) => (typeof item === "string" ? item.trim() : String(item ?? "").trim()))
    .filter(Boolean);
}

function uniqueStrings(items) {
  const seen = new Set();
  const result = [];
  for (const item of asStringList(items)) {
    if (!seen.has(item)) {
      seen.add(item);
      result.push(item);
    }
  }
  return result;
}

function normalizeSufficiencyItem(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  return {
    targetScope: raw.target_scope || "investigation",
    targetId: raw.target_id || "",
    status: String(raw.status || SUFFICIENCY_STATUSES.UNVERIFIABLE).toLowerCase(),
    rationale: raw.rationale || "",
    supportingEvidenceIds: uniqueStrings(raw.supporting_evidence_ids),
    contradictingEvidenceIds: uniqueStrings(raw.contradicting_evidence_ids),
    ineligibleEvidenceIds: uniqueStrings(raw.ineligible_evidence_ids),
    missingRequirements: uniqueStrings(raw.missing_requirements),
    independentSourceCount: Number(raw.independent_source_count || 0),
    blockingChallengeIds: uniqueStrings(raw.blocking_challenge_ids),
  };
}

export function normalizeEvidenceSufficiency(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const overall = normalizeSufficiencyItem(raw.overall);
  const rawDimensions =
    raw.risk_dimensions && typeof raw.risk_dimensions === "object"
      ? raw.risk_dimensions
      : {};
  const riskDimensions = {};
  for (const key of ["severity", "likelihood", "impact"]) {
    if (rawDimensions[key]) {
      riskDimensions[key] = normalizeSufficiencyItem(rawDimensions[key]);
    }
  }
  const claims = asArray(raw.claims)
    .map(normalizeSufficiencyItem)
    .filter(Boolean);

  if (!overall && Object.keys(riskDimensions).length === 0 && claims.length === 0) {
    return null;
  }
  return {
    overall,
    riskDimensions,
    claims,
  };
}

export function mergeChallengeStates(decisionOrSummary) {
  if (!decisionOrSummary || typeof decisionOrSummary !== "object") {
    return [];
  }
  const decisionMeta =
    decisionOrSummary.decision_report?.metadata?.decision || {};
  const rawChallenges = asArray(
    decisionOrSummary.independent_challenges ?? decisionMeta.independent_challenges,
  );
  const rawResolutions = asArray(
    decisionOrSummary.challenge_resolutions ??
      decisionOrSummary.review_status?.challenge_resolutions,
  );
  const reopenedSet = new Set(
    uniqueStrings(
      decisionOrSummary.reopened_challenge_ids ??
        decisionOrSummary.review_status?.reopened_challenge_ids,
    ),
  );
  const blockingSet = new Set(
    uniqueStrings(
      decisionOrSummary.blocking_challenge_ids ??
        decisionOrSummary.review_status?.blocking_challenge_ids,
    ),
  );

  const byId = new Map();

  for (const raw of rawChallenges) {
    if (!raw || typeof raw !== "object" || !raw.challenge_id) {
      continue;
    }
    const materiality = String(raw.materiality || "advisory").toLowerCase();
    const isMaterial = materiality === "material";
    byId.set(raw.challenge_id, {
      challengeId: raw.challenge_id,
      category: raw.category || "unspecified",
      materiality,
      targetScope: raw.target_scope || "",
      targetId: raw.target_id || "",
      affectedConclusion: raw.affected_conclusion || "",
      challengedAssumption: raw.challenged_assumption || "",
      materialityRationale: raw.materiality_rationale || "",
      challengedFindingRefs: uniqueStrings(raw.challenged_finding_refs),
      supportingEvidenceIds: uniqueStrings(raw.supporting_evidence_ids),
      missingContextCategories: uniqueStrings(raw.missing_context_categories),
      status: CHALLENGE_RESOLUTION_STATUSES.UNRESOLVED,
      blocking: blockingSet.has(raw.challenge_id) || isMaterial,
      reopened: reopenedSet.has(raw.challenge_id),
      resolutionRationale: "",
      resolutionSupportingEvidenceIds: [],
      provenanceNotes: "",
      resolvedByFeedbackId: null,
      resolvedAt: null,
      effectiveFeedbackId: null,
      history: [],
    });
  }

  for (const proj of rawResolutions) {
    if (!proj || typeof proj !== "object" || !proj.challenge_id) {
      continue;
    }
    const existing = byId.get(proj.challenge_id) || {
      challengeId: proj.challenge_id,
      category: proj.category || "unspecified",
      materiality: String(proj.materiality || "advisory").toLowerCase(),
      targetScope: proj.target_scope || "",
      targetId: proj.target_id || "",
      affectedConclusion: proj.affected_conclusion || "",
      challengedAssumption: proj.challenged_assumption || "",
      materialityRationale: proj.materiality_rationale || "",
      challengedFindingRefs: [],
      supportingEvidenceIds: [],
      missingContextCategories: [],
    };
    const status = String(
      proj.status || CHALLENGE_RESOLUTION_STATUSES.UNRESOLVED,
    ).toLowerCase();
    const materiality = String(
      proj.materiality || existing.materiality || "advisory",
    ).toLowerCase();
    const blocking =
      typeof proj.blocking === "boolean"
        ? proj.blocking
        : blockingSet.has(proj.challenge_id) ||
          (materiality === "material" &&
            status !== CHALLENGE_RESOLUTION_STATUSES.RESOLVED);
    const reopened =
      typeof proj.reopened === "boolean"
        ? proj.reopened
        : reopenedSet.has(proj.challenge_id);

    byId.set(proj.challenge_id, {
      ...existing,
      category: proj.category || existing.category,
      materiality,
      targetScope: proj.target_scope || existing.targetScope,
      targetId: proj.target_id || existing.targetId,
      affectedConclusion: proj.affected_conclusion || existing.affectedConclusion,
      status,
      blocking,
      reopened,
      resolutionRationale: proj.rationale || "",
      resolutionSupportingEvidenceIds: uniqueStrings(
        proj.supporting_evidence_ids,
      ),
      provenanceNotes: proj.provenance_notes || "",
      resolvedByFeedbackId: proj.resolved_by_feedback_id || null,
      resolvedAt: proj.resolved_at || null,
      effectiveFeedbackId: proj.effective_feedback_id || null,
      history: asArray(proj.history),
    });
  }

  return Array.from(byId.values());
}

export function normalizeDecisionPhase3(decisionOrSummary) {
  if (!decisionOrSummary || typeof decisionOrSummary !== "object") {
    return {
      hasPhase3Data: false,
      evidenceSufficiency: null,
      challenges: [],
      blockingChallengeIds: [],
      reopenedChallengeIds: [],
      unresolvedMaterialChallengeIds: [],
      hasUnresolvedMaterialChallenges: false,
      counts: {
        total: 0,
        material: 0,
        advisory: 0,
        unresolved: 0,
        acknowledged: 0,
        resolved: 0,
        reopened: 0,
        blocking: 0,
      },
    };
  }

  const decisionMeta =
    decisionOrSummary.decision_report?.metadata?.decision || {};
  const evidenceSufficiency = normalizeEvidenceSufficiency(
    decisionOrSummary.evidence_sufficiency ?? decisionMeta.evidence_sufficiency,
  );
  const challenges = mergeChallengeStates(decisionOrSummary);

  const rawBlocking = uniqueStrings(
    decisionOrSummary.blocking_challenge_ids ??
      decisionOrSummary.review_status?.blocking_challenge_ids,
  );
  const rawReopened = uniqueStrings(
    decisionOrSummary.reopened_challenge_ids ??
      decisionOrSummary.review_status?.reopened_challenge_ids,
  );
  const rawUnresolvedMaterial = uniqueStrings(
    decisionOrSummary.unresolved_material_challenge_ids ??
      decisionOrSummary.review_status?.unresolved_material_challenge_ids,
  );

  const derivedBlocking = challenges
    .filter((item) => item.blocking)
    .map((item) => item.challengeId);
  const derivedReopened = challenges
    .filter((item) => item.reopened)
    .map((item) => item.challengeId);
  const derivedUnresolvedMaterial = challenges
    .filter(
      (item) =>
        item.materiality === "material" &&
        item.status !== CHALLENGE_RESOLUTION_STATUSES.RESOLVED,
    )
    .map((item) => item.challengeId);

  const blockingChallengeIds =
    rawBlocking.length > 0 ? rawBlocking : derivedBlocking;
  const reopenedChallengeIds =
    rawReopened.length > 0 ? rawReopened : derivedReopened;
  const unresolvedMaterialChallengeIds =
    rawUnresolvedMaterial.length > 0
      ? rawUnresolvedMaterial
      : derivedUnresolvedMaterial;

  const explicitFlag =
    decisionOrSummary.has_unresolved_material_challenges ??
    decisionOrSummary.review_status?.has_unresolved_material_challenges;
  const hasUnresolvedMaterialChallenges =
    typeof explicitFlag === "boolean"
      ? explicitFlag
      : blockingChallengeIds.length > 0 ||
        unresolvedMaterialChallengeIds.length > 0;

  const counts = {
    total: challenges.length,
    material: challenges.filter((c) => c.materiality === "material").length,
    advisory: challenges.filter((c) => c.materiality !== "material").length,
    unresolved: challenges.filter(
      (c) => c.status === CHALLENGE_RESOLUTION_STATUSES.UNRESOLVED,
    ).length,
    acknowledged: challenges.filter(
      (c) => c.status === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED,
    ).length,
    resolved: challenges.filter(
      (c) => c.status === CHALLENGE_RESOLUTION_STATUSES.RESOLVED,
    ).length,
    reopened: challenges.filter((c) => c.reopened).length,
    blocking: blockingChallengeIds.length,
  };

  return {
    hasPhase3Data:
      Boolean(evidenceSufficiency) ||
      challenges.length > 0 ||
      blockingChallengeIds.length > 0 ||
      reopenedChallengeIds.length > 0,
    evidenceSufficiency,
    challenges,
    blockingChallengeIds,
    reopenedChallengeIds,
    unresolvedMaterialChallengeIds,
    hasUnresolvedMaterialChallenges,
    counts,
  };
}

export function formatChallengeDisplayState(challenge) {
  const status = String(
    challenge?.status || CHALLENGE_RESOLUTION_STATUSES.UNRESOLVED,
  ).toLowerCase();
  const reopened = Boolean(challenge?.reopened);
  const blocking = Boolean(challenge?.blocking);

  if (reopened && status !== CHALLENGE_RESOLUTION_STATUSES.RESOLVED) {
    return {
      statusKey: "reopened",
      label:
        status === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED
          ? "Reopened · Acknowledged"
          : "Reopened · Unresolved",
      tone: "danger",
      isBlocking: blocking,
      isReopened: true,
    };
  }
  if (status === CHALLENGE_RESOLUTION_STATUSES.RESOLVED) {
    return {
      statusKey: "resolved_with_evidence",
      label: "Resolved with evidence",
      tone: "ok",
      isBlocking: false,
      isReopened: reopened,
    };
  }
  if (status === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED) {
    return {
      statusKey: "acknowledged_by_analyst",
      label: "Acknowledged",
      tone: blocking ? "warn" : "muted",
      isBlocking: blocking,
      isReopened: false,
    };
  }
  return {
    statusKey: "unresolved",
    label: "Unresolved",
    tone: blocking ? "danger" : "warn",
    isBlocking: blocking,
    isReopened: false,
  };
}

export function getApprovalBlockers(decisionOrReview) {
  const target =
    decisionOrReview?.decision && typeof decisionOrReview.decision === "object"
      ? decisionOrReview.decision
      : decisionOrReview;
  const phase3 = normalizeDecisionPhase3(target);
  const byId = new Map(phase3.challenges.map((c) => [c.challengeId, c]));
  const blockingChallenges = phase3.blockingChallengeIds.map(
    (id) =>
      byId.get(id) || {
        challengeId: id,
        category: "material_challenge",
        materiality: "material",
        status: CHALLENGE_RESOLUTION_STATUSES.UNRESOLVED,
        blocking: true,
        reopened: phase3.reopenedChallengeIds.includes(id),
        affectedConclusion: "",
        challengedAssumption: "",
      },
  );
  const blocked =
    phase3.hasUnresolvedMaterialChallenges || blockingChallenges.length > 0;

  let summary = "";
  if (blocked) {
    const count =
      blockingChallenges.length ||
      phase3.unresolvedMaterialChallengeIds.length;
    const reopenedCount = phase3.reopenedChallengeIds.length;
    summary =
      reopenedCount > 0
        ? `Approval and modification are blocked by ${count} unresolved material challenge${count === 1 ? "" : "s"} (${reopenedCount} reopened). Resolve each blocking challenge with eligible evidence before approving or modifying.`
        : `Approval and modification are blocked by ${count} unresolved material challenge${count === 1 ? "" : "s"}. Acknowledging a material challenge records analyst review but does not clear the block.`;
  }

  return {
    blocked,
    blockingChallengeIds: phase3.blockingChallengeIds,
    reopenedChallengeIds: phase3.reopenedChallengeIds,
    unresolvedMaterialChallengeIds: phase3.unresolvedMaterialChallengeIds,
    blockingChallenges,
    summary,
  };
}

export function collectDecisionEvidence(decision) {
  if (!decision || typeof decision !== "object") {
    return [];
  }
  const seen = new Set();
  const ordered = [];
  const failedOnlyIds = new Set();
  const nonFailedIds = new Set();

  const recordIds = (list, isFailed) => {
    for (const item of asArray(list)) {
      if (!item || typeof item !== "object" || !item.evidence_id) {
        continue;
      }
      if (isFailed) {
        failedOnlyIds.add(item.evidence_id);
      } else {
        nonFailedIds.add(item.evidence_id);
      }
    }
  };

  recordIds(decision.evidence?.context, false);
  if (decision.evidence?.specialists) {
    for (const [agentId, items] of Object.entries(decision.evidence.specialists)) {
      const reportStatus = String(
        decision.specialist_reports?.[agentId]?.status || "",
      ).toLowerCase();
      recordIds(items, reportStatus === "failed");
    }
  }
  recordIds(decision.evidence?.decision, false);
  recordIds(decision.evidence_bundle?.items, false);

  const blockedFailedIds = new Set(
    [...failedOnlyIds].filter((id) => !nonFailedIds.has(id)),
  );

  const pushItems = (list, isFailed = false) => {
    if (isFailed) {
      return;
    }
    for (const item of asArray(list)) {
      if (!item || typeof item !== "object" || !item.evidence_id) {
        continue;
      }
      if (blockedFailedIds.has(item.evidence_id)) {
        continue;
      }
      if (!seen.has(item.evidence_id)) {
        seen.add(item.evidence_id);
        ordered.push(item);
      }
    }
  };
  pushItems(decision.evidence?.context, false);
  if (decision.evidence?.specialists) {
    for (const [agentId, items] of Object.entries(decision.evidence.specialists)) {
      const reportStatus = String(
        decision.specialist_reports?.[agentId]?.status || "",
      ).toLowerCase();
      pushItems(items, reportStatus === "failed");
    }
  }
  pushItems(decision.evidence?.decision, false);
  pushItems(decision.evidence_bundle?.items, false);
  return ordered;
}

export function getEligibleResolutionEvidence(decision) {
  return collectDecisionEvidence(decision).filter((item) =>
    ELIGIBLE_EVIDENCE_KINDS.has(String(item.kind || "").toLowerCase()),
  );
}

export function parseEvidenceValueInput(rawText) {
  const text = String(rawText ?? "").trim();
  if (!text) {
    return "";
  }
  if (
    (text.startsWith("{") && text.endsWith("}")) ||
    (text.startsWith("[") && text.endsWith("]"))
  ) {
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }
  return text;
}

export function buildAnalystEvidenceItem({
  evidenceId,
  category,
  fieldPath,
  sourceId,
  sourceName,
  value,
  relevance = "Supporting analyst evidence submitted during challenge review.",
  challengeId = "",
}) {
  const cleanId = String(evidenceId || "").trim();
  const cleanCategory = String(category || "").trim();
  const cleanFieldPath = String(fieldPath || "").trim();
  const cleanSourceId = String(sourceId || "").trim();
  const cleanSourceName = String(sourceName || "").trim() || cleanSourceId;
  const cleanRelevance = String(relevance || "").trim();
  const parsedValue =
    typeof value === "string" ? parseEvidenceValueInput(value) : value;

  const errors = [];
  if (!cleanId) errors.push("Analyst evidence ID is required.");
  if (!ANALYST_EVIDENCE_CATEGORIES.includes(cleanCategory)) {
    errors.push(
      `Evidence category must be one of: ${ANALYST_EVIDENCE_CATEGORIES.join(", ")}.`,
    );
  }
  if (!cleanFieldPath) errors.push("Evidence field path is required.");
  if (!cleanSourceId) errors.push("Evidence source ID is required.");
  if (
    parsedValue === "" ||
    parsedValue === null ||
    parsedValue === undefined
  ) {
    errors.push("Evidence value cannot be empty.");
  }

  const provenance = {
    category: cleanCategory,
    field_path: cleanFieldPath,
    source: {
      status: "analyst_supplied",
      value: cleanSourceId,
    },
  };
  if (String(challengeId || "").trim()) {
    provenance.challenge_id = String(challengeId).trim();
  }

  return {
    errors,
    item: {
      evidence_id: cleanId,
      kind: "analyst_supplied",
      value: parsedValue,
      source_id: cleanSourceId,
      source_name: cleanSourceName,
      provenance,
      relevance: cleanRelevance || "Supporting analyst evidence.",
    },
  };
}

export function validateAndBuildChallengeResolutions({
  challenges = [],
  drafts = {},
  analystEvidence = [],
}) {
  const errors = [];
  const resolutions = [];
  const challengeMap = new Map(challenges.map((c) => [c.challengeId, c]));
  const analystEvidenceIds = new Set(
    analystEvidence.map((item) => item?.evidence_id).filter(Boolean),
  );

  for (const [challengeId, draft] of Object.entries(drafts || {})) {
    if (!draft || !draft.mode || draft.mode === "skip") {
      continue;
    }
    const challenge = challengeMap.get(challengeId);
    if (!challenge) {
      errors.push(`Unknown challenge '${challengeId}'.`);
      continue;
    }
    const rationale = String(draft.rationale || "").trim();
    if (!rationale) {
      errors.push(
        `Challenge '${challengeId}' requires a rationale before submitting.`,
      );
      continue;
    }

    if (draft.mode === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED) {
      resolutions.push({
        challenge_id: challengeId,
        status: CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED,
        rationale,
        supporting_evidence_ids: uniqueStrings(draft.supportingEvidenceIds),
        target_scope: challenge.targetScope || undefined,
        target_id: challenge.targetId || undefined,
        ...(String(draft.provenanceNotes || "").trim()
          ? { provenance_notes: String(draft.provenanceNotes).trim() }
          : {}),
      });
      continue;
    }

    if (draft.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED) {
      const supportingIds = uniqueStrings([
        ...asArray(draft.supportingEvidenceIds),
        ...(draft.attachedEvidenceId ? [draft.attachedEvidenceId] : []),
      ]);
      if (supportingIds.length === 0) {
        errors.push(
          `Resolving challenge '${challengeId}' requires at least one eligible supporting evidence item.`,
        );
        continue;
      }
      if (draft.includeInlineEvidence) {
        const inlineId = String(draft.inlineEvidenceId || "").trim();
        if (inlineId && !analystEvidenceIds.has(inlineId)) {
          errors.push(
            `Inline analyst evidence '${inlineId}' for '${challengeId}' is incomplete.`,
          );
          continue;
        }
      }
      resolutions.push({
        challenge_id: challengeId,
        status: CHALLENGE_RESOLUTION_STATUSES.RESOLVED,
        rationale,
        supporting_evidence_ids: supportingIds,
        target_scope: challenge.targetScope || undefined,
        target_id: challenge.targetId || undefined,
        ...(String(draft.provenanceNotes || "").trim()
          ? { provenance_notes: String(draft.provenanceNotes).trim() }
          : {}),
      });
    }
  }

  return { errors, resolutions };
}

export function buildPhase3FeedbackPayload({
  analystId,
  action,
  rationale,
  selectedAction,
  requestedEvidenceText = "",
  findingAssessments = [],
  challengeResolutions = [],
  analystEvidence = [],
  idempotencyKey,
}) {
  const payload = {
    idempotency_key: idempotencyKey,
    analyst_id: analystId,
    action,
    rationale: String(rationale || "").trim(),
    finding_assessments: asArray(findingAssessments),
  };

  if (
    (action === "approve" || action === "modify") &&
    String(selectedAction || "").trim()
  ) {
    payload.selected_action = String(selectedAction).trim();
  }
  if (action === "request_more_evidence") {
    payload.requested_evidence = String(requestedEvidenceText || "")
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
  }
  if (asArray(challengeResolutions).length > 0) {
    payload.challenge_resolutions = challengeResolutions;
  }
  if (asArray(analystEvidence).length > 0) {
    payload.analyst_evidence = analystEvidence;
  }
  return payload;
}

export function formatApiErrorMessage(errorOrPayload) {
  if (!errorOrPayload) {
    return "Request failed.";
  }
  if (typeof errorOrPayload === "string") {
    return errorOrPayload;
  }
  if (errorOrPayload instanceof Error) {
    const raw = errorOrPayload.message || "Request failed.";
    if (raw.startsWith("[") && raw.endsWith("]")) {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed
            .map((entry) => {
              if (typeof entry === "string") return entry;
              const loc = Array.isArray(entry?.loc)
                ? entry.loc.filter((part) => part !== "body").join(".")
                : "";
              const msg = entry?.msg || JSON.stringify(entry);
              return loc ? `${loc}: ${msg}` : msg;
            })
            .join("; ");
        }
      } catch {
        return raw;
      }
    }
    return raw;
  }
  if (typeof errorOrPayload === "object") {
    if (typeof errorOrPayload.detail === "string") {
      return errorOrPayload.detail;
    }
    if (Array.isArray(errorOrPayload.detail)) {
      return errorOrPayload.detail
        .map((entry) => entry?.msg || JSON.stringify(entry))
        .join("; ");
    }
  }
  return String(errorOrPayload);
}
