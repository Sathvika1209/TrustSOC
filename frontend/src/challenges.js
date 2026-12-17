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

const GAP_GUIDANCE_MAP = Object.freeze({
  identity_telemetry: {
    label: "Missing identity information",
    what: "Additional information is needed to establish which user or account was involved.",
    evidence: "Authentication logs, session IDs, user account identifiers, or Active Directory / IAM records.",
  },
  endpoint_telemetry: {
    label: "Missing endpoint activity",
    what: "Additional host telemetry is needed to verify process execution, command lines, or endpoint behavior.",
    evidence: "EDR process tree, command-line arguments, parent process, file hash, or host event log.",
  },
  network_flow: {
    label: "Missing network telemetry",
    what: "Network traffic details needed to verify communications or anomaly claims are incomplete.",
    evidence: "Firewall, NetFlow, PCAP, destination port/protocol, or byte/packet volume records.",
  },
  security_event_context: {
    label: "Missing security event details",
    what: "Observed detection or alert context is incomplete and cannot establish event severity or exploit status.",
    evidence: "SIEM/EDR detection event, rule trigger details, confirmed exploit/block telemetry, or impact indicators.",
  },
  asset_and_vulnerability_context: {
    label: "Missing asset and vulnerability context",
    what: "The affected system and any relevant vulnerability information have not been established.",
    evidence: "Asset criticality tier, business owner, affected software/version, or confirmed CVE status (not just a hostname).",
  },
  software_context: {
    label: "Missing software context",
    what: "The affected software or software version has not been established.",
    evidence: "Installed package name, exact software version, binary path, or CMDB software inventory.",
  },
  severity: {
    label: "Missing severity assessment",
    what: "The available information does not establish how serious this event is.",
    evidence: "Observed security event context indicating confirmed malicious outcome, privilege level, or confirmed containment.",
  },
  likelihood: {
    label: "Missing likelihood assessment",
    what: "There is not enough verified information to assess the probability of active threat or exploitation.",
    evidence: "Confirmed exploitation, vulnerable exposed service, or recognized behavioral attack telemetry (metadata like port/username alone is insufficient).",
  },
  impact: {
    label: "Missing impact assessment",
    what: "The available information does not establish the potential operational or asset impact.",
    evidence: "Asset criticality tier, sensitive data classification, service exposure, or confirmed impact telemetry.",
  },
});

const CATEGORY_DISPLAY_META = Object.freeze({
  identity_telemetry: {
    key: "identity_telemetry",
    label: "Identity and user information",
  },
  network_flow: {
    key: "network_flow",
    label: "Network information",
  },
  endpoint_telemetry: {
    key: "endpoint_telemetry",
    label: "Endpoint and process activity",
  },
  asset_and_vulnerability_context: {
    key: "asset_and_vulnerability_context",
    label: "Asset and vulnerability information",
  },
  software_context: {
    key: "software_context",
    label: "Software information",
  },
  security_event_context: {
    key: "security_event_context",
    label: "Security event details",
  },
  other: {
    key: "other",
    label: "Other evidence",
  },
});

export function describeSufficiencyGap(rawRequirement) {
  const normalized = String(rawRequirement || "").trim().toLowerCase();
  if (!normalized) {
    return {
      label: "Missing supporting detail",
      what: "Supporting evidence was not recorded.",
      evidence: "Additional verified telemetry.",
    };
  }
  if (normalized.startsWith("missing_specialist_report:")) {
    const agent = normalized.split(":", 1 + 1)[1]?.replaceAll("_", " ") || "specialist";
    return {
      label: `Missing ${agent} assessment`,
      what: `The ${agent} agent did not complete a usable report for this investigation.`,
      evidence: `Explicit analyst-supplied adjudication covering the ${agent} domain.`,
    };
  }
  if (normalized.startsWith("risk_dimension:")) {
    const dim = normalized.split(":", 2)[1] || "";
    if (GAP_GUIDANCE_MAP[dim]) return GAP_GUIDANCE_MAP[dim];
  }
  if (GAP_GUIDANCE_MAP[normalized]) {
    return GAP_GUIDANCE_MAP[normalized];
  }
  if (normalized.includes("software")) return GAP_GUIDANCE_MAP.software_context;
  if (normalized.includes("identity") || normalized.includes("user")) {
    return GAP_GUIDANCE_MAP.identity_telemetry;
  }
  if (normalized.includes("severity")) return GAP_GUIDANCE_MAP.severity;
  if (normalized.includes("likelihood")) return GAP_GUIDANCE_MAP.likelihood;
  if (normalized.includes("impact")) return GAP_GUIDANCE_MAP.impact;
  if (normalized.includes("asset") || normalized.includes("cve") || normalized.includes("vuln")) {
    return GAP_GUIDANCE_MAP.asset_and_vulnerability_context;
  }
  return {
    label: normalized.replaceAll("_", " "),
    what: `Verified information for "${normalized.replaceAll("_", " ")}" is missing.`,
    evidence: `Observed or analyst-supplied telemetry covering ${normalized.replaceAll("_", " ")}.`,
  };
}

export function describeChallengeGuidance(challenge, matchingEligibleCount = null) {
  const category = String(challenge?.category || "").toLowerCase();
  const scope = String(challenge?.targetScope || "").toLowerCase();
  const targetId = String(challenge?.targetId || "").toLowerCase();
  const missingCats = uniqueStrings(challenge?.missingContextCategories);
  const firstGap = missingCats.length > 0
    ? describeSufficiencyGap(missingCats[0])
    : scope === "risk_dimension"
      ? describeSufficiencyGap(targetId)
      : null;

  let title = "Verification challenge";
  let categoryLabel = category.replaceAll("_", " ") || "verification check";
  let whatIsMissing = challenge?.challengedAssumption || challenge?.affectedConclusion || "Supporting verification is incomplete.";
  let whyItMatters = challenge?.materialityRationale || "Unverified assumptions can cause inaccurate alert prioritization or unsafe response recommendations.";
  let evidenceNeeded = firstGap?.evidence || "Eligible observed or analyst-supplied telemetry that directly verifies this point.";

  if (targetId.startsWith("missing_specialist_report:") || missingCats.some((c) => c.startsWith("missing_specialist_report:"))) {
    const gap = describeSufficiencyGap(targetId.startsWith("missing_specialist_report:") ? targetId : missingCats.find((c) => c.startsWith("missing_specialist_report:")));
    title = gap.label;
    categoryLabel = "Incomplete agent coverage";
    whatIsMissing = gap.what;
    whyItMatters = "One of the specialist agents failed or returned incomplete findings, so its assessment cannot verify the overall decision.";
    evidenceNeeded = gap.evidence;
  } else if (category === "missing_critical_context") {
    categoryLabel = "Missing critical context";
    if (scope === "risk_dimension" && (targetId === "severity" || targetId === "likelihood" || targetId === "impact")) {
      const dimGap = describeSufficiencyGap(targetId);
      title = dimGap.label;
      whatIsMissing = dimGap.what;
      evidenceNeeded = `${dimGap.evidence} Note: An asset identifier alone does not establish ${targetId}.`;
    } else if (firstGap) {
      title = firstGap.label;
      whatIsMissing = missingCats.map((c) => describeSufficiencyGap(c).what).join(" ");
      evidenceNeeded = `${missingCats.map((c) => describeSufficiencyGap(c).evidence).join(" ")} An asset identifier alone does not prove software, vulnerability, severity, or likelihood.`;
    } else {
      title = "Missing investigation context";
      whatIsMissing = "Critical context needed to substantiate this conclusion is absent from the normalized event.";
    }
    whyItMatters = "Missing context keeps the risk assessment incomplete and prevents confident escalation or automated response.";
  } else if (category === "contradictory_evidence") {
    categoryLabel = "Contradictory evidence";
    title = `Conflicting evidence${targetId ? ` on ${targetId.replaceAll("_", " ")}` : ""}`;
    whatIsMissing = "Two or more sources disagree on the same observed field or assessment.";
    whyItMatters = "Acting on conflicting signals without independent verification risks escalating a false positive or overlooking real activity.";
    evidenceNeeded = "Independent observed telemetry on the exact conflicted field path, or explicit analyst adjudication resolving the conflict.";
  } else if (category === "plausible_benign_alternative") {
    categoryLabel = "Plausible benign explanation";
    title = "Dual-use or administrative activity needs verification";
    whatIsMissing = firstGap ? firstGap.what : "Expected administrative or authorization context was not recorded for a dual-use tool or pattern.";
    whyItMatters = "Legitimate administrative tools (such as scripting or remote administration utilities) should not be treated as malicious from tool name alone.";
    evidenceNeeded = "Identity/user context, endpoint parent process/command line, or change-ticket/asset authorization confirming whether the activity was authorized.";
  } else if (category === "shared_source_dependence") {
    categoryLabel = "Single-source dependence";
    title = "Multiple findings rely on the same telemetry source";
    whatIsMissing = "Independent corroboration from a second telemetry source is not present.";
    whyItMatters = "Repeated claims derived from a single log source do not count as independent corroboration.";
    evidenceNeeded = "Substantive observed or analyst-supplied evidence from a distinct source system.";
  } else if (category === "conclusion_exceeds_evidence") {
    categoryLabel = "Conclusion exceeds evidence";
    title = "Assessed conclusion goes beyond direct telemetry";
    whatIsMissing = "Direct behavioral or technical proof linking shallow metadata to the broader threat claim is missing.";
    whyItMatters = "Broad threat conclusions cannot rest solely on network ports, timestamps, or generic labels.";
    evidenceNeeded = "Substantive behavioral endpoint, security event, or exploitation telemetry supporting the claimed scope.";
  } else if (category === "unverified_reference_or_inference") {
    categoryLabel = "Unverified reference or inference";
    title = "Candidate match or inference lacks observed proof";
    whatIsMissing = "Retrieved knowledge-base references (ATT&CK/CVE) or agent inferences have not been confirmed against host/network observations.";
    whyItMatters = "Knowledge-base matches suggest hypotheses to investigate, not proof that a technique or CVE occurred on this asset.";
    evidenceNeeded = "New observed telemetry or analyst-verified evidence confirming whether the candidate applies.";
  }

  const isMaterial = challenge?.materiality === "material";
  const resolved = challenge?.status === CHALLENGE_RESOLUTION_STATUSES.RESOLVED;
  let nextStep = "Optional advisory check — review for awareness or record a note.";
  if (resolved) {
    nextStep = "Resolved with eligible evidence. No further action is required unless new contradicting evidence emerges.";
  } else if (matchingEligibleCount === 0) {
    nextStep = "No suitable evidence is currently available in this investigation. Collect missing evidence externally and submit Request More Evidence (or attach structured analyst-supplied evidence if you have verified it directly).";
  } else if (isMaterial) {
    nextStep = "Select eligible evidence that directly addresses what is missing (or attach structured analyst-supplied evidence), or choose Request More Evidence to pause approval pending data collection.";
  }

  return {
    title,
    categoryLabel,
    whatIsMissing,
    whyItMatters,
    evidenceNeeded,
    nextStep,
  };
}

export function summarizeEvidenceValue(value) {
  if (value === null || value === undefined || value === "") {
    return "No value recorded";
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    const str = String(value);
    return str.length > 140 ? `${str.slice(0, 137)}...` : str;
  }
  if (Array.isArray(value)) {
    return `${value.length} item${value.length === 1 ? "" : "s"}`;
  }
  if (typeof value === "object") {
    const pairs = Object.entries(value)
      .filter(([, v]) => v !== null && v !== undefined && v !== "")
      .slice(0, 4)
      .map(([k, v]) => {
        const rendered = typeof v === "object" ? JSON.stringify(v) : String(v);
        return `${k}: ${rendered.length > 48 ? `${rendered.slice(0, 45)}...` : rendered}`;
      });
    return pairs.length > 0 ? pairs.join(" · ") : "Empty structured object";
  }
  return String(value);
}

function resolveSemanticEvidenceCategory(item) {
  const cat = String(item?.provenance?.category || "").trim().toLowerCase();
  const fp = String(item?.provenance?.field_path || "").trim().toLowerCase();
  if (
    fp.includes("software") ||
    fp.includes("version") ||
    fp.includes("package") ||
    fp.includes("affected_product")
  ) {
    return "software_context";
  }
  if (CATEGORY_DISPLAY_META[cat]) {
    return cat;
  }
  if (fp.startsWith("user.") || fp.startsWith("account.") || fp.includes("auth")) {
    return "identity_telemetry";
  }
  if (fp.startsWith("flow.") || fp.startsWith("network") || fp.includes("port") || fp.includes("connection")) {
    return "network_flow";
  }
  if (fp.startsWith("process") || fp.startsWith("endpoint") || fp.includes("command_line")) {
    return "endpoint_telemetry";
  }
  if (fp.startsWith("asset") || fp.includes("cve") || fp.includes("vuln")) {
    return "asset_and_vulnerability_context";
  }
  if (fp.startsWith("event") || fp.includes("rule") || fp.includes("severity")) {
    return "security_event_context";
  }
  return "other";
}

function collectFailedOnlyAndAllEvidence(decision) {
  const failedOnlyIds = new Set();
  const nonFailedIds = new Set();
  const byId = new Map();
  const ownerById = new Map();

  const register = (list, owner, isFailed) => {
    for (const item of asArray(list)) {
      if (!item || typeof item !== "object" || !item.evidence_id) continue;
      if (isFailed) failedOnlyIds.add(item.evidence_id);
      else nonFailedIds.add(item.evidence_id);
      if (!byId.has(item.evidence_id)) {
        byId.set(item.evidence_id, item);
        ownerById.set(item.evidence_id, owner);
      }
    }
  };

  register(decision?.evidence?.context, "Alert context", false);
  if (decision?.evidence?.specialists) {
    for (const [agentId, items] of Object.entries(decision.evidence.specialists)) {
      const status = String(decision?.specialist_reports?.[agentId]?.status || "").toLowerCase();
      register(items, agentId, status === "failed");
    }
  }
  register(decision?.evidence?.decision, "Decision synthesis", false);
  register(decision?.evidence_bundle?.items, "Investigation bundle", false);

  const blockedFailedIds = new Set([...failedOnlyIds].filter((id) => !nonFailedIds.has(id)));
  return { byId, ownerById, blockedFailedIds };
}

export function classifyEvidenceForChallenge(decision, challenge) {
  const { byId, ownerById, blockedFailedIds } = collectFailedOnlyAndAllEvidence(decision);
  const categoryName = String(challenge?.category || "").toLowerCase();
  const targetId = String(challenge?.targetId || "").toLowerCase();
  const targetScope = String(challenge?.targetScope || "").toLowerCase();
  const challengedIds = new Set(uniqueStrings(challenge?.supportingEvidenceIds));
  const missingCats = new Set(
    uniqueStrings(challenge?.missingContextCategories)
      .map((c) => c.toLowerCase())
      .filter((c) => ANALYST_EVIDENCE_CATEGORIES.includes(c)),
  );

  const originalSources = new Set(
    [...challengedIds]
      .map((id) => byId.get(id)?.source_id)
      .filter(Boolean),
  );
  const originalFieldPaths = new Set(
    [...challengedIds]
      .map((id) => String(byId.get(id)?.provenance?.field_path || "").trim().toLowerCase())
      .filter(Boolean),
  );

  const isMissingSpecialist =
    targetId.startsWith("missing_specialist_report:") ||
    uniqueStrings(challenge?.missingContextCategories).some((c) =>
      c.toLowerCase().startsWith("missing_specialist_report:"),
    );

  const groupsMap = new Map();
  const ineligibleItems = [];
  let eligibleMatchingCount = 0;

  for (const [eid, item] of byId.entries()) {
    const kind = String(item.kind || "").toLowerCase();
    const rawCat = String(item?.provenance?.category || "").trim().toLowerCase();
    const fp = String(item?.provenance?.field_path || "").trim().toLowerCase();
    const semanticCat = resolveSemanticEvidenceCategory(item);
    const catMeta = CATEGORY_DISPLAY_META[semanticCat] || CATEGORY_DISPLAY_META.other;
    const summary = summarizeEvidenceValue(item.value);

    if (blockedFailedIds.has(eid)) {
      ineligibleItems.push({
        item,
        reason: "Belongs only to a failed specialist report and cannot be cited to resolve a challenge.",
      });
      continue;
    }
    if (!ELIGIBLE_EVIDENCE_KINDS.has(kind)) {
      ineligibleItems.push({
        item,
        reason:
          kind === "inferred"
            ? "Inferred conclusions cannot serve as factual proof to resolve a challenge."
            : kind === "retrieved_reference"
              ? "Retrieved reference documents (ATT&CK/CVE) are background hypotheses, not observed event proof."
              : `Evidence kind "${kind || "unknown"}" is not eligible for challenge resolution.`,
      });
      continue;
    }
    if (!rawCat || !fp || !ANALYST_EVIDENCE_CATEGORIES.includes(rawCat)) {
      ineligibleItems.push({
        item,
        reason: "Lacks complete telemetry category or field path provenance metadata required for verification.",
      });
      continue;
    }
    if (challengedIds.has(eid) && ["shared_source_dependence", "contradictory_evidence", "unverified_reference_or_inference"].includes(categoryName)) {
      ineligibleItems.push({
        item,
        reason: "Already part of the originally challenged evidence and cannot independently verify itself.",
      });
      continue;
    }

    let matchesChallengeRequirements = true;
    let mismatchReason = "";

    if (isMissingSpecialist && kind !== "analyst_supplied") {
      matchesChallengeRequirements = false;
      mismatchReason = "Observed telemetry cannot replace a missing specialist report; explicit analyst-supplied domain adjudication is needed.";
    } else if (categoryName === "shared_source_dependence" && originalSources.size > 0 && originalSources.has(item.source_id)) {
      matchesChallengeRequirements = false;
      mismatchReason = `Originates from the same telemetry source (${item.source_id}); a distinct source is needed for independent corroboration.`;
    } else if (categoryName === "contradictory_evidence" && originalFieldPaths.size > 0 && !originalFieldPaths.has(fp) && kind !== "analyst_supplied") {
      matchesChallengeRequirements = false;
      mismatchReason = `Covers "${fp}", not the conflicted field path (${[...originalFieldPaths].join(", ")}).`;
    } else if (categoryName === "missing_critical_context") {
      if (missingCats.size > 0 && !missingCats.has(rawCat)) {
        matchesChallengeRequirements = false;
        mismatchReason = `Covers ${catMeta.label.toLowerCase()}, whereas this challenge specifically requires ${[...missingCats].map((c) => describeSufficiencyGap(c).label.toLowerCase()).join(", ")}.`;
      } else if (targetScope === "risk_dimension") {
        const leaf = fp.split(".").pop() || "";
        if (targetId === "impact" && !["asset_and_vulnerability_context", "security_event_context"].includes(rawCat)) {
          matchesChallengeRequirements = false;
          mismatchReason = "Impact assessment requires asset criticality or realized impact context, not unrelated telemetry.";
        } else if (targetId === "likelihood" && ["destination_port", "port", "username", "department", "hostname", "asset_id"].includes(leaf)) {
          matchesChallengeRequirements = false;
          mismatchReason = "Identifier or port metadata alone cannot establish attack likelihood; exploitation or behavioral telemetry is required.";
        } else if (targetId === "severity" && rawCat !== "security_event_context" && !["criticality", "severity", "impact"].includes(leaf)) {
          matchesChallengeRequirements = false;
          mismatchReason = "Asset identifier alone does not establish event severity; observed security event or severity evidence is required.";
        }
      }
    } else if (categoryName === "plausible_benign_alternative" && missingCats.size > 0 && !missingCats.has(rawCat)) {
      matchesChallengeRequirements = false;
      mismatchReason = `Does not supply the missing context (${[...missingCats].map((c) => describeSufficiencyGap(c).label.toLowerCase()).join(", ")}).`;
    }

    if (matchesChallengeRequirements) {
      eligibleMatchingCount += 1;
    }

    if (!groupsMap.has(catMeta.key)) {
      groupsMap.set(catMeta.key, {
        categoryKey: catMeta.key,
        categoryLabel: catMeta.label,
        items: [],
      });
    }
    groupsMap.get(catMeta.key).items.push({
      item,
      owner: ownerById.get(eid) || "",
      category: rawCat,
      categoryLabel: catMeta.label,
      readableSummary: summary,
      eligibilityReason: `${kind === "analyst_supplied" ? "Analyst-supplied" : "Observed"} evidence from ${item.source_name || item.source_id || "verified source"} (${fp}).`,
      matchesChallengeRequirements,
      mismatchReason,
    });
  }

  return {
    eligibleGroups: Array.from(groupsMap.values()),
    ineligibleItems,
    eligibleMatchingCount,
  };
}

export function groupEvidenceByCategory(decision) {
  const { byId, ownerById, blockedFailedIds } = collectFailedOnlyAndAllEvidence(decision);
  const groupsMap = new Map();

  for (const [eid, item] of byId.entries()) {
    const semanticCat = resolveSemanticEvidenceCategory(item);
    const meta = CATEGORY_DISPLAY_META[semanticCat] || CATEGORY_DISPLAY_META.other;
    if (!groupsMap.has(meta.key)) {
      groupsMap.set(meta.key, {
        categoryKey: meta.key,
        categoryLabel: meta.label,
        items: [],
        kindCounts: {
          observed: 0,
          analyst_supplied: 0,
          inferred: 0,
          retrieved_reference: 0,
          ineligible: 0,
        },
      });
    }
    const group = groupsMap.get(meta.key);
    const isFailedOnly = blockedFailedIds.has(eid);
    const kind = String(item.kind || "unknown").toLowerCase();
    if (isFailedOnly) {
      group.kindCounts.ineligible += 1;
    } else if (kind in group.kindCounts) {
      group.kindCounts[kind] += 1;
    } else {
      group.kindCounts.ineligible += 1;
    }
    group.items.push({
      item,
      owner: ownerById.get(eid) || "Investigation",
      isFailedOnly,
      readableSummary: summarizeEvidenceValue(item.value),
      fieldPath: item?.provenance?.field_path || "",
    });
  }

  return Array.from(groupsMap.values()).map((group) => {
    const parts = [];
    if (group.kindCounts.observed) parts.push(`${group.kindCounts.observed} observed`);
    if (group.kindCounts.analyst_supplied) parts.push(`${group.kindCounts.analyst_supplied} analyst-supplied`);
    if (group.kindCounts.inferred) parts.push(`${group.kindCounts.inferred} inferred`);
    if (group.kindCounts.retrieved_reference) parts.push(`${group.kindCounts.retrieved_reference} retrieved`);
    if (group.kindCounts.ineligible) parts.push(`${group.kindCounts.ineligible} ineligible`);
    return {
      ...group,
      summary: `${group.items.length} item${group.items.length === 1 ? "" : "s"} (${parts.join(", ")})`,
    };
  });
}
