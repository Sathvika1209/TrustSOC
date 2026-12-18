import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createOrgPolicyVersion,
  getEffectiveOrgPolicy,
  listOrgPolicies,
  publishOrgPolicyVersion,
  validateOrgPolicy,
} from "../../api.js";
import {
  DEFAULT_MANDATORY_REVIEW_CONDITIONS,
  ELIGIBLE_FACTUAL_EVIDENCE_KINDS,
  KNOWN_THREAT_INTEL_SOURCES,
  SUPPORTED_CONTEXT_CATEGORIES,
  applyRawJsonDraftEdit,
  applyStructuredDraftEdit,
  buildStarterPolicyDraft,
  canManageOrganization,
  clonePolicyAsDraftPayload,
  createInitialPolicyDraftState,
  createRequestGuard,
  extractPolicyEvaluationOutcome,
  getPolicyActionGuards,
  needsDraftReplacementConfirmation,
  parseDraftNumberInput,
  reconcilePolicyDraftAfterRefresh,
  requiresDirectActivationConfirmation,
  validateAndNormalizePolicyPayload,
} from "../../adminHelpers.js";
import {
  AdminFeedbackBanners,
  AdminStatusBadge,
  ConfirmModal,
  PolicyEvaluationFeedback,
  formatAdminTime,
} from "./AdminShared.jsx";

function toggleListValue(list, value, checked) {
  const clean = Array.isArray(list) ? list : [];
  if (checked) {
    return clean.includes(value) ? clean : [...clean, value];
  }
  return clean.filter((item) => item !== value);
}

function parseCsvTokens(raw) {
  return String(raw || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export default function PoliciesPanel({
  actor,
  organization,
  targetOrgId,
  refreshSignal = 0,
  onMutated,
  onInspect,
}) {
  const allowed = canManageOrganization(actor, targetOrgId);
  const orgArchived =
    String(organization?.status || "").toLowerCase() === "archived";

  const [effectivePolicy, setEffectivePolicy] = useState(null);
  const [effectiveMissingMessage, setEffectiveMissingMessage] = useState("");
  const [policies, setPolicies] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Editor state
  const [editorMode, setEditorMode] = useState("form");
  const [draftState, setDraftState] = useState(() =>
    createInitialPolicyDraftState(targetOrgId, { nextVersion: 1 }),
  );
  const [evaluationOutcome, setEvaluationOutcome] = useState(null);
  const [busyKey, setBusyKey] = useState("");

  // Confirmation modal states
  const [publishTarget, setPublishTarget] = useState(null);
  const [publishEffectiveFrom, setPublishEffectiveFrom] = useState("");
  const [directActivatePayload, setDirectActivatePayload] = useState(null);
  const [replaceConfirm, setReplaceConfirm] = useState(null);

  const loadGuardRef = useRef(null);
  if (!loadGuardRef.current) {
    loadGuardRef.current = createRequestGuard();
  }
  const activeOrgRef = useRef(targetOrgId);
  activeOrgRef.current = targetOrgId;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const guard = loadGuardRef.current;
    guard.mount();
    return () => {
      mountedRef.current = false;
      guard.unmount();
    };
  }, []);

  const draftObj = draftState.draftObj;
  const rawJson = draftState.rawJson;
  const rawJsonError = draftState.rawJsonError;
  const draftDirty = draftState.dirty;

  const nextVersion = useMemo(
    () =>
      policies.reduce(
        (max, item) => Math.max(max, Number(item.version) || 0),
        0,
      ) + 1,
    [policies],
  );

  const loadPolicies = useCallback(
    async ({ forceResetDraft = false } = {}) => {
      const reqId = loadGuardRef.current.next();
      const reqOrgId = targetOrgId;
      if (!allowed || !reqOrgId) {
        setEffectivePolicy(null);
        setEffectiveMissingMessage("");
        setPolicies([]);
        setLoading(false);
        return;
      }
      setLoading(true);
      setError("");
      setEffectiveMissingMessage("");
      try {
        const [listRes, effRes] = await Promise.allSettled([
          listOrgPolicies(reqOrgId),
          getEffectiveOrgPolicy(reqOrgId),
        ]);
        if (!loadGuardRef.current.isCurrent(reqId) || activeOrgRef.current !== reqOrgId) {
          return;
        }

        let loadedList = [];
        if (listRes.status === "fulfilled") {
          loadedList = listRes.value.policies || [];
          setPolicies(loadedList);
        } else {
          setPolicies([]);
          setError(
            listRes.reason instanceof Error
              ? listRes.reason.message
              : "Could not load policy history.",
          );
        }

        let fetchedEffective = null;
        if (effRes.status === "fulfilled") {
          fetchedEffective = effRes.value.policy || null;
          setEffectivePolicy(fetchedEffective);
          setEffectiveMissingMessage("");
        } else {
          setEffectivePolicy(null);
          const reason = effRes.reason;
          if (reason && reason.status === 404) {
            setEffectiveMissingMessage(
              reason.message ||
                `No active policy is configured for '${reqOrgId}'. Alert submissions fail closed (HTTP 409) until an active policy is published.`,
            );
          } else {
            setEffectiveMissingMessage(
              reason instanceof Error
                ? reason.message
                : "Could not load effective policy.",
            );
          }
        }

        const computedNext =
          loadedList.reduce(
            (max, item) => Math.max(max, Number(item.version) || 0),
            0,
          ) + 1;

        setDraftState((current) =>
          reconcilePolicyDraftAfterRefresh(current, {
            organizationId: reqOrgId,
            effectivePolicy: fetchedEffective,
            nextVersion: computedNext,
            forceReset: forceResetDraft,
          }),
        );
      } finally {
        if (loadGuardRef.current.isCurrent(reqId) && activeOrgRef.current === reqOrgId) {
          setLoading(false);
        }
      }
    },
    [allowed, targetOrgId],
  );

  useEffect(() => {
    loadGuardRef.current.invalidate();
    setEffectivePolicy(null);
    setEffectiveMissingMessage("");
    setPolicies([]);
    setEvaluationOutcome(null);
    setPublishTarget(null);
    setDirectActivatePayload(null);
    setReplaceConfirm(null);
    setNotice("");
    setError("");
    setBusyKey("");
    setDraftState(createInitialPolicyDraftState(targetOrgId, { nextVersion: 1 }));
  }, [targetOrgId]);

  useEffect(() => {
    loadPolicies({ forceResetDraft: false });
  }, [loadPolicies, refreshSignal]);

  function updateSection(sectionKey, patch) {
    if (orgArchived) return;
    setDraftState((current) => {
      const next = {
        ...current.draftObj,
        [sectionKey]: {
          ...(current.draftObj[sectionKey] || {}),
          ...patch,
        },
      };
      return applyStructuredDraftEdit(current, next);
    });
  }

  function updateRootField(fieldKey, value) {
    if (orgArchived) return;
    setDraftState((current) => {
      const next = {
        ...current.draftObj,
        [fieldKey]: value,
      };
      return applyStructuredDraftEdit(current, next);
    });
  }

  function handleRawJsonChange(text) {
    if (orgArchived) return;
    setDraftState((current) => applyRawJsonDraftEdit(current, text));
  }

  function applyDraftReplacement(nextDraft, noticeText) {
    setDraftState({
      organizationId: targetOrgId,
      draftObj: nextDraft,
      rawJson: JSON.stringify(nextDraft, null, 2),
      rawJsonError: "",
      dirty: false,
    });
    setEvaluationOutcome(null);
    if (noticeText) {
      setNotice(noticeText);
    }
  }

  function requestDraftReplacement({ nextDraft, noticeText, description }) {
    if (orgArchived || busyKey) return;
    if (needsDraftReplacementConfirmation(draftState)) {
      setReplaceConfirm({ nextDraft, noticeText, description });
      return;
    }
    applyDraftReplacement(nextDraft, noticeText);
  }

  function getActivePayload() {
    if (editorMode === "json") {
      const parsed = JSON.parse(rawJson);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Policy JSON must be an object.");
      }
      return parsed;
    }
    return draftObj;
  }

  async function handleValidateDraft() {
    if (!allowed || rawJsonError || busyKey) return;
    setError("");
    setNotice("");
    setEvaluationOutcome(null);

    let payload;
    try {
      payload = getActivePayload();
    } catch (parseErr) {
      setDraftState((current) => ({
        ...current,
        rawJsonError: parseErr instanceof Error ? parseErr.message : "Invalid JSON.",
      }));
      return;
    }

    const numericCheck = validateAndNormalizePolicyPayload(payload);
    if (!numericCheck.ok) {
      setEvaluationOutcome(numericCheck.outcome);
      setError("Fix the invalid or missing numeric policy fields below before validating.");
      return;
    }

    const reqOrgId = targetOrgId;
    setBusyKey("validate-policy");
    try {
      const res = await validateOrgPolicy(reqOrgId, numericCheck.payload);
      if (!mountedRef.current || activeOrgRef.current !== reqOrgId) return;
      const outcome = extractPolicyEvaluationOutcome(res);
      setEvaluationOutcome(outcome);
      if (outcome.valid) {
        setNotice("Dry-run validation passed with zero invariant errors or conflicts.");
      } else {
        setError("Dry-run validation reported policy errors or conflicts below.");
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== reqOrgId) return;
      setEvaluationOutcome(extractPolicyEvaluationOutcome(err));
      setError(err instanceof Error ? err.message : "Policy validation request failed.");
    } finally {
      if (mountedRef.current && activeOrgRef.current === reqOrgId) {
        setBusyKey("");
      }
    }
  }

  async function submitCreatePolicyVersion(payload) {
    if (!allowed || orgArchived || busyKey) return;
    const mutationOrgId = targetOrgId;
    setError("");
    setNotice("");
    setEvaluationOutcome(null);
    setBusyKey("create-policy");
    try {
      const res = await createOrgPolicyVersion(mutationOrgId, payload);
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      const created = res.policy;
      setDirectActivatePayload(null);
      setNotice(
        `Saved policy '${created.policy_id}' version v${created.version} (${created.status}).`,
      );
      await loadPolicies({ forceResetDraft: true });
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        onMutated?.();
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setDirectActivatePayload(null);
      setEvaluationOutcome(extractPolicyEvaluationOutcome(err));
      setError(err instanceof Error ? err.message : "Could not create policy version.");
    } finally {
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        setBusyKey("");
      }
    }
  }

  async function handleCreateDraft(event) {
    event.preventDefault();
    if (!allowed || orgArchived || rawJsonError || busyKey) return;
    setError("");
    setNotice("");
    setEvaluationOutcome(null);

    let payload;
    try {
      payload = getActivePayload();
    } catch (parseErr) {
      setDraftState((current) => ({
        ...current,
        rawJsonError: parseErr instanceof Error ? parseErr.message : "Invalid JSON.",
      }));
      return;
    }

    const numericCheck = validateAndNormalizePolicyPayload(payload);
    if (!numericCheck.ok) {
      setEvaluationOutcome(numericCheck.outcome);
      setError("Fix the invalid or missing numeric policy fields below before creating a version.");
      return;
    }

    if (requiresDirectActivationConfirmation(numericCheck.payload)) {
      setDirectActivatePayload(numericCheck.payload);
      return;
    }

    await submitCreatePolicyVersion(numericCheck.payload);
  }

  async function handleConfirmDirectActivate() {
    if (!directActivatePayload || !allowed || orgArchived || busyKey) return;
    await submitCreatePolicyVersion(directActivatePayload);
  }

  async function handleConfirmPublish() {
    if (!publishTarget || !allowed || orgArchived || busyKey) return;
    const guards = getPolicyActionGuards(actor, organization, publishTarget);
    if (!guards.canPublish) return;
    const mutationOrgId = targetOrgId;
    setError("");
    setNotice("");
    setBusyKey(`publish:${publishTarget.version}`);
    try {
      const cleanEffective = publishEffectiveFrom.trim() || null;
      const res = await publishOrgPolicyVersion(
        mutationOrgId,
        publishTarget.version,
        cleanEffective,
      );
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      const published = res.policy;
      setNotice(
        `Published immutable active policy v${published.version} (supersedes v${published.supersedes_policy_version ?? "—"}).`,
      );
      setPublishTarget(null);
      setPublishEffectiveFrom("");
      await loadPolicies({ forceResetDraft: true });
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        onMutated?.();
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setEvaluationOutcome(extractPolicyEvaluationOutcome(err));
      setError(err instanceof Error ? err.message : "Policy publication failed.");
      setPublishTarget(null);
    } finally {
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        setBusyKey("");
      }
    }
  }

  if (!allowed) {
    return (
      <div className="inline-error" role="alert">
        You are not authorized to inspect or manage policies for this organization.
      </div>
    );
  }

  const evidence = draftObj.evidence || {};
  const risk = draftObj.risk || {};
  const review = draftObj.review || {};
  const challenges = draftObj.challenges || {};
  const threatIntel = draftObj.threat_intel || {};
  const retention = draftObj.retention || {};
  const priorityBands = Array.isArray(risk.priority_bands)
    ? risk.priority_bands
    : [];
  const tiSources = Array.isArray(threatIntel.sources)
    ? threatIntel.sources
    : [];

  return (
    <div className="admin-panel-stack">
      <AdminFeedbackBanners
        error={error}
        notice={notice}
        onDismissError={() => setError("")}
        onDismissNotice={() => setNotice("")}
      />

      {orgArchived && (
        <div className="reopened-banner" role="status">
          Organization <code>{targetOrgId}</code> is archived. Historical policies remain inspectable, while creating and publishing new policy versions are disabled.
        </div>
      )}

      {/* 1. Effective Policy Summary */}
      <section className="content-card">
        <div className="section-heading">
          <div>
            <div className="eyebrow">ACTIVE RUNTIME POLICY</div>
            <h2>Effective policy for {targetOrgId}</h2>
          </div>
          <div className="admin-row-actions">
            {effectivePolicy && (
              <button
                type="button"
                className="button button-secondary compact"
                onClick={() =>
                  onInspect({
                    title: `Effective Policy · ${effectivePolicy.policy_id} v${effectivePolicy.version}`,
                    subtitle: `Organization ${effectivePolicy.organization_id} · ${effectivePolicy.content_hash}`,
                    value: effectivePolicy,
                  })
                }
              >
                Inspect JSON
              </button>
            )}
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() => loadPolicies({ forceResetDraft: false })}
              disabled={loading}
              title="Refresh policy history and effective policy (preserves unsaved draft edits)"
            >
              ↻ Refresh
            </button>
          </div>
        </div>

        {loading && !effectivePolicy && policies.length === 0 ? (
          <div className="detail-loading">
            <span className="spinner" /> Loading effective policy…
          </div>
        ) : effectivePolicy ? (
          <>
            <div className="admin-kv-grid">
              <div>
                <span className="mini-label">POLICY ID / VERSION</span>
                <strong className="id-text">
                  {effectivePolicy.policy_id} · v{effectivePolicy.version}
                </strong>
              </div>
              <div>
                <span className="mini-label">STATUS</span>
                <AdminStatusBadge value={effectivePolicy.status} />
              </div>
              <div>
                <span className="mini-label">EFFECTIVE FROM</span>
                <span>{formatAdminTime(effectivePolicy.effective_from)}</span>
              </div>
              <div>
                <span className="mini-label">SUPERSEDES</span>
                <span>
                  {effectivePolicy.supersedes_policy_version
                    ? `v${effectivePolicy.supersedes_policy_version}`
                    : "Initial"}
                </span>
              </div>
              <div>
                <span className="mini-label">CONTENT HASH (SHA-256)</span>
                <code className="id-text" title={effectivePolicy.content_hash}>
                  {String(effectivePolicy.content_hash || "").slice(0, 20)}…
                </code>
              </div>
              <div>
                <span className="mini-label">AUTHOR</span>
                <span>{effectivePolicy.created_by}</span>
              </div>
            </div>

            <div className="admin-rule-grid">
              <div className="admin-rule-card">
                <span className="mini-label">EVIDENCE &amp; CHALLENGES</span>
                <p>
                  Min independent sources:{" "}
                  <strong>{effectivePolicy.evidence?.min_independent_sources}</strong>
                </p>
                <p>
                  Allowed kinds:{" "}
                  <code>
                    {(effectivePolicy.evidence?.allowed_evidence_kinds || []).join(", ")}
                  </code>
                </p>
                <p>
                  Required context:{" "}
                  <code>
                    {(effectivePolicy.evidence?.required_context_categories || []).join(", ") ||
                      "none"}
                  </code>
                </p>
              </div>
              <div className="admin-rule-card">
                <span className="mini-label">HUMAN REVIEW &amp; SLA</span>
                <p>
                  Human approval required:{" "}
                  <strong>
                    {effectivePolicy.review?.require_human_approval ? "Yes" : "No"}
                  </strong>
                </p>
                <p>
                  Due / Expiry / Notice:{" "}
                  <strong>
                    {effectivePolicy.review?.due_hours}h / {effectivePolicy.review?.expiry_hours}h /{" "}
                    {effectivePolicy.review?.expiring_notice_hours}h
                  </strong>
                </p>
                <p>
                  Escalation priorities:{" "}
                  <code>
                    {(effectivePolicy.risk?.escalation_priorities || []).join(", ") || "none"}
                  </code>
                </p>
              </div>
              <div className="admin-rule-card">
                <span className="mini-label">THREAT INTEL &amp; RETENTION</span>
                <p>
                  Approved corpora:{" "}
                  <code>
                    {(effectivePolicy.threat_intel?.sources || [])
                      .filter((s) => s.enabled)
                      .map((s) => s.source_id)
                      .join(", ") || "none"}
                  </code>
                </p>
                <p>
                  Retention (decision / audit):{" "}
                  <strong>
                    {effectivePolicy.retention?.decision_retention_days}d /{" "}
                    {effectivePolicy.retention?.audit_retention_days}d
                  </strong>
                  {effectivePolicy.retention?.audit_hold ? " (Audit hold)" : ""}
                </p>
              </div>
            </div>
          </>
        ) : (
          <div className="reopened-banner" role="status">
            <strong>No active policy effective:</strong>{" "}
            {effectiveMissingMessage ||
              `Organization '${targetOrgId}' has no active policy. Alert submissions fail closed until an active policy version is published.`}
          </div>
        )}
      </section>

      {/* 2. Policy Version History */}
      <section className="content-card">
        <div className="section-heading">
          <div>
            <div className="eyebrow">IMMUTABLE POLICY LEDGER</div>
            <h2>
              Policy versions <span className="subtle-count">{policies.length}</span>
            </h2>
          </div>
        </div>

        {policies.length === 0 ? (
          <div className="empty-state compact-empty">
            No policy versions persisted for <code>{targetOrgId}</code> yet. Use the draft editor below to validate and create version 1.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="investigation-table">
              <thead>
                <tr>
                  <th>VERSION</th>
                  <th>POLICY ID</th>
                  <th>STATUS</th>
                  <th>EFFECTIVE FROM</th>
                  <th>CREATED</th>
                  <th>SUPERSEDES</th>
                  <th>HASH</th>
                  <th>ACTIONS</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((pol) => {
                  const guards = getPolicyActionGuards(actor, organization, pol);
                  return (
                    <tr key={pol.version}>
                      <td className="id-text">
                        <strong>v{pol.version}</strong>
                      </td>
                      <td className="id-text">{pol.policy_id}</td>
                      <td>
                        <AdminStatusBadge value={pol.status} />
                      </td>
                      <td className="timestamp-cell">
                        {formatAdminTime(pol.effective_from)}
                      </td>
                      <td>
                        <span>{pol.created_by}</span>
                        <span className="subline">{formatAdminTime(pol.created_at)}</span>
                      </td>
                      <td className="id-text">
                        {pol.supersedes_policy_version
                          ? `v${pol.supersedes_policy_version}`
                          : "—"}
                      </td>
                      <td className="id-text" title={pol.content_hash}>
                        {String(pol.content_hash || "").slice(0, 12)}…
                      </td>
                      <td>
                        <div className="admin-row-actions">
                          <button
                            type="button"
                            className="button button-secondary compact"
                            onClick={() =>
                              onInspect({
                                title: `${pol.policy_id} · Version ${pol.version}`,
                                subtitle: `${pol.status.toUpperCase()} · ${pol.content_hash}`,
                                value: pol,
                              })
                            }
                          >
                            Inspect
                          </button>
                          <button
                            type="button"
                            className="button button-secondary compact"
                            disabled={orgArchived || Boolean(busyKey)}
                            title={
                              orgArchived
                                ? "Archived organizations cannot edit or replace policy drafts."
                                : `Clone immutable v${pol.version} into draft editor`
                            }
                            onClick={() =>
                              requestDraftReplacement({
                                nextDraft: clonePolicyAsDraftPayload(pol, { nextVersion }),
                                noticeText: `Loaded immutable v${pol.version} into draft editor as new version v${nextVersion}.`,
                                description: `Clone immutable v${pol.version} into the draft editor as v${nextVersion}`,
                              })
                            }
                          >
                            Clone to draft
                          </button>
                          {pol.status === "draft" && (
                            <button
                              type="button"
                              className="button button-primary compact"
                              disabled={!guards.canPublish || Boolean(busyKey)}
                              title={guards.publishDisabledReason || "Publish immutable active version"}
                              onClick={() => {
                                setPublishEffectiveFrom("");
                                setPublishTarget(pol);
                              }}
                            >
                              Publish
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. Policy Draft Editor */}
      <section className="content-card">
        <div className="section-heading">
          <div>
            <div className="eyebrow">NEW IMMUTABLE VERSION</div>
            <h2>
              Policy draft editor{" "}
              {draftDirty && (
                <AdminStatusBadge value="draft" label="unsaved changes" />
              )}
            </h2>
          </div>
          <div className="table-actions">
            <div className="filter-row" role="group" aria-label="Editor mode">
              <button
                type="button"
                className={`filter-pill ${editorMode === "form" ? "active" : ""}`}
                onClick={() => setEditorMode("form")}
              >
                Structured form
              </button>
              <button
                type="button"
                className={`filter-pill ${editorMode === "json" ? "active" : ""}`}
                onClick={() => setEditorMode("json")}
              >
                Raw JSON
              </button>
            </div>
            <button
              type="button"
              className="button button-secondary compact"
              disabled={orgArchived || Boolean(busyKey)}
              title={
                orgArchived
                  ? "Archived organizations cannot replace policy drafts."
                  : "Reset editor to TrustSOC starter policy draft"
              }
              onClick={() =>
                requestDraftReplacement({
                  nextDraft: buildStarterPolicyDraft({
                    organizationId: targetOrgId,
                    nextVersion,
                  }),
                  noticeText: `Loaded starter draft for '${targetOrgId}' as v${nextVersion}.`,
                  description: `Load starter draft for '${targetOrgId}' as v${nextVersion}`,
                })
              }
            >
              Load starter draft
            </button>
          </div>
        </div>

        <form onSubmit={handleCreateDraft} className="admin-policy-form">
          {editorMode === "json" ? (
            <div>
              <label className="field-label" htmlFor="policy-raw-json">
                Policy JSON payload (organization: {targetOrgId})
              </label>
              <textarea
                id="policy-raw-json"
                className="json-input"
                rows={18}
                value={rawJson}
                onChange={(e) => handleRawJsonChange(e.target.value)}
                disabled={orgArchived}
              />
              {rawJsonError && (
                <div className="inline-error" role="alert" style={{ marginTop: 8 }}>
                  {rawJsonError}
                </div>
              )}
            </div>
          ) : (
            <div className="admin-policy-sections">
              <div className="admin-policy-group">
                <h3>Identity &amp; Versioning</h3>
                <div className="form-grid">
                  <div>
                    <label className="field-label" htmlFor="pol-id">
                      Policy ID
                    </label>
                    <input
                      id="pol-id"
                      value={draftObj.policy_id || ""}
                      onChange={(e) => updateRootField("policy_id", e.target.value)}
                      disabled={orgArchived}
                      required
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-version">
                      Target version
                    </label>
                    <input
                      id="pol-version"
                      type="number"
                      min={1}
                      value={draftObj.version ?? ""}
                      onChange={(e) =>
                        updateRootField("version", parseDraftNumberInput(e.target.value))
                      }
                      disabled={orgArchived}
                      required
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-status">
                      Initial status
                    </label>
                    <select
                      id="pol-status"
                      value={draftObj.status || "draft"}
                      onChange={(e) => updateRootField("status", e.target.value)}
                      disabled={orgArchived}
                    >
                      <option value="draft">draft (validate &amp; stage)</option>
                      <option value="active">active (activate directly)</option>
                    </select>
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-effective">
                      Effective from (UTC ISO-8601)
                    </label>
                    <input
                      id="pol-effective"
                      value={draftObj.effective_from || ""}
                      onChange={(e) => updateRootField("effective_from", e.target.value)}
                      disabled={orgArchived}
                      placeholder="2026-07-01T10:00:00Z"
                      required
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-supersedes">
                      Supersedes policy version (optional)
                    </label>
                    <input
                      id="pol-supersedes"
                      type="number"
                      min={1}
                      value={draftObj.supersedes_policy_version ?? ""}
                      onChange={(e) => {
                        const parsed = parseDraftNumberInput(e.target.value);
                        updateRootField(
                          "supersedes_policy_version",
                          parsed === "" ? null : parsed,
                        );
                      }}
                      disabled={orgArchived}
                      placeholder={effectivePolicy ? `e.g. ${effectivePolicy.version}` : "blank = none"}
                    />
                  </div>
                </div>
                <p className="field-help">
                  Required when directly activating with the same <code>effective_from</code> timestamp as an existing active policy (must be <code>&lt; version</code>). Use <strong>Raw JSON</strong> to add/remove priority tiers or edit custom keys.
                </p>
              </div>

              <div className="admin-policy-group">
                <h3>Evidence Safeguards</h3>
                <div className="form-grid">
                  <div>
                    <label className="field-label" htmlFor="pol-min-sources">
                      Minimum independent sources
                    </label>
                    <input
                      id="pol-min-sources"
                      type="number"
                      min={1}
                      value={evidence.min_independent_sources ?? ""}
                      onChange={(e) =>
                        updateSection("evidence", {
                          min_independent_sources: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                  <div>
                    <span className="field-label">Allowed factual evidence kinds</span>
                    <div className="evidence-picker-list">
                      {ELIGIBLE_FACTUAL_EVIDENCE_KINDS.map((kind) => (
                        <label key={kind} className="evidence-chip-option">
                          <input
                            type="checkbox"
                            checked={(evidence.allowed_evidence_kinds || []).includes(kind)}
                            onChange={(e) =>
                              updateSection("evidence", {
                                allowed_evidence_kinds: toggleListValue(
                                  evidence.allowed_evidence_kinds,
                                  kind,
                                  e.target.checked,
                                ),
                              })
                            }
                            disabled={orgArchived}
                          />
                          <span>{kind}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                </div>
                <span className="field-label">Required context categories</span>
                <div className="evidence-picker-list">
                  {SUPPORTED_CONTEXT_CATEGORIES.map((cat) => (
                    <label key={cat} className="evidence-chip-option">
                      <input
                        type="checkbox"
                        checked={(evidence.required_context_categories || []).includes(cat)}
                        onChange={(e) =>
                          updateSection("evidence", {
                            required_context_categories: toggleListValue(
                              evidence.required_context_categories,
                              cat,
                              e.target.checked,
                            ),
                          })
                        }
                        disabled={orgArchived}
                      />
                      <span>{cat}</span>
                    </label>
                  ))}
                </div>
                <p className="field-help">
                  Non-weakening invariants enforced by backend: <code>inferred</code> and <code>retrieved_reference</code> cannot be allowed as factual evidence, sufficiency evaluation remains required, and candidate findings cannot be promoted.
                </p>
              </div>

              <div className="admin-policy-group">
                <h3>Risk Bands &amp; Escalation</h3>
                <div className="admin-priority-bands">
                  {priorityBands.map((band, index) => (
                    <div className="admin-band-row" key={`band-${index}`}>
                      <label>
                        <span>Tier label</span>
                        <input
                          value={band.priority || ""}
                          onChange={(e) => {
                            const updated = priorityBands.map((b, i) =>
                              i === index ? { ...b, priority: e.target.value } : b,
                            );
                            updateSection("risk", { priority_bands: updated });
                          }}
                          disabled={orgArchived}
                        />
                      </label>
                      <label>
                        <span>Upper bound (1–125)</span>
                        <input
                          type="number"
                          min={1}
                          max={125}
                          value={band.upper_bound ?? ""}
                          onChange={(e) => {
                            const updated = priorityBands.map((b, i) =>
                              i === index
                                ? { ...b, upper_bound: parseDraftNumberInput(e.target.value) }
                                : b,
                            );
                            updateSection("risk", { priority_bands: updated });
                          }}
                          disabled={orgArchived}
                        />
                      </label>
                    </div>
                  ))}
                </div>
                <label className="field-label" htmlFor="pol-escalations">
                  Escalation priorities (comma-separated)
                </label>
                <input
                  id="pol-escalations"
                  value={(risk.escalation_priorities || []).join(", ")}
                  onChange={(e) =>
                    updateSection("risk", {
                      escalation_priorities: parseCsvTokens(e.target.value),
                    })
                  }
                  disabled={orgArchived}
                />
              </div>

              <div className="admin-policy-group">
                <h3>Human Review &amp; SLAs</h3>
                <div className="form-grid">
                  <div>
                    <label className="field-label" htmlFor="pol-due">
                      Due hours
                    </label>
                    <input
                      id="pol-due"
                      type="number"
                      min={1}
                      value={review.due_hours ?? ""}
                      onChange={(e) =>
                        updateSection("review", {
                          due_hours: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-expiry">
                      Expiry hours (&gt; due hours)
                    </label>
                    <input
                      id="pol-expiry"
                      type="number"
                      min={2}
                      value={review.expiry_hours ?? ""}
                      onChange={(e) =>
                        updateSection("review", {
                          expiry_hours: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-notice">
                      Expiring notice hours (&lt; expiry)
                    </label>
                    <input
                      id="pol-notice"
                      type="number"
                      min={1}
                      value={review.expiring_notice_hours ?? ""}
                      onChange={(e) =>
                        updateSection("review", {
                          expiring_notice_hours: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                  <div className="admin-checkbox-align">
                    <label className="evidence-chip-option">
                      <input
                        type="checkbox"
                        checked={Boolean(review.require_human_approval)}
                        onChange={(e) =>
                          updateSection("review", {
                            require_human_approval: e.target.checked,
                          })
                        }
                        disabled={orgArchived}
                      />
                      <span>Require human approval when triggers fire</span>
                    </label>
                  </div>
                </div>
                <label className="field-label" htmlFor="pol-high-impact">
                  High-impact actions (comma-separated)
                </label>
                <input
                  id="pol-high-impact"
                  value={(review.high_impact_actions || []).join(", ")}
                  onChange={(e) =>
                    updateSection("review", {
                      high_impact_actions: parseCsvTokens(e.target.value),
                    })
                  }
                  disabled={orgArchived}
                />
                <span className="field-label">Mandatory review conditions</span>
                <div className="evidence-picker-list">
                  {DEFAULT_MANDATORY_REVIEW_CONDITIONS.map((cond) => (
                    <label key={cond} className="evidence-chip-option">
                      <input
                        type="checkbox"
                        checked={(review.mandatory_review_conditions || []).includes(cond)}
                        onChange={(e) =>
                          updateSection("review", {
                            mandatory_review_conditions: toggleListValue(
                              review.mandatory_review_conditions,
                              cond,
                              e.target.checked,
                            ),
                          })
                        }
                        disabled={orgArchived}
                      />
                      <span>{cond}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="admin-policy-group">
                <h3>Independent Challenges</h3>
                <div className="form-grid">
                  <div>
                    <label className="field-label" htmlFor="pol-ch-items">
                      Min resolution evidence items
                    </label>
                    <input
                      id="pol-ch-items"
                      type="number"
                      min={1}
                      value={challenges.min_resolution_evidence_items ?? ""}
                      onChange={(e) =>
                        updateSection("challenges", {
                          min_resolution_evidence_items: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-ch-sources">
                      Min independent resolution sources
                    </label>
                    <input
                      id="pol-ch-sources"
                      type="number"
                      min={1}
                      value={challenges.min_independent_resolution_sources ?? ""}
                      onChange={(e) =>
                        updateSection("challenges", {
                          min_independent_resolution_sources: parseDraftNumberInput(
                            e.target.value,
                          ),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                </div>
                <span className="field-label">Allowed resolution evidence kinds</span>
                <div className="evidence-picker-list">
                  {ELIGIBLE_FACTUAL_EVIDENCE_KINDS.map((kind) => (
                    <label key={kind} className="evidence-chip-option">
                      <input
                        type="checkbox"
                        checked={(challenges.allowed_resolution_evidence_kinds || []).includes(
                          kind,
                        )}
                        onChange={(e) =>
                          updateSection("challenges", {
                            allowed_resolution_evidence_kinds: toggleListValue(
                              challenges.allowed_resolution_evidence_kinds,
                              kind,
                              e.target.checked,
                            ),
                          })
                        }
                        disabled={orgArchived}
                      />
                      <span>{kind}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="admin-policy-group">
                <h3>Threat Intelligence &amp; Retention</h3>
                <div className="evidence-picker-list">
                  {KNOWN_THREAT_INTEL_SOURCES.map((srcId) => {
                    const current = tiSources.find((s) => s.source_id === srcId) || {
                      source_id: srcId,
                      enabled: srcId === "mitre_attack",
                      treat_as_factual_evidence: false,
                    };
                    return (
                      <label key={srcId} className="evidence-chip-option">
                        <input
                          type="checkbox"
                          checked={Boolean(current.enabled)}
                          onChange={(e) => {
                            const updated = KNOWN_THREAT_INTEL_SOURCES.map((id) => {
                              const existing = tiSources.find((s) => s.source_id === id);
                              if (id === srcId) {
                                return {
                                  source_id: id,
                                  enabled: e.target.checked,
                                  treat_as_factual_evidence: false,
                                };
                              }
                              return (
                                existing || {
                                  source_id: id,
                                  enabled: id === "mitre_attack",
                                  treat_as_factual_evidence: false,
                                }
                              );
                            });
                            updateSection("threat_intel", { sources: updated });
                          }}
                          disabled={orgArchived}
                        />
                        <span>
                          {srcId} (reference-only: treat_as_factual_evidence=false)
                        </span>
                      </label>
                    );
                  })}
                </div>
                <div className="form-grid" style={{ marginTop: 8 }}>
                  <div>
                    <label className="field-label" htmlFor="pol-ret-dec">
                      Decision retention (days)
                    </label>
                    <input
                      id="pol-ret-dec"
                      type="number"
                      min={1}
                      value={retention.decision_retention_days ?? ""}
                      onChange={(e) =>
                        updateSection("retention", {
                          decision_retention_days: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="pol-ret-audit">
                      Audit retention (days &gt;= decision)
                    </label>
                    <input
                      id="pol-ret-audit"
                      type="number"
                      min={1}
                      value={retention.audit_retention_days ?? ""}
                      onChange={(e) =>
                        updateSection("retention", {
                          audit_retention_days: parseDraftNumberInput(e.target.value),
                        })
                      }
                      disabled={orgArchived}
                    />
                  </div>
                </div>
                <label className="evidence-chip-option" style={{ marginTop: 8 }}>
                  <input
                    type="checkbox"
                    checked={Boolean(retention.audit_hold)}
                    onChange={(e) =>
                      updateSection("retention", { audit_hold: e.target.checked })
                    }
                    disabled={orgArchived}
                  />
                  <span>Audit hold enabled</span>
                </label>
              </div>
            </div>
          )}

          <PolicyEvaluationFeedback outcome={evaluationOutcome} />

          <div className="form-actions">
            <button
              type="button"
              className="button button-secondary"
              disabled={Boolean(rawJsonError) || Boolean(busyKey)}
              onClick={handleValidateDraft}
            >
              {busyKey === "validate-policy" ? "Validating…" : "Validate draft"}
            </button>
            <button
              type="submit"
              className="button button-primary"
              disabled={orgArchived || Boolean(rawJsonError) || Boolean(busyKey)}
            >
              {busyKey === "create-policy"
                ? "Creating version…"
                : "Create policy version"}
            </button>
          </div>
        </form>
      </section>

      <ConfirmModal
        open={Boolean(publishTarget)}
        eyebrow="CONSEQUENTIAL POLICY PUBLICATION"
        title={`Publish ${publishTarget?.policy_id || ""} draft v${publishTarget?.version || ""}?`}
        message={`Publishing draft v${publishTarget?.version || ""} creates a new immutable ACTIVE policy version (v${nextVersion}) for '${targetOrgId}'${effectivePolicy ? ` superseding active v${effectivePolicy.version}` : ""}.`}
        consequence="Published policies are immutable and future investigations will snapshot this version cleanly without altering historical decisions."
        confirmLabel="Publish active policy"
        confirmTone="primary"
        busy={Boolean(busyKey)}
        onCancel={() => setPublishTarget(null)}
        onConfirm={handleConfirmPublish}
      >
        <label className="field-label" htmlFor="publish-effective-from">
          Optional effective_from UTC timestamp (blank = effective immediately)
        </label>
        <input
          id="publish-effective-from"
          value={publishEffectiveFrom}
          onChange={(e) => setPublishEffectiveFrom(e.target.value)}
          placeholder="e.g. 2026-07-01T12:00:00Z"
        />
      </ConfirmModal>

      <ConfirmModal
        open={Boolean(directActivatePayload)}
        eyebrow="DIRECT ACTIVE POLICY CREATION"
        title={`Create active immutable policy v${directActivatePayload?.version || ""}?`}
        message={`Submitting '${directActivatePayload?.policy_id || ""}' with status 'active' immediately persists an active, immutable policy version (v${directActivatePayload?.version || ""}) for '${targetOrgId}' without a draft staging step.`}
        consequence={`Effective from ${directActivatePayload?.effective_from || "now"} (cannot predate existing active policies; equal effective_from timestamps require supersedes_policy_version=${effectivePolicy?.version ?? "prior active version"}). Future investigations will snapshot this policy once effective without altering historical decisions. The backend remains authoritative for validation and conflict checks.`}
        confirmLabel="Create active policy"
        confirmTone="primary"
        busy={Boolean(busyKey)}
        onCancel={() => setDirectActivatePayload(null)}
        onConfirm={handleConfirmDirectActivate}
      />

      <ConfirmModal
        open={Boolean(replaceConfirm)}
        eyebrow="UNSAVED DRAFT CHANGES"
        title="Discard unsaved policy draft edits?"
        message={`${replaceConfirm?.description || "Replacing the editor contents"} will discard your unsaved policy draft edits${rawJsonError ? " (including invalid raw JSON)" : ""}.`}
        consequence="Your current edits have not been saved as a policy version."
        confirmLabel="Discard edits & replace"
        confirmTone="danger"
        busy={Boolean(busyKey)}
        onCancel={() => setReplaceConfirm(null)}
        onConfirm={() => {
          if (!replaceConfirm || orgArchived || busyKey) {
            setReplaceConfirm(null);
            return;
          }
          const { nextDraft, noticeText } = replaceConfirm;
          setReplaceConfirm(null);
          applyDraftReplacement(nextDraft, noticeText);
        }}
      />
    </div>
  );
}
