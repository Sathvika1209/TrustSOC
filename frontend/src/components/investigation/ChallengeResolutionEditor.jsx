import { useEffect, useMemo, useRef } from "react";
import {
  ANALYST_EVIDENCE_CATEGORIES,
  CHALLENGE_RESOLUTION_STATUSES,
  classifyEvidenceForChallenge,
  describeChallengeGuidance,
} from "../../challenges.js";
import Badge from "../ui/Badge.jsx";
import {
  countActiveChallengeDrafts,
  getChallengeStateBadgeMeta,
  pretty,
  validateEvidenceDraftFields,
} from "./investigationHelpers.js";

export default function ChallengeResolutionEditor({
  decision,
  challenges,
  drafts,
  inlineEvidence,
  analystId,
  focusedChallengeId = "",
  onChangeDraft,
  onChangeInlineEvidence,
  disabled = false,
}) {
  const detailsRef = useRef(null);
  const cardRefs = useRef({});
  const existingContextIds = useMemo(
    () =>
      new Set(
        (decision.evidence?.context || []).map((ev) => ev?.evidence_id).filter(Boolean),
      ),
    [decision],
  );
  const activeDraftCount = countActiveChallengeDrafts(drafts);

  useEffect(() => {
    if (!focusedChallengeId) return;
    if (detailsRef.current) {
      detailsRef.current.open = true;
    }
    const targetCard = cardRefs.current[focusedChallengeId];
    if (targetCard) {
      targetCard.scrollIntoView?.({ behavior: "smooth", block: "center" });
      const firstInput = targetCard.querySelector?.("input, textarea, select");
      firstInput?.focus?.({ preventScroll: true });
    }
  }, [focusedChallengeId]);

  if (!challenges.length) {
    return null;
  }

  return (
    <details
      ref={detailsRef}
      className="assessment-editor"
      open={Boolean(focusedChallengeId) || challenges.some((c) => c.blocking)}
    >
      <summary>
        Challenge resolution ({challenges.length} challenge
        {challenges.length === 1 ? "" : "s"})
        <span>
          {activeDraftCount > 0
            ? `${activeDraftCount} staged update${activeDraftCount === 1 ? "" : "s"} · `
            : ""}
          Acknowledge review or supply eligible evidence that directly addresses each challenge
        </span>
      </summary>
      <div className="challenge-editor-list" style={{ marginTop: 10 }}>
        {challenges.map((challenge) => {
          const display = getChallengeStateBadgeMeta(challenge);
          const classified = classifyEvidenceForChallenge(decision, challenge);
          const guidance = describeChallengeGuidance(
            challenge,
            classified.eligibleMatchingCount,
          );
          const draft = drafts[challenge.challengeId] || {
            mode: "skip",
            rationale: "",
            supportingEvidenceIds: [],
            provenanceNotes: "",
            includeInlineEvidence: false,
          };
          const inline = inlineEvidence[challenge.challengeId] || {
            evidenceId: `ev-analyst-${challenge.challengeId}`,
            category:
              challenge.missingContextCategories?.[0] &&
              ANALYST_EVIDENCE_CATEGORIES.includes(challenge.missingContextCategories[0])
                ? challenge.missingContextCategories[0]
                : "security_event_context",
            fieldPath: "",
            sourceId: `analyst:${analystId || "reviewer"}`,
            sourceName: "SOC Analyst Verification",
            value: "",
            relevance: "Analyst verification evidence directly addressing the challenge.",
          };
          const isFocused = focusedChallengeId === challenge.challengeId;
          const inlineValidation =
            draft.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED &&
            draft.includeInlineEvidence
              ? validateEvidenceDraftFields(inline, existingContextIds)
              : { valid: true, errors: {} };
          const missingRationale =
            draft.mode &&
            draft.mode !== "skip" &&
            !String(draft.rationale || "").trim();

          return (
            <div
              key={challenge.challengeId}
              ref={(el) => {
                cardRefs.current[challenge.challengeId] = el;
              }}
              id={`challenge-editor-${challenge.challengeId}`}
              className={`challenge-editor-card${isFocused ? " is-targeted" : ""}`}
            >
              <div className="challenge-header">
                <div>
                  <div className="challenge-title-row">
                    <Badge value={challenge.materiality} />
                    <span className={`status-badge status-${display.tone}`}>
                      <span aria-hidden="true">{display.symbol}</span>{" "}
                      {display.label}
                    </span>
                    {display.isBlocking && (
                      <span className="status-badge status-danger">
                        <span aria-hidden="true">■</span> Blocks approve / modify
                      </span>
                    )}
                    {isFocused && (
                      <span className="status-badge status-info">Targeted from Challenges tab</span>
                    )}
                  </div>
                  <strong className="challenge-editor-heading">{guidance.title}</strong>
                </div>
                <span className="muted">{guidance.categoryLabel}</span>
              </div>

              <div className="challenge-guidance-brief">
                <p>
                  <strong>Missing / check:</strong> {guidance.whatIsMissing}
                </p>
                <p>
                  <strong>Evidence required:</strong> {guidance.evidenceNeeded}
                </p>
              </div>

              <div
                className="challenge-mode-row"
                role="group"
                aria-label={`Resolution action for ${guidance.title}`}
              >
                {[
                  [
                    "skip",
                    "Leave unchanged",
                    "Do not record a new resolution action for this challenge.",
                  ],
                  [
                    CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED,
                    "Acknowledge",
                    "Record analyst review; does not resolve or clear a material block.",
                  ],
                  [
                    CHALLENGE_RESOLUTION_STATUSES.RESOLVED,
                    "Resolve with evidence",
                    "Provide eligible evidence addressing the challenge and a rationale.",
                  ],
                ].map(([modeKey, label, helpText]) => (
                  <label
                    key={modeKey}
                    className={`evidence-chip-option ${
                      (draft.mode || "skip") === modeKey ? "selected" : ""
                    }`}
                    title={helpText}
                  >
                    <input
                      type="radio"
                      name={`challenge-mode-${challenge.challengeId}`}
                      disabled={disabled}
                      checked={(draft.mode || "skip") === modeKey}
                      onChange={() =>
                        onChangeDraft(challenge.challengeId, {
                          ...draft,
                          mode: modeKey,
                        })
                      }
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
              <div className="field-help">
                {(draft.mode || "skip") === "skip" &&
                  "Leave unchanged: No new resolution action will be recorded for this challenge."}
                {draft.mode === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED &&
                  "Acknowledge: Records analyst review. Material challenges remain blocking until eligible resolving evidence is provided."}
                {draft.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED &&
                  "Resolve with evidence: Select eligible evidence matching what is missing (or attach structured analyst-supplied evidence) and explain how it resolves the challenge."}
              </div>

              {draft.mode && draft.mode !== "skip" && (
                <>
                  {challenge.materiality === "material" &&
                    draft.mode === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED && (
                      <div className="reopened-banner" style={{ margin: 0 }}>
                        Acknowledging a material challenge records analyst review but does not clear its approval or modification block. Choose Request More Evidence below if evidence still needs to be collected.
                      </div>
                    )}

                  <label>
                    <span>
                      Resolution rationale <small>Required for this update</small>
                    </span>
                    <input
                      disabled={disabled}
                      value={draft.rationale || ""}
                      aria-invalid={missingRationale}
                      onChange={(event) =>
                        onChangeDraft(challenge.challengeId, {
                          ...draft,
                          rationale: event.target.value,
                        })
                      }
                      placeholder="Explain clearly why this challenge is acknowledged or how the cited evidence resolves it."
                    />
                  </label>

                  {draft.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED && (
                    <>
                      {classified.eligibleMatchingCount === 0 && (
                        <div className="reopened-banner" style={{ margin: 0 }}>
                          <strong>No suitable pre-existing evidence is available in this investigation.</strong>{" "}
                          Additional evidence must be collected. Choose <strong>Request More Evidence</strong> as your review action, or attach newly verified structured analyst evidence below.
                        </div>
                      )}

                      {classified.eligibleGroups.length > 0 && (
                        <div className="classified-evidence-groups">
                          <span className="mini-label">
                            INVESTIGATION EVIDENCE GROUPED BY CATEGORY
                          </span>
                          {classified.eligibleGroups.map((group) => (
                            <div className="classified-evidence-group" key={group.categoryKey}>
                              <strong>{group.categoryLabel}</strong>
                              <div className="classified-evidence-items">
                                {group.items.map(
                                  ({
                                    item,
                                    readableSummary,
                                    eligibilityReason,
                                    matchesChallengeRequirements,
                                    mismatchReason,
                                  }) => {
                                    const checked = (draft.supportingEvidenceIds || []).includes(
                                      item.evidence_id,
                                    );
                                    return (
                                      <label
                                        key={item.evidence_id}
                                        className={`classified-evidence-option ${
                                          matchesChallengeRequirements
                                            ? "is-eligible"
                                            : "is-mismatched"
                                        }`}
                                      >
                                        <input
                                          type="checkbox"
                                          disabled={disabled || !matchesChallengeRequirements}
                                          checked={checked && matchesChallengeRequirements}
                                          onChange={(event) => {
                                            const next = new Set(draft.supportingEvidenceIds || []);
                                            if (event.target.checked) next.add(item.evidence_id);
                                            else next.delete(item.evidence_id);
                                            onChangeDraft(challenge.challengeId, {
                                              ...draft,
                                              supportingEvidenceIds: [...next],
                                            });
                                          }}
                                        />
                                        <div className="classified-evidence-copy">
                                          <div className="classified-evidence-top">
                                            <strong>{item.source_name || group.categoryLabel}</strong>
                                            <Badge
                                              value={matchesChallengeRequirements ? "ok" : "warn"}
                                              label={
                                                matchesChallengeRequirements
                                                  ? "Eligible & relevant"
                                                  : "Does not address gap"
                                              }
                                            />
                                          </div>
                                          <span className="subline">{readableSummary}</span>
                                          <span className="subline">
                                            {matchesChallengeRequirements
                                              ? eligibilityReason
                                              : mismatchReason}
                                          </span>
                                          <span className="subline id-text">
                                            ID: {item.evidence_id}
                                          </span>
                                        </div>
                                      </label>
                                    );
                                  },
                                )}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}

                      {classified.ineligibleItems.length > 0 && (
                        <details className="provenance-details">
                          <summary>
                            Why {classified.ineligibleItems.length} item
                            {classified.ineligibleItems.length === 1 ? " is" : "s are"} ineligible for resolution
                          </summary>
                          <ul className="plain-list" style={{ marginTop: 6 }}>
                            {classified.ineligibleItems.map(({ item, reason }) => (
                              <li key={item.evidence_id}>
                                <span className="gap-mark" aria-hidden="true">·</span>
                                <span>
                                  <strong>{item.source_name || item.evidence_id}</strong> ({pretty(item.kind)}):{" "}
                                  {reason} <code>{item.evidence_id}</code>
                                </span>
                              </li>
                            ))}
                          </ul>
                        </details>
                      )}

                      <label className="evidence-chip-option" style={{ alignSelf: "flex-start" }}>
                        <input
                          type="checkbox"
                          disabled={disabled}
                          checked={Boolean(draft.includeInlineEvidence)}
                          onChange={(event) =>
                            onChangeDraft(challenge.challengeId, {
                              ...draft,
                              includeInlineEvidence: event.target.checked,
                            })
                          }
                        />
                        <span>Attach new structured analyst-supplied evidence</span>
                      </label>

                      {draft.includeInlineEvidence && (
                        <div className="inline-evidence-grid">
                          <div className="field-help" style={{ gridColumn: "1 / -1", marginTop: 0 }}>
                            Supply verified telemetry you retrieved (for example from IAM, EDR, NetFlow, or CMDB). Category, field path, and source ID are checked by the backend against the challenge scope.
                          </div>
                          <label>
                            <span>Evidence ID <small>Unique ID</small></span>
                            <input
                              disabled={disabled}
                              value={inline.evidenceId}
                              aria-invalid={Boolean(inlineValidation.errors.evidenceId)}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  evidenceId: event.target.value,
                                })
                              }
                            />
                            {inlineValidation.errors.evidenceId && (
                              <span className="field-error-text" role="alert">
                                {inlineValidation.errors.evidenceId}
                              </span>
                            )}
                          </label>
                          <label>
                            <span>Telemetry category</span>
                            <select
                              disabled={disabled}
                              value={inline.category}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  category: event.target.value,
                                })
                              }
                            >
                              {ANALYST_EVIDENCE_CATEGORIES.map((cat) => (
                                <option key={cat} value={cat}>
                                  {cat}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label>
                            <span>Field path <small>Normalized telemetry path</small></span>
                            <input
                              disabled={disabled}
                              value={inline.fieldPath}
                              aria-invalid={Boolean(inlineValidation.errors.fieldPath)}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  fieldPath: event.target.value,
                                })
                              }
                              placeholder="e.g. user.username, software.version, severity"
                            />
                            {inlineValidation.errors.fieldPath && (
                              <span className="field-error-text" role="alert">
                                {inlineValidation.errors.fieldPath}
                              </span>
                            )}
                          </label>
                          <label>
                            <span>Source reference ID <small>System or analyst ref</small></span>
                            <input
                              disabled={disabled}
                              value={inline.sourceId}
                              aria-invalid={Boolean(inlineValidation.errors.sourceId)}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  sourceId: event.target.value,
                                })
                              }
                            />
                            {inlineValidation.errors.sourceId && (
                              <span className="field-error-text" role="alert">
                                {inlineValidation.errors.sourceId}
                              </span>
                            )}
                          </label>
                          <label>
                            <span>Source display name</span>
                            <input
                              disabled={disabled}
                              value={inline.sourceName}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  sourceName: event.target.value,
                                })
                              }
                            />
                          </label>
                          <label>
                            <span>Relevance explanation</span>
                            <input
                              disabled={disabled}
                              value={inline.relevance}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  relevance: event.target.value,
                                })
                              }
                            />
                          </label>
                          <label style={{ gridColumn: "1 / -1" }}>
                            <span>Verified observation value (plain text or JSON object)</span>
                            <textarea
                              disabled={disabled}
                              rows={2}
                              className="mono"
                              value={inline.value}
                              aria-invalid={Boolean(inlineValidation.errors.value)}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  value: event.target.value,
                                })
                              }
                              placeholder='e.g. {"username": "j.smith", "verified_by": "okta-audit"}'
                            />
                            {inlineValidation.errors.value && (
                              <span className="field-error-text" role="alert">
                                {inlineValidation.errors.value}
                              </span>
                            )}
                          </label>
                        </div>
                      )}
                    </>
                  )}

                  <label>
                    <span>Provenance notes <small>Optional audit reference</small></span>
                    <input
                      disabled={disabled}
                      value={draft.provenanceNotes || ""}
                      onChange={(event) =>
                        onChangeDraft(challenge.challengeId, {
                          ...draft,
                          provenanceNotes: event.target.value,
                        })
                      }
                      placeholder="Optional ticket number, query link, or verification note"
                    />
                  </label>
                </>
              )}

              <details className="provenance-details">
                <summary>Challenge ID &amp; technical reference</summary>
                <div className="traceability-meta">
                  <span>
                    Challenge ID: <code>{challenge.challengeId}</code>
                  </span>
                  <span>
                    Scope: <code>{challenge.targetScope}</code> · Target:{" "}
                    <code>{challenge.targetId || "n/a"}</code>
                  </span>
                </div>
              </details>
            </div>
          );
        })}
      </div>
    </details>
  );
}
