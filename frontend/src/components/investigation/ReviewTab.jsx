import { useEffect, useMemo, useState } from "react";
import {
  assignReview,
  claimReview,
  startReview,
  submitFeedback,
  submitReviewDecision,
} from "../../api.js";
import {
  CHALLENGE_RESOLUTION_STATUSES,
  buildAnalystEvidenceItem,
  buildPhase3FeedbackPayload,
  describeChallengeGuidance,
  getApprovalBlockers,
  normalizeDecisionPhase3,
  validateAndBuildChallengeResolutions,
} from "../../challenges.js";
import {
  describeLifecycleEvent,
  describeReviewStatus,
} from "../../dashboardState.js";
import Badge from "../ui/Badge.jsx";
import AssessmentEditor from "./AssessmentEditor.jsx";
import ChallengeResolutionEditor from "./ChallengeResolutionEditor.jsx";
import {
  AGENT_LABELS,
  assessmentKey,
  formatContextualReviewError,
  formatInvestigationTime,
  getActionAvailability,
  getChallengeStateBadgeMeta,
  isReviewFormDirty,
  isSlaOverdue,
  makeIdempotencyKey,
  pretty,
  requiresDecisionConfirmation,
  validateInlineEvidenceJson,
} from "./investigationHelpers.js";
import { Empty, Panel } from "./SharedParts.jsx";

export default function ReviewTab({
  decision,
  actor,
  analysts,
  focusedChallengeId = "",
  onFeedbackSaved,
}) {
  const [analystId, setAnalystId] = useState(actor?.analyst_id || "");
  const [assignmentTarget, setAssignmentTarget] = useState("");
  const [action, setAction] = useState("approve");
  const [rationale, setRationale] = useState("");
  const [selectedAction, setSelectedAction] = useState("");
  const [requestedEvidence, setRequestedEvidence] = useState("");
  const [correctionTarget, setCorrectionTarget] = useState("");
  const [assessments, setAssessments] = useState({});
  const [challengeDrafts, setChallengeDrafts] = useState({});
  const [inlineEvidenceDrafts, setInlineEvidenceDrafts] = useState({});
  const [idempotencyKey, setIdempotencyKey] = useState(makeIdempotencyKey);
  const [submitting, setSubmitting] = useState(false);
  const [lifecycleBusy, setLifecycleBusy] = useState(false);
  const [lifecycleError, setLifecycleError] = useState("");
  const [formError, setFormError] = useState("");
  const [notice, setNotice] = useState("");
  const [pendingConfirm, setPendingConfirm] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const feedbackEvents = decision.feedback_events || [];
  const correctionParent = feedbackEvents.find(
    (item) => item.feedback_id === correctionTarget,
  );
  const parentAssessments = correctionParent?.finding_assessments || [];
  const decisionData = decision.decision_report?.metadata?.decision || {};
  const review = decision.review_status || {};
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);
  const approvalBlockers = useMemo(() => getApprovalBlockers(decision), [decision]);
  const overdue = isSlaOverdue(review);

  const availability = useMemo(
    () =>
      getActionAvailability({
        review,
        actor,
        approvalBlockers,
        selectedAction: action,
        challengeDrafts,
      }),
    [review, actor, approvalBlockers, action, challengeDrafts],
  );

  const canSubmitOptionalFeedback =
    !review.required && availability.isReviewerRole;
  const canSubmitReviewForm =
    (review.required &&
      availability.reviewState === "IN_REVIEW" &&
      availability.isAssignedAnalyst) ||
    canSubmitOptionalFeedback;

  const isDirty = useMemo(
    () =>
      isReviewFormDirty({
        rationale,
        selectedAction,
        requestedEvidence,
        correctionTarget,
        challengeDrafts,
        inlineEvidenceDrafts,
        assessments,
      }),
    [
      rationale,
      selectedAction,
      requestedEvidence,
      correctionTarget,
      challengeDrafts,
      inlineEvidenceDrafts,
      assessments,
    ],
  );

  useEffect(() => {
    setAnalystId(actor?.analyst_id || "");
    setAssignmentTarget(review.assigned_analyst_id || "");
  }, [actor?.analyst_id, decision.decision_id, review.assigned_analyst_id]);

  useEffect(() => {
    if (approvalBlockers.blocked && availability.reviewState === "IN_REVIEW") {
      setAction((current) =>
        current === "approve" || current === "modify" ? "request_more_evidence" : current,
      );
    }
  }, [decision.decision_id, approvalBlockers.blocked, availability.reviewState]);

  useEffect(() => {
    if (!correctionTarget) {
      setAssessments({});
      return;
    }
    const parent = feedbackEvents.find((item) => item.feedback_id === correctionTarget);
    const mapped = {};
    for (const item of parent?.finding_assessments || []) {
      mapped[assessmentKey(item.agent_id, item.finding_id)] = {
        disposition: item.disposition,
        evaluation_basis: item.evaluation_basis,
        rationale: item.rationale,
        evidence_ids: item.evidence_ids || [],
      };
    }
    setAssessments(mapped);
  }, [correctionTarget, decision.decision_id]);

  useEffect(() => {
    if (!isDirty) return undefined;
    function onBeforeUnload(event) {
      event.preventDefault();
      event.returnValue = "";
    }
    globalThis?.window?.addEventListener?.("beforeunload", onBeforeUnload);
    return () => {
      globalThis?.window?.removeEventListener?.("beforeunload", onBeforeUnload);
    };
  }, [isDirty]);

  function resetDraftState() {
    setRationale("");
    setSelectedAction("");
    setRequestedEvidence("");
    setCorrectionTarget("");
    setAssessments({});
    setChallengeDrafts({});
    setInlineEvidenceDrafts({});
    setFormError("");
    setPendingConfirm(false);
    setConfirmDiscard(false);
    setIdempotencyKey(makeIdempotencyKey());
  }

  function updateChallengeDraft(challengeId, value) {
    setChallengeDrafts((current) => ({ ...current, [challengeId]: value }));
    setIdempotencyKey(makeIdempotencyKey());
    setPendingConfirm(false);
    setFormError("");
  }

  function updateInlineEvidence(challengeId, value) {
    setInlineEvidenceDrafts((current) => ({ ...current, [challengeId]: value }));
    setIdempotencyKey(makeIdempotencyKey());
    setPendingConfirm(false);
    setFormError("");
  }

  function updateAssessment(key, value) {
    setAssessments((current) => ({ ...current, [key]: value }));
    setIdempotencyKey(makeIdempotencyKey());
    setPendingConfirm(false);
    setFormError("");
  }

  async function runLifecycleAction(lifecycleFn, successMessage) {
    if (lifecycleBusy || submitting) return;
    setLifecycleError("");
    setNotice("");
    setLifecycleBusy(true);
    try {
      await lifecycleFn();
      await onFeedbackSaved();
      if (successMessage) setNotice(successMessage);
    } catch (actionError) {
      setLifecycleError(formatContextualReviewError(actionError));
    } finally {
      setLifecycleBusy(false);
    }
  }

  async function assignAnalyst() {
    if (!assignmentTarget) {
      setLifecycleError("Select an analyst from the dropdown before assigning this review.");
      return;
    }
    await runLifecycleAction(
      () => assignReview(decision.decision_id, assignmentTarget, makeIdempotencyKey()),
      `Review assigned to ${assignmentTarget}.`,
    );
  }

  async function claimAssignment() {
    await runLifecycleAction(
      () => claimReview(decision.decision_id, makeIdempotencyKey()),
      "Review claimed. Click Start review to begin your assessment.",
    );
  }

  async function startAssignedReview() {
    await runLifecycleAction(
      () => startReview(decision.decision_id, makeIdempotencyKey()),
      "Review started. You can now submit your decision below.",
    );
  }

  function validateAndBuildSubmission() {
    if ((action === "approve" || action === "modify") && !selectedAction.trim()) {
      return { error: "Enter the selected action for approval or modification." };
    }
    if (!analystId.trim() || !rationale.trim()) {
      return { error: "An authenticated analyst and decision rationale are required." };
    }

    const findingAssessments = [];
    const reports = [
      ...Object.entries(decision.specialist_reports || {}),
      ["decision_intelligence", decision.decision_report],
    ].filter(([, report]) => Boolean(report));

    for (const [agentId, report] of reports) {
      for (const finding of report.findings || []) {
        const state = assessments[assessmentKey(agentId, finding.finding_id)];
        if (!state?.disposition || state.disposition === "not_assessed") continue;
        const fingerprint = decision.report_fingerprints?.[agentId];
        if (!fingerprint) {
          return {
            error: `The API did not provide an audit fingerprint for ${AGENT_LABELS[agentId] || agentId}.`,
          };
        }
        findingAssessments.push({
          agent_id: agentId,
          report_fingerprint: fingerprint,
          finding_id: finding.finding_id,
          disposition: state.disposition,
          evaluation_basis: state.evaluation_basis || "factual_accuracy",
          rationale: state.rationale?.trim() || rationale.trim(),
          evidence_ids: state.evidence_ids || [],
        });
      }
    }

    const builtAnalystEvidence = [];
    const inlineErrors = [];
    const draftsWithAttachments = {};

    for (const challenge of phase3.challenges) {
      const draft = challengeDrafts[challenge.challengeId];
      if (!draft || !draft.mode || draft.mode === "skip") continue;

      if (
        draft.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED &&
        draft.includeInlineEvidence
      ) {
        const rawInline = inlineEvidenceDrafts[challenge.challengeId] || {};
        const valueCheck = validateInlineEvidenceJson(rawInline.value ?? "");
        if (!valueCheck.valid) {
          const title = describeChallengeGuidance(challenge).title;
          inlineErrors.push(`Analyst evidence for "${title}": ${valueCheck.error}`);
          continue;
        }
        const { errors: itemErrors, item } = buildAnalystEvidenceItem({
          evidenceId: rawInline.evidenceId || `ev-analyst-${challenge.challengeId}`,
          category: rawInline.category || "security_event_context",
          fieldPath: rawInline.fieldPath,
          sourceId: rawInline.sourceId || `analyst:${analystId.trim()}`,
          sourceName: rawInline.sourceName || "SOC Analyst Verification",
          value: rawInline.value,
          relevance:
            rawInline.relevance ||
            "Supporting analyst verification evidence for challenge resolution.",
          challengeId: challenge.challengeId,
        });
        if (itemErrors.length > 0) {
          const title = describeChallengeGuidance(challenge).title;
          inlineErrors.push(`Analyst evidence for "${title}": ${itemErrors.join(" ")}`);
          continue;
        }
        builtAnalystEvidence.push(item);
        draftsWithAttachments[challenge.challengeId] = {
          ...draft,
          inlineEvidenceId: item.evidence_id,
          attachedEvidenceId: item.evidence_id,
        };
      } else {
        draftsWithAttachments[challenge.challengeId] = draft;
      }
    }

    if (inlineErrors.length > 0) {
      return { error: inlineErrors.join(" ") };
    }

    const contextIds = new Set(
      (decision.evidence?.context || []).map((ev) => ev?.evidence_id).filter(Boolean),
    );
    const seenAnalystIds = new Set();
    for (const item of builtAnalystEvidence) {
      if (contextIds.has(item.evidence_id)) {
        return {
          error: `Analyst evidence ID '${item.evidence_id}' collides with existing investigation context evidence.`,
        };
      }
      if (seenAnalystIds.has(item.evidence_id)) {
        return {
          error: `Duplicate analyst evidence ID '${item.evidence_id}'; each attached item must use a unique ID.`,
        };
      }
      seenAnalystIds.add(item.evidence_id);
    }

    const { errors: resolutionErrors, resolutions: challengeResolutions } =
      validateAndBuildChallengeResolutions({
        challenges: phase3.challenges,
        drafts: draftsWithAttachments,
        analystEvidence: builtAnalystEvidence,
      });
    if (resolutionErrors.length > 0) {
      return { error: resolutionErrors.join(" ") };
    }

    const resolvingIdsInSubmission = new Set(
      challengeResolutions
        .filter((res) => res.status === CHALLENGE_RESOLUTION_STATUSES.RESOLVED)
        .map((res) => res.challenge_id),
    );
    const remainingBlockers = approvalBlockers.blockingChallengeIds.filter(
      (id) => !resolvingIdsInSubmission.has(id),
    );
    if ((action === "approve" || action === "modify") && remainingBlockers.length > 0) {
      return {
        error: `Cannot ${action} while ${remainingBlockers.length} material challenge${
          remainingBlockers.length === 1 ? " remains" : "s remain"
        } unresolved. Resolve the blocking challenge(s) with eligible evidence above, or choose Request More Evidence / Reject.`,
      };
    }

    const requested = [
      ...new Set(
        requestedEvidence
          .split("\n")
          .map((item) => item.trim())
          .filter(Boolean),
      ),
    ];
    const feedback = buildPhase3FeedbackPayload({
      analystId: analystId.trim(),
      action,
      rationale,
      selectedAction,
      findingAssessments,
      challengeResolutions,
      analystEvidence: builtAnalystEvidence,
      idempotencyKey,
    });
    if (action === "request_more_evidence") feedback.requested_evidence = requested;
    if (correctionParent) {
      feedback.supersedes_feedback_id = correctionParent.feedback_id;
      feedback.revision = (correctionParent.revision || 0) + 1;
    }

    return { feedback, resolvedCount: resolvingIdsInSubmission.size };
  }

  async function executeSubmit(feedback, resolvedCount) {
    setSubmitting(true);
    setFormError("");
    setPendingConfirm(false);
    try {
      const submitFn = review.required ? submitReviewDecision : submitFeedback;
      const receipt = await submitFn(decision.decision_id, feedback);
      await onFeedbackSaved();
      const resolvedNote =
        resolvedCount > 0
          ? ` · ${resolvedCount} challenge${resolvedCount === 1 ? "" : "s"} resolved with evidence`
          : "";
      setNotice(
        receipt.duplicate
          ? "This review decision was already recorded; no duplicate update was applied."
          : `Review decision persisted (${pretty(action)})${resolvedNote}${
              receipt.updated_agents?.length
                ? ` · reliability projection updated for ${receipt.updated_agents
                    .map((id) => AGENT_LABELS[id] || id)
                    .join(", ")}`
                : ""
            }.`,
      );
      resetDraftState();
    } catch (submitError) {
      setFormError(formatContextualReviewError(submitError));
    } finally {
      setSubmitting(false);
    }
  }

  async function submit(event) {
    event.preventDefault();
    if (submitting || lifecycleBusy) return;
    setFormError("");
    setNotice("");
    const result = validateAndBuildSubmission();
    if (result.error) {
      setFormError(result.error);
      return;
    }
    if (requiresDecisionConfirmation(action, correctionParent) && !pendingConfirm) {
      setPendingConfirm(true);
      return;
    }
    await executeSubmit(result.feedback, result.resolvedCount);
  }

  const showReopenedNotice =
    approvalBlockers.reopenedChallengeIds.length > 0 &&
    availability.reviewState !== "RESOLVED";
  const busy = submitting || lifecycleBusy;

  return (
    <div className="review-layout">
      <Panel title="Review status" eyebrow="HUMAN-IN-THE-LOOP">
        <div className="review-state-card">
          <div className={`review-state-icon review-${availability.reviewState.toLowerCase()}`} aria-hidden="true">
            {availability.reviewState === "RESOLVED"
              ? "✓"
              : availability.reviewState === "MORE_EVIDENCE_REQUESTED"
                ? "…"
                : "!"}
          </div>
          <div>
            <div className="challenge-title-row">
              <Badge value={availability.reviewState} />
              {overdue && <span className="overdue-mark">SLA overdue</span>}
            </div>
            <p>
              {describeReviewStatus(availability.reviewState)}
              {review.required
                ? " · Analyst review is required for this investigation."
                : " · No mandatory review trigger was raised."}
            </p>
          </div>
        </div>

        {availability.reviewState === "MORE_EVIDENCE_REQUESTED" && (
          <div className="awaiting-evidence-banner" role="status">
            <strong>More evidence requested — awaiting additional evidence.</strong> Your feedback submission was recorded and removed from the immediate action queue. Approval or modification remains restricted until the unresolved material challenge
            {approvalBlockers.blockingChallengeIds.length === 1 ? " is" : "s are"} resolved with eligible evidence.
            {approvalBlockers.blockingChallengeIds.length > 0 && (
              <details className="provenance-details" style={{ marginTop: 6 }}>
                <summary>
                  View unresolved material challenges ({approvalBlockers.blockingChallengeIds.length})
                </summary>
                <ul className="plain-list" style={{ marginTop: 4 }}>
                  {approvalBlockers.blockingChallenges.map((ch) => (
                    <li key={ch.challengeId}>
                      <span className="gap-mark" aria-hidden="true">·</span>
                      <span>
                        <strong>{describeChallengeGuidance(ch).title}</strong> (<code>{ch.challengeId}</code>)
                      </span>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}

        {showReopenedNotice && (
          <div className="reopened-banner" role="status">
            <strong>↻ Review reopened:</strong> A superseding feedback correction reopened{" "}
            {approvalBlockers.reopenedChallengeIds.length} material challenge
            {approvalBlockers.reopenedChallengeIds.length === 1 ? "" : "s"}, so this investigation returned to the active queue and approval is blocked again until resolved with eligible evidence.
          </div>
        )}

        {approvalBlockers.blocked && availability.reviewState !== "MORE_EVIDENCE_REQUESTED" && (
          <div className="blocker-banner" role="status">
            <strong>Approval &amp; modification blocked:</strong>{" "}
            {approvalBlockers.blockingChallengeIds.length} unresolved material challenge
            {approvalBlockers.blockingChallengeIds.length === 1 ? "" : "s"} must be addressed with eligible evidence (or choose <em>Request More Evidence</em> / <em>Reject</em>). Acknowledging a material challenge records your review without clearing this block.
            <details className="provenance-details" style={{ marginTop: 6 }}>
              <summary>Blocking challenge summary &amp; IDs</summary>
              <ul className="plain-list" style={{ marginTop: 4 }}>
                {approvalBlockers.blockingChallenges.map((ch) => {
                  const meta = getChallengeStateBadgeMeta(ch);
                  return (
                    <li key={ch.challengeId}>
                      <span className="gap-mark" aria-hidden="true">{meta.symbol}</span>
                      <span>
                        <strong>{describeChallengeGuidance(ch).title}</strong> · {meta.label}{" "}
                        (<code>{ch.challengeId}</code>)
                      </span>
                    </li>
                  );
                })}
              </ul>
            </details>
          </div>
        )}

        <div className="review-assignment-meta">
          <div>
            <span>Assigned analyst</span>
            <strong>{review.assigned_analyst_id || "Unassigned"}</strong>
          </div>
          <div>
            <span>Assigned by</span>
            <strong>{review.assigned_by || "Not assigned"}</strong>
          </div>
          <div>
            <span>Assigned</span>
            <strong className="tabular">{formatInvestigationTime(review.assigned_at)}</strong>
          </div>
          <div>
            <span>Review started</span>
            <strong className="tabular">{formatInvestigationTime(review.review_started_at)}</strong>
          </div>
          <div>
            <span>Due (SLA)</span>
            <strong className="tabular">
              {formatInvestigationTime(review.due_at)}
              {overdue && <span className="overdue-mark">Overdue</span>}
            </strong>
          </div>
          <div>
            <span>Resolved</span>
            <strong className="tabular">{formatInvestigationTime(review.resolved_at)}</strong>
          </div>
        </div>

        {review.reasons?.length > 0 && (
          <div className="review-reasons">
            <span className="mini-label">REVIEW REASONS</span>
            <ul>
              {review.reasons.map((item, index) => (
                <li key={`${index}-${item}`}>{item}</li>
              ))}
            </ul>
          </div>
        )}

        {decisionData.recommended_action && (
          <div className="recommended-summary">
            <span className="mini-label">SYSTEM RECOMMENDATION</span>
            <strong>{pretty(decisionData.recommended_action.action)}</strong>
            <p>
              {decisionData.recommended_action.rationale ||
                decisionData.recommended_action.description}
            </p>
          </div>
        )}

        {availability.isManager && review.required && availability.reviewState !== "RESOLVED" && (
          <div className="assignment-controls">
            <label>
              <span>
                {availability.reviewState === "MORE_EVIDENCE_REQUESTED"
                  ? "Reassign review after collecting additional evidence"
                  : "Assign or reassign analyst"}
              </span>
              <select
                disabled={busy}
                value={assignmentTarget}
                onChange={(event) => {
                  setAssignmentTarget(event.target.value);
                  setLifecycleError("");
                }}
              >
                <option value="">Select analyst</option>
                {analysts.map((item) => (
                  <option value={item.analyst_id} key={item.analyst_id}>
                    {item.analyst_id} · {pretty(item.role)}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="button button-secondary"
              disabled={busy || !assignmentTarget}
              title={!assignmentTarget ? "Select an analyst before assigning." : undefined}
              onClick={assignAnalyst}
            >
              {lifecycleBusy
                ? "Saving…"
                : review.assigned_analyst_id
                  ? "Reassign review"
                  : "Assign review"}
            </button>
            {!assignmentTarget && (
              <span className="field-help" style={{ gridColumn: "1 / -1", margin: 0 }}>
                Choose an analyst above to enable assignment.
              </span>
            )}
          </div>
        )}

        {availability.canClaim && (
          <button
            type="button"
            className="button button-secondary lifecycle-action"
            disabled={busy}
            onClick={claimAssignment}
          >
            {lifecycleBusy ? "Claiming…" : "Claim review"}
          </button>
        )}

        {availability.canStart && (
          <button
            type="button"
            className="button button-primary lifecycle-action"
            disabled={busy}
            onClick={startAssignedReview}
          >
            {lifecycleBusy ? "Starting…" : "Start review"}
          </button>
        )}

        {review.required &&
          availability.reviewState !== "RESOLVED" &&
          availability.reviewState !== "IN_REVIEW" &&
          !availability.canClaim &&
          !availability.canStart && (
            <div className="field-help">
              {availability.reviewState === "ASSIGNED"
                ? availability.startUnavailableReason
                : availability.claimUnavailableReason}
            </div>
          )}

        {lifecycleError && (
          <div className="inline-error" role="alert">
            {lifecycleError}
          </div>
        )}
      </Panel>

      <Panel
        title="Submit review decision"
        eyebrow="AUDITABLE REVIEW"
        actions={
          isDirty && canSubmitReviewForm ? (
            <span className="dirty-indicator" role="status">
              ● Unsaved edits
            </span>
          ) : null
        }
      >
        {notice && (
          <div className="inline-success" role="status" style={{ marginBottom: 10 }}>
            {notice}
          </div>
        )}
        {canSubmitReviewForm ? (
          <form className="feedback-form" onSubmit={submit}>
            <div className="form-grid">
              <div className="authenticated-analyst">
                <span>Authenticated reviewer</span>
                <strong>{analystId}</strong>
              </div>
              <label>
                <span>Review action</span>
                <select
                  disabled={busy}
                  value={action}
                  onChange={(event) => {
                    setAction(event.target.value);
                    setPendingConfirm(false);
                    setFormError("");
                    setIdempotencyKey(makeIdempotencyKey());
                  }}
                >
                  {["approve", "reject", "modify", "request_more_evidence"].map((item) => (
                    <option key={item} value={item}>
                      {pretty(item)}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {availability.actionBlockedReason && (
              <div className="blocker-banner" role="status">
                {availability.actionBlockedReason}
              </div>
            )}

            {(action === "approve" || action === "modify") && (
              <label>
                <span>{action === "approve" ? "Selected action" : "Modified action"}</span>
                <input
                  disabled={busy}
                  value={selectedAction}
                  onChange={(event) => {
                    setSelectedAction(event.target.value);
                    setPendingConfirm(false);
                    setIdempotencyKey(makeIdempotencyKey());
                  }}
                  required
                  placeholder="Describe the action selected by the analyst"
                />
              </label>
            )}

            <label>
              <span>Decision rationale</span>
              <textarea
                disabled={busy}
                value={rationale}
                onChange={(event) => {
                  setRationale(event.target.value);
                  setPendingConfirm(false);
                  setIdempotencyKey(makeIdempotencyKey());
                }}
                rows={3}
                required
                placeholder="Record the basis for this review decision."
              />
            </label>

            {action === "request_more_evidence" && (
              <label>
                <span>
                  Additional evidence requested <small>One item per line</small>
                </span>
                <textarea
                  disabled={busy}
                  value={requestedEvidence}
                  onChange={(event) => {
                    setRequestedEvidence(event.target.value);
                    setPendingConfirm(false);
                    setIdempotencyKey(makeIdempotencyKey());
                  }}
                  rows={3}
                  placeholder="Specify the telemetry, user identity, software version, or packet proof needed."
                />
              </label>
            )}

            <label>
              <span>
                Correction <small>Optional append-only replacement</small>
              </span>
              <select
                disabled={busy}
                value={correctionTarget}
                onChange={(event) => {
                  setCorrectionTarget(event.target.value);
                  setPendingConfirm(false);
                  setIdempotencyKey(makeIdempotencyKey());
                }}
              >
                <option value="">New feedback event</option>
                {feedbackEvents
                  .filter((item) => item.superseded_by_feedback_id == null)
                  .map((item) => (
                    <option key={item.feedback_id} value={item.feedback_id}>
                      {item.feedback_id} · revision {item.revision || 0} · {pretty(item.action)}
                    </option>
                  ))}
              </select>
            </label>

            <ChallengeResolutionEditor
              decision={decision}
              challenges={phase3.challenges}
              drafts={challengeDrafts}
              inlineEvidence={inlineEvidenceDrafts}
              analystId={analystId}
              focusedChallengeId={focusedChallengeId}
              onChangeDraft={updateChallengeDraft}
              onChangeInlineEvidence={updateInlineEvidence}
              disabled={busy}
            />

            <AssessmentEditor
              decision={decision}
              correctionTarget={correctionTarget}
              parentAssessments={parentAssessments}
              assessments={assessments}
              onChange={updateAssessment}
              disabled={busy}
            />

            <p className="audit-note">
              Feedback is validated against this persisted decision and its exact evidence snapshot. Only eligible, evidence-supported finding assessments can affect future reliability.
            </p>

            {formError && (
              <div className="inline-error" role="alert">
                {formError}
              </div>
            )}

            {pendingConfirm && (
              <div className="confirm-action-bar" role="alertdialog" aria-live="polite" aria-label="Confirm consequential review decision">
                <div>
                  <strong>
                    Confirm {correctionParent ? "superseding correction" : pretty(action)} submission
                  </strong>
                  <p className="muted" style={{ margin: "2px 0 0" }}>
                    {correctionParent
                      ? `This appends revision ${(correctionParent.revision || 0) + 1} superseding ${correctionParent.feedback_id} and may reopen previously resolved challenges.`
                      : `This permanently records "${pretty(action)}" in the append-only audit trail.`}
                  </p>
                </div>
                <div className="confirm-action-buttons">
                  <button
                    type="button"
                    className="button button-secondary compact"
                    disabled={busy}
                    onClick={() => setPendingConfirm(false)}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="button button-primary compact"
                    disabled={busy}
                  >
                    {submitting ? "Recording…" : "Confirm & submit"}
                  </button>
                </div>
              </div>
            )}

            {confirmDiscard && (
              <div className="confirm-action-bar" role="alertdialog" aria-live="polite" aria-label="Discard unsaved changes">
                <div>
                  <strong>Discard all unsaved review edits?</strong>
                  <p className="muted" style={{ margin: "2px 0 0" }}>
                    Rationale, challenge resolutions, inline evidence, and finding assessments will be cleared.
                  </p>
                </div>
                <div className="confirm-action-buttons">
                  <button
                    type="button"
                    className="button button-secondary compact"
                    onClick={() => setConfirmDiscard(false)}
                  >
                    Keep editing
                  </button>
                  <button
                    type="button"
                    className="button button-danger compact"
                    onClick={resetDraftState}
                  >
                    Discard edits
                  </button>
                </div>
              </div>
            )}

            <div className="review-form-actions">
              {!pendingConfirm && (
                <button
                  className="button button-primary submit-feedback"
                  type="submit"
                  disabled={busy}
                >
                  {submitting
                    ? "Recording decision…"
                    : correctionParent
                      ? `Review & submit correction · rev ${(correctionParent.revision || 0) + 1}`
                      : review.required
                        ? `Submit ${pretty(action)}`
                        : "Submit optional feedback"}
                </button>
              )}
              {isDirty && !confirmDiscard && (
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => setConfirmDiscard(true)}
                >
                  Discard edits
                </button>
              )}
            </div>
          </form>
        ) : (
          <div className="review-action-gate">
            {!review.required
              ? "No mandatory review action is available for this role."
              : availability.reviewState === "RESOLVED"
                ? "Review completed and resolved. All audit history remains preserved below."
                : availability.reviewState === "MORE_EVIDENCE_REQUESTED"
                  ? "More evidence requested — this review was already submitted and is currently awaiting additional evidence."
                  : availability.reviewState === "IN_REVIEW"
                    ? "Only the assigned analyst can submit a decision."
                    : "Assign or claim this review, then start it before submitting a decision."}
          </div>
        )}
      </Panel>

      <Panel
        title="Review lifecycle history"
        eyebrow="APPEND-ONLY WORKFLOW TIMELINE"
        className="feedback-history-panel"
      >
        {decision.review_history?.length ? (
          <div className="feedback-timeline">
            {decision.review_history.map((item, idx) => (
              <article
                className={`feedback-event ${idx === decision.review_history.length - 1 ? "is-latest" : ""}`}
                key={item.event_id}
              >
                <span className="timeline-dot" aria-hidden="true" />
                <div className="feedback-event-card">
                  <div className="feedback-event-top">
                    <div className="challenge-title-row">
                      <Badge value={item.event} />
                      <strong>{describeLifecycleEvent(item)}</strong>
                    </div>
                    <span className="timestamp-cell">{formatInvestigationTime(item.created_at)}</span>
                  </div>
                  <div className="history-line">
                    <span>Transition</span>
                    <strong>
                      {item.from_state || "created"} → {item.to_state}
                    </strong>
                  </div>
                  <div className="feedback-event-bottom">
                    <span>{item.actor_id ? `Analyst ${item.actor_id}` : "TrustSOC system"}</span>
                    <code>{item.event_id}</code>
                  </div>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <Empty>No lifecycle history is recorded for this review.</Empty>
        )}
      </Panel>

      <Panel
        title="Analyst feedback history"
        eyebrow="APPEND-ONLY FEEDBACK AUDIT TRAIL"
        className="feedback-history-panel"
      >
        {feedbackEvents.length ? (
          <div className="feedback-timeline">
            {feedbackEvents.map((item) => (
              <article
                className={`feedback-event ${item.superseded_by_feedback_id ? "is-superseded" : ""}`}
                key={item.feedback_id}
              >
                <span className="timeline-dot" aria-hidden="true" />
                <div className="feedback-event-card">
                  <div className="feedback-event-top">
                    <div className="challenge-title-row">
                      <Badge value={item.action} />
                      <strong>
                        {item.superseded_by_feedback_id ? "Superseded revision" : "Effective feedback"} · rev {item.revision || 0}
                      </strong>
                    </div>
                    <span className="timestamp-cell">{formatInvestigationTime(item.recorded_at)}</span>
                  </div>
                  <p>{item.rationale}</p>
                  {item.selected_action && (
                    <div className="history-line">
                      <span>Selected action</span>
                      <strong>{item.selected_action}</strong>
                    </div>
                  )}
                  {item.requested_evidence?.length > 0 && (
                    <div className="history-line">
                      <span>Requested evidence</span>
                      <strong>{item.requested_evidence.join(", ")}</strong>
                    </div>
                  )}
                  {item.finding_assessments?.length > 0 && (
                    <div className="history-line">
                      <span>Finding assessments</span>
                      <strong>{item.finding_assessments.length}</strong>
                    </div>
                  )}
                  {item.challenge_resolutions?.length > 0 && (
                    <div className="history-line">
                      <span>Challenge resolutions</span>
                      <strong>
                        {item.challenge_resolutions
                          .map((res) => `${res.challenge_id} (${pretty(res.status)})`)
                          .join(", ")}
                      </strong>
                    </div>
                  )}
                  {item.analyst_evidence?.length > 0 && (
                    <div className="history-line">
                      <span>Analyst evidence</span>
                      <strong>
                        {item.analyst_evidence.map((ev) => ev.evidence_id).join(", ")}
                      </strong>
                    </div>
                  )}
                  <div className="feedback-event-bottom">
                    <span>Analyst {item.analyst_id}</span>
                    <code>{item.feedback_id}</code>
                    {item.supersedes_feedback_id && (
                      <span>Corrects {item.supersedes_feedback_id}</span>
                    )}
                    {item.superseded_by_feedback_id && (
                      <span className="superseded-label">
                        Superseded by {item.superseded_by_feedback_id}
                      </span>
                    )}
                  </div>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <Empty>No analyst feedback has been recorded for this investigation.</Empty>
        )}
      </Panel>
    </div>
  );
}
