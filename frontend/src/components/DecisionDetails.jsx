import { useEffect, useMemo, useState } from "react";
import {
  assignReview,
  claimReview,
  startReview,
  submitReviewDecision,
} from "../api.js";

const TABS = [
  ["reports", "Agent reports"],
  ["trust", "Trust & consensus"],
  ["evidence", "Evidence & context"],
  ["review", "Analyst review"],
];
const AGENT_LABELS = {
  threat_intelligence: "Threat Intelligence",
  context_analysis: "Context Analysis",
  risk_assessment: "Risk Assessment",
  decision_intelligence: "Decision Intelligence",
};
const DISPOSITIONS = [
  "not_assessed",
  "upheld",
  "overturned",
  "partially_upheld",
];
const EVALUATION_BASES = [
  "factual_accuracy",
  "context_accuracy",
  "risk_rating_accuracy",
  "recommendation_quality",
  "retrieval_relevance",
];

function pretty(value) {
  return String(value ?? "unknown").toLowerCase().replaceAll("_", " ");
}

function prettyJson(value) {
  if (value === undefined || value === null || value === "") return "Not provided";
  if (typeof value === "string") return value;
  return JSON.stringify(value, null, 2);
}

function formatTime(value) {
  if (!value) return "Time not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function Badge({ value }) {
  return <span className={`status-badge status-${String(value || "unknown").toLowerCase()}`}>{pretty(value || "unknown")}</span>;
}

function Panel({ title, eyebrow, children, className = "" }) {
  return (
    <section className={`content-card detail-panel ${className}`}>
      {(title || eyebrow) && <div className="panel-heading">
        <div>{eyebrow && <div className="eyebrow">{eyebrow}</div>}{title && <h3>{title}</h3>}</div>
      </div>}
      {children}
    </section>
  );
}

function Empty({ children }) {
  return <div className="inline-empty">{children}</div>;
}

function EvidenceCard({ item, owner }) {
  const provenance = item.provenance || {};
  return (
    <article className="evidence-item">
      <div className="evidence-topline">
        <span className={`evidence-kind kind-${item.kind || "unknown"}`}>{pretty(item.kind || "unknown")}</span>
        <span className="evidence-owner">{owner}</span>
      </div>
      <strong className="evidence-name">{item.source_name || item.evidence_id}</strong>
      <div className="evidence-value">{prettyJson(item.value)}</div>
      <div className="evidence-meta">
        <span>ID <code>{item.evidence_id}</code></span>
        {item.source_id && <span>Source <code>{item.source_id}</code></span>}
      </div>
      <details className="provenance-details">
        <summary>View provenance</summary>
        <pre>{prettyJson(provenance)}</pre>
      </details>
    </article>
  );
}

function FindingCard({ finding, evidenceById }) {
  return (
    <article className="finding-card">
      <div className="finding-heading"><Badge value={finding.status} /><code>{finding.finding_id}</code></div>
      <p>{finding.statement}</p>
      {finding.evidence_ids?.length > 0 ? (
        <div className="finding-evidence">
          <span className="mini-label">LINKED EVIDENCE</span>
          {finding.evidence_ids.map((id) => {
            const evidence = evidenceById[id];
            return <div className="linked-evidence" key={id}><span className="link-dot" />{evidence?.source_name || id}<code>{id}</code></div>;
          })}
        </div>
      ) : <div className="field-help">No evidence is linked to this finding.</div>}
      {Object.keys(finding.attributes || {}).length > 0 && (
        <details className="provenance-details"><summary>Finding attributes</summary><pre>{prettyJson(finding.attributes)}</pre></details>
      )}
    </article>
  );
}

function ReportsTab({ decision }) {
  const reports = [
    ...Object.entries(decision.specialist_reports || {}).map(([id, report]) => [id, report]),
    ["decision_intelligence", decision.decision_report],
  ].filter(([, report]) => Boolean(report));
  const [activeAgent, setActiveAgent] = useState(reports[0]?.[0] || "");
  useEffect(() => {
    if (!reports.some(([id]) => id === activeAgent)) setActiveAgent(reports[0]?.[0] || "");
  }, [decision.decision_id, activeAgent, reports]);
  const activeReport = reports.find(([id]) => id === activeAgent)?.[1];
  if (!activeReport) return <Empty>No agent reports are available for this decision.</Empty>;

  const evidenceById = Object.fromEntries((activeReport.evidence || []).map((item) => [item.evidence_id, item]));
  const risk = activeAgent === "risk_assessment" ? activeReport.metadata?.risk_assessment : null;
  const recommendation = activeAgent === "decision_intelligence"
    ? activeReport.metadata?.decision?.recommended_action
    : null;

  return (
    <div className="reports-layout">
      <nav className="agent-tabs" aria-label="Select agent report">
        {reports.map(([id, report]) => (
          <button type="button" className={`agent-tab ${activeAgent === id ? "active" : ""}`} onClick={() => setActiveAgent(id)} key={id}>
            <span className="agent-tab-name">{AGENT_LABELS[id] || id}</span><Badge value={report.status} />
          </button>
        ))}
      </nav>
      <div className="report-content">
        <div className="report-title-row">
          <div><h3>{AGENT_LABELS[activeAgent] || activeAgent}</h3><span className="muted">Report for {activeReport.investigation_id}</span></div>
          <Badge value={activeReport.status} />
        </div>
        {risk && (
          <div className="risk-strip">
            <div><span className="mini-label">ORDINAL PRIORITY</span><strong>{risk.priority || "unassessed"}</strong></div>
            <div><span className="mini-label">RISK INDEX</span><strong>{risk.risk_index ?? "—"} <small>/ 125</small></strong></div>
            <p>{risk.rationale || "No risk rationale supplied."} <span>Not a probability.</span></p>
          </div>
        )}
        {recommendation && (
          <div className="recommendation-callout"><span className="recommendation-mark">↗</span><div><span className="mini-label">RECOMMENDED NEXT ACTION</span><strong>{pretty(recommendation.action)}</strong><p>{recommendation.description || recommendation.rationale || "No explanation supplied."}</p></div></div>
        )}
        <div className="panel-subheading"><h4>Findings</h4><span className="muted">{activeReport.findings?.length || 0} recorded</span></div>
        {activeReport.findings?.length ? (
          <div className="finding-list">{activeReport.findings.map((finding) => <FindingCard key={finding.finding_id} finding={finding} evidenceById={evidenceById} />)}</div>
        ) : <Empty>No findings were recorded by this agent.</Empty>}
        <div className="report-metadata-grid">
          <div><span className="mini-label">MISSING INFORMATION</span><ul>{activeReport.missing_information?.length ? activeReport.missing_information.map((item) => <li key={item}>{pretty(item)}</li>) : <li>None reported</li>}</ul></div>
          <div><span className="mini-label">LIMITATIONS</span><ul>{activeReport.limitations?.length ? activeReport.limitations.map((item, index) => <li key={`${index}-${item}`}>{item}</li>) : <li>None reported</li>}</ul></div>
        </div>
      </div>
    </div>
  );
}

function TrustTab({ decision, reliability, reliabilityError }) {
  const consensus = decision.trust_weighted_consensus || {};
  const contributions = consensus.agent_contributions || {};
  const claims = consensus.claims || [];
  const confidence = decision.confidence || {};

  return (
    <div className="trust-layout">
      <div className="trust-section">
        <div className="panel-subheading"><div><span className="eyebrow">CURRENT PROJECTION</span><h3>Agent reliability</h3></div><span className="muted">Separate from evidence confidence</span></div>
        {reliabilityError ? <div className="inline-error">{reliabilityError}</div> : (
          <div className="reliability-grid">
            {Object.entries(reliability).map(([id, profile]) => (
              <article className="reliability-card" key={id}>
                <div className="reliability-card-top"><span className="agent-orb">{(AGENT_LABELS[id] || id).slice(0, 1)}</span><Badge value={profile.tier} /></div>
                <strong>{AGENT_LABELS[id] || id}</strong>
                <div className="reliability-score">{profile.reliability_index ?? "—"}<span>{profile.reliability_index == null ? "unrated" : "operational index"}</span></div>
                <div className="reliability-foot"><span>{profile.sample_count ?? 0} eligible events</span><span>{profile.policy_version || "policy unavailable"}</span></div>
                <p>{profile.basis || "No reliability basis was returned."}</p>
              </article>
            ))}
            {!Object.keys(reliability).length && <Empty>No reliability profiles were returned by the API.</Empty>}
          </div>
        )}
        <p className="trust-note">Reliability is based on historical, evidence-supported analyst feedback. Decision Intelligence is not included in its own reliability projection.</p>
      </div>

      <div className="trust-section">
        <div className="panel-subheading"><div><span className="eyebrow">DECISION-TIME INPUTS</span><h3>Trust-weighted contributions</h3></div></div>
        <div className="formula-card"><span className="formula-icon">ƒ</span><div><strong>{consensus.method || "No consensus formula returned"}</strong><p>{consensus.weight_policy?.rated_weight_formula || "Weight policy unavailable"} · unrated weight {consensus.weight_policy?.unrated_weight ?? "—"}</p></div></div>
        {Object.keys(contributions).length ? (
          <div className="contribution-list">
            {Object.entries(contributions).map(([id, item]) => (
              <article className="contribution-card" key={id}>
                <div className="contribution-main">
                  <div><strong>{AGENT_LABELS[id] || id}</strong><span>{pretty(item.reliability_tier)} · {item.reliability_index ?? "no index"}</span></div>
                  <div className="weight-value"><strong>{item.weight ?? "—"}</strong><span>weight</span></div>
                </div>
                <div className="contribution-bars">
                  <span className="support-label">Support <b>{item.weighted_support ?? 0}</b></span>
                  <span className="bar-track"><i style={{ width: `${barPercent(item.weighted_support, item.weighted_refute) * 100}%` }} /></span>
                  <span className="refute-label">Refute <b>{item.weighted_refute ?? 0}</b></span>
                </div>
                <p>{item.weight_explanation || "No weight explanation was returned."}</p>
                <div className="contribution-foot">{item.eligible_claim_count ?? 0} eligible · {item.excluded_claims?.length ?? 0} excluded</div>
              </article>
            ))}
          </div>
        ) : <Empty>No specialist claims were eligible for trust-weighted consensus.</Empty>}
      </div>

      <div className="trust-section">
        <div className="panel-subheading"><div><span className="eyebrow">CLAIM LEVEL</span><h3>Support / refutation balance</h3></div></div>
        {claims.length ? <div className="claim-list">{claims.map((claim, index) => {
          const support = Number(claim.support_weight || 0);
          const refute = Number(claim.refute_weight || 0);
          const supportShare = support + refute > 0 ? (support / (support + refute)) * 100 : 50;
          return (
            <article className="claim-card" key={`${claim.claim_id || claim.claim_subject}-${index}`}>
              <div className="claim-top"><strong>{claim.claim_subject || claim.claim_id || "Comparable claim"}</strong><Badge value={claim.consensus_status} /></div>
              <div className="claim-balance"><div className="balance-track"><i style={{ width: `${supportShare}%` }} /></div><div className="balance-values"><span>Support <b>{support}</b></span><span>Refute <b>{refute}</b></span></div></div>
              <div className="claim-score">Weighted balance <strong>{claim.weighted_balance ?? "Not assessed"}</strong><span>{pretty(claim.weighted_preference)}</span></div>
              {claim.explanation && <p className="claim-explanation">{claim.explanation}</p>}
              {!!claim.claims?.length && <details className="provenance-details"><summary>Contribution explanations</summary><pre>{prettyJson(claim.claims)}</pre></details>}
            </article>
          );
        })}</div> : <Empty>No eligible comparable threat-activity claims were provided.</Empty>}
      </div>

      <div className="confidence-card">
        <div className="confidence-icon">◎</div><div className="confidence-copy"><span className="mini-label">EVIDENCE CONFIDENCE · INDEPENDENT OF TRUST</span><strong>{pretty(confidence.level || "not assessed")}</strong><p>{confidence.basis?.join?.(" ") || confidence.explanation || "No evidence-confidence explanation was returned."}</p></div>
      </div>
    </div>
  );
}

function barPercent(support, refute) {
  const total = Number(support || 0) + Number(refute || 0);
  return total ? Number(support || 0) / total : 0;
}

function EvidenceTab({ decision }) {
  const contextEvidence = decision.evidence?.context || [];
  const specialistEvidence = decision.evidence?.specialists || {};
  const decisionEvidence = decision.evidence?.decision || [];
  const sections = [
    ["Alert context", contextEvidence],
    ...Object.entries(specialistEvidence).map(([id, items]) => [AGENT_LABELS[id] || id, items]),
    ["Decision synthesis", decisionEvidence],
  ];
  const missing = [
    ...(decision.context?.missing_information || []),
    ...(decision.decision_report?.missing_information || []),
    ...Object.values(decision.specialist_reports || {}).flatMap((report) => report.missing_information || []),
  ];
  const conflicts = decision.conflicts || {};
  const limitations = [
    ...(decision.limitations?.context || []),
    ...(decision.limitations?.decision || []),
    ...Object.values(decision.limitations?.specialists || {}).flatMap((items) => items || []),
  ];
  const source = decision.normalized_event;

  return (
    <div className="evidence-layout">
      <div className="context-summary-grid">
        <Panel title="Alert context" eyebrow="INVESTIGATION">
          <div className="context-pairs"><div><span>Alert ID</span><strong>{decision.alert_id || "Not supplied"}</strong></div><div><span>Investigation ID</span><strong>{decision.investigation_id}</strong></div><div><span>Created</span><strong>{formatTime(decision.created_at)}</strong></div><div><span>Evidence items</span><strong>{sections.reduce((count, [, items]) => count + (items?.length || 0), 0)}</strong></div>{source && <><div><span>Source type</span><strong>{pretty(source.source_type)}</strong></div><div><span>Source system</span><strong>{source.source_system || "Not supplied"}</strong></div><div><span>Event ID</span><strong>{source.event_id || source.ingestion_id}</strong></div></>}</div>
          <div className="provenance-summary"><span className="mini-label">CONTEXT PROVENANCE</span><pre>{prettyJson(decision.provenance?.context || decision.context?.provenance)}</pre></div>
        </Panel>
        <Panel title="Information gaps" eyebrow="MISSING DATA">
          {missing.length ? <ul className="plain-list">{[...new Set(missing)].map((item) => <li key={item}><span className="gap-mark">!</span>{pretty(item)}</li>)}</ul> : <Empty>No missing information was reported.</Empty>}
        </Panel>
      </div>

      <Panel title="Evidence register" eyebrow="SOURCE-BACKED RECORDS">
        {sections.map(([owner, items]) => (
          items?.length ? <div className="evidence-section" key={owner}><div className="evidence-section-heading"><h4>{owner}</h4><span>{items.length} item{items.length === 1 ? "" : "s"}</span></div><div className="evidence-grid">{items.map((item) => <EvidenceCard key={`${owner}-${item.evidence_id}`} item={item} owner={owner} />)}</div></div> : null
        ))}
        {!sections.some(([, items]) => items?.length) && <Empty>No evidence items were returned for this decision.</Empty>}
      </Panel>

      <div className="context-summary-grid">
        <Panel title="Conflicts" eyebrow="UNRESOLVED ITEMS">
          {Object.values(conflicts).some((items) => Array.isArray(items) && items.length) ? (
            <div className="conflict-groups">{Object.entries(conflicts).map(([name, items]) => Array.isArray(items) && items.length ? <div key={name}><h4>{pretty(name)}</h4><pre>{prettyJson(items)}</pre></div> : null)}</div>
          ) : <Empty>No conflicts were reported.</Empty>}
        </Panel>
        <Panel title="Limitations" eyebrow="INTERPRETATION">
          {limitations.length ? <ul className="plain-list">{limitations.map((item, index) => <li key={`${index}-${item}`}><span className="limitation-mark">·</span>{item}</li>)}</ul> : <Empty>No limitations were reported.</Empty>}
        </Panel>
      </div>
    </div>
  );
}

function makeKey() {
  return globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function assessmentKey(agentId, findingId) {
  return `${agentId}:${findingId}`;
}

function AssessmentEditor({ decision, correctionTarget, parentAssessments, assessments, onChange }) {
  const parentKeys = new Set((parentAssessments || []).map((item) => assessmentKey(item.agent_id, item.finding_id)));
  const reports = [
    ...Object.entries(decision.specialist_reports || {}),
    ["decision_intelligence", decision.decision_report],
  ].filter(([, report]) => Boolean(report));
  return (
    <details className="assessment-editor">
      <summary>Assess specialist findings <span>Optional · eligible assessments can inform future reliability</span></summary>
      {correctionTarget && <p className="field-help">This correction must replace the exact set of findings assessed by the selected event.</p>}
      {!reports.some(([, report]) => report.findings?.length) ? <Empty>No specialist findings are available to assess.</Empty> : reports.map(([agentId, report]) => (
        report.findings?.length ? <div className="assessment-agent" key={agentId}>
          <h4>{AGENT_LABELS[agentId] || agentId}</h4>
          {report.findings.map((finding) => {
            const key = assessmentKey(agentId, finding.finding_id);
            const state = assessments[key] || {};
            const hasParentAssessment = parentKeys.has(key);
            const lockedOut = Boolean(correctionTarget) && !hasParentAssessment;
            return (
              <div className="assessment-row" key={key}>
                <div className="assessment-finding"><strong>{finding.statement}</strong><Badge value={finding.status} /></div>
                <div className="assessment-controls">
                  <label><span>Disposition</span><select disabled={lockedOut} value={state.disposition || "not_assessed"} onChange={(event) => onChange(key, { ...state, disposition: event.target.value })}>{DISPOSITIONS.map((item) => <option value={item} key={item}>{pretty(item)}</option>)}</select></label>
                  <label><span>Evaluation basis</span><select disabled={lockedOut || !state.disposition || state.disposition === "not_assessed"} value={state.evaluation_basis || "factual_accuracy"} onChange={(event) => onChange(key, { ...state, evaluation_basis: event.target.value })}>{EVALUATION_BASES.map((item) => <option value={item} key={item}>{pretty(item)}</option>)}</select></label>
                </div>
                {!!finding.evidence_ids?.length && <div className="assessment-evidence">
                  <span className="mini-label">CITE FINDING EVIDENCE</span>
                  {finding.evidence_ids.map((id) => {
                    const item = report.evidence?.find((evidence) => evidence.evidence_id === id);
                    const selected = (state.evidence_ids || []).includes(id);
                    return <label className="evidence-check" key={id}><input type="checkbox" disabled={lockedOut || !state.disposition || state.disposition === "not_assessed"} checked={selected} onChange={(event) => {
                      const next = new Set(state.evidence_ids || []);
                      if (event.target.checked) next.add(id); else next.delete(id);
                      onChange(key, { ...state, evidence_ids: [...next] });
                    }} /><span>{item?.source_name || id}</span><i>{pretty(item?.kind || "unknown")}</i></label>;
                  })}
                </div>}
                {state.disposition && state.disposition !== "not_assessed" && (
                  <label className="assessment-rationale"><span>Assessment rationale</span><input disabled={lockedOut} value={state.rationale || ""} onChange={(event) => onChange(key, { ...state, rationale: event.target.value })} placeholder="Why is this finding upheld or overturned?" /></label>
                )}
              </div>
            );
          })}
        </div> : null
      ))}
    </details>
  );
}

function ReviewTab({ decision, actor, analysts, onFeedbackSaved }) {
  const [analystId, setAnalystId] = useState(actor?.analyst_id || "");
  const [assignmentTarget, setAssignmentTarget] = useState("");
  const [action, setAction] = useState("approve");
  const [rationale, setRationale] = useState("");
  const [selectedAction, setSelectedAction] = useState("");
  const [requestedEvidence, setRequestedEvidence] = useState("");
  const [correctionTarget, setCorrectionTarget] = useState("");
  const [assessments, setAssessments] = useState({});
  const [idempotencyKey, setIdempotencyKey] = useState(makeKey);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [lifecycleBusy, setLifecycleBusy] = useState(false);
  const feedbackEvents = decision.feedback_events || [];
  const correctionParent = feedbackEvents.find((item) => item.feedback_id === correctionTarget);
  const parentAssessments = correctionParent?.finding_assessments || [];
  const decisionData = decision.decision_report?.metadata?.decision || {};
  const review = decision.review_status || {};
  const reviewState = String(review.status || "PENDING").toUpperCase();
  const isManager = ["review_manager", "admin"].includes(actor?.role);
  const isAssignedAnalyst = review.assigned_analyst_id === actor?.analyst_id;

  useEffect(() => {
    setAnalystId(actor?.analyst_id || "");
    setAssignmentTarget(review.assigned_analyst_id || "");
  }, [actor?.analyst_id, decision.decision_id, review.assigned_analyst_id]);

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

  function updateAssessment(key, value) {
    setAssessments((current) => ({ ...current, [key]: value }));
    setIdempotencyKey(makeKey());
    setError("");
  }

  async function runLifecycleAction(action) {
    setError("");
    setNotice("");
    setLifecycleBusy(true);
    try {
      await action();
      await onFeedbackSaved();
    } catch (actionError) {
      setError(actionError instanceof Error ? actionError.message : "Review update failed.");
    } finally {
      setLifecycleBusy(false);
    }
  }

  async function assignAnalyst() {
    if (!assignmentTarget) {
      setError("Select an analyst before assigning this review.");
      return;
    }
    await runLifecycleAction(() => assignReview(
      decision.decision_id,
      assignmentTarget,
      makeKey(),
    ));
  }

  async function claimAssignment() {
    await runLifecycleAction(() => claimReview(decision.decision_id, makeKey()));
  }

  async function startAssignedReview() {
    await runLifecycleAction(() => startReview(decision.decision_id, makeKey()));
  }

  async function submit(event) {
    event.preventDefault();
    setError("");
    setNotice("");
    if ((action === "approve" || action === "modify") && !selectedAction.trim()) {
      setError("Enter the selected action for approval or modification.");
      return;
    }
    if (!analystId.trim() || !rationale.trim()) {
      setError("An authenticated analyst and rationale are required.");
      return;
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
          setError(`The API did not provide an audit fingerprint for ${AGENT_LABELS[agentId] || agentId}.`);
          return;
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

    const requested = [...new Set(requestedEvidence.split("\n").map((item) => item.trim()).filter(Boolean))];
    const feedback = {
      idempotency_key: idempotencyKey,
      analyst_id: analystId.trim(),
      action,
      rationale: rationale.trim(),
      finding_assessments: findingAssessments,
    };
    if ((action === "approve" || action === "modify") && selectedAction.trim()) {
      feedback.selected_action = selectedAction.trim();
    }
    if (action === "request_more_evidence") feedback.requested_evidence = requested;
    if (correctionParent) {
      feedback.supersedes_feedback_id = correctionParent.feedback_id;
      feedback.revision = (correctionParent.revision || 0) + 1;
    }

    setSubmitting(true);
    try {
      const receipt = await submitReviewDecision(decision.decision_id, feedback);
      await onFeedbackSaved();
      setNotice(receipt.duplicate
        ? "This review decision was already recorded; no duplicate update was applied."
        : `Review decision persisted${receipt.updated_agents?.length ? ` · eligible reliability projection updated for ${receipt.updated_agents.map((id) => AGENT_LABELS[id] || id).join(", ")}` : ""}.`);
      setRationale("");
      setSelectedAction("");
      setRequestedEvidence("");
      setCorrectionTarget("");
      setAssessments({});
      setIdempotencyKey(makeKey());
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "Feedback could not be recorded.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="review-layout">
      <Panel title="Review status" eyebrow="HUMAN-IN-THE-LOOP">
        <div className="review-state-card"><div className={`review-state-icon review-${reviewState.toLowerCase()}`}>{reviewState === "RESOLVED" ? "✓" : reviewState === "MORE_EVIDENCE_REQUESTED" ? "…" : "!"}</div><div><Badge value={reviewState} /><p>{review.required ? "Analyst review is required for this decision." : "No mandatory review reason was recorded."}</p></div></div>
        <div className="review-assignment-meta">
          <div><span>Assigned analyst</span><strong>{review.assigned_analyst_id || "Unassigned"}</strong></div>
          <div><span>Assigned by</span><strong>{review.assigned_by || "Not assigned"}</strong></div>
          <div><span>Assigned</span><strong>{formatTime(review.assigned_at)}</strong></div>
          <div><span>Review started</span><strong>{formatTime(review.review_started_at)}</strong></div>
          <div><span>Due</span><strong>{formatTime(review.due_at)}</strong></div>
          <div><span>Resolved</span><strong>{formatTime(review.resolved_at)}</strong></div>
        </div>
        {review.reasons?.length > 0 && <div className="review-reasons"><span className="mini-label">REVIEW REASONS</span><ul>{review.reasons.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ul></div>}
        {decisionData.recommended_action && <div className="recommended-summary"><span className="mini-label">SYSTEM RECOMMENDATION</span><strong>{pretty(decisionData.recommended_action.action)}</strong><p>{decisionData.recommended_action.rationale || decisionData.recommended_action.description}</p></div>}
        {isManager && review.required && <div className="assignment-controls">
          <label><span>Assign or reassign analyst</span><select value={assignmentTarget} onChange={(event) => setAssignmentTarget(event.target.value)}><option value="">Select analyst</option>{analysts.map((item) => <option value={item.analyst_id} key={item.analyst_id}>{item.analyst_id} · {pretty(item.role)}</option>)}</select></label>
          <button type="button" className="button button-secondary" disabled={lifecycleBusy || !assignmentTarget} onClick={assignAnalyst}>{review.assigned_analyst_id ? "Reassign review" : "Assign review"}</button>
        </div>}
        {review.required && ["reviewer", "review_manager", "admin"].includes(actor?.role) && ["PENDING", "EXPIRED"].includes(reviewState) && !review.assigned_analyst_id && <button type="button" className="button button-secondary lifecycle-action" disabled={lifecycleBusy} onClick={claimAssignment}>{lifecycleBusy ? "Claiming…" : "Claim review"}</button>}
        {review.required && isAssignedAnalyst && reviewState === "ASSIGNED" && <button type="button" className="button button-primary lifecycle-action" disabled={lifecycleBusy} onClick={startAssignedReview}>{lifecycleBusy ? "Starting…" : "Start review"}</button>}
        {error && <div className="inline-error" role="alert">{error}</div>}
      </Panel>

      <Panel title="Submit review decision" eyebrow="AUDITABLE REVIEW">
        {review.required && reviewState === "IN_REVIEW" && isAssignedAnalyst ? <form className="feedback-form" onSubmit={submit}>
          <div className="form-grid">
            <div className="authenticated-analyst"><span>Authenticated reviewer</span><strong>{analystId}</strong></div>
            <label><span>Review action</span><select value={action} onChange={(event) => { setAction(event.target.value); setIdempotencyKey(makeKey()); }}>{["approve", "reject", "modify", "request_more_evidence"].map((item) => <option key={item} value={item}>{pretty(item)}</option>)}</select></label>
          </div>
          {(action === "approve" || action === "modify") && <label><span>{action === "approve" ? "Selected action" : "Modified action"}</span><input value={selectedAction} onChange={(event) => { setSelectedAction(event.target.value); setIdempotencyKey(makeKey()); }} required placeholder="Describe the action selected by the analyst" /></label>}
          <label><span>Rationale</span><textarea value={rationale} onChange={(event) => { setRationale(event.target.value); setIdempotencyKey(makeKey()); }} rows={3} required placeholder="Record the basis for this review decision." /></label>
          {action === "request_more_evidence" && <label><span>Additional evidence requested <small>One item per line</small></span><textarea value={requestedEvidence} onChange={(event) => { setRequestedEvidence(event.target.value); setIdempotencyKey(makeKey()); }} rows={3} placeholder="Describe the additional information needed." /></label>}
          <label><span>Correction <small>Optional append-only replacement</small></span><select value={correctionTarget} onChange={(event) => { setCorrectionTarget(event.target.value); setIdempotencyKey(makeKey()); }}>
            <option value="">New feedback event</option>
            {feedbackEvents.filter((item) => item.superseded_by_feedback_id == null).map((item) => <option key={item.feedback_id} value={item.feedback_id}>{item.feedback_id} · revision {item.revision || 0} · {pretty(item.action)}</option>)}
          </select></label>
          <AssessmentEditor decision={decision} correctionTarget={correctionTarget} parentAssessments={parentAssessments} assessments={assessments} onChange={updateAssessment} />
          <p className="audit-note">Feedback is validated against this persisted decision and its exact evidence snapshot. Only eligible, evidence-supported finding assessments can affect future reliability.</p>
          {error && <div className="inline-error" role="alert">{error}</div>}
          {notice && <div className="inline-success" role="status">{notice}</div>}
          <button className="button button-primary submit-feedback" type="submit" disabled={submitting}>{submitting ? "Recording decision…" : correctionParent ? `Submit correction · revision ${(correctionParent.revision || 0) + 1}` : "Submit review decision"}</button>
        </form> : <div className="review-action-gate">{!review.required ? "No mandatory review action is available." : reviewState === "IN_REVIEW" ? "Only the assigned analyst can submit a decision." : "Assign or claim this review, then start it before submitting a decision."}</div>}
      </Panel>

      <Panel title="Review lifecycle history" eyebrow="APPEND-ONLY STATE CHANGES" className="feedback-history-panel">
        {decision.review_history?.length ? <div className="feedback-timeline">{decision.review_history.map((item) => (
          <article className="feedback-event" key={item.event_id}><span className="timeline-dot" /><div className="feedback-event-card">
            <div className="feedback-event-top"><Badge value={item.event} /><span>{formatTime(item.created_at)}</span></div>
            <div className="history-line"><span>State</span><strong>{item.from_state || "created"} → {item.to_state}</strong></div>
            <div className="feedback-event-bottom"><span>{item.actor_id ? `Analyst ${item.actor_id}` : "System"}</span><code>{item.event_id}</code></div>
          </div></article>
        ))}</div> : <Empty>No lifecycle history is recorded for this review.</Empty>}
      </Panel>

      <Panel title="Feedback history" eyebrow="APPEND-ONLY AUDIT TRAIL" className="feedback-history-panel">
        {feedbackEvents.length ? <div className="feedback-timeline">{feedbackEvents.map((item) => (
          <article className={`feedback-event ${item.superseded_by_feedback_id ? "is-superseded" : ""}`} key={item.feedback_id}>
            <span className="timeline-dot" /><div className="feedback-event-card">
              <div className="feedback-event-top"><Badge value={item.action} /><span>{formatTime(item.recorded_at)}</span></div>
              <p>{item.rationale}</p>
              {item.selected_action && <div className="history-line"><span>Selected action</span><strong>{item.selected_action}</strong></div>}
              {item.requested_evidence?.length > 0 && <div className="history-line"><span>Requested evidence</span><strong>{item.requested_evidence.join(", ")}</strong></div>}
              {item.finding_assessments?.length > 0 && <div className="history-line"><span>Finding assessments</span><strong>{item.finding_assessments.length}</strong></div>}
              <div className="feedback-event-bottom"><span>Analyst {item.analyst_id}</span><code>{item.feedback_id}</code>{item.supersedes_feedback_id && <span>Corrects {item.supersedes_feedback_id}</span>}{item.superseded_by_feedback_id && <span className="superseded-label">Superseded by {item.superseded_by_feedback_id}</span>}</div>
            </div>
          </article>
        ))}</div> : <Empty>No analyst feedback has been recorded for this investigation.</Empty>}
      </Panel>
    </div>
  );
}

function DecisionDetails({ decision, reliability, reliabilityError, actor, analysts, openReview, onFeedbackSaved }) {
  const [activeTab, setActiveTab] = useState(openReview ? "review" : "reports");
  const topDecision = decision.decision_report?.metadata?.decision || {};
  const recommendation = decision.recommended_action || {};
  useEffect(() => {
    setActiveTab(openReview ? "review" : "reports");
  }, [decision.decision_id, openReview]);
  const tabContent = useMemo(() => {
    if (activeTab === "reports") return <ReportsTab key={decision.decision_id} decision={decision} />;
    if (activeTab === "trust") return <TrustTab decision={decision} reliability={reliability} reliabilityError={reliabilityError} />;
    if (activeTab === "evidence") return <EvidenceTab decision={decision} />;
    return <ReviewTab key={decision.decision_id} decision={decision} actor={actor} analysts={analysts} onFeedbackSaved={onFeedbackSaved} />;
  }, [activeTab, decision, reliability, reliabilityError, actor, analysts, onFeedbackSaved]);

  return (
    <div className="decision-workspace">
      <div className="decision-summary">
        <div className="decision-summary-main">
          <div className="decision-symbol">◈</div>
          <div><div className="eyebrow">{decision.alert_id || "ALERT"} <span className="heading-dot" /> {decision.decision_id}</div><h3>{decision.investigation_id}</h3><span className="muted">Created {formatTime(decision.created_at)}</span></div>
        </div>
        <div className="decision-summary-status"><Badge value={topDecision.decision_status || decision.decision_report?.status} /><Badge value={decision.review_status?.status} /></div>
        <div className="decision-summary-action"><span className="mini-label">RECOMMENDED ACTION</span><strong>{recommendation.action ? pretty(recommendation.action) : "No action recommendation"}</strong><span>{recommendation.rationale || recommendation.description || `Decision status: ${pretty(topDecision.decision_status || "not reported")}`}</span></div>
      </div>
      <div className="detail-tabs" role="tablist" aria-label="Investigation details">
        {TABS.map(([id, label]) => <button key={id} role="tab" aria-selected={activeTab === id} className={activeTab === id ? "active" : ""} onClick={() => setActiveTab(id)}>{label}{id === "review" && decision.feedback_events?.length ? <span className="tab-count">{decision.feedback_events.length}</span> : null}</button>)}
      </div>
      <div className="tab-content">{tabContent}</div>
    </div>
  );
}

export default DecisionDetails;
