import { useEffect, useMemo, useState } from "react";
import {
  assignReview,
  claimReview,
  startReview,
  submitFeedback,
  submitReviewDecision,
} from "../api.js";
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
} from "../challenges.js";

const TABS = [
  ["reports", "Agent reports"],
  ["challenges", "Sufficiency & challenges"],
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

function ChallengesTab({ decision, onNavigateToReview }) {
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);
  const [filter, setFilter] = useState("all");

  if (!phase3.hasPhase3Data) {
    return (
      <Panel title="Evidence sufficiency & independent challenges" eyebrow="LEGACY COMPATIBILITY">
        <Empty>
          No evidence-sufficiency evaluation or independent challenge records were generated for this historical decision.
        </Empty>
      </Panel>
    );
  }

  const sufficiency = phase3.evidenceSufficiency;
  const visibleChallenges = phase3.challenges.filter((challenge) => {
    if (filter === "blocking") return challenge.blocking;
    if (filter === "reopened") return challenge.reopened;
    if (filter === "resolved") {
      return challenge.status === CHALLENGE_RESOLUTION_STATUSES.RESOLVED;
    }
    return true;
  });

  return (
    <div className="trust-layout">
      <Panel title="Evidence sufficiency" eyebrow="DETERMINISTIC ASSESSMENT">
        {sufficiency ? (
          <>
            {sufficiency.overall && (
              <div className="sufficiency-overview-bar">
                <div>
                  <span className="mini-label">OVERALL INVESTIGATION SUFFICIENCY</span>
                  <div className="challenge-title-row">
                    <Badge value={sufficiency.overall.status} />
                    <strong>
                      {sufficiency.overall.independentSourceCount} independent source
                      {sufficiency.overall.independentSourceCount === 1 ? "" : "s"}
                    </strong>
                  </div>
                  <p className="muted" style={{ margin: "6px 0 0" }}>
                    {sufficiency.overall.rationale || "No overall sufficiency rationale recorded."}
                  </p>
                </div>
                {sufficiency.overall.missingRequirements.length > 0 && (
                  <div>
                    <span className="mini-label">MISSING REQUIREMENTS</span>
                    <ul className="plain-list">
                      {sufficiency.overall.missingRequirements.map((req) => (
                        <li key={req}><span className="gap-mark">!</span>{req}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {Object.keys(sufficiency.riskDimensions).length > 0 && (
              <div>
                <span className="mini-label">RISK DIMENSION SUFFICIENCY</span>
                <div className="sufficiency-dimensions-grid">
                  {["severity", "likelihood", "impact"].map((dimKey) => {
                    const dim = sufficiency.riskDimensions[dimKey];
                    if (!dim) return null;
                    return (
                      <article className="sufficiency-dim-card" key={dimKey}>
                        <div className="sufficiency-dim-header">
                          <strong>{pretty(dimKey)}</strong>
                          <Badge value={dim.status} />
                        </div>
                        <p className="muted" style={{ margin: 0 }}>
                          {dim.rationale || "No rationale supplied."}
                        </p>
                        <div className="challenge-meta-row">
                          <span>Sources: {dim.independentSourceCount}</span>
                          <span>Evidence refs: {dim.supportingEvidenceIds.length}</span>
                        </div>
                        {dim.missingRequirements.length > 0 && (
                          <div className="subline">
                            Missing: {dim.missingRequirements.join(", ")}
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              </div>
            )}

            <div>
              <span className="mini-label">CLAIM-LEVEL SUFFICIENCY ({sufficiency.claims.length})</span>
              {sufficiency.claims.length > 0 ? (
                <div className="table-scroll">
                  <table className="investigation-table">
                    <thead>
                      <tr>
                        <th>CLAIM / TARGET</th>
                        <th>STATUS</th>
                        <th>SOURCES</th>
                        <th>RATIONALE &amp; GAPS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sufficiency.claims.map((claim, idx) => (
                        <tr key={`${claim.targetId || claim.targetScope}-${idx}`}>
                          <td>
                            <strong className="id-text">{claim.targetId || "claim"}</strong>
                            <span className="subline">{pretty(claim.targetScope)}</span>
                          </td>
                          <td><Badge value={claim.status} /></td>
                          <td>{claim.independentSourceCount}</td>
                          <td>
                            <span>{claim.rationale || "No rationale provided."}</span>
                            {claim.missingRequirements.length > 0 && (
                              <span className="subline">
                                Gaps: {claim.missingRequirements.join(", ")}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No individual claim-level sufficiency assessments were recorded.</Empty>
              )}
            </div>
          </>
        ) : (
          <Empty>No structured evidence sufficiency breakdown was attached.</Empty>
        )}
      </Panel>

      <Panel title="Independent challenges" eyebrow="COUNTER-HYPOTHESIS & GAPS">
        <div className="toolbar">
          <div className="filter-row" role="group" aria-label="Filter challenges">
            {[
              ["all", `All (${phase3.counts.total})`],
              ["blocking", `Blocking (${phase3.counts.blocking})`],
              ["reopened", `Reopened (${phase3.counts.reopened})`],
              ["resolved", `Resolved (${phase3.counts.resolved})`],
            ].map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`filter-pill ${filter === key ? "active" : ""}`}
                onClick={() => setFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
          {onNavigateToReview && phase3.challenges.length > 0 && (
            <button
              type="button"
              className="button button-secondary compact"
              onClick={onNavigateToReview}
            >
              Open in analyst review
            </button>
          )}
        </div>

        {visibleChallenges.length > 0 ? (
          <div className="challenge-list">
            {visibleChallenges.map((challenge) => {
              const display = formatChallengeDisplayState(challenge);
              return (
                <article
                  key={challenge.challengeId}
                  className={[
                    "challenge-card",
                    display.isBlocking ? "challenge-card--blocking" : "",
                    display.isReopened ? "challenge-card--reopened" : "",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  <div className="challenge-header">
                    <div className="challenge-title-row">
                      <Badge value={challenge.materiality} />
                      <span className={`status-badge status-${display.tone}`}>
                        {display.label}
                      </span>
                      {display.isBlocking && (
                        <span className="status-badge status-danger">Blocks approval</span>
                      )}
                      <code>{challenge.challengeId}</code>
                    </div>
                    <span className="muted">
                      {pretty(challenge.category)} · {pretty(challenge.targetScope)} ({challenge.targetId || "n/a"})
                    </span>
                  </div>

                  {challenge.affectedConclusion && (
                    <div>
                      <span className="mini-label">AFFECTED CONCLUSION</span>
                      <p style={{ margin: 0 }}>{challenge.affectedConclusion}</p>
                    </div>
                  )}

                  {challenge.challengedAssumption && (
                    <div>
                      <span className="mini-label">CHALLENGED ASSUMPTION</span>
                      <p style={{ margin: 0 }}>{challenge.challengedAssumption}</p>
                    </div>
                  )}

                  {challenge.materialityRationale && (
                    <div className="subline">
                      Materiality basis: {challenge.materialityRationale}
                    </div>
                  )}

                  <div className="challenge-meta-row">
                    <span>Supporting evidence: {challenge.supportingEvidenceIds.join(", ") || "None"}</span>
                    {challenge.missingContextCategories.length > 0 && (
                      <span>Missing context: {challenge.missingContextCategories.join(", ")}</span>
                    )}
                    {challenge.challengedFindingRefs.length > 0 && (
                      <span>Finding refs: {challenge.challengedFindingRefs.join(", ")}</span>
                    )}
                  </div>

                  {(challenge.resolutionRationale ||
                    challenge.resolutionSupportingEvidenceIds.length > 0) && (
                    <div className="recommended-summary" style={{ marginBottom: 0 }}>
                      <span className="mini-label">LATEST EFFECTIVE RESOLUTION</span>
                      <strong>{display.label}</strong>
                      {challenge.resolutionRationale && <p>{challenge.resolutionRationale}</p>}
                      {challenge.resolutionSupportingEvidenceIds.length > 0 && (
                        <span className="subline">
                          Cited evidence: {challenge.resolutionSupportingEvidenceIds.join(", ")}
                        </span>
                      )}
                      {challenge.provenanceNotes && (
                        <span className="subline">Provenance notes: {challenge.provenanceNotes}</span>
                      )}
                    </div>
                  )}

                  {challenge.history.length > 0 && (
                    <details className="challenge-history">
                      <summary>
                        Resolution history ({challenge.history.length} event
                        {challenge.history.length === 1 ? "" : "s"})
                      </summary>
                      <table className="challenge-history-table">
                        <thead>
                          <tr>
                            <th>FEEDBACK</th>
                            <th>STATUS</th>
                            <th>ANALYST</th>
                            <th>RECORDED</th>
                            <th>RATIONALE</th>
                          </tr>
                        </thead>
                        <tbody>
                          {challenge.history.map((entry, idx) => (
                            <tr key={`${entry.feedback_id || idx}-${entry.revision ?? idx}`}>
                              <td>
                                <code>{entry.feedback_id}</code>
                                {entry.effective === false && (
                                  <span className="subline">Superseded</span>
                                )}
                              </td>
                              <td>{pretty(entry.status)}</td>
                              <td>{entry.analyst_id || "—"}</td>
                              <td>{formatTime(entry.recorded_at)}</td>
                              <td>{entry.rationale || "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </details>
                  )}
                </article>
              );
            })}
          </div>
        ) : (
          <Empty>No challenges match the selected filter.</Empty>
        )}
      </Panel>
    </div>
  );
}

function ChallengeResolutionEditor({
  challenges,
  drafts,
  inlineEvidence,
  eligibleEvidence,
  analystId,
  onChangeDraft,
  onChangeInlineEvidence,
}) {
  if (!challenges.length) {
    return null;
  }

  return (
    <details className="assessment-editor" open={challenges.some((c) => c.blocking)}>
      <summary>
        Challenge resolution ({challenges.length} challenge
        {challenges.length === 1 ? "" : "s"})
        <span>
          Acknowledge or supply eligible observed/analyst evidence per challenge
        </span>
      </summary>
      <div className="challenge-editor-list" style={{ marginTop: 10 }}>
        {challenges.map((challenge) => {
          const display = formatChallengeDisplayState(challenge);
          const draft = drafts[challenge.challengeId] || {
            mode: "skip",
            rationale: "",
            supportingEvidenceIds: [],
            provenanceNotes: "",
            includeInlineEvidence: false,
          };
          const inline = inlineEvidence[challenge.challengeId] || {
            evidenceId: `ev-analyst-${challenge.challengeId}`,
            category: "security_event_context",
            fieldPath: "",
            sourceId: `analyst:${analystId || "reviewer"}`,
            sourceName: "SOC Analyst Verification",
            value: "",
            relevance: "Analyst verification evidence addressing independent challenge.",
          };

          return (
            <div className="challenge-editor-card" key={challenge.challengeId}>
              <div className="challenge-header">
                <div className="challenge-title-row">
                  <Badge value={challenge.materiality} />
                  <span className={`status-badge status-${display.tone}`}>
                    {display.label}
                  </span>
                  <code>{challenge.challengeId}</code>
                </div>
                <span className="muted">
                  {pretty(challenge.category)} · {challenge.targetId || pretty(challenge.targetScope)}
                </span>
              </div>
              {challenge.challengedAssumption && (
                <div className="subline">{challenge.challengedAssumption}</div>
              )}

              <div className="challenge-mode-row" role="group" aria-label={`Resolution action for ${challenge.challengeId}`}>
                {[
                  ["skip", "Leave unchanged"],
                  [CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED, "Acknowledge"],
                  [CHALLENGE_RESOLUTION_STATUSES.RESOLVED, "Resolve with evidence"],
                ].map(([modeKey, label]) => (
                  <label
                    key={modeKey}
                    className={`evidence-chip-option ${draft.mode === modeKey ? "selected" : ""}`}
                  >
                    <input
                      type="radio"
                      name={`challenge-mode-${challenge.challengeId}`}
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

              {draft.mode && draft.mode !== "skip" && (
                <>
                  {challenge.materiality === "material" &&
                    draft.mode === CHALLENGE_RESOLUTION_STATUSES.ACKNOWLEDGED && (
                      <div className="reopened-banner" style={{ margin: 0 }}>
                        Acknowledging a material challenge records analyst review but does not clear its approval/modification block.
                      </div>
                    )}

                  <label>
                    <span>Challenge resolution rationale</span>
                    <input
                      value={draft.rationale || ""}
                      onChange={(event) =>
                        onChangeDraft(challenge.challengeId, {
                          ...draft,
                          rationale: event.target.value,
                        })
                      }
                      placeholder="Explain why this challenge is acknowledged or how the cited evidence resolves it."
                    />
                  </label>

                  {draft.mode === CHALLENGE_RESOLUTION_STATUSES.RESOLVED && (
                    <>
                      <div>
                        <span className="mini-label">
                          ELIGIBLE INVESTIGATION EVIDENCE (OBSERVED / ANALYST-SUPPLIED ONLY)
                        </span>
                        {eligibleEvidence.length > 0 ? (
                          <div className="evidence-picker-list">
                            {eligibleEvidence.map((item) => {
                              const checked = (draft.supportingEvidenceIds || []).includes(
                                item.evidence_id,
                              );
                              return (
                                <label className="evidence-chip-option" key={item.evidence_id}>
                                  <input
                                    type="checkbox"
                                    checked={checked}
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
                                  <code>{item.evidence_id}</code>
                                  <span>{item.provenance?.category || item.source_name || item.kind}</span>
                                </label>
                              );
                            })}
                          </div>
                        ) : (
                          <div className="subline">
                            No existing eligible observed/analyst evidence items found in this snapshot; add structured analyst evidence below.
                          </div>
                        )}
                      </div>

                      <label className="evidence-chip-option" style={{ alignSelf: "flex-start" }}>
                        <input
                          type="checkbox"
                          checked={Boolean(draft.includeInlineEvidence)}
                          onChange={(event) =>
                            onChangeDraft(challenge.challengeId, {
                              ...draft,
                              includeInlineEvidence: event.target.checked,
                            })
                          }
                        />
                        <span>Attach new structured analyst evidence item</span>
                      </label>

                      {draft.includeInlineEvidence && (
                        <div className="inline-evidence-grid">
                          <label>
                            <span>Evidence ID</span>
                            <input
                              value={inline.evidenceId}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  evidenceId: event.target.value,
                                })
                              }
                            />
                          </label>
                          <label>
                            <span>Category</span>
                            <select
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
                            <span>Field path</span>
                            <input
                              value={inline.fieldPath}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  fieldPath: event.target.value,
                                })
                              }
                              placeholder="e.g. process.command_line or flow.destination_port"
                            />
                          </label>
                          <label>
                            <span>Source ID</span>
                            <input
                              value={inline.sourceId}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  sourceId: event.target.value,
                                })
                              }
                            />
                          </label>
                          <label>
                            <span>Source name</span>
                            <input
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
                            <span>Relevance</span>
                            <input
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
                            <span>Observed analyst value (text or JSON object)</span>
                            <textarea
                              rows={2}
                              value={inline.value}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  value: event.target.value,
                                })
                              }
                              placeholder='e.g. {"verified_by_edr": true, "command_line": "powershell.exe -NoP"}'
                            />
                          </label>
                        </div>
                      )}
                    </>
                  )}

                  <label>
                    <span>Provenance notes <small>Optional</small></span>
                    <input
                      value={draft.provenanceNotes || ""}
                      onChange={(event) =>
                        onChangeDraft(challenge.challengeId, {
                          ...draft,
                          provenanceNotes: event.target.value,
                        })
                      }
                      placeholder="Optional ticket, query hash, or source reference"
                    />
                  </label>
                </>
              )}
            </div>
          );
        })}
      </div>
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
  const [challengeDrafts, setChallengeDrafts] = useState({});
  const [inlineEvidenceDrafts, setInlineEvidenceDrafts] = useState({});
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
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);
  const approvalBlockers = useMemo(() => getApprovalBlockers(decision), [decision]);
  const eligibleEvidence = useMemo(() => getEligibleResolutionEvidence(decision), [decision]);
  const canSubmitOptionalFeedback =
    !review.required && ["reviewer", "review_manager", "admin"].includes(actor?.role);
  const canSubmitReviewForm =
    (review.required && reviewState === "IN_REVIEW" && isAssignedAnalyst) ||
    canSubmitOptionalFeedback;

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

  function updateChallengeDraft(challengeId, value) {
    setChallengeDrafts((current) => ({ ...current, [challengeId]: value }));
    setIdempotencyKey(makeKey());
    setError("");
  }

  function updateInlineEvidence(challengeId, value) {
    setInlineEvidenceDrafts((current) => ({ ...current, [challengeId]: value }));
    setIdempotencyKey(makeKey());
    setError("");
  }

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
        const { errors: itemErrors, item } = buildAnalystEvidenceItem({
          evidenceId:
            rawInline.evidenceId ||
            `ev-analyst-${challenge.challengeId}`,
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
          inlineErrors.push(
            `Inline evidence for '${challenge.challengeId}': ${itemErrors.join(" ")}`,
          );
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
      setError(inlineErrors.join(" "));
      return;
    }

    const contextIds = new Set(
      (decision.evidence?.context || []).map((ev) => ev?.evidence_id).filter(Boolean),
    );
    const seenAnalystIds = new Set();
    for (const item of builtAnalystEvidence) {
      if (contextIds.has(item.evidence_id)) {
        setError(
          `Analyst evidence ID '${item.evidence_id}' collides with existing investigation context evidence.`,
        );
        return;
      }
      if (seenAnalystIds.has(item.evidence_id)) {
        setError(
          `Duplicate analyst evidence ID '${item.evidence_id}'; each attached item must use a unique ID.`,
        );
        return;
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
      setError(resolutionErrors.join(" "));
      return;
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
      setError(
        `Cannot ${action} while unresolved material challenge(s) remain: ${remainingBlockers.join(", ")}. Resolve them with eligible evidence or choose request_more_evidence / reject.`,
      );
      return;
    }

    const requested = [...new Set(requestedEvidence.split("\n").map((item) => item.trim()).filter(Boolean))];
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

    setSubmitting(true);
    try {
      const submitFn = review.required ? submitReviewDecision : submitFeedback;
      const receipt = await submitFn(decision.decision_id, feedback);
      await onFeedbackSaved();
      setNotice(receipt.duplicate
        ? "This review decision was already recorded; no duplicate update was applied."
        : `Review decision persisted${receipt.updated_agents?.length ? ` · eligible reliability projection updated for ${receipt.updated_agents.map((id) => AGENT_LABELS[id] || id).join(", ")}` : ""}.`);
      setRationale("");
      setSelectedAction("");
      setRequestedEvidence("");
      setCorrectionTarget("");
      setAssessments({});
      setChallengeDrafts({});
      setInlineEvidenceDrafts({});
      setIdempotencyKey(makeKey());
    } catch (submitError) {
      setError(formatApiErrorMessage(submitError));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="review-layout">
      <Panel title="Review status" eyebrow="HUMAN-IN-THE-LOOP">
        <div className="review-state-card"><div className={`review-state-icon review-${reviewState.toLowerCase()}`}>{reviewState === "RESOLVED" ? "✓" : reviewState === "MORE_EVIDENCE_REQUESTED" ? "…" : "!"}</div><div><Badge value={reviewState} /><p>{review.required ? "Analyst review is required for this decision." : "No mandatory review reason was recorded."}</p></div></div>
        {approvalBlockers.reopenedChallengeIds.length > 0 && (
          <div className="reopened-banner" role="status">
            <strong>Review reopened:</strong> Material challenge(s) {approvalBlockers.reopenedChallengeIds.join(", ")} were reopened by a superseding feedback event and returned this review to active handling.
          </div>
        )}
        {approvalBlockers.blocked && (
          <div className="blocker-banner" role="status">
            <strong>Approval &amp; modification blocked:</strong> {approvalBlockers.summary}
            <div className="subline" style={{ color: "inherit", marginTop: 4 }}>
              Blocking challenges: {approvalBlockers.blockingChallengeIds.join(", ")}
            </div>
          </div>
        )}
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
        {canSubmitReviewForm ? <form className="feedback-form" onSubmit={submit}>
          {approvalBlockers.blocked && (
            <div className="blocker-banner">
              <strong>Resolution gate:</strong> {approvalBlockers.blockingChallengeIds.length} unresolved material challenge
              {approvalBlockers.blockingChallengeIds.length === 1 ? "" : "s"} must be resolved with eligible evidence below before <em>approve</em> or <em>modify</em> can succeed.
            </div>
          )}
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
          <ChallengeResolutionEditor
            challenges={phase3.challenges}
            drafts={challengeDrafts}
            inlineEvidence={inlineEvidenceDrafts}
            eligibleEvidence={eligibleEvidence}
            analystId={analystId}
            onChangeDraft={updateChallengeDraft}
            onChangeInlineEvidence={updateInlineEvidence}
          />
          <AssessmentEditor decision={decision} correctionTarget={correctionTarget} parentAssessments={parentAssessments} assessments={assessments} onChange={updateAssessment} />
          <p className="audit-note">Feedback is validated against this persisted decision and its exact evidence snapshot. Only eligible, evidence-supported finding assessments can affect future reliability.</p>
          {error && <div className="inline-error" role="alert">{error}</div>}
          {notice && <div className="inline-success" role="status">{notice}</div>}
          <button className="button button-primary submit-feedback" type="submit" disabled={submitting}>{submitting ? "Recording decision…" : correctionParent ? `Submit correction · revision ${(correctionParent.revision || 0) + 1}` : review.required ? "Submit review decision" : "Submit optional feedback"}</button>
        </form> : <div className="review-action-gate">{!review.required ? "No mandatory review action is available for this role." : reviewState === "IN_REVIEW" ? "Only the assigned analyst can submit a decision." : "Assign or claim this review, then start it before submitting a decision."}</div>}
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
                  <strong>{item.analyst_evidence.map((ev) => ev.evidence_id).join(", ")}</strong>
                </div>
              )}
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
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);
  useEffect(() => {
    setActiveTab(openReview ? "review" : "reports");
  }, [decision.decision_id, openReview]);
  const tabContent = useMemo(() => {
    if (activeTab === "reports") return <ReportsTab key={decision.decision_id} decision={decision} />;
    if (activeTab === "challenges") {
      return (
        <ChallengesTab
          key={decision.decision_id}
          decision={decision}
          onNavigateToReview={() => setActiveTab("review")}
        />
      );
    }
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
        <div className="decision-summary-status">
          <Badge value={topDecision.decision_status || decision.decision_report?.status} />
          <Badge value={decision.review_status?.status} />
          {phase3.evidenceSufficiency?.overall?.status && (
            <Badge value={phase3.evidenceSufficiency.overall.status} />
          )}
          {phase3.blockingChallengeIds.length > 0 && (
            <span className="status-badge status-danger">
              {phase3.blockingChallengeIds.length} blocking challenge
              {phase3.blockingChallengeIds.length === 1 ? "" : "s"}
            </span>
          )}
          {phase3.reopenedChallengeIds.length > 0 && (
            <span className="status-badge status-warn">
              {phase3.reopenedChallengeIds.length} reopened
            </span>
          )}
        </div>
        <div className="decision-summary-action"><span className="mini-label">RECOMMENDED ACTION</span><strong>{recommendation.action ? pretty(recommendation.action) : "No action recommendation"}</strong><span>{recommendation.rationale || recommendation.description || `Decision status: ${pretty(topDecision.decision_status || "not reported")}`}</span></div>
      </div>
      <div className="detail-tabs" role="tablist" aria-label="Investigation details">
        {TABS.map(([id, label]) => (
          <button
            key={id}
            role="tab"
            aria-selected={activeTab === id}
            className={activeTab === id ? "active" : ""}
            onClick={() => setActiveTab(id)}
          >
            {label}
            {id === "challenges" && phase3.counts.total > 0 ? (
              <span className="tab-count">{phase3.counts.total}</span>
            ) : null}
            {id === "review" && decision.feedback_events?.length ? (
              <span className="tab-count">{decision.feedback_events.length}</span>
            ) : null}
          </button>
        ))}
      </div>
      <div className="tab-content">{tabContent}</div>
    </div>
  );
}

export default DecisionDetails;
