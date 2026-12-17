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
  classifyEvidenceForChallenge,
  describeChallengeGuidance,
  describeSufficiencyGap,
  formatApiErrorMessage,
  formatChallengeDisplayState,
  getApprovalBlockers,
  groupEvidenceByCategory,
  normalizeDecisionPhase3,
  summarizeEvidenceValue,
  validateAndBuildChallengeResolutions,
} from "../challenges.js";
import {
  describeLifecycleEvent,
  describeReviewStatus,
  persistDetailTab,
  resolveDetailTab,
} from "../dashboardState.js";
import {
  CollapsibleJsonBlock,
  CollapsibleSection,
} from "./InspectableContent.jsx";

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

function Badge({ value, label }) {
  return (
    <span className={`status-badge status-${String(value || "unknown").toLowerCase()}`}>
      {label || pretty(value || "unknown")}
    </span>
  );
}

function Panel({ title, eyebrow, actions, children, className = "" }) {
  return (
    <section className={`content-card detail-panel ${className}`}>
      {(title || eyebrow || actions) && (
        <div className="panel-heading">
          <div>
            {eyebrow && <div className="eyebrow">{eyebrow}</div>}
            {title && <h3>{title}</h3>}
          </div>
          {actions && <div className="panel-heading-actions">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

function Empty({ children }) {
  return <div className="inline-empty">{children}</div>;
}

function EvidenceCard({ item, owner, isFailedOnly = false, onInspect }) {
  const provenance = item.provenance || {};
  const kindValue = String(item.kind || "unknown").toLowerCase();
  const kindLabel = isFailedOnly
    ? "Ineligible (failed report)"
    : kindValue === "inferred"
      ? "Inferred (not observed proof)"
      : kindValue === "retrieved_reference"
        ? "Retrieved reference (not proof)"
        : pretty(kindValue);

  return (
    <article className={`evidence-item ${isFailedOnly ? "evidence-item--ineligible" : ""}`}>
      <div className="evidence-topline">
        <span className={`evidence-kind kind-${isFailedOnly ? "ineligible" : kindValue}`}>
          {kindLabel}
        </span>
        <span className="evidence-owner">{AGENT_LABELS[owner] || owner}</span>
      </div>
      <strong className="evidence-name">
        {item.source_name || provenance.field_path || item.evidence_id}
      </strong>
      <div className="evidence-summary-line">
        {summarizeEvidenceValue(item.value)}
      </div>
      <div className="evidence-meta">
        {provenance.field_path && <span>Field <code>{provenance.field_path}</code></span>}
        {item.source_id && <span>Source <code>{item.source_id}</code></span>}
        <span>ID <code>{item.evidence_id}</code></span>
      </div>
      <CollapsibleJsonBlock
        label="Value & provenance details"
        title={`${item.source_name || "Evidence"} · ${provenance.field_path || item.evidence_id}`}
        subtitle={`${kindLabel} · Owner: ${AGENT_LABELS[owner] || owner}`}
        value={{ value: item.value, provenance, relevance: item.relevance }}
        onInspect={onInspect}
      />
    </article>
  );
}

function FindingCard({ finding, evidenceById, onInspect }) {
  return (
    <article className="finding-card">
      <div className="finding-heading">
        <Badge value={finding.status} />
        <code>{finding.finding_id}</code>
      </div>
      <p>{finding.statement}</p>
      {finding.evidence_ids?.length > 0 ? (
        <div className="finding-evidence">
          <span className="mini-label">LINKED EVIDENCE</span>
          {finding.evidence_ids.map((id) => {
            const evidence = evidenceById[id];
            return (
              <div className="linked-evidence" key={id}>
                <span className="link-dot" />
                {evidence?.source_name || id}
                <code>{id}</code>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="field-help">No evidence is linked to this finding.</div>
      )}
      {Object.keys(finding.attributes || {}).length > 0 && (
        <CollapsibleJsonBlock
          label="Finding attributes"
          title={`Finding ${finding.finding_id} attributes`}
          subtitle={finding.statement}
          value={finding.attributes}
          onInspect={onInspect}
        />
      )}
    </article>
  );
}

function ReportsTab({ decision, onInspect }) {
  const reports = useMemo(
    () =>
      [
        ...Object.entries(decision.specialist_reports || {}).map(([id, report]) => [id, report]),
        ["decision_intelligence", decision.decision_report],
      ].filter(([, report]) => Boolean(report)),
    [decision],
  );
  const [activeAgent, setActiveAgent] = useState(reports[0]?.[0] || "");
  useEffect(() => {
    setActiveAgent((current) =>
      reports.some(([id]) => id === current) ? current : reports[0]?.[0] || "",
    );
  }, [decision.decision_id, reports]);
  const activeReport = reports.find(([id]) => id === activeAgent)?.[1];
  if (!activeReport) return <Empty>No agent reports are available for this decision.</Empty>;

  const evidenceById = Object.fromEntries(
    (activeReport.evidence || []).map((item) => [item.evidence_id, item]),
  );
  const risk =
    activeAgent === "risk_assessment"
      ? activeReport.metadata?.risk_assessment
      : null;
  const recommendation =
    activeAgent === "decision_intelligence"
      ? activeReport.metadata?.decision?.recommended_action
      : null;

  return (
    <div className="reports-layout">
      <nav className="agent-tabs" aria-label="Select agent report">
        {reports.map(([id, report]) => (
          <button
            type="button"
            className={`agent-tab ${activeAgent === id ? "active" : ""}`}
            onClick={() => setActiveAgent(id)}
            key={id}
          >
            <span className="agent-tab-name">{AGENT_LABELS[id] || id}</span>
            <Badge value={report.status} />
          </button>
        ))}
      </nav>
      <div className="report-content">
        <div className="report-title-row">
          <div>
            <h3>{AGENT_LABELS[activeAgent] || activeAgent}</h3>
            <span className="muted">Report for {activeReport.investigation_id}</span>
          </div>
          <div className="details-header-right">
            <Badge value={activeReport.status} />
            {onInspect && (
              <button
                type="button"
                className="button button-secondary compact"
                onClick={() =>
                  onInspect({
                    title: `${AGENT_LABELS[activeAgent] || activeAgent} report`,
                    subtitle: `Investigation ${activeReport.investigation_id} · Status: ${pretty(activeReport.status)}`,
                    value: activeReport,
                  })
                }
              >
                Open in expanded view
              </button>
            )}
          </div>
        </div>
        {risk && (
          <div className="risk-strip">
            <div>
              <span className="mini-label">ORDINAL PRIORITY</span>
              <strong>{risk.priority || "unassessed"}</strong>
            </div>
            <div>
              <span className="mini-label">RISK INDEX</span>
              <strong>
                {risk.risk_index ?? "—"} <small>/ 125</small>
              </strong>
            </div>
            <p>
              {risk.rationale || "No risk rationale supplied."} <span>Not a probability.</span>
            </p>
          </div>
        )}
        {recommendation && (
          <div className="recommendation-callout">
            <span className="recommendation-mark">↗</span>
            <div>
              <span className="mini-label">RECOMMENDED NEXT ACTION</span>
              <strong>{pretty(recommendation.action)}</strong>
              <p>
                {recommendation.description ||
                  recommendation.rationale ||
                  "No explanation supplied."}
              </p>
            </div>
          </div>
        )}
        <div className="panel-subheading">
          <h4>Findings</h4>
          <span className="muted">{activeReport.findings?.length || 0} recorded</span>
        </div>
        {activeReport.findings?.length ? (
          <div className="finding-list">
            {activeReport.findings.map((finding) => (
              <FindingCard
                key={finding.finding_id}
                finding={finding}
                evidenceById={evidenceById}
                onInspect={onInspect}
              />
            ))}
          </div>
        ) : (
          <Empty>No findings were recorded by this agent.</Empty>
        )}
        <div className="report-metadata-grid">
          <div>
            <span className="mini-label">MISSING INFORMATION</span>
            <ul>
              {activeReport.missing_information?.length ? (
                activeReport.missing_information.map((item) => (
                  <li key={item}>
                    <strong>{describeSufficiencyGap(item).label}:</strong>{" "}
                    {describeSufficiencyGap(item).what}
                  </li>
                ))
              ) : (
                <li>None reported</li>
              )}
            </ul>
          </div>
          <div>
            <span className="mini-label">LIMITATIONS</span>
            <ul>
              {activeReport.limitations?.length ? (
                activeReport.limitations.map((item, index) => (
                  <li key={`${index}-${item}`}>{item}</li>
                ))
              ) : (
                <li>None reported</li>
              )}
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}

function TrustTab({ decision, reliability, reliabilityError, onInspect }) {
  const consensus = decision.trust_weighted_consensus || {};
  const contributions = consensus.agent_contributions || {};
  const claims = consensus.claims || [];
  const confidence = decision.confidence || {};

  return (
    <div className="trust-layout">
      <div className="trust-section">
        <div className="panel-subheading">
          <div>
            <span className="eyebrow">CURRENT PROJECTION</span>
            <h3>Agent reliability</h3>
          </div>
          <span className="muted">Separate from evidence confidence</span>
        </div>
        {reliabilityError ? (
          <div className="inline-error">{reliabilityError}</div>
        ) : (
          <div className="reliability-grid">
            {Object.entries(reliability).map(([id, profile]) => (
              <article className="reliability-card" key={id}>
                <div className="reliability-card-top">
                  <span className="agent-orb">{(AGENT_LABELS[id] || id).slice(0, 1)}</span>
                  <Badge value={profile.tier} />
                </div>
                <strong>{AGENT_LABELS[id] || id}</strong>
                <div className="reliability-score">
                  {profile.reliability_index ?? "—"}
                  <span>
                    {profile.reliability_index == null ? "unrated" : "operational index"}
                  </span>
                </div>
                <div className="reliability-foot">
                  <span>{profile.sample_count ?? 0} eligible events</span>
                  <span>{profile.policy_version || "policy unavailable"}</span>
                </div>
                <p>{profile.basis || "No reliability basis was returned."}</p>
              </article>
            ))}
            {!Object.keys(reliability).length && (
              <Empty>No reliability profiles were returned by the API.</Empty>
            )}
          </div>
        )}
        <p className="trust-note">
          Reliability is based on historical, evidence-supported analyst feedback. Decision Intelligence is not included in its own reliability projection.
        </p>
      </div>

      <div className="trust-section">
        <div className="panel-subheading">
          <div>
            <span className="eyebrow">DECISION-TIME INPUTS</span>
            <h3>Trust-weighted contributions</h3>
          </div>
          {onInspect && Object.keys(contributions).length > 0 && (
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() =>
                onInspect({
                  title: "Trust-weighted consensus payload",
                  subtitle: `Decision ${decision.decision_id}`,
                  value: consensus,
                })
              }
            >
              Open in expanded view
            </button>
          )}
        </div>
        <div className="formula-card">
          <span className="formula-icon">ƒ</span>
          <div>
            <strong>{consensus.method || "No consensus formula returned"}</strong>
            <p>
              {consensus.weight_policy?.rated_weight_formula || "Weight policy unavailable"} · unrated weight{" "}
              {consensus.weight_policy?.unrated_weight ?? "—"}
            </p>
          </div>
        </div>
        {Object.keys(contributions).length ? (
          <div className="contribution-list">
            {Object.entries(contributions).map(([id, item]) => (
              <article className="contribution-card" key={id}>
                <div className="contribution-main">
                  <div>
                    <strong>{AGENT_LABELS[id] || id}</strong>
                    <span>
                      {pretty(item.reliability_tier)} · {item.reliability_index ?? "no index"}
                    </span>
                  </div>
                  <div className="weight-value">
                    <strong>{item.weight ?? "—"}</strong>
                    <span>weight</span>
                  </div>
                </div>
                <div className="contribution-bars">
                  <span className="support-label">
                    Support <b>{item.weighted_support ?? 0}</b>
                  </span>
                  <span className="bar-track">
                    <i style={{ width: `${barPercent(item.weighted_support, item.weighted_refute) * 100}%` }} />
                  </span>
                  <span className="refute-label">
                    Refute <b>{item.weighted_refute ?? 0}</b>
                  </span>
                </div>
                <p>{item.weight_explanation || "No weight explanation was returned."}</p>
                <div className="contribution-foot">
                  {item.eligible_claim_count ?? 0} eligible · {item.excluded_claims?.length ?? 0} excluded
                </div>
              </article>
            ))}
          </div>
        ) : (
          <Empty>No specialist claims were eligible for trust-weighted consensus.</Empty>
        )}
      </div>

      <div className="trust-section">
        <div className="panel-subheading">
          <div>
            <span className="eyebrow">CLAIM LEVEL</span>
            <h3>Support / refutation balance</h3>
          </div>
        </div>
        {claims.length ? (
          <div className="claim-list">
            {claims.map((claim, index) => {
              const support = Number(claim.support_weight || 0);
              const refute = Number(claim.refute_weight || 0);
              const supportShare =
                support + refute > 0 ? (support / (support + refute)) * 100 : 50;
              return (
                <article
                  className="claim-card"
                  key={`${claim.claim_id || claim.claim_subject}-${index}`}
                >
                  <div className="claim-top">
                    <strong>{claim.claim_subject || claim.claim_id || "Comparable claim"}</strong>
                    <Badge value={claim.consensus_status} />
                  </div>
                  <div className="claim-balance">
                    <div className="balance-track">
                      <i style={{ width: `${supportShare}%` }} />
                    </div>
                    <div className="balance-values">
                      <span>
                        Support <b>{support}</b>
                      </span>
                      <span>
                        Refute <b>{refute}</b>
                      </span>
                    </div>
                  </div>
                  <div className="claim-score">
                    Weighted balance <strong>{claim.weighted_balance ?? "Not assessed"}</strong>
                    <span>{pretty(claim.weighted_preference)}</span>
                  </div>
                  {claim.explanation && <p className="claim-explanation">{claim.explanation}</p>}
                  {!!claim.claims?.length && (
                    <CollapsibleJsonBlock
                      label={`Contribution breakdown (${claim.claims.length})`}
                      title={`Claim contribution details: ${claim.claim_subject || claim.claim_id}`}
                      value={claim.claims}
                      onInspect={onInspect}
                    />
                  )}
                </article>
              );
            })}
          </div>
        ) : (
          <Empty>No eligible comparable threat-activity claims were provided.</Empty>
        )}
      </div>

      <div className="confidence-card">
        <div className="confidence-icon">◎</div>
        <div className="confidence-copy">
          <span className="mini-label">EVIDENCE CONFIDENCE · INDEPENDENT OF TRUST</span>
          <strong>{pretty(confidence.level || "not assessed")}</strong>
          <p>
            {confidence.basis?.join?.(" ") ||
              confidence.explanation ||
              "No evidence-confidence explanation was returned."}
          </p>
        </div>
      </div>
    </div>
  );
}

function barPercent(support, refute) {
  const total = Number(support || 0) + Number(refute || 0);
  return total ? Number(support || 0) / total : 0;
}

function EvidenceTab({ decision, onInspect }) {
  const groupedEvidence = useMemo(() => groupEvidenceByCategory(decision), [decision]);
  const [expandedCategories, setExpandedCategories] = useState({});
  const missing = useMemo(
    () => [
      ...new Set([
        ...(decision.context?.missing_information || []),
        ...(decision.decision_report?.missing_information || []),
        ...Object.values(decision.specialist_reports || {}).flatMap(
          (report) => report.missing_information || [],
        ),
      ]),
    ],
    [decision],
  );
  const conflicts = decision.conflicts || {};
  const hasConflicts = Object.values(conflicts).some(
    (items) => Array.isArray(items) && items.length > 0,
  );
  const limitations = useMemo(
    () => [
      ...(decision.limitations?.context || []),
      ...(decision.limitations?.decision || []),
      ...Object.values(decision.limitations?.specialists || {}).flatMap(
        (items) => items || [],
      ),
    ],
    [decision],
  );
  const source = decision.normalized_event;
  const totalEvidenceItems = groupedEvidence.reduce(
    (count, group) => count + group.items.length,
    0,
  );

  function toggleCategory(key, forceState) {
    setExpandedCategories((current) => ({
      ...current,
      [key]: typeof forceState === "boolean" ? forceState : !current[key],
    }));
  }

  function jumpToCategory(key) {
    toggleCategory(key, true);
    const el = globalThis?.document?.getElementById(`ev-cat-${key}`);
    el?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
  }

  return (
    <div className="evidence-layout">
      {groupedEvidence.length > 0 && (
        <div className="category-jump-bar" aria-label="Evidence category shortcuts">
          <span className="mini-label" style={{ margin: 0 }}>
            EVIDENCE CATEGORIES ({totalEvidenceItems}):
          </span>
          {groupedEvidence.map((group) => (
            <button
              key={group.categoryKey}
              type="button"
              className={`filter-pill ${expandedCategories[group.categoryKey] ? "active" : ""}`}
              onClick={() => jumpToCategory(group.categoryKey)}
            >
              {group.categoryLabel} ({group.items.length})
            </button>
          ))}
        </div>
      )}

      <CollapsibleSection
        id="ev-cat-alert_context"
        title="Alert context & event summary"
        countText={source ? pretty(source.source_type) : "normalized event"}
        summary={`${decision.alert_id || "Alert"} · ${totalEvidenceItems} evidence items`}
        defaultOpen={false}
        actions={
          onInspect && (
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() =>
                onInspect({
                  title: "Alert & context provenance",
                  subtitle: `Investigation ${decision.investigation_id}`,
                  value: {
                    normalized_event: source,
                    context_provenance:
                      decision.provenance?.context || decision.context?.provenance,
                  },
                })
              }
            >
              Open in expanded view
            </button>
          )
        }
      >
        <div className="context-pairs">
          <div>
            <span>Alert ID</span>
            <strong>{decision.alert_id || "Not supplied"}</strong>
          </div>
          <div>
            <span>Investigation ID</span>
            <strong>{decision.investigation_id}</strong>
          </div>
          <div>
            <span>Created</span>
            <strong>{formatTime(decision.created_at)}</strong>
          </div>
          <div>
            <span>Evidence items</span>
            <strong>{totalEvidenceItems}</strong>
          </div>
          {source && (
            <>
              <div>
                <span>Source type</span>
                <strong>{pretty(source.source_type)}</strong>
              </div>
              <div>
                <span>Source system</span>
                <strong>{source.source_system || "Not supplied"}</strong>
              </div>
              <div>
                <span>Event ID</span>
                <strong>{source.event_id || source.ingestion_id}</strong>
              </div>
            </>
          )}
        </div>
        <CollapsibleJsonBlock
          label="Context provenance metadata"
          title="Context provenance metadata"
          subtitle={`Investigation ${decision.investigation_id}`}
          value={decision.provenance?.context || decision.context?.provenance || {}}
          onInspect={onInspect}
        />
      </CollapsibleSection>

      {groupedEvidence.length > 0 ? (
        groupedEvidence.map((group) => (
          <CollapsibleSection
            key={group.categoryKey}
            id={`ev-cat-${group.categoryKey}`}
            title={group.categoryLabel}
            countText={`${group.items.length}`}
            summary={group.summary}
            open={Boolean(expandedCategories[group.categoryKey])}
            onToggle={(next) => toggleCategory(group.categoryKey, next)}
          >
            <div className="evidence-grid">
              {group.items.map(({ item, owner, isFailedOnly }) => (
                <EvidenceCard
                  key={`${group.categoryKey}-${item.evidence_id}`}
                  item={item}
                  owner={owner}
                  isFailedOnly={isFailedOnly}
                  onInspect={onInspect}
                />
              ))}
            </div>
          </CollapsibleSection>
        ))
      ) : (
        <Empty>No evidence items were returned for this decision.</Empty>
      )}

      {missing.length > 0 && (
        <CollapsibleSection
          id="ev-cat-missing"
          title="Information gaps"
          countText={`${missing.length}`}
          summary={missing.map((item) => describeSufficiencyGap(item).label).join(" · ")}
          defaultOpen={false}
        >
          <ul className="plain-list">
            {missing.map((item) => {
              const gap = describeSufficiencyGap(item);
              return (
                <li key={item}>
                  <span className="gap-mark">!</span>
                  <div>
                    <strong>{gap.label}:</strong> {gap.what}{" "}
                    <span className="muted">({item})</span>
                  </div>
                </li>
              );
            })}
          </ul>
        </CollapsibleSection>
      )}

      {(hasConflicts || limitations.length > 0) && (
        <CollapsibleSection
          id="ev-cat-conflicts"
          title="Conflicts & analytical limitations"
          countText={`${limitations.length} limitation${limitations.length === 1 ? "" : "s"}`}
          summary={
            hasConflicts
              ? "Active conflicts and limitations recorded"
              : `${limitations.length} limitation note${limitations.length === 1 ? "" : "s"}`
          }
          defaultOpen={false}
          actions={
            hasConflicts && onInspect ? (
              <button
                type="button"
                className="button button-secondary compact"
                onClick={() =>
                  onInspect({
                    title: "Structured conflict records",
                    subtitle: `Decision ${decision.decision_id}`,
                    value: conflicts,
                  })
                }
              >
                Open conflicts in expanded view
              </button>
            ) : null
          }
        >
          <div className="context-summary-grid">
            <div>
              <span className="mini-label">CONFLICTS</span>
              {hasConflicts ? (
                <div className="conflict-groups">
                  {Object.entries(conflicts).map(([name, items]) =>
                    Array.isArray(items) && items.length ? (
                      <CollapsibleJsonBlock
                        key={name}
                        label={`${pretty(name)} (${items.length})`}
                        title={`Conflicts: ${pretty(name)}`}
                        value={items}
                        onInspect={onInspect}
                      />
                    ) : null,
                  )}
                </div>
              ) : (
                <Empty>No conflicts were reported.</Empty>
              )}
            </div>
            <div>
              <span className="mini-label">LIMITATIONS</span>
              {limitations.length ? (
                <ul className="plain-list">
                  {limitations.map((item, index) => (
                    <li key={`${index}-${item}`}>
                      <span className="limitation-mark">·</span>
                      {item}
                    </li>
                  ))}
                </ul>
              ) : (
                <Empty>No limitations were reported.</Empty>
              )}
            </div>
          </div>
        </CollapsibleSection>
      )}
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
  const parentKeys = new Set(
    (parentAssessments || []).map((item) => assessmentKey(item.agent_id, item.finding_id)),
  );
  const reports = [
    ...Object.entries(decision.specialist_reports || {}),
    ["decision_intelligence", decision.decision_report],
  ].filter(([, report]) => Boolean(report));
  return (
    <details className="assessment-editor">
      <summary>
        Assess specialist findings <span>Optional · eligible assessments can inform future reliability</span>
      </summary>
      {correctionTarget && (
        <p className="field-help">
          This correction must replace the exact set of findings assessed by the selected event.
        </p>
      )}
      {!reports.some(([, report]) => report.findings?.length) ? (
        <Empty>No specialist findings are available to assess.</Empty>
      ) : (
        reports.map(([agentId, report]) =>
          report.findings?.length ? (
            <div className="assessment-agent" key={agentId}>
              <h4>{AGENT_LABELS[agentId] || agentId}</h4>
              {report.findings.map((finding) => {
                const key = assessmentKey(agentId, finding.finding_id);
                const state = assessments[key] || {};
                const hasParentAssessment = parentKeys.has(key);
                const lockedOut = Boolean(correctionTarget) && !hasParentAssessment;
                return (
                  <div className="assessment-row" key={key}>
                    <div className="assessment-finding">
                      <strong>{finding.statement}</strong>
                      <Badge value={finding.status} />
                    </div>
                    <div className="assessment-controls">
                      <label>
                        <span>Disposition</span>
                        <select
                          disabled={lockedOut}
                          value={state.disposition || "not_assessed"}
                          onChange={(event) =>
                            onChange(key, { ...state, disposition: event.target.value })
                          }
                        >
                          {DISPOSITIONS.map((item) => (
                            <option value={item} key={item}>
                              {pretty(item)}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        <span>Evaluation basis</span>
                        <select
                          disabled={lockedOut || !state.disposition || state.disposition === "not_assessed"}
                          value={state.evaluation_basis || "factual_accuracy"}
                          onChange={(event) =>
                            onChange(key, { ...state, evaluation_basis: event.target.value })
                          }
                        >
                          {EVALUATION_BASES.map((item) => (
                            <option value={item} key={item}>
                              {pretty(item)}
                            </option>
                          ))}
                        </select>
                      </label>
                    </div>
                    {!!finding.evidence_ids?.length && (
                      <div className="assessment-evidence">
                        <span className="mini-label">CITE FINDING EVIDENCE</span>
                        {finding.evidence_ids.map((id) => {
                          const item = report.evidence?.find((evidence) => evidence.evidence_id === id);
                          const selected = (state.evidence_ids || []).includes(id);
                          return (
                            <label className="evidence-check" key={id}>
                              <input
                                type="checkbox"
                                disabled={lockedOut || !state.disposition || state.disposition === "not_assessed"}
                                checked={selected}
                                onChange={(event) => {
                                  const next = new Set(state.evidence_ids || []);
                                  if (event.target.checked) next.add(id);
                                  else next.delete(id);
                                  onChange(key, { ...state, evidence_ids: [...next] });
                                }}
                              />
                              <span>{item?.source_name || id}</span>
                              <i>{pretty(item?.kind || "unknown")}</i>
                            </label>
                          );
                        })}
                      </div>
                    )}
                    {state.disposition && state.disposition !== "not_assessed" && (
                      <label className="assessment-rationale">
                        <span>Assessment rationale</span>
                        <input
                          disabled={lockedOut}
                          value={state.rationale || ""}
                          onChange={(event) =>
                            onChange(key, { ...state, rationale: event.target.value })
                          }
                          placeholder="Why is this finding upheld or overturned?"
                        />
                      </label>
                    )}
                  </div>
                );
              })}
            </div>
          ) : null,
        )
      )}
    </details>
  );
}

function ChallengesTab({ decision, onNavigateToReview, onInspect }) {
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
                    <span className="mini-label">WHAT IS STILL MISSING</span>
                    <ul className="plain-list">
                      {sufficiency.overall.missingRequirements.map((req) => {
                        const gap = describeSufficiencyGap(req);
                        return (
                          <li key={req}>
                            <span className="gap-mark">!</span>
                            <span>
                              <strong>{gap.label}:</strong> {gap.what}
                            </span>
                          </li>
                        );
                      })}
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
                          {dim.rationale || describeSufficiencyGap(dimKey).what}
                        </p>
                        <div className="challenge-meta-row">
                          <span>Sources: {dim.independentSourceCount}</span>
                          <span>Evidence refs: {dim.supportingEvidenceIds.length}</span>
                        </div>
                        {dim.missingRequirements.length > 0 && (
                          <div className="subline">
                            Missing:{" "}
                            {dim.missingRequirements
                              .map((r) => describeSufficiencyGap(r).label)
                              .join(", ")}
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              </div>
            )}

            {sufficiency.claims.length > 0 && (
              <CollapsibleSection
                id="claim-sufficiency-section"
                title="Claim-level sufficiency breakdown"
                countText={`${sufficiency.claims.length}`}
                summary={`${sufficiency.claims.filter((c) => c.status === "sufficient").length} sufficient of ${sufficiency.claims.length} evaluated claims`}
                defaultOpen={sufficiency.claims.length <= 4}
              >
                <div className="table-scroll">
                  <table className="investigation-table">
                    <thead>
                      <tr>
                        <th>CLAIM / TARGET</th>
                        <th>STATUS</th>
                        <th>SOURCES</th>
                        <th>EXPLANATION &amp; GAPS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sufficiency.claims.map((claim, idx) => (
                        <tr key={`${claim.targetId || claim.targetScope}-${idx}`}>
                          <td>
                            <strong>{pretty(claim.targetScope)}</strong>
                            <span className="subline id-text">{claim.targetId || "claim"}</span>
                          </td>
                          <td>
                            <Badge value={claim.status} />
                          </td>
                          <td>{claim.independentSourceCount}</td>
                          <td>
                            <span>{claim.rationale || "No rationale provided."}</span>
                            {claim.missingRequirements.length > 0 && (
                              <span className="subline">
                                Missing:{" "}
                                {claim.missingRequirements
                                  .map((r) => describeSufficiencyGap(r).label)
                                  .join(", ")}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CollapsibleSection>
            )}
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
              Address in analyst review
            </button>
          )}
        </div>

        {visibleChallenges.length > 0 ? (
          <div className="challenge-list">
            {visibleChallenges.map((challenge) => {
              const display = formatChallengeDisplayState(challenge);
              const classified = classifyEvidenceForChallenge(decision, challenge);
              const guidance = describeChallengeGuidance(
                challenge,
                classified.eligibleMatchingCount,
              );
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
                    <div>
                      <div className="challenge-title-row">
                        <Badge value={challenge.materiality} />
                        <span className={`status-badge status-${display.tone}`}>
                          {display.label}
                        </span>
                        {display.isBlocking && (
                          <span className="status-badge status-danger">Blocks approve / modify</span>
                        )}
                      </div>
                      <h4 className="challenge-readable-title">{guidance.title}</h4>
                    </div>
                    <span className="muted">{guidance.categoryLabel}</span>
                  </div>

                  <div className="guidance-grid">
                    <div>
                      <span className="mini-label">WHAT IS MISSING / ASSUMED</span>
                      <p>{guidance.whatIsMissing}</p>
                    </div>
                    <div>
                      <span className="mini-label">WHY IT MATTERS</span>
                      <p>{guidance.whyItMatters}</p>
                    </div>
                    <div>
                      <span className="mini-label">EVIDENCE THAT CAN ADDRESS IT</span>
                      <p>{guidance.evidenceNeeded}</p>
                    </div>
                    <div>
                      <span className="mini-label">WHAT TO DO NEXT</span>
                      <p>{guidance.nextStep}</p>
                    </div>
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

                  <details className="provenance-details">
                    <summary>Technical identifiers &amp; traceability</summary>
                    <div className="traceability-meta">
                      <span>
                        Challenge ID: <code>{challenge.challengeId}</code>
                      </span>
                      <span>
                        Internal category: <code>{challenge.category}</code>
                      </span>
                      <span>
                        Target scope: <code>{challenge.targetScope}</code> · Target ID:{" "}
                        <code>{challenge.targetId || "n/a"}</code>
                      </span>
                      {challenge.affectedConclusion && (
                        <span>Affected conclusion: {challenge.affectedConclusion}</span>
                      )}
                      {challenge.supportingEvidenceIds.length > 0 && (
                        <span>
                          Original supporting refs:{" "}
                          <code>{challenge.supportingEvidenceIds.join(", ")}</code>
                        </span>
                      )}
                      {challenge.challengedFindingRefs.length > 0 && (
                        <span>
                          Challenged findings:{" "}
                          <code>{challenge.challengedFindingRefs.join(", ")}</code>
                        </span>
                      )}
                      {onInspect && (
                        <button
                          type="button"
                          className="button button-secondary compact"
                          onClick={() =>
                            onInspect({
                              title: guidance.title,
                              subtitle: `Challenge ${challenge.challengeId}`,
                              value: challenge,
                            })
                          }
                        >
                          Open in expanded view
                        </button>
                      )}
                    </div>
                  </details>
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
  decision,
  challenges,
  drafts,
  inlineEvidence,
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
          Acknowledge review or supply eligible evidence that directly addresses each challenge
        </span>
      </summary>
      <div className="challenge-editor-list" style={{ marginTop: 10 }}>
        {challenges.map((challenge) => {
          const display = formatChallengeDisplayState(challenge);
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
            category: challenge.missingContextCategories?.[0] &&
              ANALYST_EVIDENCE_CATEGORIES.includes(challenge.missingContextCategories[0])
              ? challenge.missingContextCategories[0]
              : "security_event_context",
            fieldPath: "",
            sourceId: `analyst:${analystId || "reviewer"}`,
            sourceName: "SOC Analyst Verification",
            value: "",
            relevance: "Analyst verification evidence directly addressing the challenge.",
          };

          return (
            <div className="challenge-editor-card" key={challenge.challengeId}>
              <div className="challenge-header">
                <div>
                  <div className="challenge-title-row">
                    <Badge value={challenge.materiality} />
                    <span className={`status-badge status-${display.tone}`}>
                      {display.label}
                    </span>
                    {display.isBlocking && (
                      <span className="status-badge status-danger">Blocks approve / modify</span>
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
                    <span>Resolution rationale</span>
                    <input
                      value={draft.rationale || ""}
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
                          Additional evidence must be collected. Choose <strong>Request More Evidence</strong> as your review action, or attach newly verified structured analyst evidence below. Do not try to use unrelated evidence to clear this blocker.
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
                                          disabled={!matchesChallengeRequirements}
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
                                            {matchesChallengeRequirements ? eligibilityReason : mismatchReason}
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
                                <span className="gap-mark">·</span>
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
                            <span>Telemetry category</span>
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
                            <span>Field path <small>Normalized telemetry path</small></span>
                            <input
                              value={inline.fieldPath}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  fieldPath: event.target.value,
                                })
                              }
                              placeholder="e.g. user.username, software.version, severity"
                            />
                          </label>
                          <label>
                            <span>Source reference ID <small>System or analyst ref</small></span>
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
                            <span>Source display name</span>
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
                            <span>Relevance explanation</span>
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
                            <span>Verified observation value (plain text or JSON object)</span>
                            <textarea
                              rows={2}
                              value={inline.value}
                              onChange={(event) =>
                                onChangeInlineEvidence(challenge.challengeId, {
                                  ...inline,
                                  value: event.target.value,
                                })
                              }
                              placeholder='e.g. {"username": "j.smith", "verified_by": "okta-audit"}'
                            />
                          </label>
                        </div>
                      )}
                    </>
                  )}

                  <label>
                    <span>Provenance notes <small>Optional audit reference</small></span>
                    <input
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
                  <span>Challenge ID: <code>{challenge.challengeId}</code></span>
                  <span>Scope: <code>{challenge.targetScope}</code> · Target: <code>{challenge.targetId || "n/a"}</code></span>
                </div>
              </details>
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
  const correctionParent = feedbackEvents.find(
    (item) => item.feedback_id === correctionTarget,
  );
  const parentAssessments = correctionParent?.finding_assessments || [];
  const decisionData = decision.decision_report?.metadata?.decision || {};
  const review = decision.review_status || {};
  const reviewState = String(review.status || "PENDING").toUpperCase();
  const isManager = ["review_manager", "admin"].includes(actor?.role);
  const isAssignedAnalyst = review.assigned_analyst_id === actor?.analyst_id;
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);
  const approvalBlockers = useMemo(() => getApprovalBlockers(decision), [decision]);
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
    if (approvalBlockers.blocked && reviewState === "IN_REVIEW") {
      setAction((current) =>
        current === "approve" || current === "modify" ? "request_more_evidence" : current,
      );
    }
  }, [decision.decision_id, approvalBlockers.blocked, reviewState]);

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

  async function runLifecycleAction(lifecycleFn) {
    setError("");
    setNotice("");
    setLifecycleBusy(true);
    try {
      await lifecycleFn();
      await onFeedbackSaved();
    } catch (actionError) {
      setError(formatApiErrorMessage(actionError));
    } finally {
      setLifecycleBusy(false);
    }
  }

  async function assignAnalyst() {
    if (!assignmentTarget) {
      setError("Select an analyst before assigning this review.");
      return;
    }
    await runLifecycleAction(() =>
      assignReview(decision.decision_id, assignmentTarget, makeKey()),
    );
  }

  async function claimAssignment() {
    await runLifecycleAction(() => claimReview(decision.decision_id, makeKey()));
  }

  async function startAssignedReview() {
    await runLifecycleAction(() => startReview(decision.decision_id, makeKey()));
  }

  async function submit(event) {
    event.preventDefault();
    if (submitting) return;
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
          setError(
            `The API did not provide an audit fingerprint for ${AGENT_LABELS[agentId] || agentId}.`,
          );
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
        `Cannot ${action} while ${remainingBlockers.length} material challenge${
          remainingBlockers.length === 1 ? " remains" : "s remain"
        } unresolved. Resolve the blocking challenge(s) with eligible evidence above, or choose Request More Evidence / Reject.`,
      );
      return;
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

    setSubmitting(true);
    try {
      const submitFn = review.required ? submitReviewDecision : submitFeedback;
      const receipt = await submitFn(decision.decision_id, feedback);
      await onFeedbackSaved();
      setNotice(
        receipt.duplicate
          ? "This review decision was already recorded; no duplicate update was applied."
          : `Review decision persisted (${pretty(action)})${
              receipt.updated_agents?.length
                ? ` · reliability projection updated for ${receipt.updated_agents
                    .map((id) => AGENT_LABELS[id] || id)
                    .join(", ")}`
                : ""
            }.`,
      );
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

  const showReopenedNotice =
    approvalBlockers.reopenedChallengeIds.length > 0 && reviewState !== "RESOLVED";

  return (
    <div className="review-layout">
      <Panel title="Review status" eyebrow="HUMAN-IN-THE-LOOP">
        <div className="review-state-card">
          <div className={`review-state-icon review-${reviewState.toLowerCase()}`}>
            {reviewState === "RESOLVED"
              ? "✓"
              : reviewState === "MORE_EVIDENCE_REQUESTED"
                ? "…"
                : "!"}
          </div>
          <div>
            <Badge value={reviewState} />
            <p>
              {describeReviewStatus(reviewState)}
              {review.required
                ? " · Analyst review is required for this investigation."
                : " · No mandatory review trigger was raised."}
            </p>
          </div>
        </div>

        {reviewState === "MORE_EVIDENCE_REQUESTED" && (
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
                      <span className="gap-mark">·</span>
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
            <strong>Review reopened:</strong> A superseding feedback correction reopened{" "}
            {approvalBlockers.reopenedChallengeIds.length} material challenge
            {approvalBlockers.reopenedChallengeIds.length === 1 ? "" : "s"}, so this investigation returned to the active queue and approval is blocked again until resolved with eligible evidence.
          </div>
        )}

        {approvalBlockers.blocked && reviewState !== "MORE_EVIDENCE_REQUESTED" && (
          <div className="blocker-banner" role="status">
            <strong>Approval &amp; modification blocked:</strong>{" "}
            {approvalBlockers.blockingChallengeIds.length} unresolved material challenge
            {approvalBlockers.blockingChallengeIds.length === 1 ? "" : "s"} must be addressed with eligible evidence (or choose <em>Request More Evidence</em> / <em>Reject</em>). Acknowledging a material challenge records your review without clearing this block.
            <details className="provenance-details" style={{ marginTop: 6 }}>
              <summary>Blocking challenge summary &amp; IDs</summary>
              <ul className="plain-list" style={{ marginTop: 4 }}>
                {approvalBlockers.blockingChallenges.map((ch) => (
                  <li key={ch.challengeId}>
                    <span className="gap-mark">·</span>
                    <span>
                      <strong>{describeChallengeGuidance(ch).title}</strong> ·{" "}
                      {formatChallengeDisplayState(ch).label} (<code>{ch.challengeId}</code>)
                    </span>
                  </li>
                ))}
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
            <strong>{formatTime(review.assigned_at)}</strong>
          </div>
          <div>
            <span>Review started</span>
            <strong>{formatTime(review.review_started_at)}</strong>
          </div>
          <div>
            <span>Due</span>
            <strong>{formatTime(review.due_at)}</strong>
          </div>
          <div>
            <span>Resolved</span>
            <strong>{formatTime(review.resolved_at)}</strong>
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
        {isManager && review.required && reviewState !== "RESOLVED" && (
          <div className="assignment-controls">
            <label>
              <span>
                {reviewState === "MORE_EVIDENCE_REQUESTED"
                  ? "Reassign review after collecting additional evidence"
                  : "Assign or reassign analyst"}
              </span>
              <select
                value={assignmentTarget}
                onChange={(event) => setAssignmentTarget(event.target.value)}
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
              disabled={lifecycleBusy || !assignmentTarget}
              onClick={assignAnalyst}
            >
              {review.assigned_analyst_id ? "Reassign review" : "Assign review"}
            </button>
          </div>
        )}
        {review.required &&
          ["reviewer", "review_manager", "admin"].includes(actor?.role) &&
          ["PENDING", "EXPIRED"].includes(reviewState) &&
          !review.assigned_analyst_id && (
            <button
              type="button"
              className="button button-secondary lifecycle-action"
              disabled={lifecycleBusy}
              onClick={claimAssignment}
            >
              {lifecycleBusy ? "Claiming…" : "Claim review"}
            </button>
          )}
        {review.required && isAssignedAnalyst && reviewState === "ASSIGNED" && (
          <button
            type="button"
            className="button button-primary lifecycle-action"
            disabled={lifecycleBusy}
            onClick={startAssignedReview}
          >
            {lifecycleBusy ? "Starting…" : "Start review"}
          </button>
        )}
        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}
      </Panel>

      <Panel title="Submit review decision" eyebrow="AUDITABLE REVIEW">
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
                  value={action}
                  onChange={(event) => {
                    setAction(event.target.value);
                    setIdempotencyKey(makeKey());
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
            {(action === "approve" || action === "modify") && (
              <label>
                <span>{action === "approve" ? "Selected action" : "Modified action"}</span>
                <input
                  value={selectedAction}
                  onChange={(event) => {
                    setSelectedAction(event.target.value);
                    setIdempotencyKey(makeKey());
                  }}
                  required
                  placeholder="Describe the action selected by the analyst"
                />
              </label>
            )}
            <label>
              <span>Decision rationale</span>
              <textarea
                value={rationale}
                onChange={(event) => {
                  setRationale(event.target.value);
                  setIdempotencyKey(makeKey());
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
                  value={requestedEvidence}
                  onChange={(event) => {
                    setRequestedEvidence(event.target.value);
                    setIdempotencyKey(makeKey());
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
                value={correctionTarget}
                onChange={(event) => {
                  setCorrectionTarget(event.target.value);
                  setIdempotencyKey(makeKey());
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
              onChangeDraft={updateChallengeDraft}
              onChangeInlineEvidence={updateInlineEvidence}
            />
            <AssessmentEditor
              decision={decision}
              correctionTarget={correctionTarget}
              parentAssessments={parentAssessments}
              assessments={assessments}
              onChange={updateAssessment}
            />
            <p className="audit-note">
              Feedback is validated against this persisted decision and its exact evidence snapshot. Only eligible, evidence-supported finding assessments can affect future reliability.
            </p>
            {error && (
              <div className="inline-error" role="alert">
                {error}
              </div>
            )}
            <button
              className="button button-primary submit-feedback"
              type="submit"
              disabled={submitting}
            >
              {submitting
                ? "Recording decision…"
                : correctionParent
                  ? `Submit correction · revision ${(correctionParent.revision || 0) + 1}`
                  : review.required
                    ? `Submit ${pretty(action)}`
                    : "Submit optional feedback"}
            </button>
          </form>
        ) : (
          <div className="review-action-gate">
            {!review.required
              ? "No mandatory review action is available for this role."
              : reviewState === "RESOLVED"
                ? "Review completed and resolved. All audit history remains preserved below."
                : reviewState === "MORE_EVIDENCE_REQUESTED"
                  ? "More evidence requested — this review was already submitted and is currently awaiting additional evidence."
                  : reviewState === "IN_REVIEW"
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
                <span className="timeline-dot" />
                <div className="feedback-event-card">
                  <div className="feedback-event-top">
                    <div className="challenge-title-row">
                      <Badge value={item.event} />
                      <strong>{describeLifecycleEvent(item)}</strong>
                    </div>
                    <span>{formatTime(item.created_at)}</span>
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
                <span className="timeline-dot" />
                <div className="feedback-event-card">
                  <div className="feedback-event-top">
                    <div className="challenge-title-row">
                      <Badge value={item.action} />
                      <strong>
                        {item.superseded_by_feedback_id ? "Superseded revision" : "Effective feedback"} · rev {item.revision || 0}
                      </strong>
                    </div>
                    <span>{formatTime(item.recorded_at)}</span>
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

function DecisionDetails({
  decision,
  reliability,
  reliabilityError,
  actor,
  analysts,
  openReview,
  onFeedbackSaved,
  onInspect,
}) {
  const [activeTab, setActiveTab] = useState(() =>
    openReview ? "review" : resolveDetailTab("reports"),
  );
  const topDecision = decision.decision_report?.metadata?.decision || {};
  const recommendation = decision.recommended_action || {};
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);

  useEffect(() => {
    if (openReview) {
      setActiveTab("review");
      persistDetailTab("review");
    }
  }, [decision.decision_id, openReview]);

  function selectTab(tabId) {
    setActiveTab(tabId);
    persistDetailTab(tabId);
  }

  const tabContent = useMemo(() => {
    if (activeTab === "reports") {
      return <ReportsTab key={decision.decision_id} decision={decision} onInspect={onInspect} />;
    }
    if (activeTab === "challenges") {
      return (
        <ChallengesTab
          key={decision.decision_id}
          decision={decision}
          onNavigateToReview={() => selectTab("review")}
          onInspect={onInspect}
        />
      );
    }
    if (activeTab === "trust") {
      return (
        <TrustTab
          decision={decision}
          reliability={reliability}
          reliabilityError={reliabilityError}
          onInspect={onInspect}
        />
      );
    }
    if (activeTab === "evidence") {
      return <EvidenceTab decision={decision} onInspect={onInspect} />;
    }
    return (
      <ReviewTab
        key={decision.decision_id}
        decision={decision}
        actor={actor}
        analysts={analysts}
        onFeedbackSaved={onFeedbackSaved}
      />
    );
  }, [activeTab, decision, reliability, reliabilityError, actor, analysts, onFeedbackSaved, onInspect]);

  return (
    <div className="decision-workspace">
      <div className="decision-summary">
        <div className="decision-summary-main">
          <div className="decision-symbol">◈</div>
          <div>
            <div className="eyebrow">
              {decision.alert_id || "ALERT"} <span className="heading-dot" /> {decision.decision_id}
            </div>
            <h3>{decision.investigation_id}</h3>
            <span className="muted">Created {formatTime(decision.created_at)}</span>
          </div>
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
        <div className="decision-summary-action">
          <span className="mini-label">RECOMMENDED ACTION</span>
          <strong>
            {recommendation.action ? pretty(recommendation.action) : "No action recommendation"}
          </strong>
          <span>
            {recommendation.rationale ||
              recommendation.description ||
              `Decision status: ${pretty(topDecision.decision_status || "not reported")}`}
          </span>
        </div>
      </div>
      <div className="detail-tabs" role="tablist" aria-label="Investigation details">
        {TABS.map(([id, label]) => (
          <button
            key={id}
            role="tab"
            aria-selected={activeTab === id}
            className={activeTab === id ? "active" : ""}
            onClick={() => selectTab(id)}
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
