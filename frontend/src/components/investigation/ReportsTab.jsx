import { useEffect, useMemo, useState } from "react";
import { describeSufficiencyGap } from "../../challenges.js";
import Badge from "../ui/Badge.jsx";
import { AGENT_LABELS, pretty } from "./investigationHelpers.js";
import { Empty, FindingCard } from "./SharedParts.jsx";

export default function ReportsTab({ decision, onInspect }) {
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
            aria-pressed={activeAgent === id}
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
              <strong className="tabular">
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
            <span className="recommendation-mark" aria-hidden="true">↗</span>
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
          <span className="muted tabular">{activeReport.findings?.length || 0} recorded</span>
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
