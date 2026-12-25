import Badge from "../ui/Badge.jsx";
import {
  AGENT_LABELS,
  DISPOSITIONS,
  EVALUATION_BASES,
  assessmentKey,
  countActiveAssessments,
  pretty,
} from "./investigationHelpers.js";
import { Empty } from "./SharedParts.jsx";

export default function AssessmentEditor({
  decision,
  correctionTarget,
  parentAssessments,
  assessments,
  onChange,
  disabled = false,
}) {
  const parentKeys = new Set(
    (parentAssessments || []).map((item) => assessmentKey(item.agent_id, item.finding_id)),
  );
  const reports = [
    ...Object.entries(decision.specialist_reports || {}),
    ["decision_intelligence", decision.decision_report],
  ].filter(([, report]) => Boolean(report));
  const activeCount = countActiveAssessments(assessments);

  return (
    <details className="assessment-editor">
      <summary>
        Assess specialist findings{" "}
        <span>
          {activeCount > 0
            ? `${activeCount} pending assessment${activeCount === 1 ? "" : "s"} · `
            : ""}
          Optional · eligible assessments can inform future reliability
        </span>
      </summary>
      {correctionTarget && (
        <p className="field-help">
          This correction must replace the exact set of findings assessed by the selected event. Unassessed findings from the parent event are locked.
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
                const lockedOut = disabled || (Boolean(correctionTarget) && !hasParentAssessment);
                return (
                  <div className="assessment-row" key={key}>
                    <div className="assessment-finding">
                      <strong>{finding.statement}</strong>
                      <Badge value={finding.status} />
                    </div>
                    {Boolean(correctionTarget) && !hasParentAssessment && (
                      <div className="field-help" style={{ marginTop: 0 }}>
                        Locked: this finding was not assessed in the selected parent feedback event.
                      </div>
                    )}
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
