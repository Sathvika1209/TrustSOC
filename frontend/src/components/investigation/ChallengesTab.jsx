import { useMemo, useState } from "react";
import {
  CHALLENGE_RESOLUTION_STATUSES,
  classifyEvidenceForChallenge,
  describeChallengeGuidance,
  describeSufficiencyGap,
  normalizeDecisionPhase3,
} from "../../challenges.js";
import Badge from "../ui/Badge.jsx";
import { CollapsibleSection } from "../InspectableContent.jsx";
import {
  formatInvestigationTime,
  getChallengeStateBadgeMeta,
  pretty,
} from "./investigationHelpers.js";
import { Empty, Panel } from "./SharedParts.jsx";

export default function ChallengesTab({
  decision,
  onNavigateToReview,
  onInspect,
}) {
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
                    <strong className="tabular">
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
                            <span className="gap-mark" aria-hidden="true">!</span>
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
                        <div className="challenge-meta-row tabular">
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
                          <td className="tabular">{claim.independentSourceCount}</td>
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
                aria-pressed={filter === key}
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
              onClick={() => onNavigateToReview("")}
            >
              Open analyst review
            </button>
          )}
        </div>

        {visibleChallenges.length > 0 ? (
          <div className="challenge-list">
            {visibleChallenges.map((challenge) => {
              const display = getChallengeStateBadgeMeta(challenge);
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
                          <span aria-hidden="true">{display.symbol}</span>{" "}
                          {display.label}
                        </span>
                        {display.isBlocking && (
                          <span className="status-badge status-danger">
                            <span aria-hidden="true">■</span> Blocks approve / modify
                          </span>
                        )}
                      </div>
                      <h4 className="challenge-readable-title">{guidance.title}</h4>
                    </div>
                    <div className="challenge-header-actions">
                      <span className="muted">{guidance.categoryLabel}</span>
                      {onNavigateToReview &&
                        challenge.status !== CHALLENGE_RESOLUTION_STATUSES.RESOLVED && (
                          <button
                            type="button"
                            className="button button-secondary compact"
                            onClick={() => onNavigateToReview(challenge.challengeId)}
                          >
                            Address in review →
                          </button>
                        )}
                    </div>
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
                      <p>
                        {guidance.evidenceNeeded}{" "}
                        <span className="muted tabular">
                          ({classified.eligibleMatchingCount} matching item
                          {classified.eligibleMatchingCount === 1 ? "" : "s"} currently loaded)
                        </span>
                      </p>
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
                      <strong>
                        <span aria-hidden="true">{display.symbol}</span> {display.label}
                      </strong>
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
                              <td className="timestamp-cell">{formatInvestigationTime(entry.recorded_at)}</td>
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
