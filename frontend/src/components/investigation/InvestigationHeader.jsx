import Badge from "../ui/Badge.jsx";
import { formatInvestigationTime, pretty } from "./investigationHelpers.js";

export default function InvestigationHeader({ decision, phase3 }) {
  const topDecision = decision.decision_report?.metadata?.decision || {};
  const recommendation = decision.recommended_action || {};

  return (
    <div className="decision-summary">
      <div className="decision-summary-main">
        <div className="decision-symbol" aria-hidden="true">◈</div>
        <div>
          <div className="eyebrow">
            {decision.alert_id || "ALERT"} <span className="heading-dot" /> {decision.decision_id}
          </div>
          <h3>{decision.investigation_id}</h3>
          <span className="muted">Created {formatInvestigationTime(decision.created_at)}</span>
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
            <span aria-hidden="true">!</span>{" "}
            {phase3.blockingChallengeIds.length} blocking challenge
            {phase3.blockingChallengeIds.length === 1 ? "" : "s"}
          </span>
        )}
        {phase3.reopenedChallengeIds.length > 0 && (
          <span className="status-badge status-warn">
            <span aria-hidden="true">↻</span>{" "}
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
  );
}
