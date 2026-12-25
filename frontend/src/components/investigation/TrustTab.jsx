import Badge from "../ui/Badge.jsx";
import { CollapsibleJsonBlock } from "../InspectableContent.jsx";
import { AGENT_LABELS, barPercent, pretty } from "./investigationHelpers.js";
import { Empty } from "./SharedParts.jsx";

export default function TrustTab({ decision, reliability, reliabilityError, onInspect }) {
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
          <div className="inline-error" role="alert">{reliabilityError}</div>
        ) : (
          <div className="reliability-grid">
            {Object.entries(reliability || {}).map(([id, profile]) => (
              <article className="reliability-card" key={id}>
                <div className="reliability-card-top">
                  <span className="agent-orb" aria-hidden="true">
                    {(AGENT_LABELS[id] || id).slice(0, 1)}
                  </span>
                  <Badge value={profile.tier} />
                </div>
                <strong>{AGENT_LABELS[id] || id}</strong>
                <div className="reliability-score tabular">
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
            {!Object.keys(reliability || {}).length && (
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
          <span className="formula-icon" aria-hidden="true">ƒ</span>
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
                  <div className="weight-value tabular">
                    <strong>{item.weight ?? "—"}</strong>
                    <span>weight</span>
                  </div>
                </div>
                <div className="contribution-bars">
                  <span className="support-label">
                    Support <b>{item.weighted_support ?? 0}</b>
                  </span>
                  <span className="bar-track" aria-hidden="true">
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
                    <div className="balance-track" aria-hidden="true">
                      <i style={{ width: `${supportShare}%` }} />
                    </div>
                    <div className="balance-values tabular">
                      <span>
                        Support <b>{support}</b>
                      </span>
                      <span>
                        Refute <b>{refute}</b>
                      </span>
                    </div>
                  </div>
                  <div className="claim-score tabular">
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
        <div className="confidence-icon" aria-hidden="true">◎</div>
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
