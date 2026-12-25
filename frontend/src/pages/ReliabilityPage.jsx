import Badge from "../components/ui/Badge.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import { ErrorState, LoadingState } from "../components/ui/States.jsx";

const SPECIALISTS = [
  ["threat_intelligence", "Threat Intelligence"],
  ["context_analysis", "Context Analysis"],
  ["risk_assessment", "Risk Assessment"],
];

export default function ReliabilityPage({
  initialLoaded,
  refreshing,
  reliability,
  reliabilityError,
  agentMetrics,
  loadedDecisionCount,
  onRefresh,
}) {
  return (
    <>
      <PageHeader
        eyebrow="Bounded Operational Index"
        title="Agent Reliability"
        description="Specialist reliability profiles derived strictly from eligible upheld or overturned analyst feedback."
      />

      <div className="notice-strip tone-info">
        Reliability scores are a bounded operational index (range 20–80, neutral 50, minimum 5 eligible events), not calibrated model accuracy or probability estimates.
      </div>

      {reliabilityError && (
        <ErrorState
          title="Could not load reliability profiles"
          message={reliabilityError}
          onRetry={onRefresh}
        />
      )}

      {!initialLoaded && refreshing ? (
        <section className="surface-panel">
          <LoadingState label="Loading reliability profiles…" />
        </section>
      ) : (
        <section className="profile-grid" aria-label="Specialist reliability profiles">
          {SPECIALISTS.map(([agentId, label]) => {
            const profile = reliability?.[agentId] || {};
            const tier = profile.tier || "unrated";
            const indexValue =
              typeof profile.reliability_index === "number"
                ? profile.reliability_index.toFixed(1)
                : "Unrated";
            const sampleCount = profile.sample_count ?? 0;
            return (
              <article className="profile-card" key={agentId}>
                <div className="profile-card-head">
                  <div>
                    <span className="eyebrow">{agentId.replaceAll("_", " ")}</span>
                    <h2 style={{ marginTop: 4 }}>{label}</h2>
                  </div>
                  <Badge value={tier} />
                </div>
                <div className="profile-metric">{indexValue}</div>
                <p className="type-body" style={{ margin: 0 }}>
                  {profile.basis || "No eligible analyst feedback recorded yet."}
                </p>
                <div className="profile-meta-row tabular">
                  <span>Eligible events: <strong>{sampleCount}</strong></span>
                  <span>Policy: <code className="id-text">{profile.profile_version || "bounded-index-v1"}</code></span>
                </div>
              </article>
            );
          })}
        </section>
      )}

      <section className="surface-panel">
        <div className="surface-panel-header">
          <div className="surface-panel-title-group">
            <span className="eyebrow">Execution Telemetry</span>
            <h2>Agent completion across loaded investigations</h2>
          </div>
          <span className="subtle-count tabular">{loadedDecisionCount} loaded</span>
        </div>
        <div className="agent-health-list">
          {agentMetrics.map((metric) => (
            <div className="agent-health-row" key={metric.agentId}>
              <div className="agent-health-top">
                <strong>{metric.label}</strong>
                <span className="muted tabular">{metric.completionPercent}% completed</span>
              </div>
              <div className="agent-health-bar">
                <i
                  className={`tone-${metric.indicatorTone}`}
                  style={{ width: `${metric.completionPercent}%` }}
                />
              </div>
              <span className="subline">{metric.statusSummary}</span>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
