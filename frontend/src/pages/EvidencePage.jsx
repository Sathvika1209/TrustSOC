import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { getDecision } from "../api.js";
import { normalizeDecisionPhase3 } from "../challenges.js";
import { buildInvestigationPath } from "../router.js";
import Badge from "../components/ui/Badge.jsx";
import { ArrowRightIcon, EvidenceIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States.jsx";

function collectEvidenceBuckets(decision) {
  if (!decision) {
    return { observed: [], inferred: [], retrieved_reference: [], analyst_supplied: [] };
  }
  const seen = new Set();
  const buckets = {
    observed: [],
    inferred: [],
    retrieved_reference: [],
    analyst_supplied: [],
  };
  const addItems = (items, owner) => {
    for (const item of Array.isArray(items) ? items : []) {
      if (!item || !item.evidence_id || seen.has(item.evidence_id)) continue;
      seen.add(item.evidence_id);
      const kind = String(item.kind || "observed").toLowerCase();
      const target = buckets[kind] || buckets.observed;
      target.push({ ...item, _owner: owner });
    }
  };
  addItems(decision.evidence?.context, "context");
  for (const [agentId, items] of Object.entries(decision.evidence?.specialists || {})) {
    addItems(items, agentId);
  }
  addItems(decision.evidence?.decision, "decision_intelligence");
  return buckets;
}

const BUCKET_META = [
  ["observed", "Observed Evidence", "Direct factual telemetry recorded from sensors and events."],
  ["analyst_supplied", "Analyst-Supplied Evidence", "Evidence submitted and verified by analysts during review."],
  ["inferred", "Inferred Evidence", "Derived hypotheses — excluded from factual corroboration consensus."],
  ["retrieved_reference", "Retrieved References", "ATT&CK/CVE background context — reference-only, never factual proof."],
];

export default function EvidencePage({ decisions, onInspect }) {
  const [selectedId, setSelectedId] = useState(decisions[0]?.decision_id || "");
  const [decision, setDecision] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [kindFilter, setKindFilter] = useState("all");

  useEffect(() => {
    if (!selectedId && decisions[0]?.decision_id) {
      setSelectedId(decisions[0].decision_id);
    }
  }, [decisions, selectedId]);

  useEffect(() => {
    if (!selectedId) {
      setDecision(null);
      return undefined;
    }
    let active = true;
    setLoading(true);
    setError("");
    getDecision(selectedId)
      .then((data) => {
        if (active) setDecision(data);
      })
      .catch((err) => {
        if (active) {
          setDecision(null);
          setError(err instanceof Error ? err.message : "Could not load evidence for this investigation.");
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedId]);

  const buckets = useMemo(() => collectEvidenceBuckets(decision), [decision]);
  const phase3 = useMemo(() => (decision ? normalizeDecisionPhase3(decision) : null), [decision]);
  const overallSufficiency = phase3?.evidenceSufficiency?.overall?.status || "unassessed";
  const visibleBuckets = kindFilter === "all"
    ? BUCKET_META
    : BUCKET_META.filter(([key]) => key === kindFilter);

  return (
    <>
      <PageHeader
        eyebrow="Provenance & Sufficiency"
        title="Evidence & Context"
        description="Inspect observed, inferred, retrieved-reference, and analyst-supplied evidence for any loaded investigation."
        actions={
          selectedId && (
            <Link
              className="button button-secondary compact"
              to={buildInvestigationPath(selectedId)}
            >
              <span>Open investigation</span>
              <ArrowRightIcon size={13} />
            </Link>
          )
        }
      />

      <div className="notice-strip tone-info">
        Evidence is loaded directly from persisted investigation decisions via <code>GET /decisions/:id</code>. A cross-investigation global evidence search endpoint is not yet implemented.
      </div>

      {decisions.length === 0 ? (
        <section className="surface-panel">
          <EmptyState
            icon={<EvidenceIcon size={18} />}
            title="No investigations available"
            description="Submit an alert first to inspect evidence provenance and sufficiency."
          />
        </section>
      ) : (
        <>
          <section className="surface-panel">
            <div className="surface-panel-body evidence-picker-bar">
              <label className="mini-label" htmlFor="evidence-investigation-select" style={{ margin: 0 }}>
                Investigation
              </label>
              <select
                id="evidence-investigation-select"
                className="mono"
                value={selectedId}
                onChange={(e) => setSelectedId(e.target.value)}
              >
                {decisions.map((item) => (
                  <option key={item.decision_id} value={item.decision_id}>
                    {item.investigation_id} · {item.decision_id.slice(0, 12)}
                  </option>
                ))}
              </select>

              <div className="filter-segmented" role="group" aria-label="Evidence kind filter">
                <button
                  type="button"
                  className={`filter-segment-btn${kindFilter === "all" ? " active" : ""}`}
                  onClick={() => setKindFilter("all")}
                >
                  All
                </button>
                {BUCKET_META.map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`filter-segment-btn${kindFilter === key ? " active" : ""}`}
                    onClick={() => setKindFilter(key)}
                  >
                    {label.split(" ")[0]} ({buckets[key].length})
                  </button>
                ))}
              </div>

              {decision && <Badge value={overallSufficiency} />}
            </div>
          </section>

          {error && <ErrorState title="Evidence unavailable" message={error} />}

          {loading ? (
            <section className="surface-panel">
              <LoadingState label="Loading evidence and provenance records…" />
            </section>
          ) : (
            visibleBuckets.map(([key, title, subtitle]) => {
              const items = buckets[key];
              return (
                <section className="surface-panel" key={key}>
                  <div className="surface-panel-header">
                    <div className="surface-panel-title-group">
                      <h2>
                        {title} <span className="subtle-count">{items.length}</span>
                      </h2>
                      <span className="subline">{subtitle}</span>
                    </div>
                  </div>
                  <div className="surface-panel-body">
                    {items.length === 0 ? (
                      <p className="muted" style={{ margin: 0 }}>
                        No {title.toLowerCase()} recorded for this investigation.
                      </p>
                    ) : (
                      <div className="evidence-bucket-list">
                        {items.map((item) => (
                          <article className="evidence-entry" key={item.evidence_id}>
                            <div className="evidence-entry-head">
                              <strong className="id-text">{item.evidence_id}</strong>
                              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                <Badge value={item.kind || key} />
                                {item.provenance?.category && (
                                  <Badge value="info" label={item.provenance.category} />
                                )}
                                <button
                                  type="button"
                                  className="button button-secondary compact"
                                  onClick={() =>
                                    onInspect({
                                      title: `Evidence · ${item.evidence_id}`,
                                      subtitle: `${item._owner} · ${item.kind || key}`,
                                      value: item,
                                    })
                                  }
                                >
                                  Inspect JSON
                                </button>
                              </div>
                            </div>
                            <span className="subline">
                              Source: <code className="id-text">{item.source_id || "unattributed"}</code> · Owner: <span>{item._owner.replaceAll("_", " ")}</span>
                            </span>
                            {item.provenance?.field_path && (
                              <span className="subline">
                                Field path: <code className="id-text">{item.provenance.field_path}</code>
                              </span>
                            )}
                            <pre className="mono">
                              {typeof item.value === "string"
                                ? item.value
                                : JSON.stringify(item.value, null, 2)}
                            </pre>
                          </article>
                        ))}
                      </div>
                    )}
                  </div>
                </section>
              );
            })
          )}
        </>
      )}
    </>
  );
}
