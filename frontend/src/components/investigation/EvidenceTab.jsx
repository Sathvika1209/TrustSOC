import { useMemo, useState } from "react";
import { describeSufficiencyGap, groupEvidenceByCategory } from "../../challenges.js";
import { CollapsibleJsonBlock, CollapsibleSection } from "../InspectableContent.jsx";
import {
  EVIDENCE_KIND_META,
  filterEvidenceGroups,
  formatInvestigationTime,
  pretty,
} from "./investigationHelpers.js";
import { Empty, EvidenceCard } from "./SharedParts.jsx";

const KIND_FILTERS = [
  ["all", "All kinds"],
  ["observed", `${EVIDENCE_KIND_META.observed.symbol} Observed`],
  ["analyst_supplied", `${EVIDENCE_KIND_META.analyst_supplied.symbol} Analyst-supplied`],
  ["inferred", `${EVIDENCE_KIND_META.inferred.symbol} Inferred`],
  ["retrieved_reference", `${EVIDENCE_KIND_META.retrieved_reference.symbol} Retrieved ref`],
];

export default function EvidenceTab({ decision, onInspect }) {
  const groupedEvidence = useMemo(() => groupEvidenceByCategory(decision), [decision]);
  const [expandedCategories, setExpandedCategories] = useState(() => {
    const initial = {};
    if (groupedEvidence[0]?.categoryKey) {
      initial[groupedEvidence[0].categoryKey] = true;
    }
    return initial;
  });
  const [kindFilter, setKindFilter] = useState("all");
  const [query, setQuery] = useState("");

  const filteredGroups = useMemo(
    () => filterEvidenceGroups(groupedEvidence, { kindFilter, query }),
    [groupedEvidence, kindFilter, query],
  );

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
  const visibleEvidenceItems = filteredGroups.reduce(
    (count, group) => count + group.items.length,
    0,
  );

  function toggleCategory(key, forceState) {
    setExpandedCategories((current) => ({
      ...current,
      [key]: typeof forceState === "boolean" ? forceState : !current[key],
    }));
  }

  function setAllCategories(openState) {
    const next = {};
    for (const group of filteredGroups) {
      next[group.categoryKey] = openState;
    }
    setExpandedCategories(next);
  }

  function jumpToCategory(key) {
    toggleCategory(key, true);
    const el = globalThis?.document?.getElementById(`ev-cat-${key}`);
    el?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
  }

  const isFiltered = kindFilter !== "all" || Boolean(query.trim());

  return (
    <div className="evidence-layout">
      <div className="provenance-legend" role="note" aria-label="Evidence provenance trust tiers">
        <div className="provenance-legend-item">
          <span className="evidence-kind kind-observed">
            <span aria-hidden="true">{EVIDENCE_KIND_META.observed.symbol}</span> Observed
          </span>
          <span className="evidence-kind kind-analyst_supplied">
            <span aria-hidden="true">{EVIDENCE_KIND_META.analyst_supplied.symbol}</span> Analyst-supplied
          </span>
          <span className="muted">Eligible factual evidence</span>
        </div>
        <div className="provenance-legend-item">
          <span className="evidence-kind kind-inferred">
            <span aria-hidden="true">{EVIDENCE_KIND_META.inferred.symbol}</span> Inferred
          </span>
          <span className="evidence-kind kind-retrieved_reference">
            <span aria-hidden="true">{EVIDENCE_KIND_META.retrieved_reference.symbol}</span> Retrieved ref
          </span>
          <span className="muted">Non-factual context only (never corroborates or resolves)</span>
        </div>
      </div>

      {groupedEvidence.length > 0 && (
        <div className="evidence-toolbar">
          <div className="filter-row" role="group" aria-label="Filter evidence by provenance kind">
            {KIND_FILTERS.map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`filter-pill ${kindFilter === key ? "active" : ""}`}
                aria-pressed={kindFilter === key}
                onClick={() => setKindFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="evidence-toolbar-right">
            <label className="search-box" aria-label="Search evidence items">
              <span aria-hidden="true">⌕</span>
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Filter by ID, field path, source…"
              />
            </label>
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() => setAllCategories(true)}
            >
              Expand all
            </button>
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() => setAllCategories(false)}
            >
              Collapse all
            </button>
          </div>
        </div>
      )}

      {filteredGroups.length > 0 && (
        <div className="category-jump-bar" aria-label="Evidence category shortcuts">
          <span className="mini-label" style={{ margin: 0 }}>
            {isFiltered
              ? `SHOWING ${visibleEvidenceItems} OF ${totalEvidenceItems} ITEMS:`
              : `EVIDENCE CATEGORIES (${totalEvidenceItems}):`}
          </span>
          {filteredGroups.map((group) => (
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
            <strong className="id-text">{decision.alert_id || "Not supplied"}</strong>
          </div>
          <div>
            <span>Investigation ID</span>
            <strong className="id-text">{decision.investigation_id}</strong>
          </div>
          <div>
            <span>Created</span>
            <strong className="tabular">{formatInvestigationTime(decision.created_at)}</strong>
          </div>
          <div>
            <span>Evidence items</span>
            <strong className="tabular">{totalEvidenceItems}</strong>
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
                <strong className="id-text">{source.event_id || source.ingestion_id}</strong>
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

      {filteredGroups.length > 0 ? (
        filteredGroups.map((group) => (
          <CollapsibleSection
            key={group.categoryKey}
            id={`ev-cat-${group.categoryKey}`}
            title={group.categoryLabel}
            countText={`${group.items.length}`}
            summary={group.summary}
            open={isFiltered || Boolean(expandedCategories[group.categoryKey])}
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
      ) : groupedEvidence.length > 0 ? (
        <Empty>
          No evidence items match the current filter.{" "}
          <button
            type="button"
            className="button button-secondary compact"
            style={{ marginLeft: 8 }}
            onClick={() => {
              setKindFilter("all");
              setQuery("");
            }}
          >
            Clear filter
          </button>
        </Empty>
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
                  <span className="gap-mark" aria-hidden="true">!</span>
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
                      <span className="limitation-mark" aria-hidden="true">·</span>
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
