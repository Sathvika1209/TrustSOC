import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { normalizeDecisionPhase3 } from "../challenges.js";
import { buildInvestigationPath } from "../router.js";
import Badge from "../components/ui/Badge.jsx";
import { PlusIcon, SearchIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import PaginationBar from "../components/ui/PaginationBar.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States.jsx";

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function InvestigationsPage({
  initialLoaded,
  refreshing,
  decisions,
  total,
  overviewError,
  agentMetrics,
  loadingMoreDecisions,
  onLoadMoreDecisions,
  onOpenNewAlert,
  onRefresh,
}) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  const visibleDecisions = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return decisions.filter((item) => {
      if (statusFilter !== "all" && String(item.decision_status || "").toLowerCase() !== statusFilter) {
        return false;
      }
      if (!normalized) return true;
      return [item.investigation_id, item.alert_id, item.decision_id, item.review_status]
        .some((value) => String(value || "").toLowerCase().includes(normalized));
    });
  }, [decisions, query, statusFilter]);

  const statusOptions = useMemo(() => {
    const values = new Set(
      decisions.map((d) => String(d.decision_status || "").toLowerCase()).filter(Boolean),
    );
    return ["all", ...Array.from(values).sort()];
  }, [decisions]);

  return (
    <>
      <PageHeader
        eyebrow="Investigation Records"
        title="Investigations"
        description="Persisted four-agent alert investigations scoped to your active organization."
        meta={<span className="subtle-count tabular">{total} total records</span>}
        actions={
          <button type="button" className="button button-primary compact" onClick={onOpenNewAlert}>
            <PlusIcon size={14} />
            <span>New investigation</span>
          </button>
        }
      />

      {decisions.length < total && (
        <div className="notice-strip tone-info">
          Showing {decisions.length} of {total} persisted investigations. Search and status filters apply to currently loaded records until server-side filtering is added.
        </div>
      )}

      {overviewError && (
        <ErrorState title="Could not load investigations" message={overviewError} onRetry={onRefresh} />
      )}

      <section className="surface-panel">
        <div className="table-toolbar">
          <label className="search-input-wrap">
            <SearchIcon size={14} />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Filter loaded by ID, alert, or review state…"
              aria-label="Filter loaded investigations"
            />
          </label>
          <label className="admin-inline-select">
            <span className="muted">Decision</span>
            <select
              aria-label="Filter by decision status"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
            >
              {statusOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt === "all" ? "All statuses" : opt.replaceAll("_", " ")}
                </option>
              ))}
            </select>
          </label>
        </div>

        {!initialLoaded && refreshing ? (
          <LoadingState label="Loading persisted investigations…" />
        ) : decisions.length === 0 ? (
          <EmptyState
            icon={<SearchIcon size={18} />}
            title="No investigations yet"
            description="Submit an alert to execute the four-agent workflow and persist the first decision."
            action={
              <button type="button" className="button button-primary compact" onClick={onOpenNewAlert}>
                Start an investigation
              </button>
            }
          />
        ) : visibleDecisions.length === 0 ? (
          <EmptyState
            compact
            icon={<SearchIcon size={16} />}
            title="No matching loaded investigations"
            description={`No loaded investigation matches "${query || statusFilter}". Load more records or clear filters.`}
          />
        ) : (
          <div className="table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Investigation / Alert</th>
                  <th>Decision</th>
                  <th>Sufficiency &amp; Challenges</th>
                  <th>Review</th>
                  <th>Agent Activity</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {visibleDecisions.map((item) => {
                  const phase3 = normalizeDecisionPhase3(item);
                  const overallStatus = phase3.evidenceSufficiency?.overall?.status;
                  return (
                    <tr
                      key={item.decision_id}
                      className="clickable-row"
                      tabIndex={0}
                      onClick={() => navigate(buildInvestigationPath(item.decision_id))}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          navigate(buildInvestigationPath(item.decision_id));
                        }
                      }}
                    >
                      <td>
                        <strong className="id-text">{item.investigation_id || "Investigation"}</strong>
                        <span className="subline mono">{item.alert_id || item.decision_id}</span>
                      </td>
                      <td>
                        <Badge value={item.decision_status} />
                      </td>
                      <td>
                        {overallStatus ? (
                          <Badge value={overallStatus} />
                        ) : (
                          <span className="muted">Legacy record</span>
                        )}
                        {phase3.counts.total > 0 && (
                          <span className="subline tabular">
                            {phase3.blockingChallengeIds.length > 0
                              ? `${phase3.blockingChallengeIds.length} blocking · ${phase3.counts.total} total`
                              : `${phase3.counts.total} challenge${phase3.counts.total === 1 ? "" : "s"}`}
                            {phase3.reopenedChallengeIds.length > 0
                              ? ` · ${phase3.reopenedChallengeIds.length} reopened`
                              : ""}
                          </span>
                        )}
                      </td>
                      <td>
                        <Badge value={item.review_status} />
                        {phase3.reopenedChallengeIds.length > 0 &&
                          String(item.review_status || "").toUpperCase() !== "RESOLVED" && (
                            <span className="overdue-mark">Reopened</span>
                          )}
                      </td>
                      <td>
                        <div
                          className="agent-dots"
                          title={agentMetrics
                            .map((m) => `${m.label}: ${item.agent_activity?.[m.agentId] || "not generated"}`)
                            .join(" · ")}
                        >
                          {agentMetrics.map((m) => (
                            <span
                              key={m.agentId}
                              className={`agent-dot dot-${item.agent_activity?.[m.agentId] || "missing"}`}
                              aria-label={`${m.label}: ${item.agent_activity?.[m.agentId] || "not generated"}`}
                            />
                          ))}
                        </div>
                      </td>
                      <td className="timestamp-cell">{formatTime(item.created_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <PaginationBar
          loadedCount={decisions.length}
          totalCount={total}
          itemLabel="investigations"
          loading={loadingMoreDecisions}
          onLoadMore={onLoadMoreDecisions}
        />
      </section>
    </>
  );
}
