import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { listReviews } from "../api.js";
import { normalizeDecisionPhase3 } from "../challenges.js";
import { deduplicateDecisions, describeReviewStatus, partitionReviewQueue } from "../dashboardState.js";
import { buildInvestigationPath } from "../router.js";
import Badge from "../components/ui/Badge.jsx";
import { CheckCircleIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import PaginationBar from "../components/ui/PaginationBar.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States.jsx";

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function ReviewQueuePage({
  initialLoaded,
  refreshing,
  reviewQueue,
  reviewQueueTotal,
  reviewError,
  loadingMoreReviews,
  onLoadMoreReviews,
  onRefresh,
}) {
  const navigate = useNavigate();
  const [queueFilter, setQueueFilter] = useState("actionable");
  const [includeResolved, setIncludeResolved] = useState(false);

  // Separate state when user explicitly opts into viewing resolved reviews (never alters default polling).
  const [resolvedReviews, setResolvedReviews] = useState([]);
  const [resolvedTotal, setResolvedTotal] = useState(0);
  const [resolvedLoading, setResolvedLoading] = useState(false);
  const [resolvedLoadingMore, setResolvedLoadingMore] = useState(false);
  const [resolvedError, setResolvedError] = useState("");

  const loadResolvedFirstPage = useCallback(async () => {
    setResolvedLoading(true);
    setResolvedError("");
    try {
      const page = await listReviews(true, { limit: 100, offset: 0 });
      setResolvedReviews(Array.isArray(page.reviews) ? page.reviews : []);
      setResolvedTotal(page.total ?? (page.reviews?.length || 0));
    } catch (err) {
      setResolvedError(err instanceof Error ? err.message : "Could not load resolved reviews.");
    } finally {
      setResolvedLoading(false);
    }
  }, []);

  useEffect(() => {
    if (includeResolved) {
      loadResolvedFirstPage();
    }
  }, [includeResolved, loadResolvedFirstPage]);

  async function loadMoreResolved() {
    if (resolvedLoadingMore || resolvedReviews.length >= resolvedTotal) return;
    setResolvedLoadingMore(true);
    try {
      const page = await listReviews(true, { limit: 100, offset: resolvedReviews.length });
      const items = Array.isArray(page.reviews) ? page.reviews : [];
      setResolvedReviews((prev) => deduplicateDecisions([...prev, ...items]));
      setResolvedTotal(page.total ?? resolvedTotal);
    } catch (err) {
      setResolvedError(err instanceof Error ? err.message : "Could not load more reviews.");
    } finally {
      setResolvedLoadingMore(false);
    }
  }

  const activeSource = includeResolved ? resolvedReviews : reviewQueue;
  const activeTotal = includeResolved ? resolvedTotal : reviewQueueTotal;
  const activeError = includeResolved ? resolvedError : reviewError;
  const activeLoadingMore = includeResolved ? resolvedLoadingMore : loadingMoreReviews;
  const activeOnLoadMore = includeResolved ? loadMoreResolved : onLoadMoreReviews;

  const partitioned = useMemo(() => partitionReviewQueue(activeSource), [activeSource]);
  const displayed =
    queueFilter === "awaiting"
      ? partitioned.awaitingEvidence
      : queueFilter === "resolved"
        ? partitioned.resolved
        : partitioned.actionable;
  const overdueCount = partitioned.actionable.filter((item) => item.overdue).length;

  return (
    <>
      <PageHeader
        eyebrow="Human-in-the-loop Review"
        title="Review Queue"
        description="Mandatory analyst reviews filtered server-side by organization and assignee permissions."
        meta={
          <span className="subtle-count tabular">
            {activeSource.length < activeTotal
              ? `${activeSource.length} of ${activeTotal} loaded · ${overdueCount} overdue`
              : `${activeTotal} total · ${overdueCount} overdue`}
          </span>
        }
      />

      {activeError && (
        <ErrorState
          title="Could not load review queue"
          message={activeError}
          onRetry={includeResolved ? loadResolvedFirstPage : onRefresh}
        />
      )}

      <section className="surface-panel">
        <div className="table-toolbar">
          <div className="filter-segmented" role="group" aria-label="Review queue filter">
            <button
              type="button"
              className={`filter-segment-btn${queueFilter === "actionable" ? " active" : ""}`}
              onClick={() => setQueueFilter("actionable")}
            >
              Needs action ({partitioned.actionable.length})
            </button>
            <button
              type="button"
              className={`filter-segment-btn${queueFilter === "awaiting" ? " active" : ""}`}
              onClick={() => setQueueFilter("awaiting")}
            >
              Awaiting evidence ({partitioned.awaitingEvidence.length})
            </button>
            {includeResolved && (
              <button
                type="button"
                className={`filter-segment-btn${queueFilter === "resolved" ? " active" : ""}`}
                onClick={() => setQueueFilter("resolved")}
              >
                Resolved ({partitioned.resolved.length})
              </button>
            )}
          </div>

          <label className="checkbox-toggle">
            <input
              type="checkbox"
              checked={includeResolved}
              onChange={(event) => {
                const next = event.target.checked;
                setIncludeResolved(next);
                if (!next && queueFilter === "resolved") {
                  setQueueFilter("actionable");
                }
              }}
            />
            <span>Include resolved reviews</span>
          </label>
        </div>

        {(!initialLoaded && refreshing) || (includeResolved && resolvedLoading && !resolvedReviews.length) ? (
          <LoadingState label="Loading review queue…" />
        ) : displayed.length === 0 ? (
          <EmptyState
            icon={<CheckCircleIcon size={18} />}
            title={
              queueFilter === "awaiting"
                ? "No reviews awaiting evidence"
                : queueFilter === "resolved"
                  ? "No resolved reviews in loaded pages"
                  : "No pending analyst reviews"
            }
            description={
              queueFilter === "awaiting"
                ? "Reviews with Request More Evidence feedback appear here."
                : queueFilter === "resolved"
                  ? "Completed reviews appear here once resolved."
                  : "All currently loaded mandatory reviews are resolved or assigned outside your view."
            }
          />
        ) : (
          <div className="table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Investigation</th>
                  <th>Priority</th>
                  <th>Confidence</th>
                  <th>Review State</th>
                  <th>Assignee</th>
                  <th>Evidence &amp; Challenges</th>
                  <th>Due</th>
                </tr>
              </thead>
              <tbody>
                {displayed.map((item) => {
                  const phase3 = normalizeDecisionPhase3(item);
                  const blockingCount = phase3.blockingChallengeIds.length;
                  const reopenedCount = phase3.reopenedChallengeIds.length;
                  const totalChallenges = phase3.counts.total;
                  return (
                    <tr
                      key={item.decision_id}
                      className="clickable-row"
                      tabIndex={0}
                      onClick={() => navigate(`${buildInvestigationPath(item.decision_id)}?tab=review`)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          navigate(`${buildInvestigationPath(item.decision_id)}?tab=review`);
                        }
                      }}
                    >
                      <td>
                        <strong className="id-text">{item.investigation_id}</strong>
                        <span className="subline mono">{item.decision_id}</span>
                      </td>
                      <td><Badge value={item.priority || "unassessed"} /></td>
                      <td><Badge value={item.confidence || "unassessed"} /></td>
                      <td>
                        <Badge value={item.status} />
                        {item.overdue && <span className="overdue-mark">Overdue</span>}
                        {reopenedCount > 0 && (
                          <span className="overdue-mark">Reopened ({reopenedCount})</span>
                        )}
                        <span className="subline">{describeReviewStatus(item.status)}</span>
                      </td>
                      <td>{item.assigned_analyst_id || <span className="muted">Unassigned</span>}</td>
                      <td>
                        <span className="tabular">
                          {item.evidence_count} items · {item.conflicts.length} conflicts
                        </span>
                        {totalChallenges > 0 && (
                          <span className="subline tabular">
                            {blockingCount > 0
                              ? `${blockingCount} unresolved material challenge${blockingCount === 1 ? "" : "s"}`
                              : `${totalChallenges} challenge${totalChallenges === 1 ? "" : "s"} resolved/advisory`}
                          </span>
                        )}
                      </td>
                      <td className="timestamp-cell">{formatTime(item.due_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <PaginationBar
          loadedCount={activeSource.length}
          totalCount={activeTotal}
          itemLabel="reviews"
          loading={activeLoadingMore}
          onLoadMore={activeOnLoadMore}
        />
      </section>
    </>
  );
}
