import { Link, useNavigate } from "react-router-dom";
import { normalizeDecisionPhase3 } from "../challenges.js";
import { describeReviewStatus } from "../dashboardState.js";
import { ROUTES, buildInvestigationPath } from "../router.js";
import Badge from "../components/ui/Badge.jsx";
import { ArrowRightIcon, BellIcon, CheckCircleIcon, PlusIcon, SearchIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States.jsx";

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function OverviewPage({
  initialLoaded,
  refreshing,
  total,
  overview,
  overviewError,
  reviewError,
  reliabilityError,
  healthError,
  decisions,
  partitionedQueue,
  reviewQueueCount,
  reviewQueueTotal,
  agentMetrics,
  notifications,
  unreadNotificationCount,
  onOpenNewAlert,
  onRefresh,
  onOpenNotification,
}) {
  const navigate = useNavigate();
  const urgentReviews = [...partitionedQueue.actionable]
    .sort((a, b) => {
      if (Boolean(a.overdue) !== Boolean(b.overdue)) return a.overdue ? -1 : 1;
      const ad = a.due_at ? new Date(a.due_at).getTime() : Number.MAX_SAFE_INTEGER;
      const bd = b.due_at ? new Date(b.due_at).getTime() : Number.MAX_SAFE_INTEGER;
      return ad - bd;
    })
    .slice(0, 5);
  const recentDecisions = decisions.slice(0, 5);
  const previewNotifications = notifications.slice(0, 4);
  const queueTruncated = reviewQueueCount < reviewQueueTotal;

  return (
    <>
      <PageHeader
        eyebrow="Security Operations · Live snapshot"
        title="Overview"
        description="Operational summary of active investigations, human-review workload, and agent health."
        meta={
          <span className="muted tabular">
            {refreshing ? "Syncing live state…" : "Synchronized with API"}
          </span>
        }
        actions={
          <button type="button" className="button button-primary compact" onClick={onOpenNewAlert}>
            <PlusIcon size={14} />
            <span>New investigation</span>
          </button>
        }
      />

      {(healthError || overviewError || reliabilityError) && (
        <ErrorState
          title="Some operational metrics could not be loaded"
          message={[healthError, overviewError, reliabilityError].filter(Boolean).join(" · ")}
          onRetry={onRefresh}
        />
      )}

      <section className="kpi-strip" aria-label="Operational KPIs">
        <Link className="kpi-card tone-info" to={ROUTES.INVESTIGATIONS}>
          <span className="kpi-label">Total investigations</span>
          <span className="kpi-value">{overviewError ? "—" : !initialLoaded ? "…" : total}</span>
          <span className="kpi-detail">Persisted decision records</span>
        </Link>

        <Link className="kpi-card tone-warn" to={ROUTES.REVIEWS}>
          <span className="kpi-label">Needs analyst action</span>
          <span className="kpi-value">{reviewError ? "—" : !initialLoaded ? "…" : overview.needsAction}</span>
          <span className="kpi-detail">
            {queueTruncated
              ? `Loaded ${reviewQueueCount} of ${reviewQueueTotal} open reviews`
              : "Pending, assigned, in review, or reopened"}
          </span>
        </Link>

        <Link className="kpi-card tone-danger" to={ROUTES.REVIEWS}>
          <span className="kpi-label">Awaiting evidence</span>
          <span className="kpi-value">{reviewError ? "—" : !initialLoaded ? "…" : overview.awaitingEvidence}</span>
          <span className="kpi-detail">
            {queueTruncated
              ? `From ${reviewQueueCount} of ${reviewQueueTotal} loaded open reviews`
              : "Request More Evidence status"}
          </span>
        </Link>

        <Link className="kpi-card tone-ok" to={ROUTES.INVESTIGATIONS}>
          <span className="kpi-label">Resolved (loaded)</span>
          <span className="kpi-value">{overviewError ? "—" : !initialLoaded ? "…" : overview.reviewed}</span>
          <span className="kpi-detail">Completed within loaded investigations</span>
        </Link>
      </section>

      <div className="overview-split">
        <div className="overview-stack">
          <section className="surface-panel">
            <div className="surface-panel-header">
              <div className="surface-panel-title-group">
                <span className="eyebrow">Priority Queue</span>
                <h2>Urgent &amp; due reviews</h2>
              </div>
              <Link className="panel-text-link" to={ROUTES.REVIEWS}>
                <span>Open Review Queue</span>
                <ArrowRightIcon size={13} />
              </Link>
            </div>
            {reviewError ? (
              <div className="surface-panel-body">
                <ErrorState title="Review queue unavailable" message={reviewError} compact />
              </div>
            ) : !initialLoaded && refreshing ? (
              <LoadingState label="Loading review queue…" compact />
            ) : urgentReviews.length ? (
              <div className="table-scroll">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Investigation</th>
                      <th>Priority</th>
                      <th>Status</th>
                      <th>Assignee</th>
                      <th>Due</th>
                    </tr>
                  </thead>
                  <tbody>
                    {urgentReviews.map((item) => (
                      <tr
                        key={item.decision_id}
                        className="clickable-row"
                        tabIndex={0}
                        onClick={() => navigate(buildInvestigationPath(item.decision_id))}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            navigate(buildInvestigationPath(item.decision_id));
                          }
                        }}
                      >
                        <td>
                          <strong className="id-text">{item.investigation_id}</strong>
                          <span className="subline mono">{item.decision_id.slice(0, 12)}</span>
                        </td>
                        <td><Badge value={item.priority || "unassessed"} /></td>
                        <td>
                          <Badge value={item.status} />
                          {item.overdue && <span className="overdue-mark">Overdue</span>}
                          <span className="subline">{describeReviewStatus(item.status)}</span>
                        </td>
                        <td>{item.assigned_analyst_id || <span className="muted">Unassigned</span>}</td>
                        <td className="timestamp-cell">{formatTime(item.due_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                compact
                icon={<CheckCircleIcon size={17} />}
                title="No urgent reviews pending"
                description="All currently loaded mandatory reviews are resolved or awaiting follow-up."
              />
            )}
          </section>

          <section className="surface-panel">
            <div className="surface-panel-header">
              <div className="surface-panel-title-group">
                <span className="eyebrow">Recent Activity</span>
                <h2>Latest investigations</h2>
              </div>
              <Link className="panel-text-link" to={ROUTES.INVESTIGATIONS}>
                <span>View all ({total})</span>
                <ArrowRightIcon size={13} />
              </Link>
            </div>
            {overviewError ? (
              <div className="surface-panel-body">
                <ErrorState title="Investigations unavailable" message={overviewError} compact />
              </div>
            ) : !initialLoaded && refreshing ? (
              <LoadingState label="Loading investigations…" compact />
            ) : recentDecisions.length ? (
              <div className="table-scroll">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Investigation</th>
                      <th>Decision</th>
                      <th>Sufficiency</th>
                      <th>Review</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentDecisions.map((item) => {
                      const phase3 = normalizeDecisionPhase3(item);
                      const overall = phase3.evidenceSufficiency?.overall?.status;
                      return (
                        <tr
                          key={item.decision_id}
                          className="clickable-row"
                          tabIndex={0}
                          onClick={() => navigate(buildInvestigationPath(item.decision_id))}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              navigate(buildInvestigationPath(item.decision_id));
                            }
                          }}
                        >
                          <td>
                            <strong className="id-text">{item.investigation_id || "Investigation"}</strong>
                            <span className="subline mono">{item.alert_id || item.decision_id}</span>
                          </td>
                          <td><Badge value={item.decision_status} /></td>
                          <td>
                            {overall ? <Badge value={overall} /> : <span className="muted">Legacy</span>}
                          </td>
                          <td><Badge value={item.review_status} /></td>
                          <td className="timestamp-cell">{formatTime(item.created_at)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                compact
                icon={<SearchIcon size={17} />}
                title="No investigations yet"
                description="Submit an alert to run the four-agent decision workflow."
                action={
                  <button type="button" className="button button-primary compact" onClick={onOpenNewAlert}>
                    Start investigation
                  </button>
                }
              />
            )}
          </section>
        </div>

        <div className="overview-stack">
          <section className="surface-panel">
            <div className="surface-panel-header">
              <div className="surface-panel-title-group">
                <span className="eyebrow">Workflow Health</span>
                <h2>Agent activity</h2>
              </div>
              <Link className="panel-text-link" to={ROUTES.RELIABILITY}>
                <span>Reliability</span>
                <ArrowRightIcon size={13} />
              </Link>
            </div>
            <div className="agent-health-list">
              {agentMetrics.map((metric) => (
                <div className="agent-health-row" key={metric.agentId}>
                  <div className="agent-health-top">
                    <strong>{metric.label}</strong>
                    <span className="muted tabular">{metric.completionPercent}%</span>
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

          <section className="surface-panel">
            <div className="surface-panel-header">
              <div className="surface-panel-title-group">
                <span className="eyebrow">Inbox Preview</span>
                <h2>
                  Notifications{" "}
                  <span className="subtle-count">{unreadNotificationCount} unread</span>
                </h2>
              </div>
              <Link className="panel-text-link" to={ROUTES.NOTIFICATIONS}>
                <span>Full inbox</span>
                <ArrowRightIcon size={13} />
              </Link>
            </div>
            {previewNotifications.length ? (
              <div className="notification-feed">
                {previewNotifications.map((notification) => (
                  <div
                    key={notification.notification_id}
                    className={`notification-row ${notification.read_at ? "is-read" : "is-unread"}`}
                  >
                    <div className="notification-row-main">
                      <div className="notification-row-top">
                        <Badge value={notification.event} />
                        <span className="timestamp-cell">{formatTime(notification.created_at)}</span>
                      </div>
                      <strong className="id-text">
                        {notification.payload?.investigation_id || notification.decision_id}
                      </strong>
                    </div>
                    <button
                      type="button"
                      className="button button-secondary compact"
                      onClick={() => onOpenNotification(notification)}
                    >
                      Open
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState
                compact
                icon={<BellIcon size={16} />}
                title="No notifications"
                description="Review assignments, expirations, and escalations appear here."
              />
            )}
          </section>
        </div>
      </div>
    </>
  );
}
