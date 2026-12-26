import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { listWazuhJobs } from "../../api.js";
import { buildInvestigationPath } from "../../router.js";
import Badge from "../ui/Badge.jsx";
import { RefreshIcon } from "../ui/Icons.jsx";
import PaginationBar from "../ui/PaginationBar.jsx";
import { EmptyState, ErrorState, LoadingState } from "../ui/States.jsx";
import WazuhJobDetailPanel from "./WazuhJobDetailPanel.jsx";
import {
  WAZUH_JOB_PAGE_SIZE,
  WAZUH_JOB_STATUSES,
  computeTotalJobs,
  deriveIngestionStatusSummary,
  deriveLastCompletedTimestamp,
  formatWazuhJobError,
  formatWazuhTimestamp,
  getWazuhStatusMeta,
  truncateId,
} from "./wazuhHelpers.js";

export default function WazuhIntegrationSection({
  actor,
  health,
  refreshTick = 0,
}) {
  const [jobs, setJobs] = useState([]);
  const [total, setTotal] = useState(0);
  const [counts, setCounts] = useState(null);
  const [statusFilter, setStatusFilter] = useState("all");
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [selectedJobId, setSelectedJobId] = useState("");
  const [selectedInitialJob, setSelectedInitialJob] = useState(null);
  const reqIdRef = useRef(0);

  const fetchFirstPage = useCallback(
    async (filterValue = statusFilter, { silent = false } = {}) => {
      const reqId = ++reqIdRef.current;
      if (silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError("");
      try {
        const res = await listWazuhJobs({
          status: filterValue,
          limit: WAZUH_JOB_PAGE_SIZE,
          offset: 0,
        });
        if (reqId !== reqIdRef.current) return;
        const pageJobs = Array.isArray(res.jobs) ? res.jobs : [];
        setJobs(pageJobs);
        setTotal(typeof res.total === "number" ? res.total : pageJobs.length);
        setCounts(res.counts && typeof res.counts === "object" ? res.counts : null);
        setError("");
      } catch (err) {
        if (reqId !== reqIdRef.current) return;
        setError(formatWazuhJobError(err, "load"));
      } finally {
        if (reqId === reqIdRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [statusFilter],
  );

  useEffect(() => {
    fetchFirstPage(statusFilter, { silent: jobs.length > 0 });
  }, [statusFilter, refreshTick]); // eslint-disable-line react-hooks/exhaustive-deps

  async function handleLoadMore() {
    if (loadingMore || jobs.length >= total) return;
    setLoadingMore(true);
    setError("");
    try {
      const res = await listWazuhJobs({
        status: statusFilter,
        limit: WAZUH_JOB_PAGE_SIZE,
        offset: jobs.length,
      });
      const next = Array.isArray(res.jobs) ? res.jobs : [];
      setJobs((prev) => {
        const seen = new Set(prev.map((item) => item.job_id));
        return [...prev, ...next.filter((item) => !seen.has(item.job_id))];
      });
      setTotal(typeof res.total === "number" ? res.total : total);
      if (res.counts && typeof res.counts === "object") {
        setCounts(res.counts);
      }
    } catch (err) {
      setError(formatWazuhJobError(err, "load"));
    } finally {
      setLoadingMore(false);
    }
  }

  function handleSelectJob(job) {
    setSelectedJobId(job.job_id);
    setSelectedInitialJob(job);
  }

  async function handleJobUpdated(updatedJob) {
    if (updatedJob && updatedJob.job_id) {
      setJobs((prev) =>
        prev.map((item) => (item.job_id === updatedJob.job_id ? updatedJob : item)),
      );
      setSelectedInitialJob(updatedJob);
    }
    await fetchFirstPage(statusFilter, { silent: true });
  }

  const statusSummary = useMemo(
    () => deriveIngestionStatusSummary({ counts, health, apiError: error }),
    [counts, health, error],
  );
  const totalRecorded = useMemo(() => computeTotalJobs(counts), [counts]);
  const lastCompleted = useMemo(() => deriveLastCompletedTimestamp(jobs), [jobs]);

  return (
    <section className="wazuh-section" aria-label="Wazuh integration management">
      <div className="surface-panel">
        <div className="surface-panel-header">
          <div className="surface-panel-title-group">
            <span className="eyebrow">Phase 8E.5 · Durable Webhook Ingestion</span>
            <h2>Wazuh SIEM / XDR Integration</h2>
          </div>
          <div className="wazuh-detail-header-actions">
            <Badge tone={statusSummary.tone} label={statusSummary.label} />
            <button
              type="button"
              className="button button-secondary compact"
              disabled={loading || refreshing}
              onClick={() => fetchFirstPage(statusFilter, { silent: true })}
              aria-label="Refresh Wazuh ingestion jobs"
            >
              <RefreshIcon size={13} className={refreshing ? "spinning" : ""} />
              <span>{refreshing ? "Syncing" : "Refresh"}</span>
            </button>
          </div>
        </div>

        <div className="surface-panel-body wazuh-overview-body">
          <p className="type-body" style={{ margin: 0 }}>
            {statusSummary.detail}
          </p>

          <dl className="wazuh-summary-strip">
            <div>
              <dt>Source type</dt>
              <dd><code className="id-text">wazuh</code></dd>
            </div>
            <div>
              <dt>Configuration</dt>
              <dd>Externally managed (env)</dd>
            </div>
            <div>
              <dt>Recorded jobs</dt>
              <dd className="tabular">{counts ? totalRecorded : "—"}</dd>
            </div>
            <div>
              <dt>Last completed (loaded)</dt>
              <dd className="timestamp-cell">
                {lastCompleted ? formatWazuhTimestamp(lastCompleted) : "None loaded"}
              </dd>
            </div>
          </dl>

          {counts && (
            <div className="wazuh-status-counts" role="group" aria-label="Filter Wazuh jobs by status">
              <button
                type="button"
                className={`wazuh-count-chip${statusFilter === "all" ? " active" : ""}`}
                aria-pressed={statusFilter === "all"}
                onClick={() => setStatusFilter("all")}
              >
                <span>All</span>
                <strong className="tabular">{totalRecorded}</strong>
              </button>
              {WAZUH_JOB_STATUSES.map((statusKey) => {
                const meta = getWazuhStatusMeta(statusKey);
                const count = Number(counts[statusKey] ?? 0);
                return (
                  <button
                    key={statusKey}
                    type="button"
                    className={`wazuh-count-chip tone-${meta.tone}${statusFilter === statusKey ? " active" : ""}`}
                    aria-pressed={statusFilter === statusKey}
                    onClick={() => setStatusFilter(statusKey)}
                    title={meta.description}
                  >
                    <span>
                      <span aria-hidden="true">{meta.symbol}</span> {meta.label}
                    </span>
                    <strong className="tabular">{count}</strong>
                  </button>
                );
              })}
            </div>
          )}

          <div className="wazuh-config-notice" role="note" aria-label="Configuration and security model">
            <strong>Externally managed credentials &amp; settings:</strong>{" "}
            Wazuh ingestion tokens (<code className="id-text">TRUSTSOC_WAZUH_TOKENS</code>) and worker parameters (<code className="id-text">TRUSTSOC_INGESTION_*</code>) are configured on the backend only. No integration secrets are stored or displayed in the browser. Live connection testing, token rotation UI, and in-app configuration editing are not exposed because dedicated backend endpoints do not exist yet.
          </div>
        </div>
      </div>

      {error && (
        <ErrorState
          title="Could not load Wazuh ingestion jobs"
          message={error}
          onRetry={() => fetchFirstPage(statusFilter)}
        />
      )}

      <div className="surface-panel">
        <div className="table-toolbar">
          <div className="wazuh-table-title">
            <h3>Ingestion jobs</h3>
            <span className="subtle-count tabular">
              {statusFilter === "all" ? "All statuses" : getWazuhStatusMeta(statusFilter).label} · {total} total
            </span>
          </div>

          <label className="wazuh-filter-select">
            <span className="mini-label" style={{ margin: 0 }}>Status</span>
            <select
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
              aria-label="Filter ingestion jobs by status"
            >
              <option value="all">All statuses</option>
              {WAZUH_JOB_STATUSES.map((statusKey) => (
                <option key={statusKey} value={statusKey}>
                  {getWazuhStatusMeta(statusKey).label}
                </option>
              ))}
            </select>
          </label>
        </div>

        {loading && jobs.length === 0 ? (
          <LoadingState label="Loading Wazuh ingestion jobs…" />
        ) : jobs.length === 0 ? (
          <EmptyState
            title={
              statusFilter === "all"
                ? "No Wazuh ingestion jobs recorded"
                : `No ${getWazuhStatusMeta(statusFilter).label.toLowerCase()} jobs`
            }
            description={
              statusFilter === "all"
                ? "When Wazuh alerts are posted to POST /integrations/wazuh/alerts with a valid integration token, durable processing jobs will appear here."
                : "No jobs currently match this status filter. Clear the filter to view all jobs."
            }
            action={
              statusFilter !== "all" ? (
                <button
                  type="button"
                  className="button button-secondary compact"
                  onClick={() => setStatusFilter("all")}
                >
                  Show all statuses
                </button>
              ) : null
            }
          />
        ) : (
          <div className="table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Status</th>
                  <th>Investigation</th>
                  <th>Attempts</th>
                  <th>Updated</th>
                  <th>Failure</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => {
                  const meta = getWazuhStatusMeta(job.status);
                  const isSelected = selectedJobId === job.job_id;
                  return (
                    <tr
                      key={job.job_id}
                      className={`clickable-row${isSelected ? " selected-row" : ""}`}
                      tabIndex={0}
                      aria-selected={isSelected}
                      onClick={() => handleSelectJob(job)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          handleSelectJob(job);
                        }
                      }}
                    >
                      <td>
                        <code className="id-text" title={job.job_id}>
                          {truncateId(job.job_id)}
                        </code>
                        {job.event_id && (
                          <span className="subline mono" title={job.event_id}>
                            evt: {truncateId(job.event_id, 10, 6)}
                          </span>
                        )}
                      </td>
                      <td>
                        <Badge tone={meta.tone} label={`${meta.symbol} ${meta.label}`} />
                      </td>
                      <td>
                        {job.decision_id ? (
                          <Link
                            className="wazuh-investigation-link"
                            to={buildInvestigationPath(job.decision_id)}
                            onClick={(event) => event.stopPropagation()}
                          >
                            {truncateId(job.investigation_id || job.decision_id)}
                          </Link>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td className="tabular">
                        {job.attempt_count} / {job.max_attempts}
                      </td>
                      <td className="timestamp-cell">
                        {formatWazuhTimestamp(job.updated_at)}
                      </td>
                      <td className="wazuh-failure-cell">
                        {job.failure_category || job.error_message ? (
                          <span title={job.error_message || job.failure_category}>
                            <code className="id-text">{job.failure_category || "error"}</code>
                          </span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <PaginationBar
          loadedCount={jobs.length}
          totalCount={total}
          itemLabel="jobs"
          loading={loadingMore}
          onLoadMore={handleLoadMore}
        />
      </div>

      {selectedJobId && (
        <WazuhJobDetailPanel
          jobId={selectedJobId}
          initialJob={selectedInitialJob}
          actor={actor}
          onClose={() => {
            setSelectedJobId("");
            setSelectedInitialJob(null);
          }}
          onJobUpdated={handleJobUpdated}
        />
      )}
    </section>
  );
}
