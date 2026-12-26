import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { getWazuhJob, requeueWazuhJob } from "../../api.js";
import { buildInvestigationPath } from "../../router.js";
import Badge from "../ui/Badge.jsx";
import { CloseIcon, RefreshIcon } from "../ui/Icons.jsx";
import { ErrorState, LoadingState } from "../ui/States.jsx";
import {
  canRequeueWazuhJob,
  formatWazuhJobError,
  formatWazuhTimestamp,
  getRequeueUnavailableReason,
  getWazuhStatusMeta,
  isJobRequeueEligible,
} from "./wazuhHelpers.js";

export default function WazuhJobDetailPanel({
  jobId,
  initialJob = null,
  actor,
  onClose,
  onJobUpdated,
}) {
  const [job, setJob] = useState(initialJob);
  const [loading, setLoading] = useState(!initialJob);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const [confirmRequeue, setConfirmRequeue] = useState(false);
  const [requeueing, setRequeueing] = useState(false);
  const [copied, setCopied] = useState(false);
  const reqIdRef = useRef(0);
  const panelRef = useRef(null);

  const loadJob = useCallback(
    async ({ silent = false } = {}) => {
      if (!jobId) return;
      const reqId = ++reqIdRef.current;
      if (silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError("");
      try {
        const fresh = await getWazuhJob(jobId);
        if (reqId === reqIdRef.current) {
          setJob(fresh);
          setError("");
        }
      } catch (err) {
        if (reqId === reqIdRef.current) {
          setError(formatWazuhJobError(err, "load"));
        }
      } finally {
        if (reqId === reqIdRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [jobId],
  );

  useEffect(() => {
    setJob(initialJob);
    setActionError("");
    setNotice("");
    setConfirmRequeue(false);
    loadJob({ silent: Boolean(initialJob) });
    panelRef.current?.focus?.();
  }, [jobId]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    function onKeyDown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        if (confirmRequeue && !requeueing) {
          setConfirmRequeue(false);
        } else if (!requeueing) {
          onClose?.();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmRequeue, requeueing, onClose]);

  async function handleCopyId() {
    if (!job?.job_id) return;
    try {
      await globalThis.navigator?.clipboard?.writeText?.(String(job.job_id));
      setCopied(true);
      globalThis.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard API may be unavailable on non-HTTPS origins.
    }
  }

  async function handleExecuteRequeue() {
    if (requeueing || !job?.job_id || !canRequeueWazuhJob(actor) || !isJobRequeueEligible(job)) {
      return;
    }
    setRequeueing(true);
    setActionError("");
    setNotice("");
    try {
      const updated = await requeueWazuhJob(job.job_id);
      setJob(updated);
      setConfirmRequeue(false);
      setNotice(
        "Job requeued to the durable processing queue (attempt count reset to 0). Background processing has not completed yet — refresh to monitor progress.",
      );
      await onJobUpdated?.(updated);
    } catch (err) {
      setActionError(formatWazuhJobError(err, "requeue"));
      setConfirmRequeue(false);
      // Refresh job state on conflict/not-found to keep view accurate.
      if (err?.status === 409 || err?.status === 404) {
        await loadJob({ silent: true });
        await onJobUpdated?.(null);
      }
    } finally {
      setRequeueing(false);
    }
  }

  const statusMeta = getWazuhStatusMeta(job?.status);
  const canRequeueRole = canRequeueWazuhJob(actor);
  const eligible = isJobRequeueEligible(job);
  const unavailableReason = getRequeueUnavailableReason(actor, job);

  return (
    <aside
      ref={panelRef}
      tabIndex={-1}
      className="surface-panel wazuh-detail-panel"
      aria-label="Wazuh ingestion job details"
    >
      <div className="surface-panel-header">
        <div className="surface-panel-title-group">
          <span className="eyebrow">Ingestion Job Details</span>
          <div className="wazuh-detail-title-row">
            {job && (
              <Badge
                tone={statusMeta.tone}
                label={`${statusMeta.symbol} ${statusMeta.label}`}
              />
            )}
            <code className="id-text wazuh-wrap-id">{job?.job_id || jobId}</code>
            {job?.job_id && (
              <button
                type="button"
                className="copy-id-btn"
                onClick={handleCopyId}
                aria-label={`Copy job ID ${job.job_id}`}
              >
                {copied ? "✓ Copied" : "Copy"}
              </button>
            )}
          </div>
        </div>
        <div className="wazuh-detail-header-actions">
          <button
            type="button"
            className="button button-secondary compact"
            disabled={loading || refreshing || requeueing}
            onClick={() => loadJob({ silent: true })}
            aria-label="Refresh job details"
          >
            <RefreshIcon size={13} className={refreshing ? "spinning" : ""} />
            <span>{refreshing ? "Refreshing" : "Refresh"}</span>
          </button>
          <button
            type="button"
            className="button button-secondary compact"
            onClick={onClose}
            disabled={requeueing}
            aria-label="Close job details"
          >
            <CloseIcon size={13} />
            <span>Close</span>
          </button>
        </div>
      </div>

      <div className="surface-panel-body">
        {loading && !job ? (
          <LoadingState label="Loading job details…" />
        ) : error && !job ? (
          <ErrorState
            title="Could not load job details"
            message={error}
            onRetry={() => loadJob()}
          />
        ) : job ? (
          <div className="wazuh-detail-content">
            {error && (
              <ErrorState
                title="Refresh warning"
                message={error}
                compact
                onRetry={() => loadJob({ silent: true })}
              />
            )}

            {notice && (
              <div className="inline-success" role="status">
                {notice}
              </div>
            )}

            {actionError && (
              <div className="inline-error" role="alert">
                {actionError}
              </div>
            )}

            <p className="type-body" style={{ margin: 0 }}>
              {statusMeta.description}
            </p>

            <dl className="wazuh-meta-grid">
              <div>
                <dt>Source type</dt>
                <dd><code className="id-text">{job.source_type}</code></dd>
              </div>
              <div>
                <dt>Integration</dt>
                <dd>{job.integration_name || "wazuh"}</dd>
              </div>
              <div>
                <dt>Organization</dt>
                <dd><code className="id-text">{job.organization_id}</code></dd>
              </div>
              <div>
                <dt>Source event ID</dt>
                <dd><code className="id-text wazuh-wrap-id">{job.event_id || "—"}</code></dd>
              </div>
              <div>
                <dt>Attempts</dt>
                <dd className="tabular">
                  {job.attempt_count} / {job.max_attempts}
                </dd>
              </div>
              <div>
                <dt>Retry eligible</dt>
                <dd>{eligible ? "Yes (manual requeue)" : "No"}</dd>
              </div>
              <div>
                <dt>Received</dt>
                <dd className="timestamp-cell">{formatWazuhTimestamp(job.received_at)}</dd>
              </div>
              <div>
                <dt>Last updated</dt>
                <dd className="timestamp-cell">{formatWazuhTimestamp(job.updated_at)}</dd>
              </div>
              <div>
                <dt>Next retry</dt>
                <dd className="timestamp-cell">
                  {job.next_attempt_at ? formatWazuhTimestamp(job.next_attempt_at) : "—"}
                </dd>
              </div>
              <div>
                <dt>Completed</dt>
                <dd className="timestamp-cell">
                  {job.completed_at ? formatWazuhTimestamp(job.completed_at) : "—"}
                </dd>
              </div>
              <div>
                <dt>Investigation reference</dt>
                <dd>
                  {job.decision_id ? (
                    <Link
                      className="wazuh-investigation-link"
                      to={buildInvestigationPath(job.decision_id)}
                    >
                      {job.investigation_id || job.decision_id} →
                    </Link>
                  ) : (
                    <span className="muted">Not generated yet</span>
                  )}
                </dd>
              </div>
              <div>
                <dt>Decision ID</dt>
                <dd><code className="id-text wazuh-wrap-id">{job.decision_id || "—"}</code></dd>
              </div>
            </dl>

            {(job.failure_category || job.error_message) && (
              <div className="wazuh-error-box" role="note" aria-label="Failure diagnostic">
                <div className="wazuh-error-head">
                  <span className="mini-label">Failure diagnostic</span>
                  {job.failure_category && (
                    <code className="id-text">{job.failure_category}</code>
                  )}
                </div>
                <p className="wazuh-error-message">
                  {job.error_message || "No diagnostic message recorded."}
                </p>
              </div>
            )}

            <div className="wazuh-requeue-section">
              {canRequeueRole ? (
                <>
                  {!confirmRequeue ? (
                    <div className="wazuh-requeue-row">
                      <button
                        type="button"
                        className="button button-primary compact"
                        disabled={!eligible || requeueing}
                        title={unavailableReason || "Reset attempt count and return job to queue"}
                        onClick={() => {
                          setActionError("");
                          setNotice("");
                          setConfirmRequeue(true);
                        }}
                      >
                        {requeueing ? "Requeueing…" : "Requeue job"}
                      </button>
                      {unavailableReason && (
                        <span className="muted">{unavailableReason}</span>
                      )}
                    </div>
                  ) : (
                    <div
                      className="confirm-action-bar"
                      role="alertdialog"
                      aria-live="polite"
                      aria-label="Confirm Wazuh job requeue"
                    >
                      <div>
                        <strong>Requeue this job for processing?</strong>
                        <p className="muted" style={{ margin: "2px 0 0" }}>
                          Resets status to queued and attempt count to 0. Processing runs asynchronously and is not guaranteed to succeed immediately.
                        </p>
                      </div>
                      <div className="confirm-action-buttons">
                        <button
                          type="button"
                          className="button button-secondary compact"
                          disabled={requeueing}
                          onClick={() => setConfirmRequeue(false)}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="button button-primary compact"
                          disabled={requeueing}
                          onClick={handleExecuteRequeue}
                        >
                          {requeueing ? "Requeueing…" : "Confirm requeue"}
                        </button>
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <p className="muted" style={{ margin: 0 }}>
                  {unavailableReason}
                </p>
              )}
            </div>
          </div>
        ) : null}
      </div>
    </aside>
  );
}
