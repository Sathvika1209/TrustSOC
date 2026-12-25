import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { getDecision } from "../api.js";
import { normalizeDecisionPhase3 } from "../challenges.js";
import { ROUTES } from "../router.js";
import DecisionDetails from "../components/DecisionDetails.jsx";
import { DETAIL_TAB_IDS } from "../components/investigation/investigationHelpers.js";
import Badge from "../components/ui/Badge.jsx";
import { LockIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States.jsx";

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function InvestigationDetailPage({
  actor,
  analysts,
  reliability,
  reliabilityError,
  onFeedbackSaved,
  onInspect,
  refreshTick,
}) {
  const { decisionId = "" } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawTab = searchParams.get("tab") || "";
  const requestedTab = DETAIL_TAB_IDS.includes(rawTab) ? rawTab : "";
  const openReview = rawTab === "review";

  const [decision, setDecision] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [manualRetry, setManualRetry] = useState(0);
  const reqIdRef = useRef(0);

  const handleTabChange = useCallback(
    (nextTab) => {
      if (!DETAIL_TAB_IDS.includes(nextTab)) return;
      const nextParams = new URLSearchParams(searchParams);
      nextParams.set("tab", nextTab);
      setSearchParams(nextParams, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  useEffect(() => {
    if (!decisionId) {
      setDecision(null);
      setLoading(false);
      return undefined;
    }
    const reqId = ++reqIdRef.current;
    setLoading((prev) => (decision?.decision_id === decisionId ? prev : true));
    setError(null);

    getDecision(decisionId)
      .then((data) => {
        if (reqId === reqIdRef.current) {
          setDecision(data);
          setError(null);
        }
      })
      .catch((err) => {
        if (reqId === reqIdRef.current) {
          setDecision((curr) => (curr?.decision_id === decisionId ? curr : null));
          setError({
            status: err?.status || 0,
            message: err instanceof Error ? err.message : "Could not load this decision.",
          });
        }
      })
      .finally(() => {
        if (reqId === reqIdRef.current) {
          setLoading(false);
        }
      });

    return () => {
      reqIdRef.current += 1;
    };
  }, [decisionId, refreshTick, manualRetry]);

  async function handleSaved() {
    if (onFeedbackSaved) await onFeedbackSaved();
    if (!decisionId) return;
    try {
      const fresh = await getDecision(decisionId);
      setDecision(fresh);
      setError(null);
    } catch (refreshError) {
      setError({
        status: refreshError?.status || 0,
        message: `Action saved, but refreshing the displayed decision failed: ${
          refreshError instanceof Error ? refreshError.message : "please retry."
        }`,
      });
    }
  }

  if (loading && !decision) {
    return (
      <>
        <PageHeader
          eyebrow="Investigation Workspace"
          title="Loading investigation"
          meta={<code className="id-text">{decisionId}</code>}
        />
        <section className="surface-panel">
          <LoadingState label="Loading persisted decision, evidence, and review history…" />
        </section>
      </>
    );
  }

  if (error?.status === 403) {
    return (
      <>
        <PageHeader
          eyebrow="Authorization"
          title="Review access restricted"
          meta={<code className="id-text">{decisionId}</code>}
        />
        <section className="surface-panel">
          <EmptyState
            icon={<LockIcon size={18} />}
            title="Assigned to another analyst"
            description={error.message}
            action={
              <Link className="button button-primary compact" to={ROUTES.REVIEWS}>
                Back to Review Queue
              </Link>
            }
          />
        </section>
      </>
    );
  }

  if (error && !decision) {
    return (
      <>
        <PageHeader
          eyebrow="Investigation Workspace"
          title="Investigation unavailable"
          meta={<code className="id-text">{decisionId}</code>}
        />
        <ErrorState
          title={error.status === 404 ? "Decision not found" : "Could not load decision"}
          message={error.message}
          onRetry={error.status === 404 ? undefined : () => setManualRetry((n) => n + 1)}
        />
        <div>
          <Link className="button button-secondary compact" to={ROUTES.INVESTIGATIONS}>
            Back to Investigations
          </Link>
        </div>
      </>
    );
  }

  if (!decision) {
    return (
      <EmptyState
        title="No investigation selected"
        description="Choose an investigation from the Investigations list or Review Queue."
        action={
          <Link className="button button-primary compact" to={ROUTES.INVESTIGATIONS}>
            Open Investigations
          </Link>
        }
      />
    );
  }

  const phase3 = normalizeDecisionPhase3(decision);
  const meta = decision.decision_report?.metadata?.decision || {};
  const overallSufficiency = phase3.evidenceSufficiency?.overall?.status || "unassessed";
  const priority = meta.investigation_priority?.priority || "unassessed";
  const confidence = decision.confidence?.level || "unassessed";
  const reviewStatus = decision.review_status?.status || "unknown";

  return (
    <>
      <PageHeader
        eyebrow="Investigation Workspace"
        title={decision.investigation_id || "Investigation"}
        description={
          <>
            Decision <code className="id-text">{decision.decision_id}</code> · Alert{" "}
            <code className="id-text">{decision.alert_id || "—"}</code> · Created{" "}
            <span className="timestamp-cell">{formatTime(decision.created_at)}</span>
          </>
        }
        actions={
          <Link className="button button-secondary compact" to={ROUTES.INVESTIGATIONS}>
            All investigations
          </Link>
        }
      />

      <section className="detail-summary-strip" aria-label="Decision summary">
        <div className="detail-summary-cell">
          <span className="mini-label">Decision Status</span>
          <div><Badge value={meta.decision_status || decision.decision_report?.status} /></div>
        </div>
        <div className="detail-summary-cell">
          <span className="mini-label">Evidence Sufficiency</span>
          <div><Badge value={overallSufficiency} /></div>
        </div>
        <div className="detail-summary-cell">
          <span className="mini-label">Confidence</span>
          <div><Badge value={confidence} /></div>
        </div>
        <div className="detail-summary-cell">
          <span className="mini-label">Priority</span>
          <div><Badge value={priority} /></div>
        </div>
        <div className="detail-summary-cell">
          <span className="mini-label">Review State</span>
          <div>
            <Badge value={reviewStatus} />
            {decision.review_status?.overdue && <span className="overdue-mark">Overdue</span>}
          </div>
        </div>
      </section>

      {error && (
        <ErrorState
          title="Background refresh warning"
          message={error.message}
          compact
          onRetry={() => setManualRetry((n) => n + 1)}
        />
      )}

      <DecisionDetails
        key={decision.decision_id}
        decision={decision}
        reliability={reliability}
        reliabilityError={reliabilityError}
        actor={actor}
        analysts={analysts}
        openReview={openReview}
        requestedTab={requestedTab}
        onTabChange={handleTabChange}
        onFeedbackSaved={handleSaved}
        onInspect={onInspect}
      />
    </>
  );
}
