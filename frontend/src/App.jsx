import { useCallback, useEffect, useMemo, useState } from "react";
import {
  assignReview,
  authenticateAnalyst,
  checkHealth,
  clearAnalystCredentials,
  claimReview,
  createInvestigation,
  getDecision,
  getReliability,
  listInvestigations,
  listAnalysts,
  listNotifications,
  listReviews,
  markNotificationRead,
  startReview,
  submitReviewDecision,
} from "./api.js";
import DecisionDetails from "./components/DecisionDetails.jsx";
import { normalizeDecisionPhase3 } from "./challenges.js";
import {
  applyTheme,
  persistTheme,
  resolveInitialTheme,
  toggleThemeValue,
} from "./theme.js";

const AGENTS = [
  ["threat_intelligence", "Threat Intelligence"],
  ["context_analysis", "Context Analysis"],
  ["risk_assessment", "Risk Assessment"],
  ["decision_intelligence", "Decision Intelligence"],
];

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function StatusBadge({ value }) {
  const label = (value || "unknown").replaceAll("_", " ");
  return <span className={`status-badge status-${String(value || "unknown").toLowerCase()}`}>{label}</span>;
}

function ThemeToggle({ theme, onToggle }) {
  const nextLabel = theme === "light" ? "Dark theme" : "Light theme";
  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={onToggle}
      aria-label={`Switch to ${nextLabel.toLowerCase()}`}
      title={`Switch to ${nextLabel.toLowerCase()}`}
    >
      <span aria-hidden="true">{theme === "light" ? "☾" : "☀"}</span>
      <span>{nextLabel}</span>
    </button>
  );
}

function AnalystLogin({ onAuthenticated, theme, onToggleTheme }) {
  const [analystId, setAnalystId] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const analyst = await authenticateAnalyst(analystId, password);
      setPassword("");
      onAuthenticated(analyst);
    } catch (loginError) {
      setError(loginError instanceof Error ? loginError.message : "Sign-in failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-shell">
      <div className="login-topbar">
        <ThemeToggle theme={theme} onToggle={onToggleTheme} />
      </div>
      <form className="login-panel" onSubmit={submit}>
        <div className="brand-mark" aria-hidden="true">◈</div>
        <div className="eyebrow">TRUSTSOC ANALYST ACCESS</div>
        <h1>Sign in to review investigations</h1>
        <label><span>Analyst ID</span><input value={analystId} onChange={(event) => setAnalystId(event.target.value)} autoComplete="username" required /></label>
        <label><span>Password</span><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required /></label>
        {error && <div className="inline-error" role="alert">{error}</div>}
        <button className="button button-primary" type="submit" disabled={submitting}>{submitting ? "Signing in…" : "Sign in"}</button>
      </form>
    </main>
  );
}

function OverviewCard({ label, value, detail, accent }) {
  return (
    <article className={`overview-card ${accent || ""}`}>
      <div className="overview-card-label">{label}</div>
      <div className="overview-card-value">{value}</div>
      <div className="overview-card-detail">{detail}</div>
    </article>
  );
}

function NewAlertDialog({ onClose, onCreated }) {
  const [sourceType, setSourceType] = useState("generic_siem_json");
  const [payloadText, setPayloadText] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const textPayload = ["syslog", "network_flow_csv"].includes(sourceType);

  async function submit(event) {
    event.preventDefault();
    setError("");
    let payload;
    try {
      if (textPayload) {
        if (!payloadText.trim()) throw new Error("Payload cannot be empty.");
        payload = payloadText;
      } else {
        payload = JSON.parse(payloadText);
        if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
          throw new Error("Payload JSON must be an object.");
        }
      }
    } catch (parseError) {
      setError(parseError instanceof Error ? parseError.message : "Invalid JSON.");
      return;
    }

    setSubmitting(true);
    try {
      const decision = await createInvestigation({
        source_type: sourceType,
        payload,
      });
      await onCreated(decision);
      onClose();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Alert submission failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="new-alert-title">
        <div className="modal-heading">
          <div>
            <div className="eyebrow">Run the existing four-agent workflow</div>
            <h2 id="new-alert-title">New investigation</h2>
          </div>
          <button className="icon-button" type="button" onClick={onClose} aria-label="Close dialog">×</button>
        </div>
        <form onSubmit={submit}>
          <label className="field-label" htmlFor="source-type">Source format</label>
          <select
            id="source-type"
            className="json-input"
            value={sourceType}
            onChange={(event) => setSourceType(event.target.value)}
          >
            <option value="generic_siem_json">Generic SIEM JSON</option>
            <option value="syslog">Syslog</option>
            <option value="network_flow_csv">Network-flow CSV</option>
            <option value="generic_edr_json">Generic EDR JSON</option>
            <option value="cicids2017">CICIDS2017 flow row (JSON)</option>
          </select>
          <label className="field-label" htmlFor="alert-payload">Security event payload</label>
          <textarea
            id="alert-payload"
            className="json-input"
            value={payloadText}
            onChange={(event) => setPayloadText(event.target.value)}
            placeholder={
              sourceType === "syslog"
                ? "Paste one RFC5424, RFC3164, or unstructured syslog event."
                : sourceType === "network_flow_csv"
                  ? "Paste CSV headers followed by exactly one flow record."
                  : sourceType === "cicids2017"
                    ? "Paste one CICIDS2017 row as JSON, excluding ground-truth labels."
                    : "Paste one source event as a JSON object."
            }
            rows={10}
            required
          />
          <p className="field-help">The backend validates and normalizes this generic format before inference. Ground-truth labels are excluded; no example alert or fabricated values are prefilled.</p>
          {error && <div className="inline-error" role="alert">{error}</div>}
          <div className="form-actions">
            <button type="button" className="button button-secondary" onClick={onClose}>Cancel</button>
            <button type="submit" className="button button-primary" disabled={submitting}>
              {submitting ? "Running agents…" : "Submit alert"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}

function App() {
  const [theme, setTheme] = useState(() => resolveInitialTheme());
  const [analyst, setAnalyst] = useState(null);
  const [health, setHealth] = useState("checking");
  const [healthError, setHealthError] = useState("");
  const [decisions, setDecisions] = useState([]);
  const [reviewQueue, setReviewQueue] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [analysts, setAnalysts] = useState([]);
  const [total, setTotal] = useState(0);
  const [reliability, setReliability] = useState({});
  const [overviewError, setOverviewError] = useState("");
  const [reviewError, setReviewError] = useState("");
  const [reliabilityError, setReliabilityError] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [selectedDecision, setSelectedDecision] = useState(null);
  const [decisionRefresh, setDecisionRefresh] = useState(0);
  const [decisionLoading, setDecisionLoading] = useState(false);
  const [decisionError, setDecisionError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [showNewAlert, setShowNewAlert] = useState(false);
  const [query, setQuery] = useState("");
  const [openReview, setOpenReview] = useState(false);

  const refreshDashboard = useCallback(async (preferredId = "") => {
    if (!analyst) return;
    setRefreshing(true);
    setOverviewError("");
    setReliabilityError("");
    setReviewError("");
    const [healthResult, listResult, reliabilityResult, reviewResult, notificationResult, analystResult] = await Promise.allSettled([
      checkHealth(),
      listInvestigations(),
      getReliability(),
      listReviews(),
      listNotifications(),
      analyst.role === "review_manager" || analyst.role === "admin"
        ? listAnalysts()
        : Promise.resolve({ analysts: [] }),
    ]);

    if (healthResult.status === "fulfilled") {
      setHealth("online");
      setHealthError("");
    } else {
      setHealth("offline");
      setHealthError(healthResult.reason?.message || "API health check failed.");
    }

    if (listResult.status === "fulfilled") {
      const result = listResult.value;
      setDecisions(result.decisions);
      setTotal(result.total);
      setOverviewError("");
      setSelectedId((current) => {
        if (preferredId) return preferredId;
        if (current && result.decisions.some((item) => item.decision_id === current)) {
          return current;
        }
        return result.decisions[0]?.decision_id || "";
      });
    } else {
      setOverviewError(listResult.reason?.message || "Could not load investigations.");
    }

    if (reliabilityResult.status === "fulfilled") {
      setReliability(reliabilityResult.value.agents || {});
      setReliabilityError("");
    } else {
      setReliabilityError(reliabilityResult.reason?.message || "Could not load reliability profiles.");
    }
    if (reviewResult.status === "fulfilled") {
      setReviewQueue(reviewResult.value.reviews || []);
    } else {
      setReviewError(reviewResult.reason?.message || "Could not load review queue.");
    }
    if (notificationResult.status === "fulfilled") {
      setNotifications(notificationResult.value.notifications || []);
    }
    if (analystResult.status === "fulfilled") {
      setAnalysts(analystResult.value.analysts || []);
    } else {
      setAnalysts([]);
    }
    setRefreshing(false);
  }, [analyst]);

  useEffect(() => {
    if (!analyst) return undefined;
    refreshDashboard();
    return undefined;
  }, [analyst, refreshDashboard]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedDecision(null);
      setDecisionError("");
      setDecisionLoading(false);
      return undefined;
    }
    let active = true;
    setDecisionLoading(true);
    setDecisionError("");
    getDecision(selectedId)
      .then((decision) => {
        if (active) setSelectedDecision(decision);
      })
      .catch((error) => {
        if (active) {
          setSelectedDecision(null);
          setDecisionError(error instanceof Error ? error.message : "Could not load this decision.");
        }
      })
      .finally(() => {
        if (active) setDecisionLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedId, decisionRefresh]);

  const overview = useMemo(() => ({
    pending: decisions.filter((item) => item.review_required && !["RESOLVED", "NOT_REQUIRED"].includes(item.review_status)).length,
    awaitingEvidence: decisions.filter((item) => item.review_status === "MORE_EVIDENCE_REQUESTED").length,
    reviewed: decisions.filter((item) => item.review_status === "RESOLVED").length,
    decisionStates: decisions.reduce((counts, item) => {
      const state = item.report_status || "unknown";
      counts[state] = (counts[state] || 0) + 1;
      return counts;
    }, {}),
  }), [decisions]);

  const visibleDecisions = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    if (!normalized) return decisions;
    return decisions.filter((item) =>
      [item.investigation_id, item.alert_id, item.decision_id, item.review_status]
        .some((value) => String(value || "").toLowerCase().includes(normalized)),
    );
  }, [decisions, query]);

  async function handleCreated(decision) {
    setSelectedId(decision.decision_id);
    setSelectedDecision(decision);
    setOpenReview(true);
    await refreshDashboard(decision.decision_id);
  }

  async function handleReviewUpdated() {
    const currentId = selectedId;
    const [updatedDecision] = await Promise.all([
      getDecision(currentId),
      refreshDashboard(currentId),
    ]);
    setSelectedDecision(updatedDecision);
  }

  async function openNotification(notification) {
    if (!notification.read_at) {
      await markNotificationRead(notification.notification_id);
    }
    setSelectedId(notification.decision_id);
    setOpenReview(true);
    await refreshDashboard(notification.decision_id);
  }

  function signOut() {
    clearAnalystCredentials();
    setAnalyst(null);
    setReviewQueue([]);
    setNotifications([]);
  }

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  function handleToggleTheme() {
    setTheme((current) => {
      const next = toggleThemeValue(current);
      persistTheme(next);
      return next;
    });
  }

  if (!analyst) {
    return (
      <AnalystLogin
        onAuthenticated={setAnalyst}
        theme={theme}
        onToggleTheme={handleToggleTheme}
      />
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#" onClick={(event) => event.preventDefault()}>
          <span className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 32 32"><path d="M16 3 27 8v7c0 7.1-4.6 12.2-11 14-6.4-1.8-11-6.9-11-14V8l11-5Z" /><path d="m11 16 3.2 3.2L21.5 12" /></svg>
          </span>
          <span><strong>TrustSOC</strong><small>DECISION INTELLIGENCE</small></span>
        </a>
        <div className="side-label">WORKSPACE</div>
        <div className="side-nav-item active"><span className="nav-glyph">◫</span> Operations</div>
        <div className="side-nav-item"><span className="nav-glyph">⌕</span> Investigations <span className="nav-count">{total}</span></div>
        <div className="side-nav-item"><span className="nav-glyph">▤</span> Review queue <span className="nav-count">{reviewQueue.length}</span></div>
        <div className="side-label side-label-lower">SYSTEM</div>
        <div className="side-nav-item"><span className="nav-glyph">◉</span> Agent reliability</div>
        <div className="sidebar-spacer" />
        <div className="sidebar-note">
          <span className={`health-dot ${health}`} />
          <div><strong>{health === "online" ? "API connected" : health === "checking" ? "Connecting…" : "API unavailable"}</strong>
            <small>{health === "online" ? "Local workflow active" : "Check backend service"}</small></div>
        </div>
        <div className="sidebar-analyst"><strong>{analyst.analyst_id}</strong><span>{analyst.role.replaceAll("_", " ")}</span><button type="button" onClick={signOut}>Sign out</button></div>
        <div className="sidebar-foot">TrustSOC · local academic demo</div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">Security Operations <span>/</span> Overview</div>
          <div className="topbar-actions">
            <ThemeToggle theme={theme} onToggle={handleToggleTheme} />
            <div className={`connection-pill ${health}`}><span className="health-dot" />{health === "online" ? "Connected" : health === "checking" ? "Connecting" : "Disconnected"}</div>
            <button className="button button-secondary refresh-button" onClick={() => refreshDashboard()} disabled={refreshing}>
              <span className={refreshing ? "refresh-icon spinning" : "refresh-icon"}>↻</span>
              {refreshing ? "Refreshing" : "Refresh"}
            </button>
            <span className="notification-count" aria-label={`${notifications.filter((item) => !item.read_at).length} unread notifications`}>
              ♢ {notifications.filter((item) => !item.read_at).length}
            </span>
            <button className="button button-primary" onClick={() => setShowNewAlert(true)}>＋ <span>New investigation</span></button>
          </div>
        </header>

        {(healthError || overviewError || reliabilityError) && (
          <div className="global-error" role="alert">
            <strong>Some dashboard data could not be loaded.</strong>
            <span>{[healthError, overviewError, reliabilityError].filter(Boolean).join(" · ")}</span>
          </div>
        )}

        <section className="page-heading">
          <div>
            <div className="eyebrow">SOC WORKSPACE <span className="heading-dot" /> LIVE FROM TRUSTSOC API</div>
            <h1>Security operations</h1>
            <p>Evidence-led investigations, specialist analysis, and accountable decisions.</p>
          </div>
          <div className="last-updated">Local database <span>·</span> {refreshing ? "Syncing…" : "Synchronized"}</div>
        </section>

        <section className="overview-grid" aria-label="SOC overview">
          <OverviewCard label="Total investigations" value={overviewError ? "—" : total} detail="Persisted decision records" accent="accent-cyan" />
          <OverviewCard label="Needs analyst review" value={overviewError ? "—" : overview.pending} detail="Open persisted reviews" accent="accent-amber" />
          <OverviewCard label="Awaiting evidence" value={overviewError ? "—" : overview.awaitingEvidence} detail="Additional evidence requested" accent="accent-violet" />
          <OverviewCard label="Resolved reviews" value={overviewError ? "—" : overview.reviewed} detail="Feedback and resolution persisted" accent="accent-green" />
        </section>

        <section className="content-card review-queue-section" id="review-queue">
          <div className="section-heading">
            <div><div className="eyebrow">HUMAN REVIEW</div><h2>SOC review queue <span className="subtle-count">{reviewQueue.length}</span></h2></div>
            <span className="queue-overdue">{reviewQueue.filter((item) => item.overdue).length} overdue</span>
          </div>
          {reviewError ? <div className="subtle-error">{reviewError}</div> : reviewQueue.length ? (
            <div className="table-scroll">
              <table className="investigation-table review-queue-table">
                <thead><tr><th>INVESTIGATION</th><th>PRIORITY</th><th>CONFIDENCE</th><th>REVIEW STATUS</th><th>ASSIGNED ANALYST</th><th>EVIDENCE / CHALLENGES</th><th>DUE</th></tr></thead>
                <tbody>{reviewQueue.map((item) => {
                  const phase3 = normalizeDecisionPhase3(item);
                  const blockingCount = phase3.blockingChallengeIds.length;
                  const reopenedCount = phase3.reopenedChallengeIds.length;
                  const totalChallenges = phase3.counts.total;
                  return (
                  <tr key={item.decision_id} className={selectedId === item.decision_id ? "selected-row" : ""} onClick={() => { setSelectedId(item.decision_id); setOpenReview(true); }} tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") { setSelectedId(item.decision_id); setOpenReview(true); } }}>
                    <td><strong className="id-text">{item.investigation_id}</strong><span className="subline">{item.decision_id}</span></td>
                    <td><StatusBadge value={item.priority || "unassessed"} /></td>
                    <td><StatusBadge value={item.confidence || "unassessed"} /></td>
                    <td>
                      <StatusBadge value={item.status} />
                      {item.overdue && <span className="overdue-mark">Overdue</span>}
                      {reopenedCount > 0 && <span className="overdue-mark">Reopened ({reopenedCount})</span>}
                    </td>
                    <td>{item.assigned_analyst_id || "Unassigned"}</td>
                    <td>
                      <span>{item.evidence_count} items · {item.conflicts.length} conflicts</span>
                      {totalChallenges > 0 && (
                        <span className="subline">
                          {blockingCount > 0 ? `${blockingCount} blocking challenge${blockingCount === 1 ? "" : "s"}` : `${totalChallenges} challenge${totalChallenges === 1 ? "" : "s"} resolved/advisory`}
                        </span>
                      )}
                    </td>
                    <td className="timestamp-cell">{formatTime(item.due_at)}</td>
                  </tr>
                  );
                })}</tbody>
              </table>
            </div>
          ) : <div className="empty-state compact-empty">No open reviews are assigned or available to this analyst.</div>}
        </section>

        <section className="content-card notification-panel">
          <div className="section-heading"><div><div className="eyebrow">IN-APPLICATION</div><h2>Analyst notifications <span className="subtle-count">{notifications.filter((item) => !item.read_at).length} unread</span></h2></div></div>
          {notifications.length ? <div className="notification-list">{notifications.slice(0, 8).map((notification) => (
            <button type="button" className={`notification-item ${notification.read_at ? "is-read" : ""}`} key={notification.notification_id} onClick={() => openNotification(notification)}>
              <span className="notification-event"><StatusBadge value={notification.event} /><span>{formatTime(notification.created_at)}</span></span>
              <strong>{notification.payload?.investigation_id || notification.decision_id}</strong>
              <span>{notification.delivery_status}{notification.delivery_error ? ` · ${notification.delivery_error}` : ""}</span>
            </button>
          ))}</div> : <div className="empty-state compact-empty">No persisted notifications for this analyst.</div>}
        </section>

        <section className="content-card investigation-card">
          <div className="section-heading">
            <div>
              <div className="eyebrow">INVESTIGATION QUEUE</div>
              <h2>Recent investigations <span className="subtle-count">{overviewError ? "" : total}</span></h2>
            </div>
            <div className="table-actions">
              <label className="search-box">
                <span aria-hidden="true">⌕</span>
                <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search investigations" aria-label="Search investigations" />
              </label>
              <button className="button button-secondary compact" onClick={() => refreshDashboard()} disabled={refreshing}>↻</button>
            </div>
          </div>
          {overviewError ? (
            <div className="empty-state"><div className="empty-icon">!</div><strong>Investigation list unavailable</strong><span>{overviewError}</span></div>
          ) : decisions.length === 0 ? (
            <div className="empty-state"><div className="empty-icon">⌕</div><strong>No investigations yet</strong><span>Submit an alert to run the real TrustSOC workflow and create the first persisted decision.</span><button className="button button-primary" onClick={() => setShowNewAlert(true)}>Start an investigation</button></div>
          ) : visibleDecisions.length === 0 ? (
            <div className="empty-state compact-empty">No investigations match “{query}”.</div>
          ) : (
            <div className="table-scroll">
              <table className="investigation-table">
                <thead><tr><th>INVESTIGATION / ALERT</th><th>DECISION</th><th>SUFFICIENCY &amp; CHALLENGES</th><th>REVIEW</th><th>AGENT ACTIVITY</th><th>CREATED</th><th /></tr></thead>
                <tbody>
                  {visibleDecisions.map((item) => {
                    const phase3 = normalizeDecisionPhase3(item);
                    const overallStatus = phase3.evidenceSufficiency?.overall?.status;
                    return (
                    <tr key={item.decision_id} className={selectedId === item.decision_id ? "selected-row" : ""} onClick={() => { setSelectedId(item.decision_id); setOpenReview(false); }} tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") { setSelectedId(item.decision_id); setOpenReview(false); } }}>
                      <td><strong className="id-text">{item.investigation_id || "Investigation"}</strong><span className="subline">{item.alert_id || item.decision_id}</span></td>
                      <td><StatusBadge value={item.decision_status} /></td>
                      <td>
                        {overallStatus ? <StatusBadge value={overallStatus} /> : <span className="muted">Legacy record</span>}
                        {phase3.counts.total > 0 && (
                          <span className="subline">
                            {phase3.blockingChallengeIds.length > 0
                              ? `${phase3.blockingChallengeIds.length} blocking · ${phase3.counts.total} total`
                              : `${phase3.counts.total} challenge${phase3.counts.total === 1 ? "" : "s"}`}
                            {phase3.reopenedChallengeIds.length > 0 ? ` · ${phase3.reopenedChallengeIds.length} reopened` : ""}
                          </span>
                        )}
                      </td>
                      <td>
                        <StatusBadge value={item.review_status} />
                        {phase3.reopenedChallengeIds.length > 0 && <span className="overdue-mark">Reopened</span>}
                      </td>
                      <td>
                        <div className="agent-dots" title={AGENTS.map(([id, name]) => `${name}: ${item.agent_activity?.[id] || "missing"}`).join(" · ")}>
                          {AGENTS.map(([id, name]) => <span key={id} className={`agent-dot dot-${item.agent_activity?.[id] || "missing"}`} aria-label={`${name}: ${item.agent_activity?.[id] || "missing"}`} />)}
                        </div>
                      </td>
                      <td className="timestamp-cell">{formatTime(item.created_at)}</td>
                      <td className="row-arrow">›</td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="agent-activity-section">
          <div className="section-heading activity-heading">
            <div><div className="eyebrow">WORKFLOW HEALTH</div><h2>Agent activity</h2></div>
            <span className="muted">{total} persisted investigation{total === 1 ? "" : "s"}</span>
          </div>
          {overviewError ? <div className="subtle-error">{overviewError}</div> : (
            <div className="agent-overview-grid">
              {AGENTS.map(([id, name]) => {
                const seen = decisions.filter((item) => item.agent_activity?.[id]).length;
                const complete = decisions.filter((item) => item.agent_activity?.[id] === "completed").length;
                return (
                  <article className="agent-overview-card" key={id}>
                    <span className={`agent-status-icon ${seen ? "is-active" : ""}`}>{seen ? "✓" : "—"}</span>
                    <div className="agent-overview-copy"><strong>{name}</strong><span>{seen ? `${complete} completed reports of ${seen}` : "No report activity recorded"}</span></div>
                    <span className="agent-activity-bar"><i style={{ width: seen ? `${(complete / seen) * 100}%` : "0%" }} /></span>
                  </article>
                );
              })}
            </div>
          )}
        </section>

        <section className="details-section" id="investigation-details">
          <div className="section-heading details-title">
            <div><div className="eyebrow">DECISION WORKSPACE</div><h2>Investigation details</h2></div>
            {selectedDecision && <span className="detail-id">{selectedDecision.investigation_id}</span>}
          </div>
          {decisionLoading ? <div className="detail-loading"><span className="spinner" /> Loading persisted decision…</div>
            : decisionError ? <div className="detail-error" role="alert"><strong>Could not load decision</strong><span>{decisionError}</span><button className="button button-secondary" onClick={() => setDecisionRefresh((current) => current + 1)}>Retry</button></div>
              : selectedDecision ? <DecisionDetails decision={selectedDecision} reliability={reliability} reliabilityError={reliabilityError} actor={analyst} analysts={analysts} openReview={openReview} onFeedbackSaved={handleReviewUpdated} />
                : <div className="content-card empty-detail"><div className="empty-icon">◈</div><strong>Select an investigation</strong><span>Choose a persisted alert above to inspect findings, evidence, trust, and review history.</span></div>}
        </section>
      </main>

      {showNewAlert && <NewAlertDialog onClose={() => setShowNewAlert(false)} onCreated={handleCreated} />}
    </div>
  );
}

export default App;
