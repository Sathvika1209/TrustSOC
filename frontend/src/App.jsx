import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  DEFAULT_ORGANIZATION_ID,
  authenticateAnalyst,
  checkHealth,
  clearAnalystCredentials,
  createInvestigation,
  getDecision,
  getReliability,
  isValidIdentifier,
  listAnalysts,
  listInvestigationsPage,
  listNotifications,
  listReviews,
  markNotificationRead,
} from "./api.js";
import { isAdminActor, resolveActorOrganizationId } from "./adminHelpers.js";
import { normalizeDecisionPhase3 } from "./challenges.js";
import {
  ADMIN_NAV_SECTION,
  NAV_SECTIONS,
  computeAgentActivityMetrics,
  computeOverviewMetrics,
  deduplicateDecisions,
  describeReviewStatus,
  getVisibleNavSections,
  mergeReviewQueuePage,
  partitionReviewQueue,
  persistActiveSection,
  persistSelectedDecisionId,
  persistSidebarCollapsed,
  resolveActiveSection,
  resolveSelectedDecisionId,
  resolveSidebarCollapsed,
} from "./dashboardState.js";
import AdminWorkspace from "./components/AdminWorkspace.jsx";
import DecisionDetails from "./components/DecisionDetails.jsx";
import { ExpandedViewerModal } from "./components/InspectableContent.jsx";
import {
  applyTheme,
  persistTheme,
  resolveInitialTheme,
  toggleThemeValue,
} from "./theme.js";

const POLL_INTERVAL_MS = 30000;
const REVIEW_PAGE_SIZE = 100;

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function StatusBadge({ value, label }) {
  const text = label || (value || "unknown").replaceAll("_", " ");
  return (
    <span className={`status-badge status-${String(value || "unknown").toLowerCase()}`}>
      {text}
    </span>
  );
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
  const [organizationId, setOrganizationId] = useState(DEFAULT_ORGANIZATION_ID);
  const [analystId, setAnalystId] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setError("");
    const targetOrg = organizationId.trim() || DEFAULT_ORGANIZATION_ID;
    if (!isValidIdentifier(targetOrg)) {
      setError(
        "Organization ID must start with a letter or digit and use only letters, digits, '.', '_', or '-'.",
      );
      return;
    }
    setSubmitting(true);
    try {
      const analyst = await authenticateAnalyst(analystId, password, targetOrg);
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
        <ThemeToggle theme={theme} onToggleTheme={onToggleTheme} />
      </div>
      <form className="login-panel" onSubmit={submit}>
        <div className="brand-mark" aria-hidden="true">◈</div>
        <div className="eyebrow">TRUSTSOC ANALYST ACCESS</div>
        <h1>Sign in to review investigations</h1>
        <label>
          <span>Organization ID</span>
          <input
            value={organizationId}
            onChange={(event) => setOrganizationId(event.target.value)}
            placeholder={DEFAULT_ORGANIZATION_ID}
            autoComplete="organization"
            required
          />
        </label>
        <p className="field-help" style={{ marginTop: -8 }}>
          Use <code>{DEFAULT_ORGANIZATION_ID}</code> for default/platform access or enter your organization identifier.
        </p>
        <label>
          <span>Analyst ID</span>
          <input
            value={analystId}
            onChange={(event) => setAnalystId(event.target.value)}
            autoComplete="username"
            required
          />
        </label>
        <label>
          <span>Password</span>
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            required
          />
        </label>
        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}
        <button className="button button-primary" type="submit" disabled={submitting}>
          {submitting ? "Signing in…" : "Sign in"}
        </button>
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
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="new-alert-title">
        <div className="modal-heading">
          <div>
            <div className="eyebrow">Run the existing four-agent workflow</div>
            <h2 id="new-alert-title">New investigation</h2>
          </div>
          <button className="icon-button" type="button" onClick={onClose} aria-label="Close dialog">
            ×
          </button>
        </div>
        <form onSubmit={submit}>
          <label className="field-label" htmlFor="source-type">
            Source format
          </label>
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
          <label className="field-label" htmlFor="alert-payload">
            Security event payload
          </label>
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
          <p className="field-help">
            The backend validates and normalizes this generic format before inference. Ground-truth labels are excluded; no example alert or fabricated values are prefilled.
          </p>
          {error && (
            <div className="inline-error" role="alert">
              {error}
            </div>
          )}
          <div className="form-actions">
            <button type="button" className="button button-secondary" onClick={onClose}>
              Cancel
            </button>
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
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => resolveSidebarCollapsed());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeSection, setActiveSection] = useState(() => resolveActiveSection());

  const [analyst, setAnalyst] = useState(null);
  const [health, setHealth] = useState("checking");
  const [healthError, setHealthError] = useState("");
  const [decisions, setDecisions] = useState([]);
  const [reviewQueue, setReviewQueue] = useState([]);
  const [reviewQueueTotal, setReviewQueueTotal] = useState(0);
  const [loadingMoreReviews, setLoadingMoreReviews] = useState(false);
  const [queueFilter, setQueueFilter] = useState("actionable");
  const [notifications, setNotifications] = useState([]);
  const [unreadNotificationCount, setUnreadNotificationCount] = useState(0);
  const [loadingMoreDecisions, setLoadingMoreDecisions] = useState(false);
  const [analysts, setAnalysts] = useState([]);
  const [total, setTotal] = useState(0);
  const [reliability, setReliability] = useState({});
  const [overviewError, setOverviewError] = useState("");
  const [reviewError, setReviewError] = useState("");
  const [reliabilityError, setReliabilityError] = useState("");
  const [selectedId, setSelectedId] = useState(() => resolveSelectedDecisionId());
  const [selectedDecision, setSelectedDecision] = useState(null);
  const [decisionRefresh, setDecisionRefresh] = useState(0);
  const [decisionLoading, setDecisionLoading] = useState(false);
  const [decisionError, setDecisionError] = useState("");
  const [initialLoaded, setInitialLoaded] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [showNewAlert, setShowNewAlert] = useState(false);
  const [query, setQuery] = useState("");
  const [openReview, setOpenReview] = useState(false);
  const [inspectPayload, setInspectPayload] = useState(null);

  const dashboardReqRef = useRef(0);
  const decisionReqRef = useRef(0);
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const decisionsRef = useRef(decisions);
  decisionsRef.current = decisions;
  const reviewQueueRef = useRef(reviewQueue);
  reviewQueueRef.current = reviewQueue;

  const refreshDashboard = useCallback(
    async (preferredId = "", { silent = false } = {}) => {
      if (!analyst) return;
      const requestId = ++dashboardReqRef.current;
      if (!silent) {
        setRefreshing(true);
      }

      const [
        healthResult,
        listResult,
        reliabilityResult,
        reviewResult,
        notificationResult,
        analystResult,
      ] = await Promise.allSettled([
        checkHealth(),
        listInvestigationsPage({ offset: 0 }),
        getReliability(),
        listReviews(false, { limit: REVIEW_PAGE_SIZE, offset: 0 }),
        listNotifications(),
        analyst.role === "review_manager" || analyst.role === "admin"
          ? listAnalysts()
          : Promise.resolve({ analysts: [] }),
      ]);

      if (requestId !== dashboardReqRef.current) {
        return;
      }

      if (healthResult.status === "fulfilled") {
        setHealth("online");
        setHealthError("");
      } else {
        setHealth("offline");
        setHealthError(healthResult.reason?.message || "API health check failed.");
      }

      if (listResult.status === "fulfilled") {
        const result = listResult.value;
        const freshPage = deduplicateDecisions(result.decisions);
        const mergedDecisions = deduplicateDecisions([...freshPage, ...decisionsRef.current]);
        setDecisions(mergedDecisions);
        setTotal(result.total ?? freshPage.length);
        setOverviewError("");

        const targetId = preferredId || selectedIdRef.current;
        if (targetId && mergedDecisions.some((item) => item.decision_id === targetId)) {
          if (targetId !== selectedIdRef.current) {
            setSelectedId(targetId);
            persistSelectedDecisionId(targetId);
          }
        } else if (freshPage[0]?.decision_id) {
          const fallbackId = freshPage[0].decision_id;
          setSelectedId(fallbackId);
          persistSelectedDecisionId(fallbackId);
        } else {
          setSelectedId("");
          setSelectedDecision(null);
          persistSelectedDecisionId("");
        }
      } else {
        setOverviewError(listResult.reason?.message || "Could not load investigations.");
      }

      if (reliabilityResult.status === "fulfilled") {
        setReliability(reliabilityResult.value.agents || {});
        setReliabilityError("");
      } else {
        setReliabilityError(
          reliabilityResult.reason?.message || "Could not load reliability profiles.",
        );
      }

      if (reviewResult.status === "fulfilled") {
        const result = reviewResult.value;
        const freshReviews = Array.isArray(result.reviews) ? result.reviews : [];
        const pageLimit = result.limit ?? REVIEW_PAGE_SIZE;
        const mergedReviews = mergeReviewQueuePage(
          reviewQueueRef.current,
          freshReviews,
          { pageLimit },
        );
        setReviewQueue(mergedReviews);
        setReviewQueueTotal(result.total ?? mergedReviews.length);
        setReviewError("");
      } else {
        setReviewError(reviewResult.reason?.message || "Could not load review queue.");
      }

      if (notificationResult.status === "fulfilled") {
        const loadedNotifications = notificationResult.value.notifications || [];
        setNotifications(loadedNotifications);
        const reportedUnread = notificationResult.value.unread_count;
        setUnreadNotificationCount(
          typeof reportedUnread === "number"
            ? reportedUnread
            : loadedNotifications.filter((item) => !item.read_at).length,
        );
      }

      if (analystResult.status === "fulfilled") {
        setAnalysts(analystResult.value.analysts || []);
      } else {
        setAnalysts([]);
      }

      setInitialLoaded(true);
      setRefreshing(false);
    },
    [analyst],
  );

  useEffect(() => {
    if (!analyst) return undefined;
    refreshDashboard();

    function onVisibilityOrFocus() {
      if (globalThis?.document?.hidden) return;
      refreshDashboard("", { silent: true });
    }

    const timer = globalThis.setInterval(() => {
      if (!globalThis?.document?.hidden) {
        refreshDashboard("", { silent: true });
      }
    }, POLL_INTERVAL_MS);

    globalThis?.document?.addEventListener?.("visibilitychange", onVisibilityOrFocus);
    globalThis?.window?.addEventListener?.("focus", onVisibilityOrFocus);

    return () => {
      globalThis.clearInterval(timer);
      globalThis?.document?.removeEventListener?.("visibilitychange", onVisibilityOrFocus);
      globalThis?.window?.removeEventListener?.("focus", onVisibilityOrFocus);
    };
  }, [analyst, refreshDashboard]);

  useEffect(() => {
    if (!analyst || !selectedId) {
      if (!selectedId) {
        setSelectedDecision(null);
        setDecisionError("");
        setDecisionLoading(false);
      }
      return undefined;
    }

    const requestId = ++decisionReqRef.current;
    const isSameLoaded = selectedDecision?.decision_id === selectedId;
    if (!isSameLoaded) {
      setSelectedDecision(null);
      setDecisionLoading(true);
    }
    setDecisionError("");

    getDecision(selectedId)
      .then((decision) => {
        if (requestId === decisionReqRef.current) {
          setSelectedDecision(decision);
          setDecisionError("");
        }
      })
      .catch((error) => {
        if (requestId === decisionReqRef.current) {
          if (!isSameLoaded) {
            setSelectedDecision(null);
          }
          setDecisionError(
            error instanceof Error ? error.message : "Could not load this decision.",
          );
        }
      })
      .finally(() => {
        if (requestId === decisionReqRef.current) {
          setDecisionLoading(false);
        }
      });

    return () => {
      decisionReqRef.current += 1;
    };
  }, [analyst, selectedId, decisionRefresh]);

  const partitionedQueue = useMemo(() => partitionReviewQueue(reviewQueue), [reviewQueue]);
  const displayedQueue =
    queueFilter === "awaiting"
      ? partitionedQueue.awaitingEvidence
      : partitionedQueue.actionable;

  const overview = useMemo(
    () => computeOverviewMetrics(decisions, reviewQueue),
    [decisions, reviewQueue],
  );

  const agentMetrics = useMemo(
    () => computeAgentActivityMetrics(decisions, selectedDecision),
    [decisions, selectedDecision],
  );

  const visibleDecisions = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    if (!normalized) return decisions;
    return decisions.filter((item) =>
      [item.investigation_id, item.alert_id, item.decision_id, item.review_status]
        .some((value) => String(value || "").toLowerCase().includes(normalized)),
    );
  }, [decisions, query]);

  function selectInvestigation(decisionId, { review = false } = {}) {
    if (!decisionId) return;
    if (selectedDecision?.decision_id !== decisionId) {
      setSelectedDecision(null);
      setDecisionLoading(true);
    }
    setOpenReview(review);
    setSelectedId(decisionId);
    persistSelectedDecisionId(decisionId);
    setDecisionRefresh((current) => current + 1);
    globalThis?.document
      ?.getElementById("investigation-details")
      ?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
  }

  async function handleCreated(decision) {
    setSelectedDecision(decision);
    setDecisionLoading(false);
    setOpenReview(true);
    setSelectedId(decision.decision_id);
    persistSelectedDecisionId(decision.decision_id);
    await refreshDashboard(decision.decision_id);
    setDecisionRefresh((current) => current + 1);
  }

  async function handleReviewUpdated() {
    const currentId = selectedIdRef.current;
    await Promise.all([
      refreshDashboard(currentId),
      currentId
        ? getDecision(currentId).then((fresh) => {
            if (selectedIdRef.current === currentId) {
              setSelectedDecision(fresh);
            }
          })
        : Promise.resolve(),
    ]);
  }

  async function openNotification(notification) {
    if (!notification.read_at) {
      await markNotificationRead(notification.notification_id);
    }
    selectInvestigation(notification.decision_id, { review: true });
    await refreshDashboard(notification.decision_id);
  }

  async function handleLoadMoreInvestigations() {
    if (loadingMoreDecisions || decisions.length >= total) return;
    setLoadingMoreDecisions(true);
    try {
      const page = await listInvestigationsPage({ offset: decisions.length });
      setDecisions((prev) => deduplicateDecisions([...prev, ...page.decisions]));
      setTotal(page.total);
      setOverviewError("");
    } catch (error) {
      setOverviewError(
        error instanceof Error ? error.message : "Could not load more investigations.",
      );
    } finally {
      setLoadingMoreDecisions(false);
    }
  }

  async function handleLoadMoreReviews() {
    if (loadingMoreReviews || reviewQueue.length >= reviewQueueTotal) return;
    setLoadingMoreReviews(true);
    try {
      const page = await listReviews(false, {
        limit: REVIEW_PAGE_SIZE,
        offset: reviewQueue.length,
      });
      const items = Array.isArray(page.reviews) ? page.reviews : [];
      setReviewQueue((prev) => deduplicateDecisions([...prev, ...items]));
      setReviewQueueTotal(page.total ?? reviewQueueTotal);
      setReviewError("");
    } catch (error) {
      setReviewError(
        error instanceof Error ? error.message : "Could not load more reviews.",
      );
    } finally {
      setLoadingMoreReviews(false);
    }
  }

  function handleAuthenticated(authenticatedAnalyst) {
    decisionsRef.current = [];
    reviewQueueRef.current = [];
    setDecisions([]);
    setReviewQueue([]);
    setReviewQueueTotal(0);
    setLoadingMoreReviews(false);
    setNotifications([]);
    setUnreadNotificationCount(0);
    setLoadingMoreDecisions(false);
    setAnalysts([]);
    setReliability({});
    setTotal(0);
    setSelectedId("");
    setSelectedDecision(null);
    setOverviewError("");
    setReviewError("");
    setReliabilityError("");
    setDecisionError("");
    setInitialLoaded(false);
    setActiveSection(
      resolveActiveSection(globalThis?.sessionStorage, authenticatedAnalyst),
    );
    setAnalyst(authenticatedAnalyst);
  }

  function signOut() {
    clearAnalystCredentials();
    decisionsRef.current = [];
    reviewQueueRef.current = [];
    setAnalyst(null);
    setDecisions([]);
    setReviewQueue([]);
    setReviewQueueTotal(0);
    setLoadingMoreReviews(false);
    setNotifications([]);
    setUnreadNotificationCount(0);
    setLoadingMoreDecisions(false);
    setAnalysts([]);
    setReliability({});
    setTotal(0);
    setSelectedId("");
    setSelectedDecision(null);
    setOverviewError("");
    setReviewError("");
    setReliabilityError("");
    setDecisionError("");
    setInspectPayload(null);
    setShowNewAlert(false);
    setInitialLoaded(false);
    setActiveSection("investigations");
    persistActiveSection("investigations");
  }

  function handleNavigateSection(section) {
    if (section.id === ADMIN_NAV_SECTION.id && !isAdminActor(analyst)) {
      return;
    }
    setActiveSection(section.id);
    persistActiveSection(section.id);
    setMobileMenuOpen(false);
    if (section.id !== ADMIN_NAV_SECTION.id) {
      globalThis?.setTimeout?.(() => {
        globalThis?.document
          ?.getElementById(section.targetId)
          ?.scrollIntoView?.({ behavior: "smooth", block: "start" });
      }, 0);
    }
  }

  function handleToggleSidebar() {
    setSidebarCollapsed((current) => {
      const next = !current;
      persistSidebarCollapsed(next);
      return next;
    });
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
        onAuthenticated={handleAuthenticated}
        theme={theme}
        onToggleTheme={handleToggleTheme}
      />
    );
  }

  const isAdmin = isAdminActor(analyst);
  const activeOrgId = resolveActorOrganizationId(analyst);
  const visibleNavSections = getVisibleNavSections(analyst);
  const showingAdminWorkspace = isAdmin && activeSection === ADMIN_NAV_SECTION.id;
  const activeNavMeta =
    visibleNavSections.find((item) => item.id === activeSection) ||
    visibleNavSections[0];

  return (
    <div className={`app-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      {mobileMenuOpen && (
        <div
          className="sidebar-backdrop"
          role="presentation"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <aside className={`sidebar ${mobileMenuOpen ? "mobile-open" : ""}`} aria-label="Workspace navigation">
        <div className="sidebar-top-row">
          <a className="brand" href="#" onClick={(event) => event.preventDefault()} title="TrustSOC">
            <span className="brand-mark" aria-hidden="true">
              <svg viewBox="0 0 32 32">
                <path d="M16 3 27 8v7c0 7.1-4.6 12.2-11 14-6.4-1.8-11-6.9-11-14V8l11-5Z" />
                <path d="m11 16 3.2 3.2L21.5 12" />
              </svg>
            </span>
            {!sidebarCollapsed && (
              <span>
                <strong>TrustSOC</strong>
                <small>DECISION INTELLIGENCE</small>
              </span>
            )}
          </a>
          <button
            type="button"
            className="sidebar-collapse-btn"
            onClick={handleToggleSidebar}
            aria-expanded={!sidebarCollapsed}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {sidebarCollapsed ? "»" : "«"}
          </button>
        </div>

        <nav className="sidebar-nav">
          {!sidebarCollapsed && <div className="side-label">WORKSPACE</div>}
          {visibleNavSections.map((section) => {
            const count =
              section.id === "investigations"
                ? total
                : section.id === "review-queue"
                  ? partitionedQueue.actionable.length
                  : null;
            return (
              <button
                key={section.id}
                type="button"
                className={`side-nav-item ${activeSection === section.id ? "active" : ""}`}
                onClick={() => handleNavigateSection(section)}
                title={section.label}
                aria-label={section.label}
                aria-current={activeSection === section.id ? "page" : undefined}
              >
                <span className="nav-glyph" aria-hidden="true">
                  {section.icon}
                </span>
                {!sidebarCollapsed && (
                  <>
                    <span className="nav-label">{section.label}</span>
                    {count !== null && <span className="nav-count">{count}</span>}
                  </>
                )}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-spacer" />

        <div
          className="sidebar-note"
          title={health === "online" ? "API connected" : health === "checking" ? "Connecting" : "API unavailable"}
        >
          <span className={`health-dot ${health}`} />
          {!sidebarCollapsed && (
            <div>
              <strong>
                {health === "online"
                  ? "API connected"
                  : health === "checking"
                    ? "Connecting…"
                    : "API unavailable"}
              </strong>
              <small>
                {health === "online" ? "Local workflow active" : "Check backend service"}
              </small>
            </div>
          )}
        </div>

        <div
          className="sidebar-analyst"
          title={`${analyst.analyst_id} (${analyst.role}) · ${activeOrgId}`}
        >
          {sidebarCollapsed ? (
            <button type="button" onClick={signOut} title="Sign out" aria-label="Sign out">
              ⎋
            </button>
          ) : (
            <>
              <strong>{analyst.analyst_id}</strong>
              <span>
                {analyst.role.replaceAll("_", " ")} · <code className="id-text">{activeOrgId}</code>
              </span>
              <button type="button" onClick={signOut}>
                Sign out
              </button>
            </>
          )}
        </div>

        {!sidebarCollapsed && <div className="sidebar-foot">TrustSOC · Decision platform</div>}
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="button button-secondary compact mobile-nav-toggle"
              onClick={() => setMobileMenuOpen((open) => !open)}
              aria-label="Toggle navigation menu"
            >
              ☰
            </button>
            <div className="breadcrumb">
              Security Operations <span>/</span> <code className="id-text">{activeOrgId}</code>{" "}
              <span>/</span> {activeNavMeta.label}
            </div>
          </div>
          <div className="topbar-actions">
            <ThemeToggle theme={theme} onToggle={handleToggleTheme} />
            <div className={`connection-pill ${health}`}>
              <span className="health-dot" />
              {health === "online" ? "Connected" : health === "checking" ? "Connecting" : "Disconnected"}
            </div>
            <button
              className="button button-secondary refresh-button"
              onClick={() => {
                refreshDashboard();
                setDecisionRefresh((c) => c + 1);
              }}
              disabled={refreshing}
            >
              <span className={refreshing ? "refresh-icon spinning" : "refresh-icon"}>↻</span>
              {refreshing ? "Refreshing" : "Refresh"}
            </button>
            <span
              className="notification-count"
              aria-label={`${unreadNotificationCount} unread notifications`}
            >
              ♢ {unreadNotificationCount}
            </span>
            <button className="button button-primary" onClick={() => setShowNewAlert(true)}>
              ＋ <span>New investigation</span>
            </button>
          </div>
        </header>

        {showingAdminWorkspace ? (
          <AdminWorkspace
            key={`${analyst.analyst_id}@${activeOrgId}`}
            actor={analyst}
            onInspect={setInspectPayload}
            onSignOut={signOut}
          />
        ) : (
          <>

        {(healthError || overviewError || reliabilityError) && (
          <div className="global-error" role="alert">
            <strong>Some dashboard data could not be loaded.</strong>
            <span>{[healthError, overviewError, reliabilityError].filter(Boolean).join(" · ")}</span>
          </div>
        )}

        <section className="page-heading">
          <div>
            <div className="eyebrow">
              SOC WORKSPACE <span className="heading-dot" /> LIVE FROM TRUSTSOC API
            </div>
            <h1>Security operations</h1>
            <p>Evidence-led investigations, specialist analysis, and accountable decisions.</p>
          </div>
          <div className="last-updated">
            Local database <span>·</span> {refreshing ? "Syncing…" : "Synchronized"}
          </div>
        </section>

        <section className="overview-grid" aria-label="SOC overview">
          <OverviewCard
            label="Total investigations"
            value={overviewError ? "—" : !initialLoaded ? "…" : total}
            detail="Persisted decision records"
            accent="accent-cyan"
          />
          <OverviewCard
            label="Needs analyst action"
            value={overviewError ? "—" : !initialLoaded ? "…" : overview.needsAction}
            detail={
              reviewQueue.length < reviewQueueTotal
                ? `Loaded ${reviewQueue.length} of ${reviewQueueTotal} open reviews`
                : "Pending, assigned, in review, or reopened"
            }
            accent="accent-amber"
          />
          <OverviewCard
            label="Awaiting evidence"
            value={overviewError ? "—" : !initialLoaded ? "…" : overview.awaitingEvidence}
            detail={
              reviewQueue.length < reviewQueueTotal
                ? `From ${reviewQueue.length} of ${reviewQueueTotal} loaded open reviews`
                : "Submitted with Request More Evidence"
            }
            accent="accent-violet"
          />
          <OverviewCard
            label="Resolved reviews"
            value={overviewError ? "—" : !initialLoaded ? "…" : overview.reviewed}
            detail="Completed decisions & feedback"
            accent="accent-green"
          />
        </section>

        <section className="content-card review-queue-section" id="review-queue">
          <div className="section-heading">
            <div>
              <div className="eyebrow">HUMAN REVIEW</div>
              <h2>
                SOC review queue{" "}
                <span className="subtle-count">
                  {partitionedQueue.actionable.length} actionable
                  {reviewQueue.length < reviewQueueTotal
                    ? ` · ${reviewQueue.length} of ${reviewQueueTotal} loaded`
                    : ""}
                </span>
              </h2>
            </div>
            <div className="table-actions">
              <div className="filter-row" role="group" aria-label="Review queue filter">
                <button
                  type="button"
                  className={`filter-pill ${queueFilter === "actionable" ? "active" : ""}`}
                  onClick={() => setQueueFilter("actionable")}
                >
                  Needs action ({partitionedQueue.actionable.length})
                </button>
                <button
                  type="button"
                  className={`filter-pill ${queueFilter === "awaiting" ? "active" : ""}`}
                  onClick={() => setQueueFilter("awaiting")}
                >
                  Awaiting evidence ({partitionedQueue.awaitingEvidence.length})
                </button>
              </div>
              <span className="queue-overdue">
                {partitionedQueue.actionable.filter((item) => item.overdue).length} overdue
              </span>
            </div>
          </div>

          {reviewError ? (
            <div className="subtle-error">{reviewError}</div>
          ) : !initialLoaded && refreshing ? (
            <div className="detail-loading">
              <span className="spinner" /> Loading review queue…
            </div>
          ) : displayedQueue.length ? (
            <div className="table-scroll">
              <table className="investigation-table review-queue-table">
                <thead>
                  <tr>
                    <th>INVESTIGATION</th>
                    <th>PRIORITY</th>
                    <th>CONFIDENCE</th>
                    <th>REVIEW STATE</th>
                    <th>ASSIGNED ANALYST</th>
                    <th>EVIDENCE / CHALLENGES</th>
                    <th>DUE</th>
                  </tr>
                </thead>
                <tbody>
                  {displayedQueue.map((item) => {
                    const phase3 = normalizeDecisionPhase3(item);
                    const blockingCount = phase3.blockingChallengeIds.length;
                    const reopenedCount = phase3.reopenedChallengeIds.length;
                    const totalChallenges = phase3.counts.total;
                    return (
                      <tr
                        key={item.decision_id}
                        className={selectedId === item.decision_id ? "selected-row" : ""}
                        onClick={() => selectInvestigation(item.decision_id, { review: true })}
                        tabIndex={0}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") {
                            selectInvestigation(item.decision_id, { review: true });
                          }
                        }}
                      >
                        <td>
                          <strong className="id-text">{item.investigation_id}</strong>
                          <span className="subline">{item.decision_id}</span>
                        </td>
                        <td>
                          <StatusBadge value={item.priority || "unassessed"} />
                        </td>
                        <td>
                          <StatusBadge value={item.confidence || "unassessed"} />
                        </td>
                        <td>
                          <StatusBadge value={item.status} />
                          <span className="subline">{describeReviewStatus(item.status)}</span>
                          {item.overdue && <span className="overdue-mark">Overdue</span>}
                          {reopenedCount > 0 && (
                            <span className="overdue-mark">Reopened ({reopenedCount})</span>
                          )}
                        </td>
                        <td>{item.assigned_analyst_id || "Unassigned"}</td>
                        <td>
                          <span>
                            {item.evidence_count} items · {item.conflicts.length} conflicts
                          </span>
                          {totalChallenges > 0 && (
                            <span className="subline">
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
          ) : (
            <div className="empty-state compact-empty">
              {queueFilter === "awaiting"
                ? "No reviews are currently awaiting additional evidence."
                : "No immediate analyst actions are pending. Submitted and resolved investigations remain visible in Recent investigations below."}
            </div>
          )}
          {!reviewError && reviewQueue.length > 0 && reviewQueue.length < reviewQueueTotal && (
            <div className="admin-pagination-bar">
              <span className="muted">
                Showing {reviewQueue.length} of {reviewQueueTotal} open reviews
              </span>
              <button
                type="button"
                className="button button-secondary compact"
                onClick={handleLoadMoreReviews}
                disabled={loadingMoreReviews}
              >
                {loadingMoreReviews ? "Loading…" : "Load more"}
              </button>
            </div>
          )}
        </section>

        <section className="content-card notification-panel">
          <div className="section-heading">
            <div>
              <div className="eyebrow">IN-APPLICATION</div>
              <h2>
                Analyst notifications{" "}
                <span className="subtle-count">
                  {unreadNotificationCount} unread
                </span>
              </h2>
            </div>
          </div>
          {notifications.length ? (
            <div className="notification-list">
              {notifications.slice(0, 8).map((notification) => (
                <button
                  type="button"
                  className={`notification-item ${notification.read_at ? "is-read" : ""}`}
                  key={notification.notification_id}
                  onClick={() => openNotification(notification)}
                >
                  <span className="notification-event">
                    <StatusBadge value={notification.event} />
                    <span>{formatTime(notification.created_at)}</span>
                  </span>
                  <strong>{notification.payload?.investigation_id || notification.decision_id}</strong>
                  <span>
                    {notification.delivery_status}
                    {notification.delivery_error ? ` · ${notification.delivery_error}` : ""}
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <div className="empty-state compact-empty">
              No persisted notifications for this analyst.
            </div>
          )}
        </section>

        <section className="content-card investigation-card" id="investigations-section">
          <div className="section-heading">
            <div>
              <div className="eyebrow">INVESTIGATION QUEUE</div>
              <h2>
                Recent investigations <span className="subtle-count">{overviewError ? "" : total}</span>
              </h2>
            </div>
            <div className="table-actions">
              <label className="search-box">
                <span aria-hidden="true">⌕</span>
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search investigations"
                  aria-label="Search investigations"
                />
              </label>
              <button
                className="button button-secondary compact"
                onClick={() => {
                  refreshDashboard();
                  setDecisionRefresh((c) => c + 1);
                }}
                disabled={refreshing}
                title="Refresh investigations and reports"
              >
                ↻
              </button>
            </div>
          </div>
          {overviewError ? (
            <div className="empty-state">
              <div className="empty-icon">!</div>
              <strong>Investigation list unavailable</strong>
              <span>{overviewError}</span>
            </div>
          ) : !initialLoaded && refreshing ? (
            <div className="detail-loading">
              <span className="spinner" /> Loading persisted investigations…
            </div>
          ) : decisions.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">⌕</div>
              <strong>No investigations yet</strong>
              <span>
                Submit an alert to run the real TrustSOC workflow and create the first persisted decision.
              </span>
              <button className="button button-primary" onClick={() => setShowNewAlert(true)}>
                Start an investigation
              </button>
            </div>
          ) : visibleDecisions.length === 0 ? (
            <div className="empty-state compact-empty">No investigations match “{query}”.</div>
          ) : (
            <div className="table-scroll">
              <table className="investigation-table">
                <thead>
                  <tr>
                    <th>INVESTIGATION / ALERT</th>
                    <th>DECISION</th>
                    <th>SUFFICIENCY &amp; CHALLENGES</th>
                    <th>REVIEW</th>
                    <th>AGENT ACTIVITY</th>
                    <th>CREATED</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {visibleDecisions.map((item) => {
                    const phase3 = normalizeDecisionPhase3(item);
                    const overallStatus = phase3.evidenceSufficiency?.overall?.status;
                    return (
                      <tr
                        key={item.decision_id}
                        className={selectedId === item.decision_id ? "selected-row" : ""}
                        onClick={() => selectInvestigation(item.decision_id, { review: false })}
                        tabIndex={0}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") {
                            selectInvestigation(item.decision_id, { review: false });
                          }
                        }}
                      >
                        <td>
                          <strong className="id-text">{item.investigation_id || "Investigation"}</strong>
                          <span className="subline">{item.alert_id || item.decision_id}</span>
                        </td>
                        <td>
                          <StatusBadge value={item.decision_status} />
                        </td>
                        <td>
                          {overallStatus ? (
                            <StatusBadge value={overallStatus} />
                          ) : (
                            <span className="muted">Legacy record</span>
                          )}
                          {phase3.counts.total > 0 && (
                            <span className="subline">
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
                          <StatusBadge value={item.review_status} />
                          {phase3.reopenedChallengeIds.length > 0 &&
                            String(item.review_status || "").toUpperCase() !== "RESOLVED" && (
                              <span className="overdue-mark">Reopened</span>
                            )}
                        </td>
                        <td>
                          <div
                            className="agent-dots"
                            title={agentMetrics
                              .map(
                                (m) =>
                                  `${m.label}: ${item.agent_activity?.[m.agentId] || "not generated"}`,
                              )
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
                        <td className="row-arrow">›</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {!overviewError && decisions.length > 0 && decisions.length < total && (
            <div className="admin-pagination-bar">
              <span className="muted">
                Showing {decisions.length} of {total}
              </span>
              <button
                type="button"
                className="button button-secondary compact"
                onClick={handleLoadMoreInvestigations}
                disabled={loadingMoreDecisions}
              >
                {loadingMoreDecisions ? "Loading…" : "Load more"}
              </button>
            </div>
          )}
        </section>

        <section className="agent-activity-section" id="agent-activity-section">
          <div className="section-heading activity-heading">
            <div>
              <div className="eyebrow">WORKFLOW HEALTH</div>
              <h2>Agent activity &amp; reliability</h2>
            </div>
            <span className="muted">
              {overviewError
                ? "Report metrics unavailable"
                : !initialLoaded
                  ? "Loading persisted reports…"
                  : `${decisions.length} loaded investigation${decisions.length === 1 ? "" : "s"}`}
            </span>
          </div>
          {overviewError ? (
            <div className="subtle-error">{overviewError}</div>
          ) : !initialLoaded && refreshing ? (
            <div className="detail-loading">
              <span className="spinner" /> Computing agent completion counts…
            </div>
          ) : (
            <div className="agent-overview-grid">
              {agentMetrics.map((metric) => (
                <article className="agent-overview-card" key={metric.agentId}>
                  <span
                    className={`agent-status-icon tone-${metric.indicatorTone}`}
                    aria-label={`${metric.label}: ${metric.statusSummary}`}
                  >
                    {metric.indicatorGlyph}
                  </span>
                  <div className="agent-overview-copy">
                    <strong>{metric.label}</strong>
                    <span>{metric.statusSummary}</span>
                  </div>
                  <span className="agent-activity-bar">
                    <i
                      className={`tone-${metric.indicatorTone}`}
                      style={{ width: `${metric.completionPercent}%` }}
                    />
                  </span>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="details-section" id="investigation-details">
          <div className="section-heading details-title">
            <div>
              <div className="eyebrow">DECISION WORKSPACE</div>
              <h2>Investigation details</h2>
            </div>
            {selectedDecision && (
              <span className="detail-id">{selectedDecision.investigation_id}</span>
            )}
          </div>
          {decisionLoading ? (
            <div className="detail-loading">
              <span className="spinner" /> Loading persisted decision…
            </div>
          ) : decisionError ? (
            <div className="detail-error" role="alert">
              <strong>Could not load decision</strong>
              <span>{decisionError}</span>
              <button
                className="button button-secondary"
                onClick={() => setDecisionRefresh((current) => current + 1)}
              >
                Retry
              </button>
            </div>
          ) : selectedDecision ? (
            <DecisionDetails
              key={selectedDecision.decision_id}
              decision={selectedDecision}
              reliability={reliability}
              reliabilityError={reliabilityError}
              actor={analyst}
              analysts={analysts}
              openReview={openReview}
              onFeedbackSaved={handleReviewUpdated}
              onInspect={setInspectPayload}
            />
          ) : (
            <div className="content-card empty-detail">
              <div className="empty-icon">◈</div>
              <strong>Select an investigation</strong>
              <span>
                Choose a persisted alert above to inspect findings, evidence, trust, and review history.
              </span>
            </div>
          )}
        </section>
          </>
        )}
      </main>

      {showNewAlert && (
        <NewAlertDialog onClose={() => setShowNewAlert(false)} onCreated={handleCreated} />
      )}

      <ExpandedViewerModal payload={inspectPayload} onClose={() => setInspectPayload(null)} />
    </div>
  );
}

export default App;
