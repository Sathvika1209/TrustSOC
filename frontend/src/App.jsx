import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
  useParams,
} from "react-router-dom";
import {
  checkHealth,
  clearAnalystCredentials,
  getReliability,
  listAnalysts,
  listInvestigationsPage,
  listNotifications,
  listReviews,
  markNotificationRead,
} from "./api.js";
import { isAdminActor, resolveActorOrganizationId } from "./adminHelpers.js";
import {
  computeAgentActivityMetrics,
  computeOverviewMetrics,
  deduplicateDecisions,
  mergeReviewQueuePage,
  partitionReviewQueue,
  persistSidebarCollapsed,
  persistSidebarPinned,
  resolveSidebarCollapsed,
  resolveSidebarPinned,
} from "./dashboardState.js";
import {
  ADMIN_TAB_IDS,
  ROUTES,
  buildAdminPath,
  buildInvestigationPath,
  safeReturnPath,
} from "./router.js";
import AdminWorkspace from "./components/AdminWorkspace.jsx";
import AnalystLogin from "./components/AnalystLogin.jsx";
import { ExpandedViewerModal } from "./components/InspectableContent.jsx";
import AppShell from "./components/layout/AppShell.jsx";
import NewAlertDialog from "./components/NewAlertDialog.jsx";
import ErrorBoundary from "./components/ui/ErrorBoundary.jsx";
import AccessDeniedPage from "./pages/AccessDeniedPage.jsx";
import EvidencePage from "./pages/EvidencePage.jsx";
import IntegrationsPage from "./pages/IntegrationsPage.jsx";
import InvestigationDetailPage from "./pages/InvestigationDetailPage.jsx";
import InvestigationsPage from "./pages/InvestigationsPage.jsx";
import NotFoundPage from "./pages/NotFoundPage.jsx";
import NotificationsPage from "./pages/NotificationsPage.jsx";
import OverviewPage from "./pages/OverviewPage.jsx";
import ReliabilityPage from "./pages/ReliabilityPage.jsx";
import ReviewQueuePage from "./pages/ReviewQueuePage.jsx";
import {
  applyTheme,
  persistTheme,
  resolveInitialTheme,
  toggleThemeValue,
} from "./theme.js";

const POLL_INTERVAL_MS = 30000;
const REVIEW_PAGE_SIZE = 100;

function AdminRouteWrapper({ analyst, activeOrgId, onInspect, onSignOut }) {
  const { tab = "organizations" } = useParams();
  const navigate = useNavigate();

  if (!isAdminActor(analyst)) {
    return (
      <AccessDeniedPage
        title="Administration restricted"
        description="Only organization or platform administrators can access tenant governance, analyst accounts, policies, and audit logs."
      />
    );
  }

  if (!ADMIN_TAB_IDS.includes(tab)) {
    return <Navigate to={buildAdminPath("organizations")} replace />;
  }

  return (
    <AdminWorkspace
      key={`${activeOrgId}:${analyst.analyst_id}`}
      actor={analyst}
      activeTab={tab}
      onTabChange={(nextTab) => navigate(buildAdminPath(nextTab))}
      onInspect={onInspect}
      onSignOut={onSignOut}
    />
  );
}

function ProtectedShell({
  analyst,
  location,
  children,
}) {
  if (!analyst) {
    const returnTo = `${location.pathname}${location.search}`;
    return <Navigate to={ROUTES.LOGIN} replace state={{ from: returnTo }} />;
  }
  return children;
}

function App() {
  const location = useLocation();
  const navigate = useNavigate();

  const [theme, setTheme] = useState(() => resolveInitialTheme());
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => resolveSidebarCollapsed());
  const [sidebarPinned, setSidebarPinned] = useState(() => resolveSidebarPinned());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [analyst, setAnalyst] = useState(null);
  const [health, setHealth] = useState("checking");
  const [healthError, setHealthError] = useState("");
  const [decisions, setDecisions] = useState([]);
  const [reviewQueue, setReviewQueue] = useState([]);
  const [reviewQueueTotal, setReviewQueueTotal] = useState(0);
  const [loadingMoreReviews, setLoadingMoreReviews] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [unreadNotificationCount, setUnreadNotificationCount] = useState(0);
  const [loadingMoreDecisions, setLoadingMoreDecisions] = useState(false);
  const [analysts, setAnalysts] = useState([]);
  const [total, setTotal] = useState(0);
  const [reliability, setReliability] = useState({});
  const [overviewError, setOverviewError] = useState("");
  const [reviewError, setReviewError] = useState("");
  const [reliabilityError, setReliabilityError] = useState("");
  const [initialLoaded, setInitialLoaded] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [showNewAlert, setShowNewAlert] = useState(false);
  const [newAlertFormat, setNewAlertFormat] = useState("generic_siem_json");
  const [inspectPayload, setInspectPayload] = useState(null);

  const dashboardReqRef = useRef(0);
  const decisionsRef = useRef(decisions);
  decisionsRef.current = decisions;
  const reviewQueueRef = useRef(reviewQueue);
  reviewQueueRef.current = reviewQueue;

  useEffect(() => {
    applyTheme(theme);
    persistTheme(theme);
  }, [theme]);

  const handleToggleTheme = useCallback(() => {
    setTheme((prev) => toggleThemeValue(prev));
  }, []);

  const handleToggleSidebar = useCallback(() => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      persistSidebarCollapsed(next);
      return next;
    });
  }, []);

  const handleTogglePin = useCallback(() => {
    setSidebarPinned((prev) => {
      const next = !prev;
      persistSidebarPinned(next);
      if (next) {
        setSidebarCollapsed(false);
        persistSidebarCollapsed(false);
      }
      return next;
    });
  }, []);

  const refreshDashboard = useCallback(
    async ({ silent = false } = {}) => {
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
      refreshDashboard({ silent: true });
    }

    const timer = globalThis.setInterval(() => {
      if (!globalThis?.document?.hidden) {
        refreshDashboard({ silent: true });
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

  const partitionedQueue = useMemo(() => partitionReviewQueue(reviewQueue), [reviewQueue]);
  const overview = useMemo(
    () => computeOverviewMetrics(decisions, reviewQueue),
    [decisions, reviewQueue],
  );
  const agentMetrics = useMemo(
    () => computeAgentActivityMetrics(decisions),
    [decisions],
  );

  const handleManualRefresh = useCallback(async () => {
    setRefreshTick((t) => t + 1);
    await refreshDashboard();
  }, [refreshDashboard]);

  const handleOpenNewAlert = useCallback((format = "generic_siem_json") => {
    setNewAlertFormat(typeof format === "string" ? format : "generic_siem_json");
    setShowNewAlert(true);
  }, []);

  async function handleCreated(decision) {
    setDecisions((prev) => deduplicateDecisions([decision, ...prev]));
    setRefreshTick((t) => t + 1);
    await refreshDashboard();
    if (decision?.decision_id) {
      navigate(`${buildInvestigationPath(decision.decision_id)}?tab=review`);
    }
  }

  async function handleReviewUpdated() {
    setRefreshTick((t) => t + 1);
    await refreshDashboard();
  }

  async function openNotification(notification) {
    if (!notification?.read_at && notification?.notification_id) {
      try {
        await markNotificationRead(notification.notification_id);
        setUnreadNotificationCount((count) => Math.max(0, count - 1));
      } catch {
        // Do not block opening the linked investigation if mark-read fails transiently.
      }
    }
    if (notification?.decision_id) {
      navigate(`${buildInvestigationPath(notification.decision_id)}?tab=review`);
    }
    setRefreshTick((t) => t + 1);
    await refreshDashboard();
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
    setOverviewError("");
    setReviewError("");
    setReliabilityError("");
    setInitialLoaded(false);
    setAnalyst(authenticatedAnalyst);
    const destination = safeReturnPath(location.state?.from);
    navigate(destination, { replace: true });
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
    setOverviewError("");
    setReviewError("");
    setReliabilityError("");
    setInspectPayload(null);
    setShowNewAlert(false);
    setMobileMenuOpen(false);
    setInitialLoaded(false);
    navigate(ROUTES.LOGIN, { replace: true });
  }

  const activeOrgId = analyst ? resolveActorOrganizationId(analyst) : "";

  return (
    <>
      <Routes>
        <Route
          path={ROUTES.LOGIN}
          element={
            analyst ? (
              <Navigate to={safeReturnPath(location.state?.from)} replace />
            ) : (
              <AnalystLogin
                onAuthenticated={handleAuthenticated}
                theme={theme}
                onToggleTheme={handleToggleTheme}
              />
            )
          }
        />

        <Route
          path="*"
          element={
            <ProtectedShell analyst={analyst} location={location}>
              <AppShell
                analyst={analyst}
                activeOrgId={activeOrgId}
                health={health}
                theme={theme}
                onToggleTheme={handleToggleTheme}
                sidebarCollapsed={sidebarCollapsed}
                sidebarPinned={sidebarPinned}
                onToggleSidebar={handleToggleSidebar}
                onTogglePin={handleTogglePin}
                mobileMenuOpen={mobileMenuOpen}
                setMobileMenuOpen={setMobileMenuOpen}
                onSignOut={signOut}
                totalInvestigations={total}
                actionableReviewCount={partitionedQueue.actionable.length}
                unreadNotificationCount={unreadNotificationCount}
                refreshing={refreshing}
                onRefresh={handleManualRefresh}
                onOpenNewAlert={() => handleOpenNewAlert("generic_siem_json")}
              >
                <ErrorBoundary resetKey={location.pathname}>
                  <Routes>
                    <Route path={ROUTES.ROOT} element={<Navigate to={ROUTES.OVERVIEW} replace />} />
                    <Route
                      path={ROUTES.OVERVIEW}
                      element={
                        <OverviewPage
                          initialLoaded={initialLoaded}
                          refreshing={refreshing}
                          total={total}
                          overview={overview}
                          overviewError={overviewError}
                          reviewError={reviewError}
                          reliabilityError={reliabilityError}
                          healthError={healthError}
                          decisions={decisions}
                          partitionedQueue={partitionedQueue}
                          reviewQueueCount={reviewQueue.length}
                          reviewQueueTotal={reviewQueueTotal}
                          agentMetrics={agentMetrics}
                          notifications={notifications}
                          unreadNotificationCount={unreadNotificationCount}
                          onOpenNewAlert={() => handleOpenNewAlert("generic_siem_json")}
                          onRefresh={handleManualRefresh}
                          onOpenNotification={openNotification}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.INVESTIGATIONS}
                      element={
                        <InvestigationsPage
                          initialLoaded={initialLoaded}
                          refreshing={refreshing}
                          decisions={decisions}
                          total={total}
                          overviewError={overviewError}
                          agentMetrics={agentMetrics}
                          loadingMoreDecisions={loadingMoreDecisions}
                          onLoadMoreDecisions={handleLoadMoreInvestigations}
                          onOpenNewAlert={() => handleOpenNewAlert("generic_siem_json")}
                          onRefresh={handleManualRefresh}
                        />
                      }
                    />
                    <Route
                      path={`${ROUTES.INVESTIGATIONS}/:decisionId`}
                      element={
                        <InvestigationDetailPage
                          actor={analyst}
                          analysts={analysts}
                          reliability={reliability}
                          reliabilityError={reliabilityError}
                          onFeedbackSaved={handleReviewUpdated}
                          onInspect={setInspectPayload}
                          refreshTick={refreshTick}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.REVIEWS}
                      element={
                        <ReviewQueuePage
                          initialLoaded={initialLoaded}
                          refreshing={refreshing}
                          reviewQueue={reviewQueue}
                          reviewQueueTotal={reviewQueueTotal}
                          reviewError={reviewError}
                          loadingMoreReviews={loadingMoreReviews}
                          onLoadMoreReviews={handleLoadMoreReviews}
                          onRefresh={handleManualRefresh}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.EVIDENCE}
                      element={
                        <EvidencePage
                          decisions={decisions}
                          onInspect={setInspectPayload}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.RELIABILITY}
                      element={
                        <ReliabilityPage
                          initialLoaded={initialLoaded}
                          refreshing={refreshing}
                          reliability={reliability}
                          reliabilityError={reliabilityError}
                          agentMetrics={agentMetrics}
                          loadedDecisionCount={decisions.length}
                          onRefresh={handleManualRefresh}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.NOTIFICATIONS}
                      element={
                        <NotificationsPage
                          unreadNotificationCount={unreadNotificationCount}
                          onUnreadCountChange={setUnreadNotificationCount}
                          onOpenNotification={openNotification}
                          refreshTick={refreshTick}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.INTEGRATIONS}
                      element={
                        <IntegrationsPage
                          actor={analyst}
                          health={health}
                          refreshTick={refreshTick}
                          onOpenNewAlertWithFormat={(format) => handleOpenNewAlert(format)}
                        />
                      }
                    />
                    <Route
                      path={ROUTES.ADMIN}
                      element={<Navigate to={buildAdminPath("organizations")} replace />}
                    />
                    <Route
                      path={`${ROUTES.ADMIN}/:tab`}
                      element={
                        <AdminRouteWrapper
                          analyst={analyst}
                          activeOrgId={activeOrgId}
                          onInspect={setInspectPayload}
                          onSignOut={signOut}
                        />
                      }
                    />
                    <Route path="*" element={<NotFoundPage pathname={location.pathname} />} />
                  </Routes>
                </ErrorBoundary>
              </AppShell>
            </ProtectedShell>
          }
        />
      </Routes>

      {analyst && showNewAlert && (
        <NewAlertDialog
          initialSourceType={newAlertFormat}
          onClose={() => setShowNewAlert(false)}
          onCreated={handleCreated}
        />
      )}

      {analyst && inspectPayload && (
        <ExpandedViewerModal
          payload={inspectPayload}
          onClose={() => setInspectPayload(null)}
        />
      )}
    </>
  );
}

export default App;
