import { Link, useLocation } from "react-router-dom";
import {
  ROUTES,
  getBreadcrumbs,
  getVisibleNavGroups,
  resolveNavActiveId,
} from "../../router.js";
import {
  BellIcon,
  BrandShieldIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  LogoutIcon,
  MenuIcon,
  MoonIcon,
  NavIcon,
  PinIcon,
  PlusIcon,
  RefreshIcon,
  SunIcon,
} from "../ui/Icons.jsx";

export default function AppShell({
  analyst,
  activeOrgId,
  health,
  theme,
  onToggleTheme,
  sidebarCollapsed,
  sidebarPinned,
  onToggleSidebar,
  onTogglePin,
  mobileMenuOpen,
  setMobileMenuOpen,
  onSignOut,
  totalInvestigations,
  actionableReviewCount,
  unreadNotificationCount,
  refreshing,
  onRefresh,
  onOpenNewAlert,
  children,
}) {
  const location = useLocation();
  const activeNavId = resolveNavActiveId(location.pathname);
  const breadcrumbs = getBreadcrumbs(location.pathname);
  const navGroups = getVisibleNavGroups(analyst);
  const nextThemeLabel = theme === "light" ? "Dark" : "Light";

  return (
    <div className={`app-shell${sidebarCollapsed ? " sidebar-collapsed" : ""}`}>
      {mobileMenuOpen && (
        <div
          className="sidebar-backdrop"
          role="presentation"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <aside
        className={`sidebar${mobileMenuOpen ? " mobile-open" : ""}`}
        aria-label="Primary navigation"
      >
        <div className="sidebar-top-row">
          <Link
            className="brand"
            to={ROUTES.OVERVIEW}
            title="TrustSOC"
            onClick={() => setMobileMenuOpen(false)}
          >
            <span className="brand-mark">
              <BrandShieldIcon size={17} />
            </span>
            {!sidebarCollapsed && (
              <span className="brand-copy">
                <strong>TrustSOC</strong>
                <small>Security Operations</small>
              </span>
            )}
          </Link>
          <div className="sidebar-controls">
            {!sidebarCollapsed && (
              <button
                type="button"
                className={`sidebar-icon-btn${sidebarPinned ? " is-active" : ""}`}
                onClick={onTogglePin}
                aria-pressed={sidebarPinned}
                aria-label={sidebarPinned ? "Unpin sidebar" : "Pin sidebar"}
                title={sidebarPinned ? "Unpin sidebar" : "Pin sidebar"}
              >
                <PinIcon size={14} />
              </button>
            )}
            <button
              type="button"
              className="sidebar-icon-btn"
              onClick={onToggleSidebar}
              aria-expanded={!sidebarCollapsed}
              aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {sidebarCollapsed ? <ChevronRightIcon size={15} /> : <ChevronLeftIcon size={15} />}
            </button>
          </div>
        </div>

        <nav className="sidebar-nav">
          {navGroups.map((group) => (
            <div className="sidebar-group" key={group.id}>
              {!sidebarCollapsed && <div className="side-label">{group.label}</div>}
              {group.items.map((item) => {
                const isActive = activeNavId === item.id;
                const badgeCount =
                  item.id === "investigations"
                    ? totalInvestigations
                    : item.id === "reviews"
                      ? actionableReviewCount
                      : null;
                return (
                  <Link
                    key={item.id}
                    to={item.path}
                    className={`side-nav-item${isActive ? " active" : ""}`}
                    aria-current={isActive ? "page" : undefined}
                    title={item.label}
                    onClick={() => setMobileMenuOpen(false)}
                  >
                    <span className="nav-glyph">
                      <NavIcon id={item.id} size={16} />
                    </span>
                    {!sidebarCollapsed && (
                      <>
                        <span className="nav-label">{item.label}</span>
                        {badgeCount !== null && badgeCount > 0 && (
                          <span
                            className={`nav-count${item.id === "reviews" ? " tone-warn" : ""}`}
                          >
                            {badgeCount}
                          </span>
                        )}
                      </>
                    )}
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-spacer" />

        <div className="sidebar-footer">
          <div
            className="sidebar-health"
            title={
              health === "online"
                ? "API connected"
                : health === "checking"
                  ? "Connecting to API"
                  : "API unavailable"
            }
          >
            <span className={`health-dot ${health}`} aria-hidden="true" />
            {!sidebarCollapsed && (
              <div className="sidebar-health-copy">
                <strong>
                  {health === "online"
                    ? "API connected"
                    : health === "checking"
                      ? "Connecting…"
                      : "API unavailable"}
                </strong>
                <small>{health === "online" ? "Live database" : "Check backend service"}</small>
              </div>
            )}
          </div>

          <div
            className="sidebar-analyst"
            title={`${analyst.analyst_id} (${analyst.role}) · ${activeOrgId}`}
          >
            {sidebarCollapsed ? (
              <button
                type="button"
                className="sidebar-icon-btn"
                onClick={onSignOut}
                aria-label="Sign out"
                title="Sign out"
              >
                <LogoutIcon size={15} />
              </button>
            ) : (
              <>
                <strong className="sidebar-analyst-id">{analyst.analyst_id}</strong>
                <div className="sidebar-analyst-meta">
                  <span>{analyst.role.replaceAll("_", " ")}</span>
                  <span>·</span>
                  <code className="id-text">{activeOrgId}</code>
                </div>
                <button
                  type="button"
                  className="sidebar-signout-btn"
                  onClick={onSignOut}
                >
                  <LogoutIcon size={13} />
                  <span>Sign out</span>
                </button>
              </>
            )}
          </div>
        </div>
      </aside>

      <div className="main-viewport">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="button button-secondary compact mobile-nav-toggle"
              onClick={() => setMobileMenuOpen((open) => !open)}
              aria-label="Toggle navigation menu"
            >
              <MenuIcon size={16} />
            </button>
            <nav className="breadcrumbs" aria-label="Breadcrumb">
              {breadcrumbs.map((crumb, idx) => (
                <span
                  key={`${crumb.label}-${idx}`}
                  style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}
                >
                  {idx > 0 && <span className="breadcrumb-sep">/</span>}
                  {crumb.to && idx < breadcrumbs.length - 1 ? (
                    <Link className="breadcrumb-link" to={crumb.to}>
                      {crumb.label}
                    </Link>
                  ) : (
                    <span className="breadcrumb-current">{crumb.label}</span>
                  )}
                </span>
              ))}
            </nav>
          </div>

          <div className="topbar-actions">
            <button
              type="button"
              className="button button-secondary compact"
              onClick={onToggleTheme}
              aria-label={`Switch to ${nextThemeLabel.toLowerCase()} theme`}
              title={`Switch to ${nextThemeLabel.toLowerCase()} theme`}
            >
              {theme === "light" ? <MoonIcon size={14} /> : <SunIcon size={14} />}
              <span className="topbar-label-hide-sm">{nextThemeLabel}</span>
            </button>

            <button
              type="button"
              className="button button-secondary compact"
              onClick={onRefresh}
              disabled={refreshing}
              title="Refresh live SOC data"
              aria-label="Refresh live SOC data"
            >
              <RefreshIcon size={14} className={refreshing ? "spinning" : ""} />
              <span className="topbar-label-hide-sm">{refreshing ? "Syncing" : "Refresh"}</span>
            </button>

            <Link
              to={ROUTES.NOTIFICATIONS}
              className={`topbar-icon-link${unreadNotificationCount > 0 ? " has-unread" : ""}`}
              aria-label={`${unreadNotificationCount} unread notifications`}
              title="Open notifications inbox"
            >
              <BellIcon size={14} />
              <span>{unreadNotificationCount}</span>
            </Link>

            <button
              type="button"
              className="button button-primary compact"
              onClick={onOpenNewAlert}
            >
              <PlusIcon size={14} />
              <span className="topbar-label-hide-sm">New investigation</span>
            </button>
          </div>
        </header>

        <main className="page-scroll">
          <div className="page-container">{children}</div>
        </main>
      </div>
    </div>
  );
}
