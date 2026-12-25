import { useCallback, useEffect, useMemo, useState } from "react";
import { listNotifications, markNotificationRead } from "../api.js";
import Badge from "../components/ui/Badge.jsx";
import { BellIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import PaginationBar from "../components/ui/PaginationBar.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States.jsx";

const PAGE_SIZE = 100;

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function NotificationsPage({
  unreadNotificationCount,
  onUnreadCountChange,
  onOpenNotification,
  refreshTick,
}) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState("");

  const loadFirstPage = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await listNotifications({ limit: PAGE_SIZE, offset: 0 });
      const loaded = Array.isArray(page.notifications) ? page.notifications : [];
      setItems(loaded);
      setTotal(page.total ?? loaded.length);
      if (typeof page.unread_count === "number") {
        onUnreadCountChange?.(page.unread_count);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load notifications.");
    } finally {
      setLoading(false);
    }
  }, [onUnreadCountChange]);

  useEffect(() => {
    loadFirstPage();
  }, [loadFirstPage, refreshTick]);

  async function handleLoadMore() {
    if (loadingMore || items.length >= total) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await listNotifications({ limit: PAGE_SIZE, offset: items.length });
      const next = Array.isArray(page.notifications) ? page.notifications : [];
      setItems((prev) => {
        const seen = new Set(prev.map((n) => n.notification_id));
        return [...prev, ...next.filter((n) => !seen.has(n.notification_id))];
      });
      setTotal(page.total ?? total);
      if (typeof page.unread_count === "number") {
        onUnreadCountChange?.(page.unread_count);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load more notifications.");
    } finally {
      setLoadingMore(false);
    }
  }

  async function handleMarkRead(notification) {
    if (notification.read_at || busyId) return;
    setBusyId(notification.notification_id);
    try {
      await markNotificationRead(notification.notification_id);
      const readAt = new Date().toISOString();
      setItems((prev) =>
        prev.map((item) =>
          item.notification_id === notification.notification_id
            ? { ...item, read_at: item.read_at || readAt }
            : item,
        ),
      );
      onUnreadCountChange?.(Math.max(0, unreadNotificationCount - 1));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not mark notification as read.");
    } finally {
      setBusyId("");
    }
  }

  const displayed = useMemo(
    () => (unreadOnly ? items.filter((item) => !item.read_at) : items),
    [items, unreadOnly],
  );

  return (
    <>
      <PageHeader
        eyebrow="Analyst Inbox"
        title="Notifications"
        description="Complete paginated notification feed including assignments, SLA expirations, and reopen alerts."
        meta={
          <span className="subtle-count tabular">
            {total} total · {unreadNotificationCount} unread
          </span>
        }
      />

      {error && <ErrorState title="Notifications error" message={error} onRetry={loadFirstPage} />}

      <section className="surface-panel">
        <div className="table-toolbar">
          <div className="filter-segmented" role="group" aria-label="Notification filter">
            <button
              type="button"
              className={`filter-segment-btn${!unreadOnly ? " active" : ""}`}
              onClick={() => setUnreadOnly(false)}
            >
              All loaded ({items.length})
            </button>
            <button
              type="button"
              className={`filter-segment-btn${unreadOnly ? " active" : ""}`}
              onClick={() => setUnreadOnly(true)}
            >
              Unread in loaded ({items.filter((i) => !i.read_at).length})
            </button>
          </div>
          <span className="muted tabular">Total unread across inbox: {unreadNotificationCount}</span>
        </div>

        {loading && items.length === 0 ? (
          <LoadingState label="Loading notifications…" />
        ) : displayed.length === 0 ? (
          <EmptyState
            icon={<BellIcon size={18} />}
            title={unreadOnly ? "No unread notifications loaded" : "No notifications yet"}
            description={
              unreadOnly && unreadNotificationCount > 0
                ? "Load more pages to view older unread notifications."
                : "Review assignments, overdue alerts, and reopen notifications appear here."
            }
          />
        ) : (
          <div className="notification-feed">
            {displayed.map((notification) => (
              <div
                className={`notification-row ${notification.read_at ? "is-read" : "is-unread"}`}
                key={notification.notification_id}
              >
                <div className="notification-row-main">
                  <div className="notification-row-top">
                    <Badge value={notification.event} />
                    <Badge
                      value={notification.read_at ? "muted" : "info"}
                      label={notification.read_at ? "Read" : "Unread"}
                    />
                    <span className="timestamp-cell">{formatTime(notification.created_at)}</span>
                  </div>
                  <strong className="id-text">
                    {notification.payload?.investigation_id || notification.decision_id}
                  </strong>
                  <span className="subline">
                    Delivery: {notification.delivery_status}
                    {notification.delivery_error ? ` · ${notification.delivery_error}` : ""}
                  </span>
                </div>
                <div className="notification-row-actions">
                  {!notification.read_at && (
                    <button
                      type="button"
                      className="button button-secondary compact"
                      onClick={() => handleMarkRead(notification)}
                      disabled={busyId === notification.notification_id}
                    >
                      {busyId === notification.notification_id ? "Saving…" : "Mark read"}
                    </button>
                  )}
                  <button
                    type="button"
                    className="button button-primary compact"
                    onClick={() => onOpenNotification(notification)}
                  >
                    Open investigation
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        <PaginationBar
          loadedCount={items.length}
          totalCount={total}
          itemLabel="notifications"
          loading={loadingMore}
          onLoadMore={handleLoadMore}
        />
      </section>
    </>
  );
}
