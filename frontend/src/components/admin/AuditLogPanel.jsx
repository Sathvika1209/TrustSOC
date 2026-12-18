import { useCallback, useEffect, useRef, useState } from "react";
import { listOrgAuditEvents } from "../../api.js";
import {
  canManageOrganization,
  createRequestGuard,
  resolveEffectiveAuditOffset,
} from "../../adminHelpers.js";
import {
  AdminFeedbackBanners,
  AdminStatusBadge,
  formatAdminTime,
} from "./AdminShared.jsx";

export default function AuditLogPanel({
  actor,
  targetOrgId,
  refreshSignal,
  onInspect,
}) {
  const allowed = canManageOrganization(actor, targetOrgId);
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [limit, setLimit] = useState(25);
  const [offsetState, setOffsetState] = useState(() => ({
    orgId: targetOrgId,
    offset: 0,
  }));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const reqGuardRef = useRef(null);
  if (!reqGuardRef.current) {
    reqGuardRef.current = createRequestGuard();
  }
  const prevOrgRef = useRef(targetOrgId);

  useEffect(() => {
    const guard = reqGuardRef.current;
    guard.mount();
    return () => guard.unmount();
  }, []);

  const effectiveOffset = resolveEffectiveAuditOffset(offsetState, targetOrgId);

  const loadAuditEvents = useCallback(
    async (nextOffset = 0, nextLimit = 25) => {
      const reqId = reqGuardRef.current.next();
      if (!allowed || !targetOrgId) {
        setEvents([]);
        setTotal(0);
        setLoading(false);
        return;
      }
      setLoading(true);
      setError("");
      try {
        const res = await listOrgAuditEvents(targetOrgId, {
          limit: nextLimit,
          offset: nextOffset,
        });
        if (!reqGuardRef.current.isCurrent(reqId)) return;
        setEvents(res.events || []);
        setTotal(res.total ?? 0);
      } catch (err) {
        if (!reqGuardRef.current.isCurrent(reqId)) return;
        setError(
          err instanceof Error ? err.message : "Could not load admin audit log.",
        );
      } finally {
        if (reqGuardRef.current.isCurrent(reqId)) {
          setLoading(false);
        }
      }
    },
    [allowed, targetOrgId],
  );

  useEffect(() => {
    if (prevOrgRef.current !== targetOrgId) {
      prevOrgRef.current = targetOrgId;
      reqGuardRef.current.invalidate();
      setEvents([]);
      setTotal(0);
      setError("");
    }
    if (offsetState.orgId !== targetOrgId) {
      setOffsetState({ orgId: targetOrgId, offset: 0 });
    }
    loadAuditEvents(effectiveOffset, limit);
  }, [targetOrgId, effectiveOffset, limit, refreshSignal, loadAuditEvents]);

  if (!allowed) {
    return (
      <div className="inline-error" role="alert">
        Administrative audit logs are restricted to authorized administrators for this organization.
      </div>
    );
  }

  const pageStart = total === 0 ? 0 : effectiveOffset + 1;
  const pageEnd = Math.min(effectiveOffset + events.length, total);

  return (
    <div className="admin-panel-stack">
      <AdminFeedbackBanners error={error} onDismissError={() => setError("")} />

      <section className="content-card">
        <div className="section-heading">
          <div>
            <div className="eyebrow">APPEND-ONLY &amp; HASH-VERIFIED</div>
            <h2>
              Administrative audit log{" "}
              <span className="subtle-count">{total} events</span>
            </h2>
          </div>
          <div className="table-actions">
            <label className="admin-inline-select">
              <span className="muted">Rows</span>
              <select
                aria-label="Audit page size"
                value={limit}
                onChange={(e) => {
                  setOffsetState({ orgId: targetOrgId, offset: 0 });
                  setLimit(Number(e.target.value));
                }}
                disabled={loading}
              >
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </label>
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() => loadAuditEvents(effectiveOffset, limit)}
              disabled={loading}
            >
              ↻ Refresh
            </button>
          </div>
        </div>

        {loading && events.length === 0 ? (
          <div className="detail-loading">
            <span className="spinner" /> Loading audit events…
          </div>
        ) : events.length === 0 ? (
          <div className="empty-state compact-empty">
            No administrative audit events recorded for <code>{targetOrgId}</code>.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="investigation-table">
              <thead>
                <tr>
                  <th>SEQ</th>
                  <th>TIMESTAMP</th>
                  <th>ACTION</th>
                  <th>ACTOR</th>
                  <th>RESOURCE</th>
                  <th>HASH</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {events.map((evt) => (
                  <tr key={evt.event_id}>
                    <td className="id-text">#{evt.sequence}</td>
                    <td className="timestamp-cell">{formatAdminTime(evt.created_at)}</td>
                    <td>
                      <AdminStatusBadge value="info" label={evt.action} />
                    </td>
                    <td>
                      <strong className="id-text">{evt.actor_id}</strong>
                      <span className="subline">
                        {evt.actor_organization_id} · {evt.actor_role}
                      </span>
                    </td>
                    <td>
                      <strong>{evt.resource_type}</strong>
                      <span className="subline id-text">
                        {evt.resource_id}
                        {evt.resource_version !== null && evt.resource_version !== undefined
                          ? ` v${evt.resource_version}`
                          : ""}
                      </span>
                    </td>
                    <td className="id-text" title={evt.content_hash}>
                      {String(evt.content_hash || "").slice(0, 12)}…
                    </td>
                    <td>
                      <button
                        type="button"
                        className="button button-secondary compact"
                        onClick={() =>
                          onInspect({
                            title: `Audit event #${evt.sequence} · ${evt.action}`,
                            subtitle: `${evt.resource_type} ${evt.resource_id} (${evt.event_id})`,
                            value: evt,
                          })
                        }
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="admin-pagination-bar">
          <span className="muted">
            Showing {pageStart}–{pageEnd} of {total}
          </span>
          <div className="admin-row-actions">
            <button
              type="button"
              className="button button-secondary compact"
              disabled={loading || effectiveOffset === 0}
              onClick={() =>
                setOffsetState({
                  orgId: targetOrgId,
                  offset: Math.max(0, effectiveOffset - limit),
                })
              }
            >
              Previous
            </button>
            <button
              type="button"
              className="button button-secondary compact"
              disabled={loading || effectiveOffset + limit >= total}
              onClick={() =>
                setOffsetState({
                  orgId: targetOrgId,
                  offset: effectiveOffset + limit,
                })
              }
            >
              Next
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
