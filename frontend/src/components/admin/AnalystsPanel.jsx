import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  activateOrgAnalyst,
  deactivateOrgAnalyst,
  listOrgAnalysts,
  provisionOrgAnalyst,
  updateOrgAnalyst,
} from "../../api.js";
import {
  PERMITTED_ANALYST_ROLES,
  canManageOrganization,
  createRequestGuard,
  getAnalystActionGuards,
  requiresSelfSessionResetAfterUpdate,
  validateIdentifierInput,
} from "../../adminHelpers.js";
import {
  AdminFeedbackBanners,
  AdminStatusBadge,
  ConfirmModal,
  formatAdminTime,
} from "./AdminShared.jsx";

export default function AnalystsPanel({
  actor,
  organization,
  targetOrgId,
  refreshSignal = 0,
  onMutated,
  onSignOut,
}) {
  const allowed = canManageOrganization(actor, targetOrgId);
  const orgArchived =
    String(organization?.status || "").toLowerCase() === "archived";

  const [analysts, setAnalysts] = useState([]);
  const [includeDisabled, setIncludeDisabled] = useState(true);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [selfReauthRequired, setSelfReauthRequired] = useState(false);
  const [busyKey, setBusyKey] = useState("");

  // Provision form state
  const [showProvision, setShowProvision] = useState(false);
  const [provId, setProvId] = useState("");
  const [provDisplayName, setProvDisplayName] = useState("");
  const [provRole, setProvRole] = useState("reviewer");
  const [provPassword, setProvPassword] = useState("");
  const [provEnabled, setProvEnabled] = useState(true);
  const [provError, setProvError] = useState("");

  // Edit modal state
  const [editTarget, setEditTarget] = useState(null);
  const [editDisplayName, setEditDisplayName] = useState("");
  const [editPassword, setEditPassword] = useState("");
  const [editError, setEditError] = useState("");

  // Deactivate confirmation state
  const [deactivateTarget, setDeactivateTarget] = useState(null);

  const loadGuardRef = useRef(null);
  if (!loadGuardRef.current) {
    loadGuardRef.current = createRequestGuard();
  }
  const activeOrgRef = useRef(targetOrgId);
  activeOrgRef.current = targetOrgId;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const guard = loadGuardRef.current;
    guard.mount();
    return () => {
      mountedRef.current = false;
      guard.unmount();
    };
  }, []);

  const loadAnalysts = useCallback(async () => {
    const reqId = loadGuardRef.current.next();
    const reqOrgId = targetOrgId;
    if (!allowed || !reqOrgId) {
      setAnalysts([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await listOrgAnalysts(reqOrgId, { includeDisabled });
      if (!loadGuardRef.current.isCurrent(reqId) || activeOrgRef.current !== reqOrgId) {
        return;
      }
      setAnalysts(res.analysts || []);
    } catch (err) {
      if (!loadGuardRef.current.isCurrent(reqId) || activeOrgRef.current !== reqOrgId) {
        return;
      }
      setError(err instanceof Error ? err.message : "Could not load analysts.");
    } finally {
      if (loadGuardRef.current.isCurrent(reqId) && activeOrgRef.current === reqOrgId) {
        setLoading(false);
      }
    }
  }, [allowed, targetOrgId, includeDisabled]);

  useEffect(() => {
    loadGuardRef.current.invalidate();
    setAnalysts([]);
    setShowProvision(false);
    setEditTarget(null);
    setDeactivateTarget(null);
    setProvError("");
    setEditError("");
    setError("");
    setNotice("");
    setBusyKey("");
  }, [targetOrgId]);

  useEffect(() => {
    loadAnalysts();
  }, [loadAnalysts, refreshSignal]);

  const filteredAnalysts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return analysts;
    return analysts.filter((item) =>
      [item.analyst_id, item.display_name, item.role]
        .some((val) => String(val || "").toLowerCase().includes(q)),
    );
  }, [analysts, search]);

  async function handleProvision(event) {
    event.preventDefault();
    if (!allowed || orgArchived || busyKey) return;
    setProvError("");
    setError("");
    setNotice("");

    const idErr = validateIdentifierInput(provId, "Analyst ID");
    if (idErr) {
      setProvError(idErr);
      return;
    }
    if (provPassword.length < 8) {
      setProvError("Password must be at least 8 characters.");
      return;
    }

    const mutationOrgId = targetOrgId;
    setBusyKey("provision-analyst");
    try {
      const payload = {
        analyst_id: provId.trim(),
        role: provRole,
        password: provPassword,
        enabled: provEnabled,
      };
      if (provDisplayName.trim()) {
        payload.display_name = provDisplayName.trim();
      }
      const res = await provisionOrgAnalyst(mutationOrgId, payload);
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setProvId("");
      setProvDisplayName("");
      setProvRole("reviewer");
      setProvPassword("");
      setProvEnabled(true);
      setShowProvision(false);
      setNotice(
        `Provisioned analyst '${res.analyst.analyst_id}' (${res.analyst.role}) in ${mutationOrgId}.`,
      );
      await loadAnalysts();
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        onMutated?.();
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setProvError(err instanceof Error ? err.message : "Could not provision analyst.");
    } finally {
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        setBusyKey("");
      }
    }
  }

  function openEditModal(item) {
    const guards = getAnalystActionGuards(actor, organization, item);
    if (!guards.canEdit) return;
    setEditTarget(item);
    setEditDisplayName(item.display_name || "");
    setEditPassword("");
    setEditError("");
  }

  async function handleSaveEdit(event) {
    event.preventDefault();
    if (!editTarget || !allowed || orgArchived || busyKey) return;
    const guards = getAnalystActionGuards(actor, organization, editTarget);
    if (!guards.canEdit) return;
    setEditError("");
    setError("");
    setNotice("");

    const cleanDisplay = editDisplayName.trim();
    const origDisplay = editTarget.display_name || "";
    const displayChanged = cleanDisplay !== origDisplay;
    const passwordChanged = editPassword.length > 0;

    if (!displayChanged && !passwordChanged) {
      setEditError("Change the display name or enter a new password to update.");
      return;
    }
    if (passwordChanged && editPassword.length < 8) {
      setEditError("Rotated password must be at least 8 characters.");
      return;
    }

    const payload = {};
    if (displayChanged) {
      payload.display_name = cleanDisplay || null;
    }
    if (passwordChanged) {
      payload.password = editPassword;
    }

    const mutationOrgId = targetOrgId;
    setBusyKey(`edit:${editTarget.analyst_id}`);
    try {
      const updatedRes = await updateOrgAnalyst(
        mutationOrgId,
        editTarget.analyst_id,
        payload,
      );
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      const updatedId = updatedRes.analyst.analyst_id;
      const selfReset = requiresSelfSessionResetAfterUpdate(
        actor,
        mutationOrgId,
        updatedId,
        { passwordChanged },
      );
      setEditPassword("");
      setEditTarget(null);
      if (selfReset) {
        setSelfReauthRequired(true);
        setNotice(
          `Your password for '${updatedId}' was rotated. Your current Basic authentication session may now be rejected until you sign in again with the new password.`,
        );
      } else {
        setNotice(
          `Updated analyst '${updatedId}'${passwordChanged ? " (password rotated)" : ""}.`,
        );
        await loadAnalysts();
        if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
          onMutated?.();
        }
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setEditError(err instanceof Error ? err.message : "Failed to update analyst.");
    } finally {
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        setBusyKey("");
      }
    }
  }

  async function handleActivate(item) {
    const guards = getAnalystActionGuards(actor, organization, item);
    if (!guards.canActivate || busyKey) return;
    setError("");
    setNotice("");
    const mutationOrgId = targetOrgId;
    setBusyKey(`activate:${item.analyst_id}`);
    try {
      await activateOrgAnalyst(mutationOrgId, item.analyst_id);
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setNotice(`Activated analyst '${item.analyst_id}'.`);
      await loadAnalysts();
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        onMutated?.();
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setError(err instanceof Error ? err.message : "Could not activate analyst.");
    } finally {
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        setBusyKey("");
      }
    }
  }

  async function handleConfirmDeactivate() {
    if (!deactivateTarget || busyKey) return;
    const guards = getAnalystActionGuards(actor, organization, deactivateTarget);
    if (!guards.canDeactivate) return;
    setError("");
    setNotice("");
    const mutationOrgId = targetOrgId;
    setBusyKey(`deactivate:${deactivateTarget.analyst_id}`);
    try {
      await deactivateOrgAnalyst(mutationOrgId, deactivateTarget.analyst_id);
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setNotice(`Deactivated analyst '${deactivateTarget.analyst_id}'.`);
      setDeactivateTarget(null);
      await loadAnalysts();
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        onMutated?.();
      }
    } catch (err) {
      if (!mountedRef.current || activeOrgRef.current !== mutationOrgId) return;
      setError(err instanceof Error ? err.message : "Could not deactivate analyst.");
      setDeactivateTarget(null);
    } finally {
      if (mountedRef.current && activeOrgRef.current === mutationOrgId) {
        setBusyKey("");
      }
    }
  }

  if (!allowed) {
    return (
      <div className="inline-error" role="alert">
        You are not authorized to manage analysts for this organization.
      </div>
    );
  }

  return (
    <div className="admin-panel-stack">
      <AdminFeedbackBanners
        error={error}
        notice={notice}
        onDismissError={() => setError("")}
        onDismissNotice={() => setNotice("")}
      />

      {selfReauthRequired && (
        <div className="reopened-banner admin-banner" role="alert">
          <div>
            <strong>Session re-authentication required:</strong> You rotated your own
            password. Sign out and sign back in with your new password before making
            further API requests.
          </div>
          {onSignOut && (
            <button
              type="button"
              className="button button-primary compact"
              onClick={onSignOut}
            >
              Sign out to re-authenticate
            </button>
          )}
        </div>
      )}

      {orgArchived && (
        <div className="reopened-banner" role="status">
          Organization <code>{targetOrgId}</code> is archived. Analyst provisioning, edits, and status changes are disabled.
        </div>
      )}

      <section className="content-card">
        <div className="section-heading">
          <div>
            <div className="eyebrow">ORGANIZATION DIRECTORY</div>
            <h2>
              Analysts in {targetOrgId}{" "}
              <span className="subtle-count">{filteredAnalysts.length}</span>
            </h2>
          </div>
          <div className="table-actions">
            <label className="search-box">
              <span aria-hidden="true">⌕</span>
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search analysts"
                aria-label="Search analysts"
              />
            </label>
            <label className="evidence-chip-option">
              <input
                type="checkbox"
                checked={includeDisabled}
                onChange={(e) => setIncludeDisabled(e.target.checked)}
                disabled={loading}
              />
              <span>Include disabled</span>
            </label>
            <button
              type="button"
              className="button button-secondary compact"
              onClick={loadAnalysts}
              disabled={loading}
              title="Refresh analysts"
            >
              ↻
            </button>
            <button
              type="button"
              className="button button-primary"
              disabled={orgArchived || Boolean(busyKey)}
              onClick={() => {
                setProvError("");
                setShowProvision(true);
              }}
            >
              ＋ Provision analyst
            </button>
          </div>
        </div>

        {loading && analysts.length === 0 ? (
          <div className="detail-loading">
            <span className="spinner" /> Loading analysts…
          </div>
        ) : analysts.length === 0 ? (
          <div className="empty-state compact-empty">
            No analysts exist in <code>{targetOrgId}</code>.
          </div>
        ) : filteredAnalysts.length === 0 ? (
          <div className="empty-state compact-empty">
            No analysts match “{search}”.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="investigation-table">
              <thead>
                <tr>
                  <th>ANALYST</th>
                  <th>ROLE</th>
                  <th>STATUS</th>
                  <th>CREATED</th>
                  <th>UPDATED</th>
                  <th>ACTIONS</th>
                </tr>
              </thead>
              <tbody>
                {filteredAnalysts.map((item) => {
                  const guards = getAnalystActionGuards(actor, organization, item);
                  return (
                    <tr key={item.analyst_id}>
                      <td>
                        <strong className="id-text">{item.analyst_id}</strong>
                        <span className="subline">
                          {item.display_name || "No display name"}
                          {guards.isSelf ? " · Current session" : ""}
                        </span>
                      </td>
                      <td>
                        <AdminStatusBadge value={item.role} />
                      </td>
                      <td>
                        <AdminStatusBadge
                          value={item.enabled ? "active" : "disabled"}
                          label={item.enabled ? "enabled" : "disabled"}
                        />
                      </td>
                      <td className="timestamp-cell">{formatAdminTime(item.created_at)}</td>
                      <td className="timestamp-cell">{formatAdminTime(item.updated_at)}</td>
                      <td>
                        <div className="admin-row-actions">
                          <button
                            type="button"
                            className="button button-secondary compact"
                            disabled={!guards.canEdit || Boolean(busyKey)}
                            onClick={() => openEditModal(item)}
                          >
                            Edit
                          </button>
                          {item.enabled ? (
                            <button
                              type="button"
                              className="button button-danger compact"
                              disabled={!guards.canDeactivate || Boolean(busyKey)}
                              title={guards.deactivateDisabledReason || "Deactivate analyst"}
                              onClick={() => setDeactivateTarget(item)}
                            >
                              Deactivate
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="button button-secondary compact"
                              disabled={!guards.canActivate || Boolean(busyKey)}
                              onClick={() => handleActivate(item)}
                            >
                              {busyKey === `activate:${item.analyst_id}`
                                ? "Activating…"
                                : "Activate"}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {showProvision && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !busyKey) {
              setProvPassword("");
              setShowProvision(false);
            }
          }}
        >
          <section
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="provision-analyst-title"
          >
            <div className="modal-heading">
              <div>
                <div className="eyebrow">TENANT ANALYST DIRECTORY</div>
                <h2 id="provision-analyst-title">Provision analyst in {targetOrgId}</h2>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => {
                  setProvPassword("");
                  setShowProvision(false);
                }}
                disabled={Boolean(busyKey)}
                aria-label="Close provision dialog"
              >
                ×
              </button>
            </div>
            <form onSubmit={handleProvision}>
              <div className="form-grid">
                <div>
                  <label className="field-label" htmlFor="prov-analyst-id">
                    Analyst ID
                  </label>
                  <input
                    id="prov-analyst-id"
                    value={provId}
                    onChange={(e) => setProvId(e.target.value)}
                    placeholder="e.g. soc-analyst-1"
                    required
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="prov-display-name">
                    Display name
                  </label>
                  <input
                    id="prov-display-name"
                    value={provDisplayName}
                    onChange={(e) => setProvDisplayName(e.target.value)}
                    placeholder="Optional display name"
                  />
                </div>
              </div>
              <div className="form-grid">
                <div>
                  <label className="field-label" htmlFor="prov-role">
                    Role
                  </label>
                  <select
                    id="prov-role"
                    value={provRole}
                    onChange={(e) => setProvRole(e.target.value)}
                  >
                    {PERMITTED_ANALYST_ROLES.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="field-label" htmlFor="prov-password">
                    Initial password (min 8 chars)
                  </label>
                  <input
                    id="prov-password"
                    type="password"
                    autoComplete="new-password"
                    value={provPassword}
                    onChange={(e) => setProvPassword(e.target.value)}
                    required
                  />
                </div>
              </div>
              <label className="evidence-chip-option" style={{ marginTop: 10 }}>
                <input
                  type="checkbox"
                  checked={provEnabled}
                  onChange={(e) => setProvEnabled(e.target.checked)}
                />
                <span>Account enabled immediately</span>
              </label>
              <p className="field-help">
                Passwords are transmitted once for server-side scrypt hashing and cleared immediately after submission.
              </p>
              {provError && (
                <div className="inline-error" role="alert" style={{ marginTop: 10 }}>
                  {provError}
                </div>
              )}
              <div className="form-actions">
                <button
                  type="button"
                  className="button button-secondary"
                  onClick={() => {
                    setProvPassword("");
                    setShowProvision(false);
                  }}
                  disabled={Boolean(busyKey)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="button button-primary"
                  disabled={Boolean(busyKey)}
                >
                  {busyKey === "provision-analyst" ? "Provisioning…" : "Provision analyst"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {editTarget && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !busyKey) {
              setEditPassword("");
              setEditTarget(null);
            }
          }}
        >
          <section
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="edit-analyst-title"
          >
            <div className="modal-heading">
              <div>
                <div className="eyebrow">UPDATE ANALYST</div>
                <h2 id="edit-analyst-title">{editTarget.analyst_id}</h2>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => {
                  setEditPassword("");
                  setEditTarget(null);
                }}
                disabled={Boolean(busyKey)}
                aria-label="Close edit analyst dialog"
              >
                ×
              </button>
            </div>
            <form onSubmit={handleSaveEdit}>
              <label className="field-label">Role (immutable)</label>
              <div className="authenticated-analyst">
                <strong>{editTarget.role}</strong>
                <span>Roles cannot be modified or elevated after provisioning.</span>
              </div>

              <label className="field-label" htmlFor="edit-display-name">
                Display name
              </label>
              <input
                id="edit-display-name"
                value={editDisplayName}
                onChange={(e) => setEditDisplayName(e.target.value)}
                placeholder="Leave blank to clear display name"
              />

              <label className="field-label" htmlFor="edit-password">
                Rotate password (optional, min 8 chars)
              </label>
              <input
                id="edit-password"
                type="password"
                autoComplete="new-password"
                value={editPassword}
                onChange={(e) => setEditPassword(e.target.value)}
                placeholder="Leave blank to keep existing password"
              />

              {requiresSelfSessionResetAfterUpdate(actor, targetOrgId, editTarget.analyst_id, {
                passwordChanged: editPassword.length > 0,
              }) && (
                <div className="reopened-banner" role="note" style={{ marginTop: 10 }}>
                  Rotating your own password will invalidate your current Basic auth session; you will need to sign in again with the new password.
                </div>
              )}

              {editError && (
                <div className="inline-error" role="alert" style={{ marginTop: 10 }}>
                  {editError}
                </div>
              )}
              <div className="form-actions">
                <button
                  type="button"
                  className="button button-secondary"
                  onClick={() => {
                    setEditPassword("");
                    setEditTarget(null);
                  }}
                  disabled={Boolean(busyKey)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="button button-primary"
                  disabled={Boolean(busyKey)}
                >
                  {busyKey.startsWith("edit:") ? "Saving…" : "Save changes"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      <ConfirmModal
        open={Boolean(deactivateTarget)}
        eyebrow="CONSEQUENTIAL ACCOUNT ACTION"
        title={`Deactivate ${deactivateTarget?.analyst_id || ""}?`}
        message={`Deactivating '${deactivateTarget?.analyst_id}' in ${targetOrgId} immediately blocks HTTP Basic sign-in for this account.`}
        consequence="Historical decisions, feedback events, and audit records authored by this analyst remain preserved and intact."
        confirmLabel="Deactivate analyst"
        confirmTone="danger"
        busy={Boolean(busyKey)}
        onCancel={() => setDeactivateTarget(null)}
        onConfirm={handleConfirmDeactivate}
      />
    </div>
  );
}
