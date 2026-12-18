import { useState } from "react";
import {
  activateOrganization,
  createOrganization,
  suspendOrganization,
} from "../../api.js";
import {
  canManageOrganizationLifecycle,
  getOrganizationActionGuards,
  validateIdentifierInput,
} from "../../adminHelpers.js";
import {
  AdminFeedbackBanners,
  AdminStatusBadge,
  ConfirmModal,
  formatAdminTime,
} from "./AdminShared.jsx";

export default function OrganizationsPanel({
  actor,
  organizations,
  selectedOrganization,
  targetOrgId,
  statusFilter,
  loading,
  error,
  onFilterChange,
  onSelectOrg,
  onRefresh,
  onInspect,
}) {
  const platformAdmin = canManageOrganizationLifecycle(actor);
  const [showCreate, setShowCreate] = useState(false);
  const [newOrgId, setNewOrgId] = useState("");
  const [newOrgName, setNewOrgName] = useState("");
  const [newOrgStatus, setNewOrgStatus] = useState("active");
  const [formError, setFormError] = useState("");
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const [busyKey, setBusyKey] = useState("");
  const [suspendTarget, setSuspendTarget] = useState(null);

  async function handleCreate(event) {
    event.preventDefault();
    if (!platformAdmin || busyKey) return;
    setFormError("");
    setActionError("");
    setNotice("");

    const idError = validateIdentifierInput(newOrgId, "Organization ID");
    if (idError) {
      setFormError(idError);
      return;
    }
    const cleanName = newOrgName.trim();
    if (!cleanName) {
      setFormError("Organization name is required.");
      return;
    }

    setBusyKey("create-org");
    try {
      const response = await createOrganization({
        organization_id: newOrgId.trim(),
        name: cleanName,
        status: newOrgStatus,
      });
      const created = response.organization;
      setNewOrgId("");
      setNewOrgName("");
      setNewOrgStatus("active");
      setShowCreate(false);
      setNotice(
        `Created organization '${created.organization_id}' (${created.status}).`,
      );
      await onRefresh(created.organization_id);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Could not create organization.");
    } finally {
      setBusyKey("");
    }
  }

  async function handleActivate(org) {
    if (!platformAdmin || busyKey) return;
    const guards = getOrganizationActionGuards(actor, org);
    if (!guards.canActivate) return;
    setActionError("");
    setNotice("");
    setBusyKey(`activate:${org.organization_id}`);
    try {
      await activateOrganization(org.organization_id);
      setNotice(`Organization '${org.organization_id}' is now active.`);
      await onRefresh(org.organization_id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to activate organization.");
    } finally {
      setBusyKey("");
    }
  }

  async function handleConfirmSuspend() {
    if (!platformAdmin || !suspendTarget || busyKey) return;
    const guards = getOrganizationActionGuards(actor, suspendTarget);
    if (!guards.canSuspend) return;
    setActionError("");
    setNotice("");
    setBusyKey(`suspend:${suspendTarget.organization_id}`);
    try {
      await suspendOrganization(suspendTarget.organization_id);
      setNotice(`Organization '${suspendTarget.organization_id}' has been suspended.`);
      setSuspendTarget(null);
      await onRefresh(suspendTarget.organization_id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to suspend organization.");
      setSuspendTarget(null);
    } finally {
      setBusyKey("");
    }
  }

  if (!platformAdmin) {
    const guards = getOrganizationActionGuards(actor, selectedOrganization);
    return (
      <div className="admin-panel-stack">
        <AdminFeedbackBanners
          error={error || actionError}
          notice={notice}
          onDismissError={() => setActionError("")}
          onDismissNotice={() => setNotice("")}
        />
        <section className="content-card">
          <div className="section-heading">
            <div>
              <div className="eyebrow">TENANT ORGANIZATION</div>
              <h2>Organization profile</h2>
            </div>
            <button
              type="button"
              className="button button-secondary compact"
              onClick={() => onRefresh()}
              disabled={loading}
            >
              ↻ Refresh
            </button>
          </div>
          {loading && !selectedOrganization ? (
            <div className="detail-loading">
              <span className="spinner" /> Loading organization profile…
            </div>
          ) : selectedOrganization ? (
            <div className="admin-kv-grid">
              <div>
                <span className="mini-label">ORGANIZATION ID</span>
                <strong className="id-text">{selectedOrganization.organization_id}</strong>
              </div>
              <div>
                <span className="mini-label">NAME</span>
                <strong>{selectedOrganization.name}</strong>
              </div>
              <div>
                <span className="mini-label">LIFECYCLE STATUS</span>
                <AdminStatusBadge value={selectedOrganization.status} />
              </div>
              <div>
                <span className="mini-label">CREATED</span>
                <span>{formatAdminTime(selectedOrganization.created_at)}</span>
              </div>
              <div>
                <span className="mini-label">UPDATED</span>
                <span>{formatAdminTime(selectedOrganization.updated_at)}</span>
              </div>
              <div>
                <span className="mini-label">SCOPE</span>
                <span>
                  {guards.isArchived
                    ? "Archived (read-only historical governance)"
                    : "Tenant administrator (scoped to this organization)"}
                </span>
              </div>
            </div>
          ) : (
            <div className="empty-state compact-empty">
              Organization details are unavailable.
            </div>
          )}
          <p className="field-help">
            Organization creation and lifecycle transitions are restricted to platform administrators in <code>default-org</code>.
          </p>
        </section>
      </div>
    );
  }

  return (
    <div className="admin-panel-stack">
      <AdminFeedbackBanners
        error={error || actionError}
        notice={notice}
        onDismissError={() => setActionError("")}
        onDismissNotice={() => setNotice("")}
      />

      <section className="content-card">
        <div className="section-heading">
          <div>
            <div className="eyebrow">PLATFORM GOVERNANCE</div>
            <h2>
              Organizations <span className="subtle-count">{organizations.length}</span>
            </h2>
          </div>
          <div className="table-actions">
            <div className="filter-row" role="group" aria-label="Organization status filter">
              {[
                ["", "All"],
                ["active", "Active"],
                ["suspended", "Suspended"],
                ["archived", "Archived"],
              ].map(([value, label]) => (
                <button
                  key={value || "all"}
                  type="button"
                  className={`filter-pill ${statusFilter === value ? "active" : ""}`}
                  onClick={() => onFilterChange(value)}
                  disabled={loading}
                >
                  {label}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="button button-primary"
              onClick={() => {
                setFormError("");
                setShowCreate(true);
              }}
              disabled={Boolean(busyKey)}
            >
              ＋ Create organization
            </button>
          </div>
        </div>

        {loading && organizations.length === 0 ? (
          <div className="detail-loading">
            <span className="spinner" /> Loading organizations…
          </div>
        ) : organizations.length === 0 ? (
          <div className="empty-state compact-empty">
            No organizations match the selected filter.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="investigation-table">
              <thead>
                <tr>
                  <th>ORGANIZATION</th>
                  <th>STATUS</th>
                  <th>CREATED</th>
                  <th>UPDATED</th>
                  <th>ACTIONS</th>
                </tr>
              </thead>
              <tbody>
                {organizations.map((org) => {
                  const guards = getOrganizationActionGuards(actor, org);
                  const isSelected = org.organization_id === targetOrgId;
                  return (
                    <tr
                      key={org.organization_id}
                      className={isSelected ? "selected-row" : ""}
                    >
                      <td>
                        <strong className="id-text">{org.organization_id}</strong>
                        <span className="subline">{org.name}</span>
                      </td>
                      <td>
                        <AdminStatusBadge value={org.status} />
                      </td>
                      <td className="timestamp-cell">{formatAdminTime(org.created_at)}</td>
                      <td className="timestamp-cell">{formatAdminTime(org.updated_at)}</td>
                      <td>
                        <div className="admin-row-actions">
                          <button
                            type="button"
                            className={`button compact ${isSelected ? "button-primary" : "button-secondary"}`}
                            onClick={() => onSelectOrg(org.organization_id)}
                          >
                            {isSelected ? "Selected" : "Manage"}
                          </button>
                          <button
                            type="button"
                            className="button button-secondary compact"
                            onClick={() =>
                              onInspect({
                                title: `Organization · ${org.organization_id}`,
                                subtitle: org.name,
                                value: org,
                              })
                            }
                          >
                            Inspect
                          </button>
                          {org.status === "suspended" && (
                            <button
                              type="button"
                              className="button button-secondary compact"
                              disabled={!guards.canActivate || Boolean(busyKey)}
                              onClick={() => handleActivate(org)}
                            >
                              {busyKey === `activate:${org.organization_id}`
                                ? "Activating…"
                                : "Activate"}
                            </button>
                          )}
                          {org.status === "active" && (
                            <button
                              type="button"
                              className="button button-danger compact"
                              disabled={!guards.canSuspend || Boolean(busyKey)}
                              title={guards.suspendDisabledReason || "Suspend organization"}
                              onClick={() => setSuspendTarget(org)}
                            >
                              Suspend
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

      {selectedOrganization && (
        <section className="content-card">
          <div className="section-heading">
            <div>
              <div className="eyebrow">SELECTED ORGANIZATION</div>
              <h3>{selectedOrganization.name}</h3>
            </div>
            <AdminStatusBadge value={selectedOrganization.status} />
          </div>
          <div className="admin-kv-grid">
            <div>
              <span className="mini-label">ORGANIZATION ID</span>
              <strong className="id-text">{selectedOrganization.organization_id}</strong>
            </div>
            <div>
              <span className="mini-label">CREATED</span>
              <span>{formatAdminTime(selectedOrganization.created_at)}</span>
            </div>
            <div>
              <span className="mini-label">LAST UPDATED</span>
              <span>{formatAdminTime(selectedOrganization.updated_at)}</span>
            </div>
          </div>
        </section>
      )}

      {showCreate && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !busyKey) setShowCreate(false);
          }}
        >
          <section
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="create-org-title"
          >
            <div className="modal-heading">
              <div>
                <div className="eyebrow">PLATFORM ADMIN</div>
                <h2 id="create-org-title">Create organization</h2>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => setShowCreate(false)}
                disabled={Boolean(busyKey)}
                aria-label="Close create organization dialog"
              >
                ×
              </button>
            </div>
            <form onSubmit={handleCreate}>
              <label className="field-label" htmlFor="new-org-id">
                Organization ID
              </label>
              <input
                id="new-org-id"
                value={newOrgId}
                onChange={(e) => setNewOrgId(e.target.value)}
                placeholder="e.g. org-acme"
                required
              />
              <label className="field-label" htmlFor="new-org-name">
                Organization name
              </label>
              <input
                id="new-org-name"
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                placeholder="e.g. Acme Security Operations"
                required
              />
              <label className="field-label" htmlFor="new-org-status">
                Initial status
              </label>
              <select
                id="new-org-status"
                value={newOrgStatus}
                onChange={(e) => setNewOrgStatus(e.target.value)}
              >
                <option value="active">Active</option>
                <option value="suspended">Suspended</option>
              </select>
              <p className="field-help">
                New non-default organizations require an active published policy before alerts can be submitted.
              </p>
              {formError && (
                <div className="inline-error" role="alert" style={{ marginTop: 10 }}>
                  {formError}
                </div>
              )}
              <div className="form-actions">
                <button
                  type="button"
                  className="button button-secondary"
                  onClick={() => setShowCreate(false)}
                  disabled={Boolean(busyKey)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="button button-primary"
                  disabled={Boolean(busyKey)}
                >
                  {busyKey === "create-org" ? "Creating…" : "Create organization"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      <ConfirmModal
        open={Boolean(suspendTarget)}
        eyebrow="CONSEQUENTIAL LIFECYCLE ACTION"
        title={`Suspend ${suspendTarget?.organization_id || ""}?`}
        message={`Suspending '${suspendTarget?.name || suspendTarget?.organization_id}' immediately blocks new workflow submissions (POST /alerts returns HTTP 409).`}
        consequence="Historical decisions, reviews, policies, and audit logs remain readable, and the organization can be reactivated later."
        confirmLabel="Suspend organization"
        confirmTone="danger"
        busy={Boolean(busyKey)}
        onCancel={() => setSuspendTarget(null)}
        onConfirm={handleConfirmSuspend}
      />
    </div>
  );
}
