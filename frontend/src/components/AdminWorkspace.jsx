import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getOrganization, listOrganizations } from "../api.js";
import {
  canManageOrganizationLifecycle,
  createRequestGuard,
  isAdminActor,
  resolveActorOrganizationId,
  resolveSelectedOrganization,
} from "../adminHelpers.js";
import { persistAdminTab, resolveAdminTab } from "../dashboardState.js";
import { AdminStatusBadge } from "./admin/AdminShared.jsx";
import AnalystsPanel from "./admin/AnalystsPanel.jsx";
import AuditLogPanel from "./admin/AuditLogPanel.jsx";
import OrganizationsPanel from "./admin/OrganizationsPanel.jsx";
import PoliciesPanel from "./admin/PoliciesPanel.jsx";

const ADMIN_TABS = [
  ["organizations", "Organizations"],
  ["analysts", "Analysts"],
  ["policies", "Policies"],
  ["audit", "Audit log"],
];

export default function AdminWorkspace({
  actor,
  onInspect,
  onSignOut,
  activeTab: controlledTab,
  onTabChange,
}) {
  const isAdmin = isAdminActor(actor);
  const platformAdmin = canManageOrganizationLifecycle(actor);
  const actorOrgId = resolveActorOrganizationId(actor);

  const [internalTab, setInternalTab] = useState(() => resolveAdminTab("organizations"));
  const activeTab = controlledTab && ADMIN_TABS.some(([id]) => id === controlledTab)
    ? controlledTab
    : internalTab;
  const [organizations, setOrganizations] = useState([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedOrgId, setSelectedOrgId] = useState(actorOrgId);
  const [targetOrganization, setTargetOrganization] = useState(null);
  const [orgLoading, setOrgLoading] = useState(false);
  const [orgError, setOrgError] = useState("");
  const [auditTick, setAuditTick] = useState(0);

  const selectedOrgIdRef = useRef(selectedOrgId);
  selectedOrgIdRef.current = selectedOrgId;
  const orgReqGuardRef = useRef(null);
  if (!orgReqGuardRef.current) {
    orgReqGuardRef.current = createRequestGuard();
  }
  const targetOrgLookupGuardRef = useRef(null);
  if (!targetOrgLookupGuardRef.current) {
    targetOrgLookupGuardRef.current = createRequestGuard();
  }

  useEffect(() => {
    const listGuard = orgReqGuardRef.current;
    const lookupGuard = targetOrgLookupGuardRef.current;
    listGuard.mount();
    lookupGuard.mount();
    return () => {
      listGuard.unmount();
      lookupGuard.unmount();
    };
  }, []);

  const effectiveTargetOrgId = platformAdmin ? selectedOrgId : actorOrgId;
  const effectiveTargetOrgIdRef = useRef(effectiveTargetOrgId);
  effectiveTargetOrgIdRef.current = effectiveTargetOrgId;

  const loadOrganizationData = useCallback(
    async (preferredOrgId = "") => {
      if (!isAdmin) return;
      const reqId = orgReqGuardRef.current.next();
      setOrgLoading(true);
      setOrgError("");
      try {
        if (platformAdmin) {
          const res = await listOrganizations(statusFilter);
          if (!orgReqGuardRef.current.isCurrent(reqId)) return;
          const list = res.organizations || [];
          setOrganizations(list);
          const currentSelected = selectedOrgIdRef.current;
          const nextSelected = preferredOrgId || currentSelected || actorOrgId;
          const resolvedId = list.some((item) => item.organization_id === nextSelected)
            ? nextSelected
            : preferredOrgId || currentSelected || list[0]?.organization_id || actorOrgId;
          setSelectedOrgId(resolvedId);
        } else {
          const res = await getOrganization(actorOrgId);
          if (!orgReqGuardRef.current.isCurrent(reqId)) return;
          const ownOrg = res.organization || null;
          setOrganizations(ownOrg ? [ownOrg] : []);
          setTargetOrganization(ownOrg);
          setSelectedOrgId(actorOrgId);
        }
      } catch (err) {
        if (!orgReqGuardRef.current.isCurrent(reqId)) return;
        setOrgError(
          err instanceof Error ? err.message : "Could not load organization metadata.",
        );
      } finally {
        if (orgReqGuardRef.current.isCurrent(reqId)) {
          setOrgLoading(false);
        }
      }
    },
    [isAdmin, platformAdmin, statusFilter, actorOrgId],
  );

  useEffect(() => {
    loadOrganizationData();
  }, [loadOrganizationData]);

  useEffect(() => {
    const lookupGuard = targetOrgLookupGuardRef.current;
    if (!isAdmin || !effectiveTargetOrgId) {
      lookupGuard.invalidate();
      setTargetOrganization(null);
      return undefined;
    }
    const fromList = organizations.find(
      (org) => org.organization_id === effectiveTargetOrgId,
    );
    if (fromList) {
      lookupGuard.invalidate();
      setTargetOrganization(fromList);
      return undefined;
    }

    // Clear stale metadata from any previously selected organization while fetching.
    setTargetOrganization((current) =>
      current?.organization_id === effectiveTargetOrgId ? current : null,
    );
    const reqId = lookupGuard.next();
    const lookupOrgId = effectiveTargetOrgId;
    getOrganization(lookupOrgId)
      .then((res) => {
        if (
          !lookupGuard.isCurrent(reqId) ||
          effectiveTargetOrgIdRef.current !== lookupOrgId
        ) {
          return;
        }
        const fetched = res.organization || null;
        setTargetOrganization(
          fetched?.organization_id === lookupOrgId ? fetched : null,
        );
      })
      .catch(() => {
        if (
          !lookupGuard.isCurrent(reqId) ||
          effectiveTargetOrgIdRef.current !== lookupOrgId
        ) {
          return;
        }
        setTargetOrganization(null);
      });
    return () => {
      lookupGuard.invalidate();
    };
  }, [isAdmin, effectiveTargetOrgId, organizations]);

  const selectedOrganization = useMemo(
    () =>
      resolveSelectedOrganization(
        organizations,
        targetOrganization,
        effectiveTargetOrgId,
      ),
    [organizations, targetOrganization, effectiveTargetOrgId],
  );

  if (!isAdmin) {
    return (
      <section className="content-card" id="admin-workspace">
        <div className="inline-error" role="alert">
          Administrator privileges (<code>admin</code> role) are required to access the administration workspace.
        </div>
      </section>
    );
  }

  function selectTab(tabId) {
    if (onTabChange) {
      onTabChange(tabId);
    } else {
      setInternalTab(tabId);
    }
    persistAdminTab(tabId);
  }

  function handleSelectOrg(orgId) {
    if (!platformAdmin) return;
    setSelectedOrgId(orgId);
  }

  return (
    <div className="admin-workspace" id="admin-workspace">
      <section className="page-heading admin-page-heading">
        <div>
          <div className="eyebrow">
            {platformAdmin ? "PLATFORM ADMINISTRATION" : "ORGANIZATION ADMINISTRATION"}{" "}
            <span className="heading-dot" /> TENANT ISOLATED
          </div>
          <h1>Governance &amp; policy management</h1>
          <p>
            Manage organizations, scoped analyst access, immutable decision policies, and verifiable admin audit logs.
          </p>
        </div>

        <div className="admin-org-context-bar">
          {platformAdmin ? (
            <label className="admin-org-picker">
              <span className="mini-label">ACTIVE TARGET ORGANIZATION</span>
              <select
                aria-label="Target organization"
                value={effectiveTargetOrgId}
                onChange={(e) => handleSelectOrg(e.target.value)}
              >
                {organizations.length === 0 ? (
                  <option value={effectiveTargetOrgId}>{effectiveTargetOrgId}</option>
                ) : (
                  organizations.map((org) => (
                    <option key={org.organization_id} value={org.organization_id}>
                      {org.organization_id} ({org.status})
                    </option>
                  ))
                )}
              </select>
            </label>
          ) : (
            <div className="admin-org-locked">
              <span className="mini-label">ORGANIZATION SCOPE</span>
              <strong className="id-text">{actorOrgId}</strong>
            </div>
          )}
          {selectedOrganization && (
            <AdminStatusBadge value={selectedOrganization.status} />
          )}
        </div>
      </section>

      <div className="detail-tabs admin-subtabs" role="tablist" aria-label="Administration sections">
        {ADMIN_TABS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={activeTab === id}
            className={activeTab === id ? "active" : ""}
            onClick={() => selectTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === "organizations" && (
        <OrganizationsPanel
          actor={actor}
          organizations={organizations}
          selectedOrganization={selectedOrganization}
          targetOrgId={effectiveTargetOrgId}
          statusFilter={statusFilter}
          loading={orgLoading}
          error={orgError}
          onFilterChange={setStatusFilter}
          onSelectOrg={handleSelectOrg}
          onRefresh={async (preferredId) => {
            await loadOrganizationData(preferredId || "");
            setAuditTick((t) => t + 1);
          }}
          onInspect={onInspect}
        />
      )}

      {activeTab === "analysts" && (
        <AnalystsPanel
          actor={actor}
          organization={selectedOrganization}
          targetOrgId={effectiveTargetOrgId}
          onMutated={() => setAuditTick((t) => t + 1)}
          onSignOut={onSignOut}
        />
      )}

      {activeTab === "policies" && (
        <PoliciesPanel
          actor={actor}
          organization={selectedOrganization}
          targetOrgId={effectiveTargetOrgId}
          onMutated={() => setAuditTick((t) => t + 1)}
          onInspect={onInspect}
        />
      )}

      {activeTab === "audit" && (
        <AuditLogPanel
          actor={actor}
          targetOrgId={effectiveTargetOrgId}
          refreshSignal={auditTick}
          onInspect={onInspect}
        />
      )}
    </div>
  );
}
