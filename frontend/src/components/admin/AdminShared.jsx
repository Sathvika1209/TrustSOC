import { useEffect } from "react";

export function formatAdminTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

export function AdminStatusBadge({ value, label }) {
  const normalized = String(value || "unknown").toLowerCase();
  const text = label || normalized.replaceAll("_", " ");
  return <span className={`status-badge status-${normalized}`}>{text}</span>;
}

export function AdminFeedbackBanners({ error, notice, onDismissError, onDismissNotice }) {
  return (
    <>
      {error && (
        <div className="inline-error admin-banner" role="alert">
          <span>{error}</span>
          {onDismissError && (
            <button
              type="button"
              className="button button-secondary compact"
              onClick={onDismissError}
            >
              Dismiss
            </button>
          )}
        </div>
      )}
      {notice && (
        <div className="inline-success admin-banner" role="status">
          <span>{notice}</span>
          {onDismissNotice && (
            <button
              type="button"
              className="button button-secondary compact"
              onClick={onDismissNotice}
            >
              Dismiss
            </button>
          )}
        </div>
      )}
    </>
  );
}

export function ConfirmModal({
  open,
  eyebrow = "CONFIRM ACTION",
  title,
  message,
  consequence = "",
  confirmLabel = "Confirm",
  confirmTone = "primary",
  busy = false,
  onCancel,
  onConfirm,
  children,
}) {
  useEffect(() => {
    if (!open) return undefined;
    function onKeyDown(event) {
      if (event.key === "Escape" && !busy) {
        event.preventDefault();
        onCancel();
      }
    }
    globalThis?.window?.addEventListener?.("keydown", onKeyDown);
    return () => globalThis?.window?.removeEventListener?.("keydown", onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !busy) onCancel();
      }}
    >
      <section
        className="modal-card admin-confirm-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-modal-title"
      >
        <div className="modal-heading">
          <div>
            <div className="eyebrow">{eyebrow}</div>
            <h2 id="confirm-modal-title">{title}</h2>
          </div>
          <button
            type="button"
            className="icon-button"
            onClick={onCancel}
            disabled={busy}
            aria-label="Close confirmation dialog"
          >
            ×
          </button>
        </div>
        {message && <p className="admin-confirm-copy">{message}</p>}
        {consequence && (
          <div className="reopened-banner" role="note">
            {consequence}
          </div>
        )}
        {children}
        <div className="form-actions">
          <button
            type="button"
            className="button button-secondary"
            onClick={onCancel}
            disabled={busy}
          >
            Cancel
          </button>
          <button
            type="button"
            className={`button ${confirmTone === "danger" ? "button-danger" : "button-primary"}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? "Applying…" : confirmLabel}
          </button>
        </div>
      </section>
    </div>
  );
}

export function PolicyEvaluationFeedback({ outcome }) {
  if (!outcome) return null;

  const {
    valid,
    validationErrors = [],
    validationWarnings = [],
    conflicts = [],
    conflictWarnings = [],
    contentHash,
  } = outcome;

  return (
    <div className="policy-eval-panel" aria-live="polite">
      <div className="policy-eval-header">
        <AdminStatusBadge
          value={valid ? "sufficient" : "danger"}
          label={valid ? "Valid policy draft" : "Policy rejected"}
        />
        {contentHash && (
          <span className="muted mono">Hash {contentHash.slice(0, 16)}…</span>
        )}
      </div>

      {validationErrors.length > 0 && (
        <div className="inline-error" role="alert">
          <strong>Invariant &amp; schema errors ({validationErrors.length})</strong>
          <ul className="admin-issue-list">
            {validationErrors.map((issue, idx) => (
              <li key={`${issue.code || "err"}-${idx}`}>
                <code>{issue.field_path || "$"}</code>
                {issue.code ? ` [${issue.code}]` : ""}: {issue.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {conflicts.length > 0 && (
        <div className="inline-error" role="alert">
          <strong>Semantic policy conflicts ({conflicts.length})</strong>
          <ul className="admin-issue-list">
            {conflicts.map((conflict, idx) => (
              <li key={`${conflict.code || "conf"}-${idx}`}>
                <code>{(conflict.fields || []).join(", ") || "policy"}</code>
                {conflict.code ? ` [${conflict.code}]` : ""}: {conflict.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {(validationWarnings.length > 0 || conflictWarnings.length > 0) && (
        <div className="reopened-banner" role="status">
          <strong>
            Operational warnings ({validationWarnings.length + conflictWarnings.length})
          </strong>
          <ul className="admin-issue-list">
            {[...validationWarnings, ...conflictWarnings].map((warn, idx) => (
              <li key={`${warn.code || "warn"}-${idx}`}>
                {warn.code ? `[${warn.code}] ` : ""}
                {warn.message}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
