import { AlertTriangleIcon } from "./Icons.jsx";

export function EmptyState({ icon, title, description, action, compact = false }) {
  return (
    <div className={`ui-empty-state${compact ? " compact" : ""}`}>
      {icon && <div className="ui-empty-icon">{icon}</div>}
      {title && <strong className="ui-empty-title">{title}</strong>}
      {description && <p className="ui-empty-description">{description}</p>}
      {action && <div className="ui-empty-action">{action}</div>}
    </div>
  );
}

export function ErrorState({ title = "Something went wrong", message, onRetry, compact = false }) {
  return (
    <div className={`ui-error-state${compact ? " compact" : ""}`} role="alert">
      <div className="ui-error-copy">
        <AlertTriangleIcon size={16} />
        <div>
          <strong>{title}</strong>
          {message && <span>{message}</span>}
        </div>
      </div>
      {onRetry && (
        <button type="button" className="button button-secondary compact" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function LoadingState({ label = "Loading…", compact = false }) {
  return (
    <div className={`ui-loading-state${compact ? " compact" : ""}`} role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}
