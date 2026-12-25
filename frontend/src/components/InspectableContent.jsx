import { useEffect, useRef, useState } from "react";
import {
  formatInspectableContent,
  isExpandedModalCloseKey,
  summarizeInspectableContent,
} from "../dashboardState.js";

function HighlightedJsonLine({ line }) {
  const match = line.match(/^(\s*)("[^"]+"):\s*(.*)$/);
  if (!match) {
    return <span className="json-line">{line}{"\n"}</span>;
  }
  const [, indent, keyToken, rest] = match;
  let valueClass = "json-scalar";
  if (rest.startsWith('"')) valueClass = "json-string";
  else if (/^(true|false|null)/.test(rest)) valueClass = "json-keyword";
  else if (/^-?\d/.test(rest)) valueClass = "json-number";

  return (
    <span className="json-line">
      {indent}
      <span className="json-key">{keyToken}</span>
      {": "}
      <span className={valueClass}>{rest}</span>
      {"\n"}
    </span>
  );
}

export function FormattedInspectablePre({ value, className = "scrollable-json" }) {
  const text = formatInspectableContent(value);
  const lines = text.split("\n");
  const isJsonLike =
    typeof value === "object" && value !== null;

  if (!isJsonLike || lines.length > 800) {
    return <pre className={className}>{text}</pre>;
  }

  return (
    <pre className={className}>
      {lines.map((line, index) => (
        <HighlightedJsonLine key={index} line={line} />
      ))}
    </pre>
  );
}

export function CollapsibleSection({
  id,
  title,
  countText,
  summary,
  badge,
  defaultOpen = false,
  open: controlledOpen,
  onToggle,
  actions,
  children,
}) {
  const [internalOpen, setInternalOpen] = useState(defaultOpen);
  const isControlled = typeof controlledOpen === "boolean";
  const isOpen = isControlled ? controlledOpen : internalOpen;

  function handleToggle() {
    const next = !isOpen;
    if (!isControlled) {
      setInternalOpen(next);
    }
    if (onToggle) {
      onToggle(next);
    }
  }

  return (
    <section className="collapsible-section" id={id}>
      <div className="collapsible-header">
        <button
          type="button"
          className="collapsible-trigger"
          aria-expanded={isOpen}
          onClick={handleToggle}
        >
          <span className="collapse-chevron" aria-hidden="true">
            {isOpen ? "▾" : "▸"}
          </span>
          <span className="collapsible-title-group">
            <strong>{title}</strong>
            {countText && <span className="subtle-count">{countText}</span>}
          </span>
          {!isOpen && summary && (
            <span className="collapsible-summary">{summary}</span>
          )}
        </button>
        <div className="collapsible-right">
          {badge}
          {actions}
        </div>
      </div>
      {isOpen && <div className="collapsible-body">{children}</div>}
    </section>
  );
}

export function CollapsibleJsonBlock({
  label,
  title,
  subtitle,
  value,
  defaultOpen = false,
  onInspect,
}) {
  const [open, setOpen] = useState(defaultOpen);
  const formatted = formatInspectableContent(value);
  const preview = summarizeInspectableContent(value, 96);

  return (
    <div className="collapsible-json-block">
      <div className="collapsible-json-bar">
        <button
          type="button"
          className="collapsible-trigger compact-trigger"
          aria-expanded={open}
          onClick={() => setOpen((current) => !current)}
        >
          <span className="collapse-chevron" aria-hidden="true">
            {open ? "▾" : "▸"}
          </span>
          <strong>{label}</strong>
          {!open && <span className="collapsible-summary mono">{preview}</span>}
        </button>
        {onInspect && (
          <button
            type="button"
            className="button button-secondary compact"
            onClick={() =>
              onInspect({
                title: title || label,
                subtitle: subtitle || "",
                value,
              })
            }
          >
            Open in expanded view
          </button>
        )}
      </div>
      {open && (
        <FormattedInspectablePre value={formatted === value ? value : formatted} className="scrollable-json" />
      )}
    </div>
  );
}

export function ExpandedViewerModal({ payload, onClose }) {
  const modalRef = useRef(null);
  const previousFocusRef = useRef(null);

  useEffect(() => {
    if (!payload) return undefined;
    previousFocusRef.current = globalThis?.document?.activeElement || null;
    const modalEl = modalRef.current;
    const closeBtn = modalEl?.querySelector?.("button");
    closeBtn?.focus?.();

    function onKeyDown(event) {
      if (isExpandedModalCloseKey(event)) {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === "Tab" && modalEl) {
        const focusable = Array.from(
          modalEl.querySelectorAll(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && globalThis.document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && globalThis.document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      previousFocusRef.current?.focus?.();
    };
  }, [payload, onClose]);

  if (!payload) {
    return null;
  }

  return (
    <div
      className="expanded-viewer-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <section
        ref={modalRef}
        className="expanded-viewer-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="expanded-viewer-title"
      >
        <header className="expanded-viewer-header">
          <div className="expanded-viewer-title-wrap">
            <div className="eyebrow">EXPANDED INSPECTION VIEWER</div>
            <h2 id="expanded-viewer-title">{payload.title || "Inspection record"}</h2>
            {payload.subtitle && (
              <span className="muted">{payload.subtitle}</span>
            )}
          </div>
          <button
            type="button"
            className="icon-button"
            onClick={onClose}
            aria-label="Close expanded viewer"
            title="Close (Esc)"
          >
            ×
          </button>
        </header>
        <div className="expanded-viewer-body">
          <FormattedInspectablePre
            value={payload.value}
            className="expanded-viewer-pre"
          />
        </div>
        <footer className="expanded-viewer-footer">
          <span className="muted">Press Esc or click outside to return without losing your scroll position.</span>
          <button type="button" className="button button-secondary compact" onClick={onClose}>
            Close viewer
          </button>
        </footer>
      </section>
    </div>
  );
}
