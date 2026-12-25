import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createInvestigation } from "../api.js";
import { isExpandedModalCloseKey } from "../dashboardState.js";
import { filterAlertsJsonValidation } from "./investigation/investigationHelpers.js";
import { CloseIcon } from "./ui/Icons.jsx";

const FORMAT_HINTS = {
  generic_siem_json: "Paste one SIEM alert as a JSON object.",
  syslog: "Paste one RFC5424, RFC3164, or unstructured syslog event.",
  network_flow_csv: "Paste CSV headers followed by exactly one flow record.",
  generic_edr_json: "Paste one EDR endpoint alert as a JSON object.",
  cicids2017: "Paste one CICIDS2017 flow row as JSON, excluding ground-truth labels.",
};

export default function NewAlertDialog({
  initialSourceType = "generic_siem_json",
  onClose,
  onCreated,
}) {
  const [sourceType, setSourceType] = useState(initialSourceType);
  const [payloadText, setPayloadText] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const modalRef = useRef(null);
  const previousFocusRef = useRef(null);
  const hasUnsaved = Boolean(payloadText.trim());
  const textPayload = ["syslog", "network_flow_csv"].includes(sourceType);

  const liveValidation = useMemo(() => {
    if (!payloadText.trim()) return { valid: true, error: "" };
    return filterAlertsJsonValidation(sourceType, payloadText);
  }, [sourceType, payloadText]);

  const requestClose = useCallback(() => {
    if (submitting) return;
    if (hasUnsaved) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  }, [submitting, hasUnsaved, onClose]);

  useEffect(() => {
    previousFocusRef.current = globalThis?.document?.activeElement || null;
    const modalEl = modalRef.current;
    const firstInput = modalEl?.querySelector?.("select, textarea, button");
    firstInput?.focus?.();

    function onKeyDown(event) {
      if (isExpandedModalCloseKey(event)) {
        event.preventDefault();
        requestClose();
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
  }, [requestClose]);

  async function submit(event) {
    event.preventDefault();
    if (submitting) return;
    setError("");
    const check = filterAlertsJsonValidation(sourceType, payloadText);
    if (!check.valid) {
      setError(check.error);
      return;
    }
    const payload = textPayload ? payloadText : JSON.parse(payloadText);

    setSubmitting(true);
    try {
      const decision = await createInvestigation({
        source_type: sourceType,
        payload,
      });
      await onCreated(decision);
      onClose();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Alert submission failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) requestClose();
      }}
    >
      <section
        ref={modalRef}
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="new-alert-title"
      >
        <div className="modal-heading">
          <div>
            <div className="eyebrow">Four-agent workflow</div>
            <h2 id="new-alert-title">New investigation</h2>
          </div>
          <button
            className="icon-button"
            type="button"
            onClick={requestClose}
            disabled={submitting}
            aria-label="Close dialog"
          >
            <CloseIcon size={16} />
          </button>
        </div>

        <form onSubmit={submit}>
          <label className="field-label" htmlFor="source-type">
            Source format
          </label>
          <select
            id="source-type"
            className="json-input"
            value={sourceType}
            onChange={(event) => {
              setSourceType(event.target.value);
              setError("");
              setConfirmDiscard(false);
            }}
            disabled={submitting}
          >
            <option value="generic_siem_json">Generic SIEM JSON</option>
            <option value="syslog">Syslog</option>
            <option value="network_flow_csv">Network-flow CSV</option>
            <option value="generic_edr_json">Generic EDR JSON</option>
            <option value="cicids2017">CICIDS2017 flow row (JSON)</option>
          </select>

          <label className="field-label" htmlFor="alert-payload">
            Security event payload
          </label>
          <textarea
            id="alert-payload"
            className="json-input mono"
            value={payloadText}
            aria-invalid={!liveValidation.valid}
            onChange={(event) => {
              setPayloadText(event.target.value);
              setError("");
              setConfirmDiscard(false);
            }}
            placeholder={FORMAT_HINTS[sourceType] || FORMAT_HINTS.generic_siem_json}
            rows={10}
            required
            disabled={submitting}
          />
          {!liveValidation.valid && (
            <span className="field-error-text" role="alert">
              {liveValidation.error}
            </span>
          )}
          <p className="field-help">
            Validated and normalized server-side before inference; ground-truth labels are stripped automatically. The first submission after backend startup may take longer while the embedding model initializes.
          </p>

          {error && (
            <div className="inline-error" role="alert">
              {error}
            </div>
          )}

          {confirmDiscard && (
            <div className="confirm-action-bar" role="alertdialog" aria-live="polite" aria-label="Discard draft payload">
              <div>
                <strong>Discard unsaved payload?</strong>
                <p className="muted" style={{ margin: "2px 0 0" }}>
                  Closing now will lose the alert payload you entered.
                </p>
              </div>
              <div className="confirm-action-buttons">
                <button
                  type="button"
                  className="button button-secondary compact"
                  onClick={() => setConfirmDiscard(false)}
                >
                  Keep editing
                </button>
                <button
                  type="button"
                  className="button button-danger compact"
                  onClick={onClose}
                >
                  Discard &amp; close
                </button>
              </div>
            </div>
          )}

          <div className="form-actions">
            <button
              type="button"
              className="button button-secondary"
              onClick={requestClose}
              disabled={submitting}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="button button-primary"
              disabled={submitting || !liveValidation.valid}
            >
              {submitting ? "Running agents…" : "Submit alert"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
