import { useState } from "react";
import { summarizeEvidenceValue } from "../../challenges.js";
import Badge from "../ui/Badge.jsx";
import { CollapsibleJsonBlock } from "../InspectableContent.jsx";
import {
  AGENT_LABELS,
  getEvidenceKindMeta,
  pretty,
} from "./investigationHelpers.js";

export function Panel({ title, eyebrow, actions, children, className = "" }) {
  return (
    <section className={`content-card detail-panel ${className}`}>
      {(title || eyebrow || actions) && (
        <div className="panel-heading">
          <div>
            {eyebrow && <div className="eyebrow">{eyebrow}</div>}
            {title && <h3>{title}</h3>}
          </div>
          {actions && <div className="panel-heading-actions">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Empty({ children }) {
  return <div className="inline-empty">{children}</div>;
}

export function CopyIdButton({ value, label = "Copy ID" }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    if (!value) return;
    try {
      await globalThis.navigator?.clipboard?.writeText?.(String(value));
      setCopied(true);
      globalThis.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard may be unavailable in non-HTTPS contexts.
    }
  }

  return (
    <button
      type="button"
      className="copy-id-btn"
      onClick={handleCopy}
      aria-label={`${label}: ${value}`}
      title={copied ? "Copied to clipboard" : `${label}: ${value}`}
    >
      {copied ? "✓ Copied" : "Copy"}
    </button>
  );
}

export function EvidenceCard({ item, owner, isFailedOnly = false, onInspect }) {
  const provenance = item.provenance || {};
  const kindMeta = getEvidenceKindMeta(item.kind, isFailedOnly);

  return (
    <article
      className={[
        "evidence-item",
        `evidence-item--${isFailedOnly ? "ineligible" : String(item.kind || "unknown").toLowerCase()}`,
        isFailedOnly ? "evidence-item--ineligible" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <div className="evidence-topline">
        <span className={`evidence-kind kind-${isFailedOnly ? "ineligible" : String(item.kind || "unknown").toLowerCase()}`}>
          <span aria-hidden="true">{kindMeta.symbol}</span>{" "}
          {kindMeta.label}
        </span>
        <span className="evidence-owner">{AGENT_LABELS[owner] || owner}</span>
      </div>
      <strong className="evidence-name">
        {item.source_name || provenance.field_path || item.evidence_id}
      </strong>
      <div className="evidence-summary-line">
        {summarizeEvidenceValue(item.value)}
      </div>
      <div className="evidence-meta">
        {provenance.field_path && (
          <span>
            Field <code>{provenance.field_path}</code>
          </span>
        )}
        {item.source_id && (
          <span>
            Source <code>{item.source_id}</code>
          </span>
        )}
        {provenance.source?.status && (
          <span>
            Attribution <code>{pretty(provenance.source.status)}</code>
          </span>
        )}
        <span className="evidence-id-group">
          ID <code>{item.evidence_id}</code>
          <CopyIdButton value={item.evidence_id} label="Copy evidence ID" />
        </span>
      </div>
      {!kindMeta.eligible && (
        <div className="evidence-ineligible-note">{kindMeta.description}</div>
      )}
      <CollapsibleJsonBlock
        label="Value & provenance details"
        title={`${item.source_name || "Evidence"} · ${provenance.field_path || item.evidence_id}`}
        subtitle={`${kindMeta.label} · Owner: ${AGENT_LABELS[owner] || owner}`}
        value={{ value: item.value, provenance, relevance: item.relevance }}
        onInspect={onInspect}
      />
    </article>
  );
}

export function FindingCard({ finding, evidenceById, onInspect }) {
  return (
    <article className="finding-card">
      <div className="finding-heading">
        <Badge value={finding.status} />
        <code>{finding.finding_id}</code>
      </div>
      <p>{finding.statement}</p>
      {finding.evidence_ids?.length > 0 ? (
        <div className="finding-evidence">
          <span className="mini-label">LINKED EVIDENCE</span>
          {finding.evidence_ids.map((id) => {
            const evidence = evidenceById[id];
            return (
              <div className="linked-evidence" key={id}>
                <span className="link-dot" aria-hidden="true" />
                {evidence?.source_name || id}
                <code>{id}</code>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="field-help">No evidence is linked to this finding.</div>
      )}
      {Object.keys(finding.attributes || {}).length > 0 && (
        <CollapsibleJsonBlock
          label="Finding attributes"
          title={`Finding ${finding.finding_id} attributes`}
          subtitle={finding.statement}
          value={finding.attributes}
          onInspect={onInspect}
        />
      )}
    </article>
  );
}
