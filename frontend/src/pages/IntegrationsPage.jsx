import Badge from "../components/ui/Badge.jsx";
import { PlusIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";

const SUPPORTED_ADAPTERS = [
  {
    id: "generic_siem_json",
    label: "Generic SIEM JSON",
    description: "Structured JSON alerts submitted via POST /alerts with ground-truth label scrubbing.",
    status: "active",
  },
  {
    id: "generic_edr_json",
    label: "Generic EDR JSON",
    description: "Endpoint process, host, command-line, and identity telemetry normalized into CanonicalSOCAlert.",
    status: "active",
  },
  {
    id: "syslog",
    label: "Syslog",
    description: "RFC5424, RFC3164, or unstructured syslog line normalization.",
    status: "active",
  },
  {
    id: "network_flow_csv",
    label: "Network-flow CSV",
    description: "Single CSV header + flow record parsed with strict IP/port validation.",
    status: "active",
  },
  {
    id: "cicids2017",
    label: "CICIDS2017 Flow Row",
    description: "Evaluation flow row JSON normalized with ground-truth labels stripped.",
    status: "active",
  },
];

export default function IntegrationsPage({ health, onOpenNewAlertWithFormat }) {
  return (
    <>
      <PageHeader
        eyebrow="Alert Ingestion & Readiness"
        title="Integrations"
        description="Active input adapters currently supported by POST /alerts and planned external connectors."
        meta={
          <Badge
            value={health === "online" ? "ok" : health === "checking" ? "warn" : "danger"}
            label={health === "online" ? "API online" : health === "checking" ? "Checking API" : "API offline"}
          />
        }
      />

      <section className="surface-panel">
        <div className="surface-panel-header">
          <div className="surface-panel-title-group">
            <span className="eyebrow">Planned · Phase 8E.5</span>
            <h2>Wazuh SIEM / XDR Integration</h2>
          </div>
          <Badge value="unassessed" label="Planned (not active)" />
        </div>
        <div className="surface-panel-body">
          <p className="type-body" style={{ margin: 0 }}>
            Automated Wazuh webhook ingestion, dedicated Wazuh alert normalization, duplicate alert deduplication, and bounded asynchronous background queue processing are scheduled for <strong>Phase 8E.5</strong>. No live Wazuh connection is currently configured or simulated.
          </p>
        </div>
      </section>

      <section>
        <div style={{ marginBottom: 12 }}>
          <span className="eyebrow">Active Adapters</span>
          <h2 style={{ marginTop: 4 }}>Supported ingestion formats</h2>
        </div>
        <div className="adapter-grid">
          {SUPPORTED_ADAPTERS.map((adapter) => (
            <article className="adapter-card" key={adapter.id}>
              <div className="adapter-card-head">
                <strong style={{ fontSize: 14 }}>{adapter.label}</strong>
                <Badge value="completed" label="Available" />
              </div>
              <code className="id-text" style={{ color: "var(--accent-text)" }}>
                {adapter.id}
              </code>
              <p className="type-body" style={{ margin: 0 }}>
                {adapter.description}
              </p>
              <div style={{ marginTop: 4 }}>
                <button
                  type="button"
                  className="button button-secondary compact"
                  onClick={() => onOpenNewAlertWithFormat(adapter.id)}
                >
                  <PlusIcon size={13} />
                  <span>Submit sample payload</span>
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>
    </>
  );
}
