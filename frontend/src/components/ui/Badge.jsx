export default function Badge({ value, label, tone, className = "" }) {
  const normalized = String(value || "unknown").toLowerCase();
  const display = label || (value || "unknown").replaceAll("_", " ");
  const toneClass = tone ? `status-${tone}` : `status-${normalized}`;
  return (
    <span className={`status-badge ${toneClass}${className ? ` ${className}` : ""}`}>
      {display}
    </span>
  );
}
