import { useState } from "react";
import {
  DEFAULT_ORGANIZATION_ID,
  authenticateAnalyst,
  isValidIdentifier,
} from "../api.js";
import { BrandShieldIcon, MoonIcon, SunIcon } from "./ui/Icons.jsx";

export default function AnalystLogin({ onAuthenticated, theme, onToggleTheme }) {
  const [organizationId, setOrganizationId] = useState(DEFAULT_ORGANIZATION_ID);
  const [analystId, setAnalystId] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setError("");
    const targetOrg = organizationId.trim() || DEFAULT_ORGANIZATION_ID;
    if (!isValidIdentifier(targetOrg)) {
      setError(
        "Organization ID must start with a letter or digit and use only letters, digits, '.', '_', or '-'.",
      );
      return;
    }
    setSubmitting(true);
    try {
      const analyst = await authenticateAnalyst(analystId, password, targetOrg);
      setPassword("");
      onAuthenticated(analyst);
    } catch (loginError) {
      setError(loginError instanceof Error ? loginError.message : "Sign-in failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-shell">
      <div className="login-topbar">
        <button
          type="button"
          className="button button-secondary compact"
          onClick={onToggleTheme}
          aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
        >
          {theme === "light" ? <MoonIcon size={14} /> : <SunIcon size={14} />}
          <span>{theme === "light" ? "Dark theme" : "Light theme"}</span>
        </button>
      </div>

      <form className="login-panel" onSubmit={submit}>
        <div className="brand" style={{ marginBottom: 4 }}>
          <span className="brand-mark">
            <BrandShieldIcon size={18} />
          </span>
          <span className="brand-copy">
            <strong>TrustSOC</strong>
            <small>Decision Intelligence</small>
          </span>
        </div>

        <div className="eyebrow" style={{ marginTop: 10 }}>
          Analyst Access
        </div>
        <h1>Sign in to workspace</h1>
        <p className="type-body" style={{ margin: "0 0 8px" }}>
          Evidence-led alert triage, challenge resolution, and accountable human review.
        </p>

        <label>
          <span>Organization ID</span>
          <input
            value={organizationId}
            onChange={(event) => setOrganizationId(event.target.value)}
            placeholder={DEFAULT_ORGANIZATION_ID}
            autoComplete="organization"
            className="mono"
            required
          />
        </label>
        <p className="field-help" style={{ marginTop: -8 }}>
          Use <code className="id-text">{DEFAULT_ORGANIZATION_ID}</code> for default access or your tenant identifier.
        </p>

        <label>
          <span>Analyst ID</span>
          <input
            value={analystId}
            onChange={(event) => setAnalystId(event.target.value)}
            autoComplete="username"
            required
          />
        </label>

        <label>
          <span>Password</span>
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            required
          />
        </label>

        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}

        <button className="button button-primary" type="submit" disabled={submitting}>
          {submitting ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
