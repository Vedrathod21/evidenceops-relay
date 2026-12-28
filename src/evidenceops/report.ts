/**
 * Safe HTML Executive Compliance Report Generator.
 * Produces a self-contained, print-ready HTML report (File -> Print -> Save as PDF)
 * without external PDF/DOCX binaries. All dynamic text is strictly HTML-escaped.
 */

import type { ComplianceAlert } from './alerts.ts';
import type { AuditEngagement } from './audit.ts';
import type { VerificationResult } from './core.ts';
import { utcNowIso } from './crypto.ts';
import type { ControlMatrixRow } from './relay.ts';
import type { RiskItem } from './risk.ts';

function esc(value: unknown): string {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function buildExecutiveReportHtml(input: {
  version: string;
  verification: VerificationResult;
  matrix: ControlMatrixRow[];
  risks: RiskItem[];
  audits: AuditEngagement[];
  alerts: ComplianceAlert[];
}): string {
  const generatedAt = utcNowIso();
  const covered = input.matrix.filter((r) => r.freshness === 'current').length;
  const aging = input.matrix.filter((r) => r.freshness === 'aging').length;
  const missing = input.matrix.filter((r) => r.freshness === 'missing').length;
  const activeAlerts = input.alerts.filter((a) => !a.acknowledged);
  const openFindings = input.audits.flatMap((a) =>
    a.findings
      .filter((f) => f.status !== 'remediated' && f.status !== 'accepted')
      .map((f) => ({ auditName: a.name, ...f })),
  );

  const matrixRows = input.matrix
    .map(
      (r) => `
      <tr>
        <td class="mono">${esc(r.id)}</td>
        <td>${esc(r.framework)}</td>
        <td>${esc(r.title)}</td>
        <td>${esc(r.owner)}</td>
        <td>${esc(r.cadence)}</td>
        <td class="status-${esc(r.freshness)}">${esc(r.freshness)}</td>
        <td class="num">${esc(r.evidence_count)}</td>
      </tr>`,
    )
    .join('');

  const riskRows = input.risks
    .map(
      (r) => `
      <tr>
        <td>${esc(r.title)}</td>
        <td>${esc(r.category)}</td>
        <td class="num">${esc(r.inherent_score)} (${esc(r.severity)})</td>
        <td class="num">${esc(r.residual_score)}</td>
        <td>${esc(r.status)}</td>
        <td>${esc(r.owner)}</td>
      </tr>`,
    )
    .join('');

  const findingRows =
    openFindings.length === 0
      ? '<tr><td colspan="5">No open audit findings.</td></tr>'
      : openFindings
          .map(
            (f) => `
      <tr>
        <td>${esc(f.auditName)}</td>
        <td class="mono">${esc(f.control_id)}</td>
        <td>${esc(f.title)}</td>
        <td>${esc(f.severity)}</td>
        <td>${esc(f.due_date)}</td>
      </tr>`,
          )
          .join('');

  const alertRows =
    activeAlerts.length === 0
      ? '<tr><td colspan="3">No active unacknowledged alerts.</td></tr>'
      : activeAlerts
          .slice(0, 20)
          .map(
            (a) => `
      <tr>
        <td>${esc(a.severity.toUpperCase())}</td>
        <td>${esc(a.title)}</td>
        <td>${esc(a.detail)}</td>
      </tr>`,
          )
          .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>EvidenceOps Relay — Cloud Dynasty Executive Report</title>
  <style>
    body { font-family: "Manrope", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #080f1d; background: #f4f3ef; margin: 36px; line-height: 1.5; }
    header { border-bottom: 1.5px solid #c8a96b; padding-bottom: 16px; margin-bottom: 24px; }
    .brand { font-size: 11px; letter-spacing: 0.14em; color: #315d91; font-weight: 600; }
    h1 { margin: 4px 0 0; font-family: "Cormorant Garamond", Georgia, serif; font-size: 30px; font-weight: 600; color: #080f1d; }
    h2 { margin: 28px 0 10px; font-family: "Cormorant Garamond", Georgia, serif; font-size: 20px; font-weight: 600; color: #080f1d; border-bottom: 1px solid #d9e0e8; padding-bottom: 6px; }
    .meta { margin-top: 6px; font-size: 12px; color: #4a5668; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
    .card { border: 1px solid #d9e0e8; background: #ffffff; border-radius: 10px; padding: 14px; }
    .label { font-size: 11px; color: #5a6577; letter-spacing: 0.03em; }
    .value { font-size: 22px; font-weight: 600; margin-top: 4px; color: #080f1d; font-variant-numeric: tabular-nums; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; background: #ffffff; }
    th, td { border: 1px solid #d9e0e8; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #eae8e1; font-weight: 600; color: #080f1d; }
    .mono { font-family: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    .status-current { color: #047857; font-weight: 600; }
    .status-aging { color: #b45309; font-weight: 600; }
    .status-missing { color: #b91c1c; font-weight: 600; }
    footer { margin-top: 32px; border-top: 1px solid #c8a96b; padding-top: 12px; font-size: 11px; color: #4a5668; }
    @media print { body { margin: 16px; background: #ffffff; } .no-print { display: none; } }
  </style>
</head>
<body>
  <header>
    <div class="brand">CLOUD DYNASTY · BEYOND BOUNDARIES. BEYOND TIME.</div>
    <h1>EvidenceOps Relay — Executive Compliance Report</h1>
    <div class="meta">Built on Vision. United by Purpose. Defined by Infinity. · Version ${esc(input.version)} · Generated ${esc(generatedAt)}</div>
  </header>

  <div class="no-print" style="margin-bottom:16px;">
    <button onclick="window.print()" style="padding:8px 16px;background:#080f1d;color:#f4f3ef;border:1px solid #c8a96b;border-radius:10px;cursor:pointer;">Print / Save as PDF</button>
  </div>

  <div class="grid">
    <div class="card">
      <div class="label">Cryptographic Chain</div>
      <div class="value">${input.verification.overall ? 'Verified' : 'Failed'}</div>
    </div>
    <div class="card">
      <div class="label">Evidence Artifacts</div>
      <div class="value">${esc(input.verification.count)}</div>
    </div>
    <div class="card">
      <div class="label">Controls Covered</div>
      <div class="value">${esc(covered)} / ${esc(input.matrix.length)}</div>
    </div>
    <div class="card">
      <div class="label">Active Alerts</div>
      <div class="value">${esc(activeAlerts.length)}</div>
    </div>
  </div>

  <p style="font-size:12px;color:#334155;">
    <strong>Merkle Root:</strong> <span class="mono">${esc(input.verification.merkle_root ?? 'none')}</span><br/>
    <strong>Chain Tip:</strong> <span class="mono">${esc(input.verification.tip ?? 'none')}</span><br/>
    <strong>Coverage Summary:</strong> ${esc(covered)} current, ${esc(aging)} aging, ${esc(missing)} missing.
  </p>

  <h2>Control Coverage Matrix</h2>
  <table>
    <thead><tr><th>ID</th><th>Framework</th><th>Title</th><th>Owner</th><th>Cadence</th><th>Freshness</th><th class="num">Artifacts</th></tr></thead>
    <tbody>${matrixRows}</tbody>
  </table>

  <h2>Active Compliance Alerts</h2>
  <table>
    <thead><tr><th>Severity</th><th>Alert</th><th>Detail</th></tr></thead>
    <tbody>${alertRows}</tbody>
  </table>

  <h2>Risk Register</h2>
  <table>
    <thead><tr><th>Title</th><th>Category</th><th class="num">Inherent</th><th class="num">Residual</th><th>Status</th><th>Owner</th></tr></thead>
    <tbody>${riskRows}</tbody>
  </table>

  <h2>Open Audit Findings</h2>
  <table>
    <thead><tr><th>Audit</th><th>Control</th><th>Finding</th><th>Severity</th><th>Due Date</th></tr></thead>
    <tbody>${findingRows}</tbody>
  </table>

  <footer>
    Evidence coverage reflects technical artifacts signed inside this store and does not constitute formal SOC 2 or ISO/IEC 27001 certification.
    Private signing keys are never included in reports. Timestamps reflect the local server clock unless external timestamping is configured.
  </footer>
</body>
</html>`;
}
