/**
 * Deterministic Compliance Alerts Engine (Module J).
 * Evaluates live store verification, control freshness, evidence expiration,
 * overdue collection requests, open audit findings, overdue risk reviews,
 * and failed collector runs on demand — zero uncontrolled background jobs.
 *
 * Acknowledgment state persists in alerts_state.json without touching evidence or chains.
 */

import fs from 'node:fs';
import path from 'node:path';

import type { AuditManager } from './audit.ts';
import type { CollectorRegistry } from './collectors.ts';
import type { ControlRegistry } from './controls.ts';
import type { EvidenceStore } from './core.ts';
import { utcNowIso, writeFileAtomic } from './crypto.ts';
import type { EvidenceLifecycleManager } from './lifecycle.ts';
import type { RelayManager } from './relay.ts';
import type { RiskManager } from './risk.ts';

export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low';
export type AlertCategory =
  | 'integrity'
  | 'key'
  | 'coverage'
  | 'expiration'
  | 'request'
  | 'audit'
  | 'risk'
  | 'collector';

export interface ComplianceAlert {
  alert_id: string;
  severity: AlertSeverity;
  category: AlertCategory;
  title: string;
  detail: string;
  resource_id: string | null;
  acknowledged: boolean;
  acknowledged_at: string | null;
}

interface AlertsState {
  acknowledged: Record<string, string>;
}

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function parseDateMs(dateStr: string | null | undefined): number | null {
  if (!dateStr) return null;
  const ms = new Date(dateStr).getTime();
  return Number.isFinite(ms) ? ms : null;
}

export class AlertEngine {
  private stateFile: string;
  private state: AlertsState = { acknowledged: {} };

  constructor(storeRoot: string) {
    this.stateFile = path.join(path.resolve(storeRoot), 'alerts_state.json');
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.stateFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.stateFile, 'utf-8')) as AlertsState;
      if (parsed && typeof parsed.acknowledged === 'object' && parsed.acknowledged !== null) {
        this.state = { acknowledged: { ...parsed.acknowledged } };
      }
    } catch {
      this.state = { acknowledged: {} };
    }
  }

  private save(): void {
    writeFileAtomic(this.stateFile, JSON.stringify(this.state, null, 2));
  }

  acknowledge(alertId: string): { alert_id: string; acknowledged_at: string } {
    const clean = alertId.trim();
    if (!clean || clean.length > 160) {
      throw new Error('Invalid alert ID');
    }
    const ts = utcNowIso();
    this.state.acknowledged[clean] = ts;
    this.save();
    return { alert_id: clean, acknowledged_at: ts };
  }

  clearAcknowledgment(alertId: string): boolean {
    if (Object.hasOwn(this.state.acknowledged, alertId)) {
      delete this.state.acknowledged[alertId];
      this.save();
      return true;
    }
    return false;
  }

  reset(): void {
    this.state = { acknowledged: {} };
    this.save();
  }

  evaluate(deps: {
    store: EvidenceStore;
    registry: ControlRegistry;
    relay: RelayManager;
    lifecycle: EvidenceLifecycleManager;
    risks: RiskManager;
    audits: AuditManager;
    collectors: CollectorRegistry;
    nowMs?: number;
  }): ComplianceAlert[] {
    const nowMs = deps.nowMs ?? Date.now();
    const alerts: ComplianceAlert[] = [];

    const push = (
      id: string,
      severity: AlertSeverity,
      category: AlertCategory,
      title: string,
      detail: string,
      resourceId: string | null = null,
    ) => {
      const ackAt = this.state.acknowledged[id] ?? null;
      alerts.push({
        alert_id: id,
        severity,
        category,
        title,
        detail,
        resource_id: resourceId,
        acknowledged: Boolean(ackAt),
        acknowledged_at: ackAt,
      });
    };

    // 1. Cryptographic integrity & revoked keys
    const verification = deps.store.verifyAll();
    if (!verification.overall) {
      push(
        'integrity-verification-failed',
        'critical',
        'integrity',
        'Evidence store integrity check failed',
        verification.details.join('; ') || 'Chain, signature, or content mismatch detected.',
      );
    }
    if (!verification.no_revoked_keys) {
      push(
        'key-revoked-in-use',
        'high',
        'key',
        'Artifacts signed by a revoked key',
        `${verification.warnings.length} warning(s): ${verification.warnings.slice(0, 3).join('; ')}`,
      );
    }

    // 2. Control coverage & freshness
    const matrix = deps.relay.buildControlMatrix(deps.registry, deps.store);
    for (const row of matrix) {
      if (row.freshness === 'missing') {
        push(
          `coverage-missing-${row.id}`,
          'high',
          'coverage',
          `Missing evidence for ${row.id} (${row.title})`,
          `Owner: ${row.owner}. Upload signed evidence to satisfy the ${row.cadence} cadence.`,
          row.id,
        );
      } else if (row.freshness === 'aging') {
        push(
          `coverage-aging-${row.id}`,
          'medium',
          'coverage',
          `Aging evidence for ${row.id} (${row.title})`,
          `Last collected ${row.age_days} day(s) ago (window: ${row.max_age_days} days). Owner: ${row.owner}.`,
          row.id,
        );
      }
    }

    // 3. Evidence expiration from non-destructive lifecycle overlay
    const allLife = deps.lifecycle.listAll();
    const soonThresholdMs = nowMs + 30 * 86_400_000;
    for (const [eid, rec] of Object.entries(allLife)) {
      if (rec.archived) continue;
      const expMs = parseDateMs(rec.expires_at);
      if (expMs === null) continue;
      const evTitle = deps.store.get(eid)?.title ?? eid;
      if (expMs < nowMs) {
        push(
          `exp-expired-${eid}`,
          'high',
          'expiration',
          `Evidence expired: ${evTitle}`,
          `Expired on ${rec.expires_at}. Collect a new version referencing this artifact.`,
          eid,
        );
      } else if (expMs <= soonThresholdMs) {
        push(
          `exp-soon-${eid}`,
          'medium',
          'expiration',
          `Evidence expiring soon: ${evTitle}`,
          `Scheduled to expire on ${rec.expires_at}. Owner: ${rec.owner}.`,
          eid,
        );
      }
    }

    // 4. Overdue open relay requests
    for (const req of deps.relay.listRequests('open')) {
      const dueMs = parseDateMs(req.due_date);
      if (dueMs !== null && dueMs < nowMs) {
        push(
          `request-overdue-${req.request_id}`,
          'medium',
          'request',
          `Overdue collection request: ${req.title}`,
          `Due ${req.due_date} · Owner: ${req.owner} · Controls: ${req.control_ids.join(', ')}.`,
          req.request_id,
        );
      }
    }

    // 5. Overdue open audit findings
    for (const audit of deps.audits.list()) {
      for (const f of audit.findings) {
        if (f.status === 'remediated' || f.status === 'accepted') continue;
        const dueMs = parseDateMs(f.due_date);
        if (dueMs !== null && dueMs < nowMs) {
          push(
            `finding-overdue-${f.finding_id}`,
            'high',
            'audit',
            `Overdue audit finding: ${f.title}`,
            `${audit.name} · Control ${f.control_id} · Due ${f.due_date} · Owner: ${f.owner}.`,
            f.finding_id,
          );
        }
      }
    }

    // 6. Overdue risk reviews
    for (const risk of deps.risks.list()) {
      if (risk.status === 'closed') continue;
      const reviewMs = parseDateMs(risk.review_date);
      if (reviewMs !== null && reviewMs < nowMs) {
        push(
          `risk-review-overdue-${risk.risk_id}`,
          'medium',
          'risk',
          `Risk review overdue: ${risk.title}`,
          `Review date ${risk.review_date} · Inherent score ${risk.inherent_score} (${risk.severity}).`,
          risk.risk_id,
        );
      }
    }

    // 7. Recent collector execution failures (latest 20 runs)
    const failedRuns = deps.collectors.listRuns(20).filter((r) => r.status === 'failed');
    for (const run of failedRuns.slice(0, 5)) {
      push(
        `collector-failed-${run.run_id}`,
        'medium',
        'collector',
        `Collector run failed: ${run.collector_id}`,
        `Source ${run.source}: ${run.error ?? 'Unknown error'}`,
        run.run_id,
      );
    }

    return alerts.sort((a, b) => {
      if (a.acknowledged !== b.acknowledged) return a.acknowledged ? 1 : -1;
      return SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    });
  }
}
